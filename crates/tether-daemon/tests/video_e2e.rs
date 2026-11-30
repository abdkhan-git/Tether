//! End-to-end tests of Compute's video and transcription jobs with the real
//! tools (ffmpeg, whisper.cpp), on two daemons over loopback, plus the
//! sandbox as the second wall around ffmpeg. Windows only (the job sandbox).
//!
//! The tools are found where the daemon finds them (PATH, winget's links) and
//! whisper in %LOCALAPPDATA%\Programs\whisper-cpp (or TETHER_TEST_WHISPER and
//! TETHER_TEST_WHISPER_MODEL). A test whose tool is missing says so and
//! passes without running: install the tool to run it.

#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use common::{Control, Daemon};
use tether_core::compute::{FailCode, JobRef, Outcome, Phase, Preset, TaskKind, Tool};
use tether_core::DeviceId;
use tether_ipc::{Client, Event, Events, Reply, Request, ShelfId};
use tether_os::sandbox::{self, Ended, Limits, Spec};

fn ffmpeg() -> Option<PathBuf> {
    let mut places: Vec<PathBuf> =
        std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    places.push(PathBuf::from(std::env::var("LOCALAPPDATA").ok()?).join(r"Microsoft\WinGet\Links"));
    let found = places.into_iter().map(|d| d.join("ffmpeg.exe")).find(|p| p.is_file())?;
    found.canonicalize().ok()
}

fn whisper() -> Option<(PathBuf, PathBuf)> {
    let base = PathBuf::from(std::env::var("LOCALAPPDATA").ok()?).join(r"Programs\whisper-cpp");
    let cli =
        std::env::var_os("TETHER_TEST_WHISPER").map(PathBuf::from).unwrap_or(base.join(r"bin\Release\whisper-cli.exe"));
    let model =
        std::env::var_os("TETHER_TEST_WHISPER_MODEL").map(PathBuf::from).unwrap_or(base.join(r"models\ggml-base.bin"));
    (cli.is_file() && model.is_file()).then_some((cli, model))
}

macro_rules! need {
    ($tool:expr, $name:literal) => {
        match $tool {
            Some(t) => t,
            None => {
                eprintln!("SKIPPED: {} is not installed on this computer", $name);
                return;
            }
        }
    };
}

async fn client(c: &Control) -> Client {
    Client::connect_to(&c.endpoint, &c.token).await.expect("authenticated client")
}

async fn me(c: &mut Client) -> DeviceId {
    match c.request(&Request::Status).await.unwrap() {
        Reply::Status(s) => s.device,
        other => panic!("unexpected {other:?}"),
    }
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tether-video-{name}-{}", getrandom::u64().unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run ffmpeg here, outside any sandbox, to make test media.
fn make(ffmpeg: &Path, args: &[&str]) {
    let out = Command::new(ffmpeg).args(["-hide_banner", "-loglevel", "error", "-y"]).args(args).output().unwrap();
    assert!(out.status.success(), "ffmpeg {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// Two paired daemons; B has `tools` turned on, offers `task`, and lets A run it without asking.
async fn pair_with_worker(
    tools: &[(Tool, Option<String>, Option<String>)],
    task: TaskKind,
) -> (Daemon, Daemon, Control, Control, DeviceId) {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    for (tool, path, model) in tools {
        let r = cb.request(&Request::ToolSet { tool: *tool, path: path.clone(), model: model.clone() }).await;
        match r {
            Ok(Reply::Tasks(t)) => assert!(t.tools.iter().any(|e| e.tool == *tool), "{t:?}"),
            other => panic!("turning {} on: {other:?}", tool.name()),
        }
    }
    cb.request(&Request::TaskOffer { task, offered: true }).await.unwrap();
    let id_a = me(&mut ca).await;
    cb.request(&Request::GrantSet { to: id_a, task, allowed: true }).await.unwrap();
    let id_b = me(&mut cb).await;
    (a, b, ctl_a, ctl_b, id_b)
}

async fn add(c: &mut Client, path: &Path) -> ShelfId {
    match c.request(&Request::ShelfAddPath { path: path.to_string_lossy().into_owned() }).await.unwrap() {
        Reply::ShelfAdded { item } => item,
        other => panic!("unexpected {other:?}"),
    }
}

async fn submit(c: &mut Client, item: ShelfId, preset: Preset, worker: DeviceId) -> JobRef {
    match c.request(&Request::JobSubmit { item, preset, worker: Some(worker) }).await.unwrap() {
        Reply::JobSubmitted { job, .. } => job,
        other => panic!("unexpected {other:?}"),
    }
}

/// How the job ended, and the progress reports seen on the way.
async fn ended(events: &mut Events, job: JobRef, limit: Duration) -> (Outcome, Vec<u16>) {
    let mut running = Vec::new();
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let event = tokio::time::timeout_at(deadline, events.next()).await.expect("the job ends in time").unwrap();
        match event {
            Event::JobEnded { job: j, outcome, .. } if j == job => return (outcome, running),
            Event::JobProgress { jobs, .. } => {
                running.extend(jobs.iter().filter(|s| s.job == job && s.phase == Phase::Running).map(|s| s.permille))
            }
            _ => {}
        }
    }
}

/// Save a result on A and return its bytes.
async fn saved(c: &mut Client, output: tether_core::shelf::ShelfRef, name: &str) -> Vec<u8> {
    let item = ShelfId { author: output.device, seq: output.seq };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let list = match c.request(&Request::Shelf).await.unwrap() {
            Reply::Shelf(s) => s,
            other => panic!("unexpected {other:?}"),
        };
        if let Some(e) = list.iter().find(|e| e.id == item) {
            assert_eq!(e.name, name);
            if e.have == e.size {
                break;
            }
        }
        assert!(std::time::Instant::now() < deadline, "the result did not arrive");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let out = temp("out");
    let path =
        match c.request(&Request::ShelfSave { item, to: Some(out.to_string_lossy().into_owned()) }).await.unwrap() {
            Reply::Saved { path } => path,
            other => panic!("unexpected {other:?}"),
        };
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn a_video_is_converted_on_the_other_device_with_its_progress() {
    let ffmpeg = need!(ffmpeg(), "ffmpeg");
    // B finds ffmpeg by itself (winget's links), as a user would ask it to.
    let (_a, _b, ctl_a, _ctl_b, id_b) = pair_with_worker(&[(Tool::Ffmpeg, None, None)], TaskKind::Video).await;
    let mut ca = client(&ctl_a).await;
    let mut events = client(&ctl_a).await.subscribe().await.unwrap();

    let dir = temp("clip");
    let clip = dir.join("clip.mkv");
    let clip_s = clip.to_string_lossy().into_owned();
    make(
        &ffmpeg,
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=8:size=1920x1080:rate=30",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440:duration=8",
            "-c:v",
            "libx264",
            "-preset",
            "ultrafast",
            "-c:a",
            "aac",
            "-shortest",
            &clip_s,
        ],
    );
    let item = add(&mut ca, &clip).await;
    let job = submit(&mut ca, item, Preset::VideoH264_720p, id_b).await;
    let (outcome, progress) = ended(&mut events, job, Duration::from_secs(300)).await;
    let Outcome::Done { output } = outcome else { panic!("the job did not finish: {outcome:?}") };
    println!("progress seen: {progress:?}");
    assert!(progress.iter().any(|p| *p > 0 && *p < 1000), "progress should move: {progress:?}");

    let bytes = saved(&mut ca, output, "clip (720p).mp4").await;
    assert_eq!(&bytes[4..8], b"ftyp", "an MP4");
    // ffprobe-free check: ffmpeg reads it back as 1280x720 with audio.
    let check = dir.join("check.mp4");
    std::fs::write(&check, &bytes).unwrap();
    let out = Command::new(&ffmpeg).args(["-hide_banner", "-i"]).arg(&check).output().unwrap();
    let info = String::from_utf8_lossy(&out.stderr);
    assert!(info.contains("1280x720") && info.contains("Audio: aac"), "{info}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_playlist_or_other_non_video_is_refused_before_ffmpeg_sees_it() {
    let _ffmpeg = need!(ffmpeg(), "ffmpeg");
    let (_a, _b, ctl_a, _ctl_b, id_b) = pair_with_worker(&[(Tool::Ffmpeg, None, None)], TaskKind::Video).await;
    let mut ca = client(&ctl_a).await;
    let mut events = client(&ctl_a).await.subscribe().await.unwrap();
    let dir = temp("playlist");
    // An HLS playlist named like a video, pointing at a file outside the job.
    let secret = dir.join("secret.txt");
    std::fs::write(&secret, b"the worker's private file").unwrap();
    let fake = dir.join("holiday.mp4");
    std::fs::write(
        &fake,
        format!("#EXTM3U\n#EXT-X-TARGETDURATION:10\n#EXTINF:10,\n{}\n#EXT-X-ENDLIST\n", secret.display()),
    )
    .unwrap();
    let item = add(&mut ca, &fake).await;
    let job = submit(&mut ca, item, Preset::VideoH264_1080p, id_b).await;
    assert_eq!(ended(&mut events, job, Duration::from_secs(60)).await.0, Outcome::Failed(FailCode::BadInput));
    // An AVI (whose subtitle streams once carried such playlists) too.
    let avi = dir.join("old.avi");
    std::fs::write(&avi, b"RIFF\0\0\0\0AVI LIST....").unwrap();
    let item = add(&mut ca, &avi).await;
    let job = submit(&mut ca, item, Preset::VideoH264_1080p, id_b).await;
    assert_eq!(ended(&mut events, job, Duration::from_secs(60)).await.0, Outcome::Failed(FailCode::BadInput));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Defence in depth: even if ffmpeg were told to follow a playlist to files
/// outside its folder (which Tether's arguments never allow), the sandbox
/// stops it reading them. The control: the same command outside the sandbox
/// does read the file.
#[test]
fn ffmpeg_in_the_sandbox_cannot_read_outside_its_folder_even_when_told_to() {
    let ffmpeg = need!(ffmpeg(), "ffmpeg");
    let root = temp("wall");
    let (tools, work, private) = (root.join("tools"), root.join("job"), root.join("private"));
    for d in [&tools, &work, &private] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::copy(&ffmpeg, tools.join("ffmpeg.exe")).unwrap();
    let secret = private.join("secret.ts");
    make(
        &ffmpeg,
        &[
            "-f",
            "lavfi",
            "-i",
            "testsrc=duration=1:size=320x240:rate=10",
            "-c:v",
            "mpeg2video",
            "-f",
            "mpegts",
            &secret.to_string_lossy(),
        ],
    );
    let playlist = format!("#EXTM3U\n#EXT-X-TARGETDURATION:2\n#EXTINF:1,\n{}\n#EXT-X-ENDLIST\n", secret.display());
    std::fs::write(work.join("playlist.m3u8"), playlist).unwrap();
    let args: Vec<String> = [
        "-hide_banner",
        "-nostdin",
        "-n",
        "-protocol_whitelist",
        "file,hls",
        "-f",
        "hls",
        "-i",
        "playlist.m3u8",
        "-c",
        "copy",
        "out.ts",
    ]
    .map(String::from)
    .into();

    // Outside the sandbox it works: the playlist reaches the private file.
    let control = Command::new(tools.join("ffmpeg.exe")).args(&args).current_dir(&work).output().unwrap();
    assert!(
        control.status.success() && std::fs::metadata(work.join("out.ts")).map_or(0, |m| m.len()) > 0,
        "the control should read the file: {}",
        String::from_utf8_lossy(&control.stderr)
    );
    std::fs::remove_file(work.join("out.ts")).unwrap();

    // Inside, it cannot.
    let program = tools.join("ffmpeg.exe");
    let spec = Spec {
        container: "Tether.Test.Video",
        program: &program,
        args: &args,
        work_dir: &work,
        read_dirs: std::slice::from_ref(&tools),
        env: &[],
        limits: Limits { memory_bytes: 1 << 30, time: Duration::from_secs(60), disk_bytes: 64 << 20 },
        stderr_lines: false,
    };
    let report = sandbox::run(&spec, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    let wrote = std::fs::metadata(work.join("out.ts")).map_or(0, |m| m.len());
    assert!(
        report.ended != Ended::Exited(0) || wrote == 0,
        "the sandboxed ffmpeg read the private file ({wrote} bytes)"
    );
    let said = String::from_utf8_lossy(&report.stderr_tail).to_string();
    println!("sandboxed ffmpeg said: {said}");
    assert_eq!(wrote, 0, "{said}");
    // It ran, read its own playlist, and failed on the private file itself
    // (not at start-up): ffmpeg does not print the OS error, so the proof is
    // that it got that far and the control, outside, did not fail there.
    assert!(said.contains("secret.ts") && said.contains("Failed to open segment"), "{said}");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread")]
async fn speech_is_transcribed_on_the_other_device() {
    let _ffmpeg = need!(ffmpeg(), "ffmpeg");
    let (cli, model) = need!(whisper(), "whisper.cpp with a model");
    let dir = temp("speech");
    let wav = dir.join("memo.wav");
    // Windows' own speech synthesis, so the test needs no recording.
    let say = format!(
        "Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer; $s.SetOutputToWaveFile('{}'); $s.Speak('The quick brown fox jumps over the lazy dog.'); $s.Dispose()",
        wav.display()
    );
    let made = Command::new("powershell").args(["-NoProfile", "-Command", &say]).output().unwrap();
    if !made.status.success() || !wav.is_file() {
        eprintln!("SKIPPED: Windows speech synthesis is not available: {}", String::from_utf8_lossy(&made.stderr));
        return;
    }
    let whisper_tool =
        (Tool::Whisper, Some(cli.to_string_lossy().into_owned()), Some(model.to_string_lossy().into_owned()));
    let (_a, _b, ctl_a, _ctl_b, id_b) =
        pair_with_worker(&[(Tool::Ffmpeg, None, None), whisper_tool], TaskKind::Transcribe).await;
    let mut ca = client(&ctl_a).await;
    let mut events = client(&ctl_a).await.subscribe().await.unwrap();
    let item = add(&mut ca, &wav).await;
    let job = submit(&mut ca, item, Preset::TranscribeText, id_b).await;
    let (outcome, progress) = ended(&mut events, job, Duration::from_secs(300)).await;
    let Outcome::Done { output } = outcome else { panic!("the job did not finish: {outcome:?}") };
    println!("progress seen: {progress:?}");
    let text = String::from_utf8(saved(&mut ca, output, "memo.txt").await).unwrap().to_lowercase();
    println!("transcript: {text}");
    assert!(text.contains("quick brown fox") && text.contains("lazy dog"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
