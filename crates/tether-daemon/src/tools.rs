//! Compute (F8): the external programs video and transcription need (ffmpeg,
//! whisper.cpp), and how they are run. Design: docs/compute-design.md;
//! threat model: docs/SECURITY.md, "Compute".
//!
//! - **Turning one on** is this device's user's choice of program (and model).
//!   It is copied, with the libraries beside it, into the profile's tools
//!   folder; each file's BLAKE3 hash is recorded, and the copy is run once in
//!   the job sandbox to show it works there. Tether never bundles these tools.
//! - **Before every job** the copies are hashed again: a tool that changed
//!   since it was turned on is refused.
//! - **Arguments come from the preset alone.** The input's type is judged from
//!   its first bytes and only a few are taken; ffmpeg's demuxer is forced to
//!   match (so a file cannot pass itself off as a playlist), only the `file`
//!   protocol is allowed, it never reads its standard input and never
//!   overwrites anything. The sandbox (no network, no files but the job's)
//!   is the second wall.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use tether_core::compute::{Preset, Tool};
use tether_os::sandbox::{self, Ended, Limits, Spec};

/// Most files copied with a tool (it and the libraries beside it).
const MAX_TOOL_FILES: usize = 64;
/// Most bytes copied for a tool, its libraries included, and for a model.
const MAX_TOOL_BYTES: u64 = 1 << 30;
const MAX_MODEL_BYTES: u64 = 4 << 30;
/// How long the check run of a newly copied tool may take.
const CHECK_TIME: Duration = Duration::from_secs(60);

/// A tool as it was turned on: its program's file name, every file copied
/// with its hash, the model's file name (whisper), and what it says it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolInfo {
    pub program: String,
    pub files: Vec<(String, [u8; 32])>,
    pub model: Option<String>,
    pub version: String,
    pub bytes: u64,
}

pub type Tools = BTreeMap<Tool, ToolInfo>;

/// The folder a tool's copy lives in.
pub fn tool_dir(tools: &Path, tool: Tool) -> PathBuf {
    tools.join(tool.name())
}

fn program_name(tool: Tool) -> &'static str {
    match tool {
        Tool::Ffmpeg if cfg!(windows) => "ffmpeg.exe",
        Tool::Ffmpeg => "ffmpeg",
        Tool::Whisper if cfg!(windows) => "whisper-cli.exe",
        Tool::Whisper => "whisper-cli",
    }
}

/// Where to look for a tool when the user names none: the PATH, then where
/// winget puts its links (a fresh install is not on an old process's PATH).
pub fn find(tool: Tool) -> Option<PathBuf> {
    let name = program_name(tool);
    let mut places: Vec<PathBuf> =
        std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(local) = dirs::data_local_dir() {
        places.push(local.join("Microsoft").join("WinGet").join("Links"));
    }
    places.into_iter().map(|d| d.join(name)).find(|p| p.is_file())
}

fn hash_file(path: &Path) -> Result<[u8; 32]> {
    let mut f = std::fs::File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(*h.finalize().as_bytes());
        }
        h.update(&buf[..n]);
    }
}

fn is_library(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if cfg!(windows) {
        ext == "dll"
    } else {
        ext == "so" || ext == "dylib" || path.to_string_lossy().contains(".so.")
    }
}

/// Copy `program` (resolved, with the libraries beside it) and, for whisper,
/// `model` into `dest`, hashing each file. Blocking.
fn copy_tool(tool: Tool, program: &Path, model: Option<&Path>, dest: &Path) -> Result<ToolInfo> {
    let program = program.canonicalize().with_context(|| format!("finding {}", program.display()))?;
    let meta = std::fs::metadata(&program)?;
    if !meta.is_file() {
        bail!("{} is not a program", program.display());
    }
    let dir = program.parent().ok_or_else(|| anyhow!("{} has no folder", program.display()))?;
    let mut sources = vec![program.clone()];
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_file() && is_library(&path) {
            sources.push(path);
        }
    }
    if sources.len() > MAX_TOOL_FILES {
        bail!("that program comes with more than {MAX_TOOL_FILES} libraries");
    }
    let mut total: u64 = sources.iter().map(|p| std::fs::metadata(p).map_or(0, |m| m.len())).sum();
    if total > MAX_TOOL_BYTES {
        bail!("that program and its libraries are over {} MB", MAX_TOOL_BYTES >> 20);
    }
    let model = match (tool, model) {
        (Tool::Whisper, Some(m)) => {
            let m = m.canonicalize().with_context(|| format!("finding {}", m.display()))?;
            let size = std::fs::metadata(&m)?.len();
            if !m.is_file() || size > MAX_MODEL_BYTES {
                bail!("the model must be one file of at most {} GB", MAX_MODEL_BYTES >> 30);
            }
            total += size;
            Some(m)
        }
        (Tool::Whisper, None) => bail!("whisper needs a model file (for example ggml-base.bin)"),
        (_, _) => None,
    };
    if dest.exists() {
        std::fs::remove_dir_all(dest)?;
    }
    std::fs::create_dir_all(dest)?;
    let mut files = Vec::new();
    let mut take = |from: &Path| -> Result<String> {
        let name = from.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("a file name is not Unicode"))?;
        let to = dest.join(name);
        std::fs::copy(from, &to).with_context(|| format!("copying {}", from.display()))?;
        files.push((name.to_string(), hash_file(&to)?));
        Ok(name.to_string())
    };
    let program_name = take(&program)?;
    for lib in &sources[1..] {
        take(lib)?;
    }
    let model = model.map(|m| take(&m)).transpose()?;
    Ok(ToolInfo { program: program_name, files, model, version: String::new(), bytes: total })
}

/// The arguments of the check run: something every build answers quickly.
fn check_args(tool: Tool) -> Vec<String> {
    match tool {
        Tool::Ffmpeg => vec!["-hide_banner".into(), "-version".into()],
        Tool::Whisper => vec!["-h".into()],
    }
}

/// Turn a tool on: copy it into `tools`, run it once in the sandbox (in a
/// scratch folder under `work`), and return what was recorded. Blocking.
pub fn install(
    tool: Tool,
    program: &Path,
    model: Option<&Path>,
    tools: &Path,
    work: &Path,
    container: &str,
) -> Result<ToolInfo> {
    let fresh = tools.join(format!("{}.new", tool.name()));
    let mut info = copy_tool(tool, program, model, &fresh)?;
    let scratch = work.join(format!("check-{}", tool.name()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)?;
    let args = check_args(tool);
    let program_path = fresh.join(&info.program);
    let spec = Spec {
        container,
        program: &program_path,
        args: &args,
        work_dir: &scratch,
        read_dirs: std::slice::from_ref(&fresh),
        env: &[],
        limits: Limits { memory_bytes: 1 << 30, time: CHECK_TIME, disk_bytes: 16 << 20 },
        stderr_lines: true,
    };
    let mut lines = Vec::new();
    let report = sandbox::run(&spec, &mut |l| lines.push(l.to_string()), &AtomicBool::new(false));
    let _ = std::fs::remove_dir_all(&scratch);
    let report = report.context("running it in the job sandbox")?;
    let said = lines.iter().find(|l| !l.trim().is_empty()).cloned().unwrap_or_default();
    let ok = match tool {
        Tool::Ffmpeg => report.ended == Ended::Exited(0) && said.starts_with("ffmpeg version"),
        // whisper-cli prints its usage for -h; some builds exit 0, some 1.
        Tool::Whisper => matches!(report.ended, Ended::Exited(0 | 1)) && lines.iter().any(|l| l.contains("usage")),
    };
    if !ok {
        let _ = std::fs::remove_dir_all(&fresh);
        bail!(
            "it did not run in the job sandbox as {} ({:?}: {})",
            tool.name(),
            report.ended,
            crate::ctx::clean_text(&said, 200)
        );
    }
    info.version = crate::ctx::clean_text(said.trim(), 120);
    let dir = tool_dir(tools, tool);
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::rename(&fresh, &dir).context("putting the tool in place")?;
    Ok(info)
}

/// Before a job: every file of the tool is there and unchanged. Blocking.
pub fn verify(tools: &Path, tool: Tool, info: &ToolInfo) -> Result<PathBuf> {
    let dir = tool_dir(tools, tool);
    for (name, hash) in &info.files {
        if hash_file(&dir.join(name)).ok().as_ref() != Some(hash) {
            bail!("{} changed since it was turned on; turn {} on again", name, tool.name());
        }
    }
    Ok(dir.join(&info.program))
}

// --- Inputs ---

/// What a media file is, from its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Media {
    /// MP4, MOV, M4A (an ISO base media file: `ftyp` at offset 4).
    Mov,
    /// Matroska and WebM.
    Matroska,
    Wav,
    Mp3,
    Flac,
    Ogg,
}

impl Media {
    /// The ffmpeg demuxer forced for it.
    pub fn demuxer(self) -> &'static str {
        match self {
            Media::Mov => "mov",
            Media::Matroska => "matroska",
            Media::Wav => "wav",
            Media::Mp3 => "mp3",
            Media::Flac => "flac",
            Media::Ogg => "ogg",
        }
    }

    pub fn is_video_container(self) -> bool {
        matches!(self, Media::Mov | Media::Matroska)
    }
}

pub fn sniff_media(head: &[u8]) -> Option<Media> {
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        Some(Media::Mov)
    } else if head.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Some(Media::Matroska)
    } else if head.len() >= 12 && &head[..4] == b"RIFF" && &head[8..12] == b"WAVE" {
        Some(Media::Wav)
    } else if head.starts_with(b"fLaC") {
        Some(Media::Flac)
    } else if head.starts_with(b"OggS") {
        Some(Media::Ogg)
    } else if head.starts_with(b"ID3") || (head.len() >= 2 && head[0] == 0xFF && head[1] & 0xE0 == 0xE0) {
        Some(Media::Mp3)
    } else {
        None
    }
}

// --- Arguments ---

/// What every ffmpeg run starts with: no banner, no standard input, never
/// overwrite, progress on standard output, only local files, the demuxer
/// forced, the input at a fixed name.
fn ffmpeg_start(media: Media) -> Vec<String> {
    [
        "-hide_banner",
        "-nostdin",
        "-nostats",
        "-n",
        "-progress",
        "pipe:1",
        "-protocol_whitelist",
        "file",
        "-f",
        media.demuxer(),
        "-i",
        "input",
    ]
    .map(String::from)
    .into()
}

fn h264(height: u32) -> Vec<String> {
    let scale = format!("scale=-2:'min({height},ih)'");
    [
        "-map",
        "0:v:0",
        "-map",
        "0:a:0?",
        "-dn",
        "-sn",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "23",
        "-vf",
        &scale,
        "-pix_fmt",
        "yuv420p",
        "-c:a",
        "aac",
        "-b:a",
        "160k",
        "-movflags",
        "+faststart",
        "output.mp4",
    ]
    .map(String::from)
    .into()
}

/// A video preset's ffmpeg arguments, with the file it writes.
pub fn ffmpeg_video(preset: Preset, media: Media) -> Option<Vec<String>> {
    let tail: Vec<String> = match preset {
        Preset::VideoH264_1080p => h264(1080),
        Preset::VideoH264_720p => h264(720),
        Preset::VideoH265 => [
            "-map",
            "0:v:0",
            "-map",
            "0:a:0?",
            "-dn",
            "-sn",
            "-c:v",
            "libx265",
            "-crf",
            "28",
            "-tag:v",
            "hvc1",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "160k",
            "-movflags",
            "+faststart",
            "output.mp4",
        ]
        .map(String::from)
        .into(),
        Preset::VideoAudioM4a => {
            ["-map", "0:a:0", "-vn", "-dn", "-sn", "-c:a", "aac", "-b:a", "192k", "output.m4a"].map(String::from).into()
        }
        _ => return None,
    };
    let mut args = ffmpeg_start(media);
    args.extend(tail);
    Some(args)
}

/// Transcription's first step: the audio as 16 kHz mono WAV, as whisper wants it.
pub fn ffmpeg_for_whisper(media: Media) -> Vec<String> {
    let mut args = ffmpeg_start(media);
    args.extend(
        ["-map", "0:a:0", "-vn", "-dn", "-sn", "-ac", "1", "-ar", "16000", "-c:a", "pcm_s16le", "audio.wav"]
            .map(String::from),
    );
    args
}

/// Transcription's second step: whisper on the WAV, writing `output.<ext>`.
pub fn whisper(preset: Preset, model: &Path, threads: u16) -> Option<Vec<String>> {
    let format = match preset {
        Preset::TranscribeText => "-otxt",
        Preset::TranscribeSrt => "-osrt",
        Preset::TranscribeVtt => "-ovtt",
        _ => return None,
    };
    Some(vec![
        "-m".into(),
        model.to_string_lossy().into_owned(),
        "-f".into(),
        "audio.wav".into(),
        "-l".into(),
        "auto".into(),
        "-t".into(),
        threads.clamp(1, 16).to_string(),
        "-pp".into(),
        "-of".into(),
        "output".into(),
        format.into(),
    ])
}

// --- Progress ---

/// Follows an ffmpeg run: the input's length (stderr) and how far it got (stdout).
#[derive(Debug, Default)]
pub struct FfmpegProgress {
    duration_us: Option<u64>,
}

impl FfmpegProgress {
    /// A line from the run; the new per mille, if it says.
    pub fn line(&mut self, line: &str) -> Option<u16> {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Duration: ") {
            if self.duration_us.is_none() {
                self.duration_us = parse_clock(rest.split(',').next()?.trim());
            }
            return None;
        }
        if line == "progress=end" {
            return Some(1000);
        }
        let us: u64 = line.strip_prefix("out_time_us=")?.parse().ok()?;
        let total = self.duration_us.filter(|d| *d > 0)?;
        Some((u128::from(us) * 1000 / u128::from(total)).min(1000) as u16)
    }
}

/// "01:02:03.45" in microseconds.
fn parse_clock(text: &str) -> Option<u64> {
    let mut parts = text.split(':');
    let (h, m, s) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let (h, m): (u64, u64) = (h.parse().ok()?, m.parse().ok()?);
    let (whole, frac) = s.split_once('.').unwrap_or((s, "0"));
    let whole: u64 = whole.parse().ok()?;
    let frac_us: u64 = format!("{frac:0<6}").get(..6)?.parse().ok()?;
    Some(((h * 60 + m) * 60 + whole) * 1_000_000 + frac_us)
}

/// whisper-cli's `-pp` lines: "...progress =  25%".
pub fn whisper_progress(line: &str) -> Option<u16> {
    let (_, rest) = line.split_once("progress =")?;
    let pct: u16 = rest.trim().strip_suffix('%')?.trim().parse().ok()?;
    (pct <= 100).then_some(pct * 10)
}

// --- Outputs ---

/// The result is what the preset makes: an MP4 or M4A for video, UTF-8 text
/// for a transcript. Blocking.
pub fn check_output(preset: Preset, path: &Path) -> Result<()> {
    let mut head = [0u8; 16];
    let n = std::fs::File::open(path)?.read(&mut head)?;
    let ok = match preset.task() {
        tether_core::compute::TaskKind::Video => sniff_media(&head[..n]) == Some(Media::Mov),
        tether_core::compute::TaskKind::Transcribe => {
            let size = std::fs::metadata(path)?.len();
            size <= 64 << 20 && std::str::from_utf8(&std::fs::read(path)?).is_ok()
        }
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        bail!("the result is not what {} makes", preset.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_is_judged_from_its_first_bytes() {
        let mp4 = [0, 0, 0, 0x20, b'f', b't', b'y', b'p', b'i', b's', b'o', b'm'];
        assert_eq!(sniff_media(&mp4), Some(Media::Mov));
        assert_eq!(sniff_media(&[0x1A, 0x45, 0xDF, 0xA3, 1]), Some(Media::Matroska));
        assert_eq!(sniff_media(b"RIFF\0\0\0\0WAVEfmt "), Some(Media::Wav));
        assert_eq!(sniff_media(b"ID3\x04"), Some(Media::Mp3));
        assert_eq!(sniff_media(b"OggS\0"), Some(Media::Ogg));
        // A playlist, an AVI (whose subtitles once carried playlists), text: refused.
        assert_eq!(sniff_media(b"#EXTM3U\n#EXT-X-VERSION:3"), None);
        assert_eq!(sniff_media(b"RIFF\0\0\0\0AVI LIST"), None);
        assert_eq!(sniff_media(b"hello"), None);
        assert!(Media::Mov.is_video_container() && !Media::Mp3.is_video_container());
    }

    #[test]
    fn ffmpeg_arguments_come_from_the_preset_and_lock_the_input_down() {
        let args = ffmpeg_video(Preset::VideoH264_1080p, Media::Matroska).unwrap();
        let joined = args.join(" ");
        for must in
            ["-nostdin", "-n", "-protocol_whitelist file", "-f matroska -i input", "-progress pipe:1", "-dn -sn"]
        {
            assert!(joined.contains(must), "{must} missing from {joined}");
        }
        assert_eq!(args.last().map(String::as_str), Some("output.mp4"));
        // The input and demuxer come before anything the preset adds.
        let i = args.iter().position(|a| a == "-i").unwrap();
        assert_eq!(&args[i - 2..=i + 1], ["-f", "matroska", "-i", "input"]);
        assert_eq!(ffmpeg_video(Preset::VideoAudioM4a, Media::Mov).unwrap().last().unwrap(), "output.m4a");
        assert!(ffmpeg_video(Preset::ArchiveZip, Media::Mov).is_none());
        assert_eq!(ffmpeg_for_whisper(Media::Mp3).last().unwrap(), "audio.wav");
        let w = whisper(Preset::TranscribeSrt, Path::new(r"C:\t\ggml-base.bin"), 64).unwrap();
        assert!(w.contains(&"-osrt".to_string()) && w.contains(&"16".to_string()));
        assert!(whisper(Preset::VideoH265, Path::new("m"), 4).is_none());
    }

    #[test]
    fn a_tool_that_changed_since_it_was_turned_on_is_refused() {
        let root = std::env::temp_dir().join(format!("tether-tools-{}", std::process::id()));
        let dir = tool_dir(&root, Tool::Ffmpeg);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ffmpeg.exe"), b"the program").unwrap();
        std::fs::write(dir.join("lib.dll"), b"a library").unwrap();
        let info = ToolInfo {
            program: "ffmpeg.exe".into(),
            files: vec![
                ("ffmpeg.exe".into(), hash_file(&dir.join("ffmpeg.exe")).unwrap()),
                ("lib.dll".into(), hash_file(&dir.join("lib.dll")).unwrap()),
            ],
            model: None,
            version: "ffmpeg version test".into(),
            bytes: 20,
        };
        assert_eq!(verify(&root, Tool::Ffmpeg, &info).unwrap(), dir.join("ffmpeg.exe"));
        std::fs::write(dir.join("lib.dll"), b"a library, swapped").unwrap();
        assert!(verify(&root, Tool::Ffmpeg, &info).is_err(), "a swapped library");
        std::fs::remove_file(dir.join("lib.dll")).unwrap();
        assert!(verify(&root, Tool::Ffmpeg, &info).is_err(), "a missing library");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn progress_is_read_from_ffmpeg_and_whisper() {
        let mut p = FfmpegProgress::default();
        assert_eq!(p.line("out_time_us=1000000"), None, "no length known yet");
        assert_eq!(p.line("  Duration: 00:00:10.00, start: 0.000000, bitrate: 512 kb/s"), None);
        assert_eq!(p.line("out_time_us=2500000"), Some(250));
        assert_eq!(p.line("out_time_us=99000000"), Some(1000));
        assert_eq!(p.line("out_time_us=-5"), None);
        assert_eq!(p.line("progress=end"), Some(1000));
        assert_eq!(parse_clock("01:02:03.5"), Some(3_723_500_000));
        assert_eq!(parse_clock("N/A"), None);
        assert_eq!(whisper_progress("whisper_print_progress_callback: progress =  25%"), Some(250));
        assert_eq!(whisper_progress("progress = 250%"), None);
        assert_eq!(whisper_progress("output_txt: saving output"), None);
    }
}
