//! End-to-end tests of Compute (F8): real `tetherd` processes over loopback
//! QUIC, driven through the control channel as the app and the CLI do it.
//! The jobs run in the real job sandbox. Design and threat model:
//! docs/compute-design.md.

#![cfg(windows)]

mod common;

use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::{Control, Daemon};
use tether_core::compute::{Edge, ImageFormat, JobRef, JobState, Outcome, Phase, Preset, RefuseCode, TaskKind};
use tether_core::DeviceId;
use tether_ipc::{Client, Event, Events, JobAnswer, Reply, Request, ShelfEntry, ShelfId};

async fn client(c: &Control) -> Client {
    Client::connect_to(&c.endpoint, &c.token).await.expect("authenticated client")
}

async fn events(c: &Control) -> Events {
    client(c).await.subscribe().await.expect("subscribed")
}

async fn me(c: &mut Client) -> DeviceId {
    match c.request(&Request::Status).await.unwrap() {
        Reply::Status(s) => s.device,
        other => panic!("unexpected {other:?}"),
    }
}

async fn shelf(c: &mut Client) -> Vec<ShelfEntry> {
    match c.request(&Request::Shelf).await.unwrap() {
        Reply::Shelf(s) => s,
        other => panic!("unexpected {other:?}"),
    }
}

async fn offer(c: &mut Client, task: TaskKind) {
    match c.request(&Request::TaskOffer { task, offered: true }).await.unwrap() {
        Reply::Tasks(t) => assert!(t.offered.contains(&task)),
        other => panic!("unexpected {other:?}"),
    }
}

async fn add_folder(c: &mut Client, dir: &std::path::Path) -> ShelfId {
    match c.request(&Request::ShelfAddPath { path: dir.to_string_lossy().into_owned() }).await.unwrap() {
        Reply::ShelfAdded { item } => item,
        other => panic!("unexpected {other:?}"),
    }
}

async fn submit(c: &mut Client, item: ShelfId, preset: Preset, worker: DeviceId) -> JobRef {
    match c.request(&Request::JobSubmit { item, preset, worker: Some(worker) }).await.unwrap() {
        Reply::JobSubmitted { job, worker: w } => {
            assert_eq!(w, worker);
            job
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// The next event that `f` picks out, within `limit`.
async fn next<T>(events: &mut Events, limit: Duration, mut f: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + limit;
    loop {
        let event = tokio::time::timeout_at(deadline, events.next()).await.expect("in time").expect("an event");
        if let Some(t) = f(event) {
            return t;
        }
    }
}

async fn ended(events: &mut Events, job: JobRef, limit: Duration) -> Outcome {
    next(events, limit, |e| match e {
        Event::JobEnded { job: j, outcome, .. } if j == job => Some(outcome),
        _ => None,
    })
    .await
}

async fn asked(events: &mut Events, job: JobRef) {
    next(events, Duration::from_secs(30), |e| matches!(e, Event::JobAsk { job: j, .. } if j == job).then_some(())).await
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tether-jobs-{name}-{}", getrandom::u64().unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Bytes that do not compress (so a job on them takes a while).
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_runs_on_the_other_device_once_its_user_allows_it_and_the_result_comes_back() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    let (id_a, id_b) = (me(&mut ca).await, me(&mut cb).await);
    let (mut ev_a, mut ev_b) = (events(&ctl_a).await, events(&ctl_b).await);
    offer(&mut cb, TaskKind::Archive).await;

    // A folder on A's shelf; A asks B to pack it.
    let input = temp("in");
    std::fs::create_dir_all(input.join("Project/src")).unwrap();
    std::fs::write(input.join("Project/README.md"), b"# Project").unwrap();
    std::fs::write(input.join("Project/src/main.rs"), b"fn main() {}").unwrap();
    let item = add_folder(&mut ca, &input.join("Project")).await;
    let started = Instant::now();
    let job = submit(&mut ca, item, Preset::ArchiveZip, id_b).await;

    // B's user is asked (A has no permission there yet), and says always.
    asked(&mut ev_b, job).await;
    let waiting = match cb.request(&Request::Jobs).await.unwrap() {
        Reply::Jobs(j) => j,
        other => panic!("unexpected {other:?}"),
    };
    assert!(waiting.iter().any(|j| j.job == job && j.asking_here), "{waiting:?}");
    cb.request(&Request::JobAnswer { job, answer: JobAnswer::Always }).await.unwrap();

    // It runs on B, ends with a result on the shelf, and A fetches it at once.
    let output = match ended(&mut ev_a, job, Duration::from_secs(120)).await {
        Outcome::Done { output } => output,
        other => panic!("the job did not finish: {other:?}"),
    };
    assert_eq!(output.device, id_b, "the result is the worker's item");
    let deadline = Instant::now() + Duration::from_secs(30);
    let entry = loop {
        let list = shelf(&mut ca).await;
        if let Some(e) = list.iter().find(|e| e.id.author == output.device && e.id.seq == output.seq) {
            if e.have == e.size {
                break e.clone();
            }
        }
        assert!(Instant::now() < deadline, "A did not fetch the result: {list:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(entry.name, "Project.zip");
    println!("job asked, allowed, run and fetched in {:?}", started.elapsed());

    // Saved on A, it is the folder, packed.
    let out = temp("out");
    let path = match ca
        .request(&Request::ShelfSave { item: entry.id, to: Some(out.to_string_lossy().into_owned()) })
        .await
        .unwrap()
    {
        Reply::Saved { path } => PathBuf::from(path),
        other => panic!("unexpected {other:?}"),
    };
    let mut zip = zip::ZipArchive::new(std::fs::File::open(&path).unwrap()).unwrap();
    let mut readme = String::new();
    zip.by_name("README.md").unwrap().read_to_string(&mut readme).unwrap();
    assert_eq!(readme, "# Project");
    assert!(zip.by_name("src/main.rs").is_ok());

    // "Always" is a grant on B, which every device sees.
    for c in [&mut ca, &mut cb] {
        match c.request(&Request::Grants).await.unwrap() {
            Reply::Grants(g) => assert_eq!(g, vec![(id_b, id_a, TaskKind::Archive)]),
            other => panic!("unexpected {other:?}"),
        }
    }
    // A second job runs without asking.
    let again = submit(&mut ca, item, Preset::ArchiveTarZst, id_b).await;
    assert!(matches!(ended(&mut ev_a, again, Duration::from_secs(120)).await, Outcome::Done { .. }));
    let _ = (std::fs::remove_dir_all(&input), std::fs::remove_dir_all(&out));
}

#[tokio::test(flavor = "multi_thread")]
async fn jobs_are_refused_when_not_offered_denied_or_no_longer_allowed() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    let id_b = me(&mut cb).await;
    let (mut ev_a, mut ev_b) = (events(&ctl_a).await, events(&ctl_b).await);
    let input = temp("refuse");
    std::fs::create_dir_all(input.join("Photos")).unwrap();
    std::fs::write(input.join("Photos/note.txt"), b"not a photo").unwrap();
    let item = add_folder(&mut ca, &input.join("Photos")).await;

    // B offers nothing yet.
    let images = Preset::Image { format: ImageFormat::Jpeg, edge: Edge::Px1920 };
    let job = submit(&mut ca, item, images, id_b).await;
    assert_eq!(ended(&mut ev_a, job, Duration::from_secs(30)).await, Outcome::Refused(RefuseCode::NotOffered));

    // B offers archives; its user says no.
    offer(&mut cb, TaskKind::Archive).await;
    let job = submit(&mut ca, item, Preset::ArchiveZip, id_b).await;
    asked(&mut ev_b, job).await;
    cb.request(&Request::JobAnswer { job, answer: JobAnswer::Deny }).await.unwrap();
    assert_eq!(ended(&mut ev_a, job, Duration::from_secs(30)).await, Outcome::Refused(RefuseCode::Denied));

    // Allowed always, then taken back: the next request is asked about again.
    let job = submit(&mut ca, item, Preset::ArchiveZip, id_b).await;
    asked(&mut ev_b, job).await;
    cb.request(&Request::JobAnswer { job, answer: JobAnswer::Always }).await.unwrap();
    assert!(matches!(ended(&mut ev_a, job, Duration::from_secs(120)).await, Outcome::Done { .. }));
    let id_a = me(&mut ca).await;
    cb.request(&Request::GrantSet { to: id_a, task: TaskKind::Archive, allowed: false }).await.unwrap();
    let job = submit(&mut ca, item, Preset::ArchiveZip, id_b).await;
    asked(&mut ev_b, job).await;

    // A cannot answer for B: only B's own control channel can.
    let err = ca.request(&Request::JobAnswer { job, answer: JobAnswer::Once }).await;
    assert!(err.is_err(), "A answered B's prompt: {err:?}");
    let _ = std::fs::remove_dir_all(&input);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_cancels_cleanly_on_the_device_running_it() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    let (id_a, id_b) = (me(&mut ca).await, me(&mut cb).await);
    let mut ev_a = events(&ctl_a).await;
    offer(&mut cb, TaskKind::Archive).await;
    cb.request(&Request::GrantSet { to: id_a, task: TaskKind::Archive, allowed: true }).await.unwrap();

    // A small job first: Windows checks a newly copied program on its first
    // run (about 2 s here), which would otherwise be timed as the cancel.
    let input = temp("cancel");
    std::fs::create_dir_all(input.join("Small")).unwrap();
    std::fs::write(input.join("Small/a.txt"), b"a").unwrap();
    let small = add_folder(&mut ca, &input.join("Small")).await;
    let warm = submit(&mut ca, small, Preset::ArchiveZip, id_b).await;
    assert!(matches!(ended(&mut ev_a, warm, Duration::from_secs(120)).await, Outcome::Done { .. }));

    // Enough data that the job is still going when the cancel arrives.
    std::fs::create_dir_all(input.join("Big")).unwrap();
    for i in 0..4 {
        std::fs::write(input.join(format!("Big/part{i}.bin")), noise(24 << 20, i)).unwrap();
    }
    let item = add_folder(&mut ca, &input.join("Big")).await;
    let job = submit(&mut ca, item, Preset::ArchiveZip, id_b).await;

    // As soon as B reports the job running in its sandbox, A cancels it.
    next(&mut ev_a, Duration::from_secs(60), |e| match e {
        Event::JobProgress { worker, jobs } if worker == id_b => {
            jobs.iter().any(|s| s.job == job && s.phase == Phase::Running).then_some(())
        }
        _ => None,
    })
    .await;
    let asked_at = Instant::now();
    ca.request(&Request::JobCancel { job }).await.unwrap();
    assert_eq!(ended(&mut ev_a, job, Duration::from_secs(30)).await, Outcome::Cancelled);
    println!("cancelled in {:?} after asking", asked_at.elapsed());
    assert!(asked_at.elapsed() < Duration::from_secs(1), "{:?}", asked_at.elapsed());

    // Every device agrees, and B left no job folder behind.
    for c in [&mut ca, &mut cb] {
        match c.request(&Request::Jobs).await.unwrap() {
            Reply::Jobs(j) => {
                let entry = j.iter().find(|e| e.job == job).unwrap();
                assert_eq!(entry.state, JobState::Ended(Outcome::Cancelled));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    // B's jobs folder (an ephemeral daemon's is tether-<profile>-<random>\jobs
    // in %TEMP%) holds nothing: the input's unencrypted copy is gone.
    let jobs_dirs: Vec<PathBuf> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&format!("tether-{}-", ctl_b.profile)))
        .map(|e| e.path().join("jobs"))
        .collect();
    assert_eq!(jobs_dirs.len(), 1, "{jobs_dirs:?}");
    let left: Vec<_> = std::fs::read_dir(&jobs_dirs[0]).unwrap().flatten().map(|e| e.path()).collect();
    assert!(left.is_empty(), "B left {left:?}");
    let _ = std::fs::remove_dir_all(&input);
}

/// The folders of ephemeral daemons in %TEMP%, by profile.
fn ephemeral_folders(profile: &str) -> Vec<PathBuf> {
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&format!("tether-{profile}-")))
        .map(|e| e.path())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_killed_ephemeral_daemons_folder_is_swept_and_a_running_ones_is_not() {
    let (killed, ctl_killed) = Daemon::with_control("sweep-killed");
    let (running, ctl_running) = Daemon::with_control("sweep-running");
    // Both are up (their control channels answer), so both folders exist.
    client(&ctl_killed).await;
    client(&ctl_running).await;
    assert_eq!(ephemeral_folders(&ctl_killed.profile).len(), 1);
    assert_eq!(ephemeral_folders(&ctl_running.profile).len(), 1);
    // Killed, no clean shutdown; and gone for good before the next one starts
    // (a kill is only a request on Windows: under load, a fixed wait was not
    // always enough, and the marker was still held when the sweep looked).
    killed.kill_and_wait();
    assert_eq!(ephemeral_folders(&ctl_killed.profile).len(), 1, "a killed daemon leaves its folder");

    // The next ephemeral daemon to start sweeps it, and leaves the running one's.
    let (_next, ctl_next) = Daemon::with_control("sweep-next");
    client(&ctl_next).await;
    assert!(ephemeral_folders(&ctl_killed.profile).is_empty(), "the killed daemon's folder was not swept");
    assert_eq!(ephemeral_folders(&ctl_running.profile).len(), 1, "a running daemon's folder was swept");
    drop(running);
}
