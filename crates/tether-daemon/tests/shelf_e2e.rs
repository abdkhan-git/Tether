//! End-to-end tests of Drop's shared shelf: real `tetherd` processes over
//! loopback QUIC, driven through the control channel as the app and the CLI
//! do it. Threat model: docs/SECURITY.md, "Drop: the shared shelf".

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::{Control, Daemon};
use tether_core::shelf::ShelfKind;
use tether_ipc::{Client, Event, Reply, Request, ShelfEntry, ShelfId};

async fn client(c: &Control) -> Client {
    Client::connect_to(&c.endpoint, &c.token).await.expect("authenticated client")
}

async fn shelf(c: &mut Client) -> Vec<ShelfEntry> {
    match c.request(&Request::Shelf).await.unwrap() {
        Reply::Shelf(s) => s,
        other => panic!("unexpected {other:?}"),
    }
}

async fn add(c: &mut Client, req: Request) -> ShelfId {
    match c.request(&req).await.unwrap() {
        Reply::ShelfAdded { item } => item,
        other => panic!("unexpected {other:?}"),
    }
}

async fn save(c: &mut Client, item: ShelfId, to: &Path) -> anyhow::Result<PathBuf> {
    match c.request(&Request::ShelfSave { item, to: Some(to.to_string_lossy().into_owned()) }).await? {
        Reply::Saved { path } => Ok(PathBuf::from(path)),
        other => panic!("unexpected {other:?}"),
    }
}

/// Wait until `f` holds of the shelf, or `limit` passes.
async fn wait_for_shelf(c: &mut Client, limit: Duration, f: impl Fn(&[ShelfEntry]) -> bool) -> Vec<ShelfEntry> {
    let deadline = Instant::now() + limit;
    loop {
        let list = shelf(c).await;
        if f(&list) || Instant::now() > deadline {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Bytes that do not repeat (so chunking finds real boundaries), the same for a seed.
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

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tether-shelf-{name}-{}", getrandom::u64().unwrap()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn here(list: &[ShelfEntry], id: ShelfId) -> bool {
    list.iter().any(|i| i.id == id && i.have == i.size)
}

#[tokio::test(flavor = "multi_thread")]
async fn files_and_folders_reach_the_other_device_and_are_saved_safely() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    let (input, output) = (temp("in"), temp("out"));

    // A file of several chunks, and a folder with a copy of it (stored once).
    let report = noise(3 << 20, 1);
    std::fs::write(input.join("report.bin"), &report).unwrap();
    let folder = input.join("photos");
    std::fs::create_dir_all(folder.join("2026")).unwrap();
    std::fs::write(folder.join("a.txt"), b"first").unwrap();
    std::fs::write(folder.join("2026").join("b.bin"), noise(700 << 10, 2)).unwrap();
    std::fs::write(folder.join("dup.bin"), &report).unwrap();

    let path = |p: &Path| p.to_string_lossy().into_owned();
    let file = add(&mut ca, Request::ShelfAddPath { path: path(&input.join("report.bin")) }).await;
    let dir = add(&mut ca, Request::ShelfAddPath { path: path(&folder) }).await;
    let link = add(&mut ca, Request::ShelfAddText { text: "https://example.com/plan".into() }).await;
    let secret = ca.request(&Request::ShelfAddText { text: "key AKIAIOSFODNN7EXAMPLE".into() }).await;
    assert!(secret.is_err(), "a secret stays on the device: {secret:?}");
    let relative = ca.request(&Request::ShelfAddPath { path: "report.bin".into() }).await;
    assert!(relative.is_err(), "paths must be absolute");

    // B fetches small items by itself.
    let list =
        wait_for_shelf(&mut cb, Duration::from_secs(30), |l| here(l, file) && here(l, dir) && l.len() == 3).await;
    assert!(here(&list, file) && here(&list, dir), "B fetched both: {list:?}");
    let by = |id| list.iter().find(|i| i.id == id).unwrap();
    assert_eq!((by(file).kind, by(file).name.as_str(), by(file).size), (ShelfKind::File, "report.bin", 3 << 20));
    assert_eq!((by(dir).kind, by(dir).name.as_str()), (ShelfKind::Folder, "photos"));
    assert_eq!((by(link).kind, by(link).preview.as_deref()), (ShelfKind::Link, Some("https://example.com/plan")));
    assert_eq!(
        shelf(&mut ca).await,
        list.iter().map(|i| ShelfEntry { transfer: None, ..i.clone() }).collect::<Vec<_>>(),
        "both devices show the same shelf"
    );

    // Saved out: the same bytes, never over an existing file, marked as downloaded.
    let first = save(&mut cb, file, &output).await.unwrap();
    assert_eq!(first, output.join("report.bin"));
    assert_eq!(std::fs::read(&first).unwrap(), report);
    let second = save(&mut cb, file, &output).await.unwrap();
    assert_eq!(second, output.join("report (2).bin"), "a name in use gets a number");
    #[cfg(windows)]
    {
        let mut stream = first.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let mark = std::fs::read_to_string(&stream).expect("the Mark of the Web is there");
        assert!(mark.contains("ZoneId=3"), "{mark}");
    }
    let saved = save(&mut cb, dir, &output).await.unwrap();
    assert_eq!(saved, output.join("photos"));
    assert_eq!(std::fs::read(saved.join("a.txt")).unwrap(), b"first");
    assert_eq!(std::fs::read(saved.join("dup.bin")).unwrap(), report);
    assert_eq!(std::fs::read(saved.join("2026").join("b.bin")).unwrap(), noise(700 << 10, 2));
    assert!(cb.request(&Request::ShelfSave { item: link, to: None }).await.is_err(), "links are copied, not saved");
    assert!(save(&mut cb, file, Path::new("relative")).await.is_err(), "only into an existing folder");

    // Taken off on A: gone on B, and B no longer saves it.
    ca.request(&Request::ShelfRemove { item: file }).await.unwrap();
    let list = wait_for_shelf(&mut cb, Duration::from_secs(10), |l| !l.iter().any(|i| i.id == file)).await;
    assert!(!list.iter().any(|i| i.id == file), "removal reached B");
    assert!(save(&mut cb, file, &output).await.is_err());
    // The folder still has the same bytes, so its copy is still here.
    assert!(here(&list, dir));

    let _ = std::fs::remove_dir_all(&input);
    let _ = std::fs::remove_dir_all(&output);
}

#[tokio::test(flavor = "multi_thread")]
async fn asking_for_an_item_fetches_it_and_reports_the_end() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    // Subscribed before the item exists, so the end of its transfer is seen.
    let mut events = client(&ctl_b).await.subscribe().await.unwrap();
    let input = temp("ask");
    std::fs::write(input.join("notes.bin"), noise(1 << 20, 7)).unwrap();
    let item =
        add(&mut ca, Request::ShelfAddPath { path: input.join("notes.bin").to_string_lossy().into_owned() }).await;
    // Asking for an item that is already coming (small items are fetched
    // ahead) is harmless; bigger ones come only this way.
    let _ = wait_for_shelf(&mut cb, Duration::from_secs(10), |l| l.iter().any(|i| i.id == item)).await;
    assert_eq!(cb.request(&Request::ShelfFetch { item }).await.unwrap(), Reply::Fetching);
    let list = wait_for_shelf(&mut cb, Duration::from_secs(20), |l| here(l, item)).await;
    assert!(here(&list, item));
    // The transfer reported its end.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ended = false;
    while Instant::now() < deadline && !ended {
        if let Ok(Ok(Event::ShelfProgress { state: None, have, total, .. })) =
            tokio::time::timeout(Duration::from_millis(500), events.next()).await
        {
            ended = have == total;
        }
    }
    assert!(ended, "a ShelfProgress with no state ends the transfer");
    let _ = std::fs::remove_dir_all(&input);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_preview_fetches_only_what_it_shows() {
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let (mut b, ctl_b) = Daemon::with_control("bravo");
    common::pair(&mut b, &mut a);
    let (mut ca, mut cb) = (client(&ctl_a).await, client(&ctl_b).await);
    // Paused, B fetches nothing ahead: whatever arrives is the preview's doing.
    cb.request(&Request::SetPaused { paused: true }).await.unwrap();
    let input = temp("peek");
    let data = noise(6 << 20, 11);
    std::fs::write(input.join("video.bin"), &data).unwrap();
    std::fs::create_dir_all(input.join("album").join("2026")).unwrap();
    std::fs::write(input.join("album").join("cover.txt"), b"hello").unwrap();
    std::fs::write(input.join("album").join("2026").join("a.bin"), noise(1000, 3)).unwrap();
    let path = |p: PathBuf| p.to_string_lossy().into_owned();
    let file = add(&mut ca, Request::ShelfAddPath { path: path(input.join("video.bin")) }).await;
    let album = add(&mut ca, Request::ShelfAddPath { path: path(input.join("album")) }).await;
    wait_for_shelf(&mut cb, Duration::from_secs(10), |l| l.iter().any(|i| i.id == album)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        shelf(&mut cb).await.iter().find(|i| i.id == file).unwrap().have,
        0,
        "nothing fetched ahead while paused"
    );

    let entries = |r: Reply| match r {
        Reply::ShelfEntries(e) => e,
        other => panic!("unexpected {other:?}"),
    };
    let bytes = |r: Reply| match r {
        Reply::ShelfBytes(b) => b,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(entries(cb.request(&Request::ShelfEntries { item: file }).await.unwrap()), [(String::new(), 6 << 20)]);
    assert_eq!(
        entries(cb.request(&Request::ShelfEntries { item: album }).await.unwrap()),
        [("cover.txt".to_string(), 5), ("2026/a.bin".to_string(), 1000)]
    );

    // The start of the file, then a slice from its middle.
    let head =
        bytes(cb.request(&Request::ShelfRead { item: file, file: String::new(), offset: 0, len: 4096 }).await.unwrap());
    assert_eq!(head, data[..4096]);
    // The start of a file needs its first chunk only (256 KiB to 4 MiB of a 6 MiB file).
    let have = shelf(&mut cb).await.iter().find(|i| i.id == file).unwrap().have;
    assert!(
        have > 0 && have <= u64::from(tether_core::shelf::CHUNK_MAX) && have < 6 << 20,
        "showing the start fetched {have} bytes"
    );
    let mid = 3 << 20;
    let slice = bytes(
        cb.request(&Request::ShelfRead { item: file, file: String::new(), offset: mid as u64, len: 300_000 })
            .await
            .unwrap(),
    );
    assert_eq!(slice, data[mid..mid + 300_000]);
    let over = bytes(
        cb.request(&Request::ShelfRead { item: file, file: String::new(), offset: (6 << 20) - 10, len: 4096 })
            .await
            .unwrap(),
    );
    assert_eq!(over, data[(6 << 20) - 10..], "a read past the end stops at the end");
    let past = bytes(
        cb.request(&Request::ShelfRead { item: file, file: String::new(), offset: 7 << 20, len: 10 }).await.unwrap(),
    );
    assert!(past.is_empty());
    let capped = bytes(
        cb.request(&Request::ShelfRead { item: file, file: String::new(), offset: 0, len: u32::MAX }).await.unwrap(),
    );
    assert_eq!(capped.len(), tether_ipc::MAX_SHELF_READ as usize, "reads are capped");
    let inner = bytes(
        cb.request(&Request::ShelfRead { item: album, file: "cover.txt".into(), offset: 0, len: 100 }).await.unwrap(),
    );
    assert_eq!(inner, b"hello");
    assert!(cb
        .request(&Request::ShelfRead { item: album, file: "../secret".into(), offset: 0, len: 10 })
        .await
        .is_err());

    let _ = std::fs::remove_dir_all(&input);
}

/// Removes a persistent test profile (keys and data) when dropped, even when
/// the test panics.
struct Forget(String);

impl Drop for Forget {
    fn drop(&mut self) {
        common::forget_profile(&self.0);
    }
}

fn control_for(profile: &str) -> Control {
    Control {
        profile: profile.to_string(),
        endpoint: tether_ipc::Endpoint::for_profile(profile).unwrap(),
        token: tether_ipc::token::load(profile).unwrap(),
    }
}

/// A transfer cut by killing the receiving device resumes after it restarts,
/// asking only for what it does not hold. Uses a persistent profile (the
/// credential store and data folder), so it is run by hand:
/// `cargo test --release -p tether-daemon --test shelf_e2e -- --ignored --nocapture`
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn a_cut_transfer_resumes_without_fetching_again() {
    const SIZE: usize = 60 << 20;
    let (mut a, ctl_a) = Daemon::with_control("alpha");
    let profile = common::unique_profile("resume");
    let _forget = Forget(profile.clone());
    let port = 47_000 + (std::process::id() % 1000) as u16;
    let peer = a.addr();
    let start_b = || Daemon::persistent("bravo", &profile, port, &["--peer", &peer]);
    let mut b = start_b();
    common::pair(&mut a, &mut b);
    let mut ca = client(&ctl_a).await;
    let (input, out) = (temp("resume"), temp("resume-out"));
    let data = noise(SIZE, 9);
    std::fs::write(input.join("big.bin"), &data).unwrap();
    let started = Instant::now();
    let item = add(&mut ca, Request::ShelfAddPath { path: input.join("big.bin").to_string_lossy().into_owned() }).await;
    println!("added {} MB in {:?}", SIZE >> 20, started.elapsed());
    let log = a.since(0);
    let line = log.lines().find(|l| l.contains("put an item on the shelf")).expect("A logged the add");
    let chunks: usize = common::field(line, "chunks=").parse().unwrap();

    // Kill B once part of the item is here.
    let mut cb = client(&control_for(&profile)).await;
    let list =
        wait_for_shelf(&mut cb, Duration::from_secs(60), |l| l.iter().any(|i| i.id == item && i.have > i.size / 4))
            .await;
    let entry = list.iter().find(|i| i.id == item).unwrap();
    let before = entry.have;
    if before <= entry.size / 4 {
        let log = b.since(0);
        let shelf_lines: Vec<&str> = log.lines().filter(|l| l.contains("shelf")).collect();
        panic!("B did not get a quarter of the item: {:?}\n{}", entry.transfer, shelf_lines.join("\n"));
    }
    assert!(before < SIZE as u64, "the transfer must still be running when B is killed");
    drop(cb);
    drop(b);
    let served_before = a.since(0).matches("served a blob blob=Chunk").count();
    println!("killed B with {} of {} MB here; A had served {served_before} chunks", before >> 20, SIZE >> 20);

    let b = start_b();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut cb = client(&control_for(&profile)).await;
    let after_restart = shelf(&mut cb).await.into_iter().find(|i| i.id == item).unwrap().have;
    println!("after the restart {} MB were here", after_restart >> 20);
    assert!(after_restart * 10 >= before * 9, "what was fetched survived the restart ({after_restart} < {before})");
    let resumed = Instant::now();
    let list = wait_for_shelf(&mut cb, Duration::from_secs(120), |l| here(l, item)).await;
    if !here(&list, item) {
        let state = list.iter().find(|i| i.id == item).map(|i| (i.have, i.transfer.clone()));
        let log = b.since(0);
        let shelf_lines: Vec<&str> = log.lines().filter(|l| l.contains("shelf")).collect();
        panic!("the transfer did not finish after the restart: {state:?}\n{}", shelf_lines.join("\n"));
    }
    println!("resumed and finished in {:?}", resumed.elapsed());
    let served = a.since(0).matches("served a blob blob=Chunk").count();
    println!("{chunks} distinct chunks; A served {served} chunk answers in all");
    // Only chunks in flight when B died (at most the window) may go twice.
    assert!(served <= chunks + tether_core::fetch::WINDOW, "{served} served for {chunks} chunks");
    let saved = save(&mut cb, item, &out).await.unwrap();
    assert_eq!(std::fs::read(&saved).unwrap(), data, "the saved file is the original");
    drop(b);
    let _ = std::fs::remove_dir_all(&input);
    let _ = std::fs::remove_dir_all(&out);
}
