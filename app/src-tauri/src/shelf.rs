//! Drop (F4): the shelf's commands for the main window, and files dropped on it.
//! Threat model: docs/SECURITY.md, "Drop: the shared shelf".
//!
//! The page never names a file on this computer. Files reach the shelf only
//! from the operating system: dropped on the window (Tauri's native drop,
//! handled here in Rust) or chosen in the native file dialog. The page learns
//! their names, never their paths, and has no file-system access. A saved
//! item is shown in File Explorer only by the path the daemon reported for it,
//! remembered here; the page asks by item id.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tether_core::shelf::{ShelfKind, MAX_INLINE_BYTES};
use tether_ipc as ipc;
use tether_ipc::{Reply, Request, ShelfId};
use tracing::warn;

use crate::link::Link;
use crate::view::device_id;
use crate::{unexpected, Res};

/// Files dropped on the window or picked, as `DropView`.
pub const DROP: &str = "tether://drop";
/// Most files taken from one drop or one pick.
const MAX_FILES: usize = 100;

// --- What the page sees ---

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShelfItemView {
    /// "author:seq".
    pub id: String,
    pub author: String,
    pub kind: &'static str,
    pub name: String,
    pub size: u64,
    pub root: String,
    pub preview: Option<String>,
    pub added_ms: u64,
    pub pinned: bool,
    pub expires_ms: Option<u64>,
    pub have: u64,
    /// "fetching", "waiting" or "failed", with `reason` for the last.
    pub transfer: Option<&'static str>,
    pub reason: Option<String>,
    /// This window saved it in this run: it can be shown in File Explorer.
    pub saved: bool,
}

fn kind(k: ShelfKind) -> &'static str {
    match k {
        ShelfKind::File => "file",
        ShelfKind::Folder => "folder",
        ShelfKind::Text => "text",
        ShelfKind::Link => "link",
    }
}

pub fn transfer(state: Option<ipc::TransferState>) -> (Option<&'static str>, Option<String>) {
    match state {
        None => (None, None),
        Some(ipc::TransferState::Fetching) => (Some("fetching"), None),
        Some(ipc::TransferState::Waiting) => (Some("waiting"), None),
        Some(ipc::TransferState::Failed(why)) => (Some("failed"), Some(why)),
    }
}

fn shelf_id(id: &ShelfId) -> String {
    format!("{}:{}", id.author.to_hex(), id.seq)
}

/// An item id from the page: "author:seq".
pub fn parse_id(id: &str) -> Res<ShelfId> {
    let bad = || "that is not a shelf item".to_string();
    let (author, seq) = id.split_once(':').ok_or_else(bad)?;
    if seq.is_empty() || seq.len() > 20 || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let seq: u64 = seq.parse().map_err(|_| bad())?;
    if seq == 0 {
        return Err(bad());
    }
    Ok(ShelfId { author: device_id(author).map_err(|_| bad())?, seq })
}

/// What happened to files dropped on the window (or picked), for the page.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum DropView {
    /// Files are being dragged over the window.
    Over,
    /// They left without being dropped.
    Leave,
    /// One is being read and sealed (this can take a while for a big one).
    Adding {
        name: String,
    },
    Added {
        name: String,
        id: String,
    },
    Failed {
        name: String,
        reason: String,
    },
}

/// Paths of items this app saved in this run, by item id.
#[derive(Default)]
pub struct Saved(Mutex<HashMap<String, PathBuf>>);

// --- Commands ---

#[tauri::command]
pub async fn shelf(link: State<'_, Arc<Link>>, saved: State<'_, Saved>) -> Res<Vec<ShelfItemView>> {
    let items = match link.call(Request::Shelf, true).await? {
        Reply::Shelf(items) => items,
        r => return Err(unexpected(r)),
    };
    let saved = saved.0.lock().map(|s| s.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
    Ok(items
        .into_iter()
        .map(|i| {
            let id = shelf_id(&i.id);
            let (transfer, reason) = transfer(i.transfer);
            ShelfItemView {
                saved: saved.contains(&id),
                id,
                author: i.id.author.to_hex(),
                kind: kind(i.kind),
                name: i.name,
                size: i.size,
                root: hex::encode(i.root),
                preview: i.preview,
                added_ms: i.added.wall_ms,
                pinned: i.pinned,
                expires_ms: i.expires_ms,
                have: i.have,
                transfer,
                reason,
            }
        })
        .collect())
}

#[tauri::command]
pub async fn shelf_add_text(link: State<'_, Arc<Link>>, text: String) -> Res<String> {
    if text.len() > MAX_INLINE_BYTES {
        return Err("that text is too long for the shelf (64 KB); put it in a file".into());
    }
    match link.call(Request::ShelfAddText { text }, false).await? {
        Reply::ShelfAdded { item } => Ok(shelf_id(&item)),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn shelf_remove(link: State<'_, Arc<Link>>, id: String) -> Res<()> {
    match link.call(Request::ShelfRemove { item: parse_id(&id)? }, false).await? {
        Reply::Marked => Ok(()),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn shelf_pin(link: State<'_, Arc<Link>>, id: String, pinned: bool) -> Res<()> {
    match link.call(Request::ShelfPin { item: parse_id(&id)?, pinned }, false).await? {
        Reply::Marked => Ok(()),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn shelf_fetch(link: State<'_, Arc<Link>>, id: String) -> Res<()> {
    match link.call(Request::ShelfFetch { item: parse_id(&id)? }, true).await? {
        Reply::Fetching => Ok(()),
        r => Err(unexpected(r)),
    }
}

/// Put a text or link item on this computer's clipboard.
#[tauri::command]
pub async fn shelf_copy(link: State<'_, Arc<Link>>, id: String) -> Res<()> {
    match link.call(Request::ShelfCopy { item: parse_id(&id)? }, true).await? {
        Reply::Copied => Ok(()),
        r => Err(unexpected(r)),
    }
}

/// Save an item to Downloads\Tether. Returns the name it was saved under
/// (a number is added if the name was in use).
#[tauri::command]
pub async fn shelf_save(link: State<'_, Arc<Link>>, saved: State<'_, Saved>, id: String) -> Res<String> {
    let item = parse_id(&id)?;
    let path = match link.call_alone(Request::ShelfSave { item, to: None }).await? {
        Reply::Saved { path } => PathBuf::from(path),
        r => return Err(unexpected(r)),
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if let Ok(mut s) = saved.0.lock() {
        s.insert(id, path);
    }
    Ok(name)
}

/// A path that may be shown in the file manager: absolute, local (never a
/// network path, which would make Windows send the user's credentials), and
/// still there.
fn revealable(path: &Path) -> bool {
    let text = path.to_string_lossy();
    path.is_absolute() && !text.starts_with(r"\\") && !text.starts_with("//") && path.exists()
}

/// Show a saved item in File Explorer (Finder on a Mac), selected.
#[tauri::command]
pub fn shelf_show(saved: State<'_, Saved>, id: String) -> Res<()> {
    let path = saved.0.lock().ok().and_then(|s| s.get(&id).cloned()).ok_or("save it first")?;
    if !revealable(&path) {
        return Err("that file is no longer there".into());
    }
    reveal(&path).map_err(|e| format!("could not show it: {e}"))
}

#[cfg(windows)]
fn reveal(path: &Path) -> std::io::Result<()> {
    let mut arg = std::ffi::OsString::from("/select,");
    arg.push(path.as_os_str());
    std::process::Command::new("explorer.exe").arg(arg).spawn().map(|_| ())
}

#[cfg(target_os = "macos")]
fn reveal(path: &Path) -> std::io::Result<()> {
    std::process::Command::new("open").arg("-R").arg(path).spawn().map(|_| ())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn reveal(path: &Path) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(path);
    std::process::Command::new("xdg-open").arg(dir).spawn().map(|_| ())
}

/// Choose files (or a folder) in the native dialog and put them on the shelf.
#[tauri::command]
pub async fn shelf_pick(app: AppHandle, folder: bool) -> Res<()> {
    let mut dialog = rfd::AsyncFileDialog::new().set_title("Put on the shelf");
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&window);
    }
    let picked = if folder { dialog.pick_folders().await } else { dialog.pick_files().await };
    let paths: Vec<PathBuf> = picked.unwrap_or_default().into_iter().map(|f| f.path().to_path_buf()).collect();
    add_paths(&app, paths);
    Ok(())
}

// --- Previews ---

/// Most text shown in a preview.
const PREVIEW_TEXT: u32 = 256 << 10;
/// Largest image shown in a preview (it is fetched whole).
const PREVIEW_IMAGE: u64 = 25 << 20;
/// Bytes read to decide what a file is.
const SNIFF: u32 = 64 << 10;

/// What the page shows for an item before anyone saves it. Everything in it
/// came from another device: text is shown as text (never HTML), images only
/// in formats recognised by their first bytes (never SVG), nothing is run.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PreviewView {
    /// A folder: its files (path inside it, size).
    #[serde(rename_all = "camelCase")]
    Folder { entries: Vec<(String, u64)> },
    #[serde(rename_all = "camelCase")]
    Text { text: String, size: u64, truncated: bool },
    #[serde(rename_all = "camelCase")]
    Image { data_url: String, size: u64 },
    /// Nothing to show (a binary file, or an image too large to fetch for a look).
    #[serde(rename_all = "camelCase")]
    None { size: u64, reason: String },
}

/// The image type a file's first bytes announce, if any we show.
pub fn image_type(head: &[u8]) -> Option<&'static str> {
    match head {
        [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, ..] => Some("image/png"),
        [0xFF, 0xD8, 0xFF, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        [b'B', b'M', ..] if head.len() > 26 => Some("image/bmp"),
        _ => None,
    }
}

/// Text: no NUL bytes, and UTF-8 apart from a character cut off at the end.
pub fn is_text(head: &[u8]) -> bool {
    if head.contains(&0) {
        return false;
    }
    match std::str::from_utf8(head) {
        Ok(_) => true,
        Err(e) => e.error_len().is_none() && head.len() - e.valid_up_to() < 4,
    }
}

async fn read(link: &Link, item: ShelfId, file: &str, offset: u64, len: u32) -> Res<Vec<u8>> {
    let req = Request::ShelfRead { item, file: file.to_string(), offset, len };
    match link.call_alone(req).await? {
        Reply::ShelfBytes(b) => Ok(b),
        r => Err(unexpected(r)),
    }
}

/// A look at a file or folder item without saving it: a folder's files, or
/// one file's text or image. `file` names a file inside a folder.
#[tauri::command]
pub async fn shelf_preview(link: State<'_, Arc<Link>>, id: String, file: Option<String>) -> Res<PreviewView> {
    use base64::Engine;
    let item = parse_id(&id)?;
    let entries = match link.call_alone(Request::ShelfEntries { item }).await? {
        Reply::ShelfEntries(e) => e,
        r => return Err(unexpected(r)),
    };
    let single = entries.len() == 1 && entries[0].0.is_empty();
    let (name, size) = match (&file, single) {
        (None, true) => entries[0].clone(),
        (None, false) => return Ok(PreviewView::Folder { entries }),
        (Some(f), _) => entries.iter().find(|(p, _)| p == f).cloned().ok_or("that item has no such file")?,
    };
    let head = read(&link, item, &name, 0, SNIFF).await?;
    if let Some(mime) = image_type(&head) {
        if size > PREVIEW_IMAGE {
            return Ok(PreviewView::None { size, reason: "This image is too large to show without saving it.".into() });
        }
        let mut bytes = Vec::with_capacity(size as usize);
        while (bytes.len() as u64) < size {
            let part = read(&link, item, &name, bytes.len() as u64, ipc::MAX_SHELF_READ).await?;
            if part.is_empty() {
                break;
            }
            bytes.extend_from_slice(&part);
        }
        let data_url = format!("data:{mime};base64,{}", base64::engine::general_purpose::STANDARD.encode(&bytes));
        return Ok(PreviewView::Image { data_url, size });
    }
    if is_text(&head) {
        let mut bytes = head;
        if size > bytes.len() as u64 {
            let more =
                read(&link, item, &name, bytes.len() as u64, PREVIEW_TEXT.saturating_sub(bytes.len() as u32)).await?;
            bytes.extend_from_slice(&more);
        }
        bytes.truncate(PREVIEW_TEXT as usize);
        let truncated = size > bytes.len() as u64;
        return Ok(PreviewView::Text { text: String::from_utf8_lossy(&bytes).into_owned(), size, truncated });
    }
    Ok(PreviewView::None { size, reason: "There is no preview for this kind of file. Save it to open it.".into() })
}

// --- Files from the operating system ---

/// Put files the operating system handed over (a drop, a pick) on the shelf,
/// one after another, telling the page how each went by name.
pub fn add_paths(app: &AppHandle, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    if paths.len() > MAX_FILES {
        let reason = format!("at most {MAX_FILES} at once; put them in a folder");
        let _ = app.emit_to("main", DROP, DropView::Failed { name: format!("{} items", paths.len()), reason });
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let link = app.state::<Arc<Link>>().inner().clone();
        for path in paths {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "item".into());
            let _ = app.emit_to("main", DROP, DropView::Adding { name: name.clone() });
            let req = Request::ShelfAddPath { path: path.to_string_lossy().into_owned() };
            let view = match link.call_alone(req).await {
                Ok(Reply::ShelfAdded { item }) => DropView::Added { name, id: shelf_id(&item) },
                Ok(r) => DropView::Failed { name, reason: unexpected(r) },
                Err(reason) => {
                    // The path is the user's own; the reason is the daemon's.
                    warn!("could not put a dropped item on the shelf");
                    DropView::Failed { name, reason }
                }
            };
            let _ = app.emit_to("main", DROP, view);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_ids_from_the_page_are_checked() {
        let author = tether_core::DeviceKey::for_test(1).id().to_hex();
        let id = parse_id(&format!("{author}:7")).unwrap();
        assert_eq!((id.author.to_hex(), id.seq), (author.clone(), 7));
        assert_eq!(shelf_id(&id), format!("{author}:7"));
        for bad in [
            String::new(),
            "x:1".into(),
            format!("{author}:0"),
            format!("{author}:"),
            format!("{author}:-1"),
            format!("{author}:1:2"),
            format!("{author}:99999999999999999999999"),
            author.clone(),
        ] {
            assert!(parse_id(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn previews_trust_the_bytes_not_the_name() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\n...."), Some("image/png"));
        assert_eq!(image_type(b"\xFF\xD8\xFF\xE0"), Some("image/jpeg"));
        assert_eq!(image_type(b"GIF89a"), Some("image/gif"));
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>"), None, "SVG is shown as text");
        assert_eq!(image_type(b"<html><img src=x onerror=alert(1)>"), None);
        assert_eq!(image_type(b"BM"), None, "too short to be a bitmap");
        assert!(is_text(b"<svg><script>alert(1)</script></svg>"));
        assert!(is_text("caf\u{e9}".as_bytes()));
        assert!(is_text(&"\u{e9}".as_bytes()[..1]), "a character cut off at the end of the sniffed bytes");
        assert!(!is_text(b"MZ\x90\0\x03"), "an executable is not text");
        assert!(!is_text(b"\xff\xfe\xfd\xfc\xfb text"));
    }

    #[test]
    fn only_local_paths_that_exist_are_shown() {
        assert!(revealable(&std::env::temp_dir()));
        assert!(!revealable(Path::new(r"\\attacker\share\file.txt")));
        assert!(!revealable(Path::new("//attacker/share/file.txt")));
        assert!(!revealable(Path::new("relative.txt")));
        assert!(!revealable(&std::env::temp_dir().join("tether-no-such-file-here")));
    }
}
