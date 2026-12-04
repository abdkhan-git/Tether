//! The localhost bridge (F3): the shared-ports commands, for the main window
//! only. Design and threat model: docs/bridge-design.md.
//!
//! Sharing a port is this device's user's say, so only the main window's
//! capability grants these, never the palette, the scratchpad or the floating
//! shelf. Every port, device and label the page names is checked here before
//! it reaches the daemon. "Open in browser" takes a share, not a URL: the
//! address is built here, always `http://localhost:<local port>/`.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::State;
use tether_core::bridge::{clean_label, control_port, shareable, MAX_LABEL_BYTES, MIN_PORT};
use tether_core::DeviceId;
use tether_ipc as ipc;
use tether_ipc::{Reply, Request};

use crate::link::Link;
use crate::view::device_id;
use crate::{unexpected, Res};

/// Most devices one share may name (the group is never this large).
const MAX_TO: usize = 64;

// --- What the page sees ---

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortsView {
    /// Why the bridge cannot run on this computer, if it cannot.
    pub unavailable: Option<String>,
    pub mine: Vec<MyPortView>,
    pub theirs: Vec<TheirPortView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MyPortView {
    pub port: u16,
    pub label: Option<String>,
    /// The devices that may reach it.
    pub to: Vec<String>,
    /// The program it is bound to: its file name, and its full path (shown on hover).
    pub program: Option<String>,
    pub program_path: Option<String>,
    /// Paused: another program took the port.
    pub paused: bool,
    pub open: u32,
    /// What the port usually is, when it gives control of the machine.
    pub control: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TheirPortView {
    pub on: String,
    pub port: u16,
    pub label: Option<String>,
    pub enabled: bool,
    /// The number it listens on here, while it does.
    pub local_port: Option<u16>,
    pub open: u32,
    pub note: Option<String>,
}

/// What the share sheet needs to know about a port before sharing it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PortCheck {
    pub shareable: bool,
    /// What the port usually is, when sharing it needs a second confirmation.
    pub control: Option<&'static str>,
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

pub(crate) fn ports_view(p: ipc::Ports) -> PortsView {
    PortsView {
        unavailable: p.unavailable,
        mine: p
            .mine
            .into_iter()
            .map(|m| MyPortView {
                port: m.port,
                label: m.label,
                to: m.to.iter().map(DeviceId::to_hex).collect(),
                program: m.program.as_deref().map(file_name),
                program_path: m.program,
                paused: m.paused,
                open: m.open,
                control: control_port(m.port),
            })
            .collect(),
        theirs: p
            .theirs
            .into_iter()
            .map(|t| TheirPortView {
                on: t.on.to_hex(),
                port: t.port,
                label: t.label,
                enabled: t.enabled,
                local_port: t.local_port,
                open: t.open,
                note: t.note,
            })
            .collect(),
    }
}

// --- Checks on what the page sends ---

fn check_port(port: u16) -> Result<u16, String> {
    if shareable(port) {
        Ok(port)
    } else {
        Err(format!("ports below {MIN_PORT} cannot be shared"))
    }
}

fn check_label(label: Option<String>) -> Result<Option<String>, String> {
    match label {
        None => Ok(None),
        Some(l) if l.len() > 4 * MAX_LABEL_BYTES => Err("that name is too long".into()),
        Some(l) => Ok(Some(clean_label(&l))),
    }
}

fn check_devices(to: &[String]) -> Result<Vec<DeviceId>, String> {
    if to.len() > MAX_TO {
        return Err("too many devices".into());
    }
    let mut seen = BTreeSet::new();
    to.iter().map(|d| device_id(d)).filter(|d| d.as_ref().map_or(true, |d| seen.insert(*d))).collect()
}

// --- Commands ---

async fn call(link: &Link, request: Request, read_only: bool) -> Res<PortsView> {
    match link.call(request, read_only).await? {
        Reply::Ports(p) => Ok(ports_view(p)),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn ports(link: State<'_, Arc<Link>>) -> Res<PortsView> {
    call(&link, Request::Ports, true).await
}

/// Whether `port` can be shared, and whether it needs a second "Yes".
#[tauri::command]
pub fn port_check(port: u16) -> PortCheck {
    PortCheck { shareable: shareable(port), control: control_port(port) }
}

/// Share this device's `port` with exactly `to`.
#[tauri::command]
pub async fn port_share(
    link: State<'_, Arc<Link>>,
    port: u16,
    label: Option<String>,
    to: Vec<String>,
    confirm: bool,
) -> Res<PortsView> {
    let request =
        Request::PortShare { port: check_port(port)?, label: check_label(label)?, to: check_devices(&to)?, confirm };
    call(&link, request, false).await
}

#[tauri::command]
pub async fn port_stop(link: State<'_, Arc<Link>>, port: u16) -> Res<PortsView> {
    call(&link, Request::PortStop { port: check_port(port)? }, false).await
}

/// Listen here for the port `on` shares with this device, or stop.
#[tauri::command]
pub async fn port_listen(link: State<'_, Arc<Link>>, on: String, port: u16, enabled: bool) -> Res<PortsView> {
    call(&link, Request::PortListen { on: device_id(&on)?, port: check_port(port)?, enabled }, false).await
}

/// "Share again" after another program took the port.
#[tauri::command]
pub async fn port_reshare(link: State<'_, Arc<Link>>, port: u16) -> Res<PortsView> {
    call(&link, Request::PortReshare { port: check_port(port)? }, false).await
}

/// Open the port `on` shares with this device in the browser. The address is
/// built here from the number this device listens on: never from the page.
#[tauri::command]
pub async fn port_open(link: State<'_, Arc<Link>>, on: String, port: u16) -> Res<()> {
    let on = device_id(&on)?;
    let view = call(&link, Request::Ports, true).await?;
    let local = view
        .theirs
        .iter()
        .find(|t| t.on == on.to_hex() && t.port == port)
        .and_then(|t| t.local_port)
        .ok_or("that port is not listened for on this computer")?;
    open::that_detached(local_url(local)).map_err(|e| format!("could not open the browser: {e}"))
}

fn local_url(port: u16) -> String {
    format!("http://localhost:{port}/")
}

// --- "Sharing paused" ---

/// The ports this device shares that were paused when last looked at, so a
/// notification is shown only for a share that has just been paused. `None`
/// until the first look (shares paused before the app started are not news).
#[derive(Default)]
pub struct Paused(pub Mutex<Option<BTreeSet<u16>>>);

impl Paused {
    /// Record the paused shares now; return those paused since the last look.
    pub fn newly(&self, now: &PortsView) -> Vec<u16> {
        let current: BTreeSet<u16> = now.mine.iter().filter(|m| m.paused).map(|m| m.port).collect();
        let mut last = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let new = match last.as_ref() {
            Some(before) => current.difference(before).copied().collect(),
            None => Vec::new(),
        };
        *last = Some(current);
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_page_names_is_checked() {
        assert!(check_port(80).is_err() && check_port(1023).is_err());
        assert_eq!(check_port(3000), Ok(3000));
        assert_eq!(check_label(Some("  Vite\u{202E}\n".into())).unwrap().as_deref(), Some("Vite"));
        assert!(check_label(Some("x".repeat(1000))).is_err());
        let id = tether_core::DeviceKey::for_test(1).id().to_hex();
        assert_eq!(check_devices(&[id.clone(), id.clone()]).unwrap().len(), 1, "a device named twice counts once");
        assert!(check_devices(&["not a device".into()]).is_err());
        assert!(check_devices(&vec![id; MAX_TO + 1]).is_err());
    }

    #[test]
    fn the_browser_is_only_ever_sent_to_localhost() {
        assert_eq!(local_url(52114), "http://localhost:52114/");
        assert_eq!(file_name(r"C:\Program Files\nodejs\node.exe"), "node.exe");
        assert_eq!(file_name("/usr/bin/python3"), "python3");
    }

    #[test]
    fn a_pause_is_news_once_and_never_at_start() {
        let view = |paused: &[u16]| PortsView {
            unavailable: None,
            mine: [3000u16, 5173]
                .into_iter()
                .map(|port| MyPortView {
                    port,
                    label: None,
                    to: vec![],
                    program: None,
                    program_path: None,
                    paused: paused.contains(&port),
                    open: 0,
                    control: None,
                })
                .collect(),
            theirs: vec![],
        };
        let p = Paused::default();
        assert!(p.newly(&view(&[3000])).is_empty(), "already paused when the app started");
        assert_eq!(p.newly(&view(&[3000, 5173])), vec![5173]);
        assert!(p.newly(&view(&[3000, 5173])).is_empty(), "told once");
        assert!(p.newly(&view(&[])).is_empty());
        assert_eq!(p.newly(&view(&[3000])), vec![3000], "paused again after Share again");
    }
}
