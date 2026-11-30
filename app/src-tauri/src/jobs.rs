//! Compute (F8): the jobs commands, for the main window only. Design and
//! threat model: docs/compute-design.md.
//!
//! The page names shelf items, presets, job types and devices; every one is
//! checked here before it reaches the daemon. Answering a request to run a
//! job on this device (`job_answer`), offering a job type (`task_offer`) and
//! changing "always allow" (`grant_set`) are this device's user's say: only
//! the main window's capability grants them, never the palette, the
//! scratchpad or the floating shelf.

use std::sync::Arc;

use serde::Serialize;
use tauri::State;
use tether_core::compute::{FailCode, JobRef, JobState, JobStatus, Outcome, Phase, Preset, RefuseCode, TaskKind, Tool};
use tether_ipc as ipc;
use tether_ipc::{JobAnswer, Reply, Request};

use crate::link::Link;
use crate::shelf::parse_id;
use crate::view::device_id;
use crate::{unexpected, Res};

// --- What the page sees ---

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobView {
    /// "requester:seq".
    pub id: String,
    pub requester: String,
    pub worker: String,
    /// "zip", "jpeg:1920" ...
    pub preset: String,
    /// "archive", "images" ...
    pub task: &'static str,
    /// The input, a shelf item ("author:seq").
    pub input_id: String,
    pub input_name: Option<String>,
    pub submitted_ms: u64,
    /// "open", "cancelling", "done", "failed", "refused", "cancelled" or "lost".
    pub state: &'static str,
    /// Why it failed or was refused, in words.
    pub reason: Option<String>,
    /// The result, a shelf item ("author:seq"), once done.
    pub output_id: Option<String>,
    /// The worker's latest report while it runs or waits.
    pub phase: Option<&'static str>,
    pub permille: Option<u16>,
    /// This device's user is being asked whether it may run here.
    pub asking_here: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ChoiceView {
    pub device: String,
    /// It would ask its user first.
    pub asks: bool,
    /// This device itself.
    pub own: bool,
    pub estimate_ms: u64,
    /// On a low battery and not charging (ranked last).
    pub low_battery: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TasksView {
    /// This system has the job sandbox.
    pub supported: bool,
    pub offered: Vec<&'static str>,
    /// External tools turned on here.
    pub tools: Vec<ToolView>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolView {
    /// "ffmpeg" or "whisper".
    pub tool: &'static str,
    pub version: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantView {
    /// The device the permission is over (always the one that gave it).
    pub on: String,
    /// The device that may run jobs there without asking.
    pub to: String,
    pub task: &'static str,
}

/// One job's progress, for `tether://event`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub id: String,
    pub phase: &'static str,
    pub permille: u16,
}

pub fn job_id(job: &JobRef) -> String {
    format!("{}:{}", job.device.to_hex(), job.seq)
}

fn item_id(device: &tether_core::DeviceId, seq: u64) -> String {
    format!("{}:{seq}", device.to_hex())
}

/// A job id from the page: "requester:seq".
fn parse_job(id: &str) -> Res<JobRef> {
    let item = parse_id(id).map_err(|_| "that is not a job".to_string())?;
    Ok(JobRef { device: item.author, seq: item.seq })
}

fn parse_preset(name: &str) -> Res<Preset> {
    if name.len() > 32 {
        return Err("that is not a job preset".into());
    }
    Preset::from_name(name).ok_or_else(|| "that is not a job preset".into())
}

fn parse_task(name: &str) -> Res<TaskKind> {
    if name.len() > 32 {
        return Err("that is not a job type".into());
    }
    TaskKind::from_name(name).ok_or_else(|| "that is not a job type".into())
}

pub fn phase(p: Phase) -> &'static str {
    match p {
        Phase::Queued => "queued",
        Phase::Asking => "asking",
        Phase::Fetching => "fetching",
        Phase::Running => "running",
        Phase::Finishing => "finishing",
    }
}

pub fn status_view(s: &JobStatus) -> StatusView {
    StatusView { id: job_id(&s.job), phase: phase(s.phase), permille: s.permille.min(1000) }
}

pub fn fail_text(code: FailCode) -> &'static str {
    match code {
        FailCode::Interrupted => "the device running it stopped",
        FailCode::ToolFailed => "the job could not finish",
        FailCode::BadInput => "it is not something this job can take",
        FailCode::TimeLimit => "it took longer than allowed",
        FailCode::MemoryLimit => "it needed more memory than allowed",
        FailCode::DiskLimit => "there was not enough disk space for it",
        FailCode::BadOutput => "its result could not be put on the shelf",
        FailCode::InputUnavailable => "its input could not be fetched",
    }
}

pub fn refuse_text(code: RefuseCode) -> &'static str {
    match code {
        RefuseCode::NotOffered => "that device does not offer this job type",
        RefuseCode::Denied => "its user said no",
        RefuseCode::NoAnswer => "nobody answered there in time",
        RefuseCode::Stale => "it waited too long to start",
        RefuseCode::InputGone => "its input left the shelf",
        RefuseCode::TooLarge => "its input is too large for that device",
        RefuseCode::Busy => "that device has too many jobs waiting",
        RefuseCode::NoRoom => "that device is low on disk space",
        RefuseCode::NotMember => "the device that asked is no longer one of yours",
    }
}

fn job_view(j: ipc::JobEntry) -> JobView {
    let (state, reason, output_id) = match j.state {
        JobState::Open { cancel_requested: false } => ("open", None, None),
        JobState::Open { cancel_requested: true } => ("cancelling", None, None),
        JobState::Lost => ("lost", Some("the device running it was removed".to_string()), None),
        JobState::Ended(Outcome::Done { output }) => ("done", None, Some(item_id(&output.device, output.seq))),
        JobState::Ended(Outcome::Failed(c)) => ("failed", Some(fail_text(c).to_string()), None),
        JobState::Ended(Outcome::Refused(c)) => ("refused", Some(refuse_text(c).to_string()), None),
        JobState::Ended(Outcome::Cancelled) => ("cancelled", None, None),
    };
    JobView {
        id: job_id(&j.job),
        requester: j.job.device.to_hex(),
        worker: j.worker.to_hex(),
        preset: j.preset.name(),
        task: j.preset.task().name(),
        input_id: item_id(&j.input.author, j.input.seq),
        input_name: j.input_name,
        submitted_ms: j.submitted.wall_ms,
        state,
        reason,
        output_id,
        phase: j.status.map(|s| phase(s.phase)),
        permille: j.status.map(|s| s.permille.min(1000)),
        asking_here: j.asking_here,
    }
}

fn tasks_view(t: ipc::Tasks) -> TasksView {
    TasksView {
        supported: t.supported,
        offered: t.offered.iter().map(|t| t.name()).collect(),
        tools: t
            .tools
            .into_iter()
            .map(|e| ToolView { tool: e.tool.name(), version: e.version, bytes: e.bytes })
            .collect(),
    }
}

// --- Commands ---

#[tauri::command]
pub async fn jobs(link: State<'_, Arc<Link>>) -> Res<Vec<JobView>> {
    match link.call(Request::Jobs, true).await? {
        Reply::Jobs(list) => Ok(list.into_iter().map(job_view).collect()),
        r => Err(unexpected(r)),
    }
}

/// The devices that could run `preset` on shelf item `item`, best first.
#[tauri::command]
pub async fn job_choices(link: State<'_, Arc<Link>>, item: String, preset: String) -> Res<Vec<ChoiceView>> {
    let request = Request::JobChoices { item: parse_id(&item)?, preset: parse_preset(&preset)? };
    let me = match link.call(Request::Status, true).await? {
        Reply::Status(s) => s.device,
        r => return Err(unexpected(r)),
    };
    match link.call(request, true).await? {
        Reply::JobChoices(list) => Ok(list
            .into_iter()
            .map(|c| ChoiceView {
                device: c.device.to_hex(),
                asks: c.permission == tether_core::compute::Permission::Ask,
                own: c.device == me,
                estimate_ms: c.estimate_ms,
                low_battery: c.low_battery,
            })
            .collect()),
        r => Err(unexpected(r)),
    }
}

/// Ask a device (or the best one, without `worker`) to run a job. Returns its id.
#[tauri::command]
pub async fn job_submit(
    link: State<'_, Arc<Link>>,
    item: String,
    preset: String,
    worker: Option<String>,
) -> Res<String> {
    let worker = worker.as_deref().map(device_id).transpose()?;
    let request = Request::JobSubmit { item: parse_id(&item)?, preset: parse_preset(&preset)?, worker };
    match link.call(request, false).await? {
        Reply::JobSubmitted { job, .. } => Ok(job_id(&job)),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn job_cancel(link: State<'_, Arc<Link>>, job: String) -> Res<()> {
    match link.call(Request::JobCancel { job: parse_job(&job)? }, false).await? {
        Reply::JobCancelled => Ok(()),
        r => Err(unexpected(r)),
    }
}

/// This device's user answers a request to run a job here: "once", "always" or "deny".
#[tauri::command]
pub async fn job_answer(link: State<'_, Arc<Link>>, job: String, answer: String) -> Res<()> {
    let answer = match answer.as_str() {
        "once" => JobAnswer::Once,
        "always" => JobAnswer::Always,
        "deny" => JobAnswer::Deny,
        _ => return Err("that is not an answer".into()),
    };
    match link.call(Request::JobAnswer { job: parse_job(&job)?, answer }, false).await? {
        Reply::Answered => Ok(()),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn tasks(link: State<'_, Arc<Link>>) -> Res<TasksView> {
    match link.call(Request::Tasks, true).await? {
        Reply::Tasks(t) => Ok(tasks_view(t)),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn task_offer(link: State<'_, Arc<Link>>, task: String, offered: bool) -> Res<TasksView> {
    match link.call(Request::TaskOffer { task: parse_task(&task)?, offered }, false).await? {
        Reply::Tasks(t) => Ok(tasks_view(t)),
        r => Err(unexpected(r)),
    }
}

#[tauri::command]
pub async fn grants(link: State<'_, Arc<Link>>) -> Res<Vec<GrantView>> {
    match link.call(Request::Grants, true).await? {
        Reply::Grants(list) => Ok(list
            .into_iter()
            .map(|(on, to, task)| GrantView { on: on.to_hex(), to: to.to_hex(), task: task.name() })
            .collect()),
        r => Err(unexpected(r)),
    }
}

/// Let `to` run `task` here without asking, or take that back.
#[tauri::command]
pub async fn grant_set(link: State<'_, Arc<Link>>, to: String, task: String, allowed: bool) -> Res<()> {
    let request = Request::GrantSet { to: device_id(&to)?, task: parse_task(&task)?, allowed };
    match link.call(request, false).await? {
        Reply::Granted => Ok(()),
        r => Err(unexpected(r)),
    }
}

fn parse_tool(name: &str) -> Res<Tool> {
    if name.len() > 32 {
        return Err("that is not a tool".into());
    }
    Tool::from_name(name).ok_or_else(|| "that is not a tool".into())
}

async fn set_tool(link: &Link, tool: Tool, path: Option<String>, model: Option<String>) -> Res<TasksView> {
    // Copying and checking a large program takes a while: its own connection.
    match link.call_alone(Request::ToolSet { tool, path, model }).await? {
        Reply::Tasks(t) => Ok(tasks_view(t)),
        r => Err(unexpected(r)),
    }
}

/// Turn on a tool the daemon finds by itself (ffmpeg on the PATH, or where
/// winget put it).
#[tauri::command]
pub async fn tool_find(link: State<'_, Arc<Link>>, tool: String) -> Res<TasksView> {
    set_tool(&link, parse_tool(&tool)?, None, None).await
}

/// Choose a tool's program (and, for whisper, its model) in the native dialog
/// and turn it on. The page never sees a path: the dialog is opened here, and
/// the paths go straight to the daemon. `None` if the user cancelled.
#[tauri::command]
pub async fn tool_pick(
    link: State<'_, Arc<Link>>,
    window: tauri::WebviewWindow,
    tool: String,
) -> Res<Option<TasksView>> {
    let tool = parse_tool(&tool)?;
    let title = match tool {
        Tool::Ffmpeg => "Choose ffmpeg (ffmpeg.exe)",
        Tool::Whisper => "Choose whisper.cpp's whisper-cli",
    };
    let program = rfd::AsyncFileDialog::new()
        .set_title(title)
        .add_filter("Programs", &["exe"])
        .set_parent(&window)
        .pick_file()
        .await;
    let Some(program) = program else { return Ok(None) };
    let model = if tool == Tool::Whisper {
        let model = rfd::AsyncFileDialog::new()
            .set_title("Choose a whisper model (for example ggml-base.bin)")
            .add_filter("Models", &["bin"])
            .set_parent(&window)
            .pick_file()
            .await;
        let Some(model) = model else { return Ok(None) };
        Some(model.path().to_string_lossy().into_owned())
    } else {
        None
    };
    set_tool(&link, tool, Some(program.path().to_string_lossy().into_owned()), model).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_page_names_is_checked() {
        assert!(parse_preset("zip").is_ok() && parse_preset("jpeg:1920").is_ok());
        for bad in ["", "zip;", "../zip", &"z".repeat(64), "archive zip"] {
            assert!(parse_preset(bad).is_err(), "{bad:?}");
        }
        assert!(parse_task("images").is_ok());
        assert!(parse_task("cmd").is_err());
        let me = tether_core::DeviceKey::for_test(1).id();
        let id = job_id(&JobRef { device: me, seq: 9 });
        assert_eq!(parse_job(&id).unwrap(), JobRef { device: me, seq: 9 });
        for bad in ["", "abc", ":9", &format!("{}:0", me.to_hex()), &format!("{}:-1", me.to_hex())] {
            assert!(parse_job(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_reason_has_words() {
        let fails = [
            FailCode::Interrupted,
            FailCode::ToolFailed,
            FailCode::BadInput,
            FailCode::TimeLimit,
            FailCode::MemoryLimit,
            FailCode::DiskLimit,
            FailCode::BadOutput,
            FailCode::InputUnavailable,
        ];
        assert!(fails.iter().all(|c| !fail_text(*c).is_empty()));
        assert!(!refuse_text(RefuseCode::Denied).is_empty());
    }
}
