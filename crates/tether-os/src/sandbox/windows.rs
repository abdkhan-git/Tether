//! The job sandbox on Windows: an AppContainer with no capabilities inside a
//! Job Object. See the module above for what each part contains.

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName};
use windows_sys::Win32::Security::{
    FreeSid, ACL, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PRIORITY_CLASS,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess, InitializeProcThreadAttributeList, ResumeThread,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject, BELOW_NORMAL_PRIORITY_CLASS, CREATE_SUSPENDED,
    CREATE_UNICODE_ENVIRONMENT, DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED};

use super::{bounded_line, disk_usage, quote_arg, Ended, Kill, Report, Spec, MAX_LINE_BYTES, MAX_STDERR_BYTES};

// Job Object notifications (winnt.h). Defined here rather than pulling in
// windows-sys's very large SystemServices feature for four numbers.
const JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT: u32 = 3;
const JOB_OBJECT_MSG_JOB_MEMORY_LIMIT: u32 = 10;
const JOB_OBJECT_UILIMIT_ALL: u32 = 0x1ff;
/// The completion key our job's notifications carry.
const JOB_KEY: usize = 0x7e7e;
/// How often the watchdog wakes, and how often it measures the job folder.
const TICK: Duration = Duration::from_millis(50);
const DISK_EVERY: Duration = Duration::from_millis(500);
/// Exit code given to a process the sandbox kills.
const KILLED_CODE: u32 = 0xDEAD;

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn win32_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Take ownership of a handle a call just returned; an error if it failed.
fn owned(raw: HANDLE) -> io::Result<OwnedHandle> {
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a valid handle the caller just received from Windows
    // and owns; nothing else will close it.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

/// The AppContainer's SID, freed when dropped.
struct ContainerSid(PSID);

impl Drop for ContainerSid {
    fn drop(&mut self) {
        // SAFETY: the SID was allocated by CreateAppContainerProfile or
        // DeriveAppContainerSidFromAppContainerName, which document FreeSid.
        unsafe { FreeSid(self.0) };
    }
}

/// Create the AppContainer profile `name` with no capabilities, or find it.
///
/// One at a time: when two threads create the same profile at once, Windows
/// tells the loser ERROR_BAD_ENVIRONMENT, or "already exists" while the
/// winner is still making the profile's folder, so a process started then
/// fails with "file not found" (both seen when jobs started together).
fn container(name: &str) -> io::Result<ContainerSid> {
    static CREATING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one_at_a_time = CREATING.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let w = wide(OsStr::new(name));
    // Another process may be creating the same profile right now (only on a
    // machine's first run of it); the lock above cannot see it, so try again.
    let mut last = 0;
    for attempt in 0..5u64 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(100 * attempt));
        }
        let mut sid: PSID = null_mut();
        // SAFETY: the strings are NUL-terminated and live for the call; no
        // capabilities (null, 0); `sid` is a valid place for the result.
        let hr = unsafe { CreateAppContainerProfile(w.as_ptr(), w.as_ptr(), w.as_ptr(), null(), 0, &mut sid) };
        if hr >= 0 {
            return Ok(ContainerSid(sid));
        }
        last = hr;
        if hr as u32 == 0x8007_0000 | ERROR_ALREADY_EXISTS {
            // SAFETY: as above.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(w.as_ptr(), &mut sid) };
            if hr >= 0 {
                return Ok(ContainerSid(sid));
            }
            last = hr;
        }
    }
    Err(io::Error::from_raw_os_error(last))
}

/// Add an entry to `path`'s access list giving the container `rights`
/// (inherited by everything inside, for a folder).
fn grant(path: &Path, sid: &ContainerSid, rights: u32, folder: bool) -> io::Result<()> {
    let w = wide(path.as_os_str());
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `w` is NUL-terminated; the out pointers are valid; on success
    // `sd` must be freed with LocalFree, and `dacl` points into it.
    let err = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut sd,
        )
    };
    if err != 0 {
        return Err(win32_error(err));
    }
    let entry = EXPLICIT_ACCESS_W {
        grfAccessPermissions: rights,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: if folder { SUB_CONTAINERS_AND_OBJECTS_INHERIT } else { NO_INHERITANCE },
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: sid.0.cast(),
        },
    };
    let mut new: *mut ACL = null_mut();
    // SAFETY: one valid entry whose SID outlives the call; `dacl` is the
    // object's current list (or null); `new` receives a LocalAlloc'd list.
    let err = unsafe { SetEntriesInAclW(1, &entry, dacl, &mut new) };
    // SAFETY: `sd` came from GetNamedSecurityInfoW and is not used again
    // (`dacl` pointed into it and was only read by SetEntriesInAclW).
    unsafe { LocalFree(sd) };
    if err != 0 {
        return Err(win32_error(err));
    }
    // SAFETY: `w` is NUL-terminated and `new` is a valid access list.
    let err = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new,
            null(),
        )
    };
    // SAFETY: `new` came from SetEntriesInAclW and is not used again.
    unsafe { LocalFree(new.cast()) };
    if err != 0 {
        return Err(win32_error(err));
    }
    Ok(())
}

/// A pipe whose write end the child inherits and whose read end it does not.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let (mut r, mut w): (HANDLE, HANDLE) = (null_mut(), null_mut());
    // SAFETY: valid out pointers and attributes; default buffer size.
    check(unsafe { CreatePipe(&mut r, &mut w, &sa, 0) })?;
    let (r, w) = (owned(r)?, owned(w)?);
    // SAFETY: `r` is an open handle we own.
    check(unsafe { SetHandleInformation(r.as_raw_handle(), HANDLE_FLAG_INHERIT, 0) })?;
    Ok((r, w))
}

/// The Job Object: memory, one process, below-normal priority, no UI, killed
/// when closed; its notifications go to the returned completion port.
fn job(memory: u64) -> io::Result<(OwnedHandle, OwnedHandle)> {
    // SAFETY: no attributes, no name.
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    // SAFETY: the struct is plain integers and sizes; all-zero is a valid value.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
    limits.JobMemoryLimit = usize::try_from(memory).unwrap_or(usize::MAX);
    // SAFETY: `job` is open; the pointer and size describe `limits`.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL };
    // SAFETY: as above, for `ui`.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of_val(&ui) as u32,
        )
    })?;
    // SAFETY: a new port not tied to any file; one concurrent thread.
    let port = owned(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) })?;
    let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: JOB_KEY as *mut c_void,
        CompletionPort: port.as_raw_handle(),
    };
    // SAFETY: as above, for `assoc`; the port outlives the job (both are
    // dropped together at the end of `run`, the job first).
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectAssociateCompletionPortInformation,
            (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
            size_of_val(&assoc) as u32,
        )
    })?;
    Ok((job, port))
}

/// A process attribute list holding the AppContainer and the handle list.
/// The values it points to must outlive the CreateProcessW call.
struct Attributes {
    buf: Vec<usize>,
}

impl Attributes {
    fn new(caps: &SECURITY_CAPABILITIES, handles: &[HANDLE]) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: asking for the size: a null list is allowed and fails with
        // ERROR_INSUFFICIENT_BUFFER, writing the size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = buf.as_mut_ptr().cast();
        // SAFETY: `buf` holds at least `size` bytes, suitably aligned.
        check(unsafe { InitializeProcThreadAttributeList(list, 2, 0, &mut size) })?;
        let attrs = Self { buf };
        // SAFETY: `list` was initialised for two attributes; `caps` and
        // `handles` are borrowed for longer than the list is used (the
        // caller keeps them alive until CreateProcessW returns).
        check(unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (caps as *const SECURITY_CAPABILITIES).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            )
        })?;
        // SAFETY: as above, for the handle array.
        check(unsafe {
            UpdateProcThreadAttribute(
                list,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        })?;
        Ok(attrs)
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `new` and is not used again.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// The child's environment: what Windows needs, a temp folder inside the job
/// folder, and the caller's extras. Sorted, as CreateProcess expects.
fn environment(spec: &Spec) -> Vec<u16> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let work = spec.work_dir.display().to_string();
    let mut vars: Vec<(String, String)> =
        vec![("SystemRoot".into(), root), ("TEMP".into(), work.clone()), ("TMP".into(), work)];
    // CreateProcess needs LOCALAPPDATA to place the AppContainer's own folder
    // (without it: ERROR_ENVVAR_NOT_FOUND). It names the user's profile path,
    // which is not access to it.
    if let Ok(v) = std::env::var("LOCALAPPDATA") {
        vars.push(("LOCALAPPDATA".into(), v));
    }
    vars.extend(spec.env.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in vars {
        block.extend(OsStr::new(&format!("{k}={v}")).encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// Read lines from the child's standard output, bounded, into `tx`.
fn read_lines(pipe: OwnedHandle, tx: SyncSender<String>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut file = File::from(pipe);
        let mut line: Vec<u8> = Vec::new();
        let mut overlong = false;
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = file.read(&mut chunk) {
            for &b in &chunk[..n] {
                if b == b'\n' {
                    if tx.send(bounded_line(&line)).is_err() {
                        return;
                    }
                    line.clear();
                    overlong = false;
                } else if line.len() < MAX_LINE_BYTES {
                    line.push(b);
                } else {
                    overlong = true;
                }
            }
        }
        if !line.is_empty() || overlong {
            let _ = tx.send(bounded_line(&line));
        }
    })
}

/// Keep the last bytes of the child's standard error.
/// With `lines`, each line is also handed on, bounded like standard output's
/// (some tools report progress there). A line ends at `\n` or `\r`.
fn read_tail(pipe: OwnedHandle, lines: Option<SyncSender<String>>) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut file = File::from(pipe);
        let mut tail: Vec<u8> = Vec::new();
        let mut line: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        while let Ok(n @ 1..) = file.read(&mut chunk) {
            tail.extend_from_slice(&chunk[..n]);
            if tail.len() > MAX_STDERR_BYTES {
                tail.drain(..tail.len() - MAX_STDERR_BYTES);
            }
            let Some(tx) = &lines else { continue };
            for &b in &chunk[..n] {
                if b == b'\n' || b == b'\r' {
                    if !line.is_empty() && tx.send(bounded_line(&line)).is_err() {
                        return tail;
                    }
                    line.clear();
                } else if line.len() < MAX_LINE_BYTES {
                    line.push(b);
                }
            }
        }
        if let (Some(tx), false) = (&lines, line.is_empty()) {
            let _ = tx.send(bounded_line(&line));
        }
        tail
    })
}

/// A notification from the job, if one comes within `wait`.
fn job_message(port: &OwnedHandle, wait: Duration) -> Option<u32> {
    let (mut msg, mut key) = (0u32, 0usize);
    let mut ov: *mut OVERLAPPED = null_mut();
    let ms = u32::try_from(wait.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: the port is open; the out pointers are valid. For job
    // notifications `ov` carries a process id, never dereferenced.
    let ok = unsafe { GetQueuedCompletionStatus(port.as_raw_handle(), &mut msg, &mut key, &mut ov, ms) };
    (ok != 0 && key == JOB_KEY).then_some(msg)
}

fn kill_reason(msg: u32) -> Option<Kill> {
    match msg {
        JOB_OBJECT_MSG_JOB_MEMORY_LIMIT => Some(Kill::Memory),
        JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT => Some(Kill::ChildProcess),
        _ => None,
    }
}

pub(super) fn run(spec: &Spec, on_line: &mut dyn FnMut(&str), cancel: &AtomicBool) -> io::Result<Report> {
    if !spec.read_dirs.iter().any(|d| spec.program.starts_with(d)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "the program is not in a folder the sandbox may read"));
    }
    let sid = container(spec.container).map_err(step("creating the AppContainer"))?;
    grant(spec.work_dir, &sid, FILE_ALL_ACCESS, true).map_err(step("opening the job folder to it"))?;
    for dir in spec.read_dirs {
        grant(dir, &sid, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, true)
            .map_err(step("opening the tool folder to it"))?;
    }
    let (job, port) = job(spec.limits.memory_bytes).map_err(step("creating the job object"))?;
    let (out_r, out_w) = pipe().map_err(step("creating pipes"))?;
    let (err_r, err_w) = pipe()?;

    let mut command = String::new();
    quote_arg(&spec.program.display().to_string(), &mut command);
    for arg in spec.args {
        command.push(' ');
        quote_arg(arg, &mut command);
    }
    let mut command = wide(OsStr::new(&command));
    let program = wide(spec.program.as_os_str());
    let cwd = wide(spec.work_dir.as_os_str());
    let env = environment(spec);

    let caps =
        SECURITY_CAPABILITIES { AppContainerSid: sid.0, Capabilities: null_mut(), CapabilityCount: 0, Reserved: 0 };
    let handles = [out_w.as_raw_handle(), err_w.as_raw_handle()];
    let mut attrs = Attributes::new(&caps, &handles).map_err(step("building the process attributes"))?;
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = null_mut();
    si.StartupInfo.hStdOutput = handles[0];
    si.StartupInfo.hStdError = handles[1];
    si.lpAttributeList = attrs.list();
    let mut pi = PROCESS_INFORMATION::default();
    let flags = CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS;
    // SAFETY: every string is NUL-terminated and outlives the call; `command`
    // is writable as CreateProcessW requires; `si` is a STARTUPINFOEXW whose
    // attribute list (and the `caps` and `handles` it points to) is alive;
    // inheritance is limited to the two pipe ends by the handle list.
    check(unsafe {
        CreateProcessW(
            program.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            flags,
            env.as_ptr().cast(),
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    })
    .map_err(step("starting the process"))?;
    let process = owned(pi.hProcess)?;
    let thread = owned(pi.hThread)?;
    drop(attrs);
    // The child has its own copies now; ours must close, or reading never ends.
    drop((out_w, err_w));

    // SAFETY: both handles are open; the process is still suspended.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) } == 0 {
        let e = io::Error::last_os_error();
        // SAFETY: the process handle is open; it never ran.
        unsafe { TerminateProcess(process.as_raw_handle(), KILLED_CODE) };
        return Err(e);
    }
    // SAFETY: the thread handle is open; resuming the suspended main thread.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        let e = io::Error::last_os_error();
        // SAFETY: the job handle is open.
        unsafe { TerminateJobObject(job.as_raw_handle(), KILLED_CODE) };
        return Err(e);
    }
    drop(thread);

    let (tx, rx): (SyncSender<String>, Receiver<String>) = sync_channel(256);
    let stderr = read_tail(err_r, spec.stderr_lines.then(|| tx.clone()));
    let lines = read_lines(out_r, tx);
    let started = Instant::now();
    let mut last_disk = started;
    let mut killed: Option<Kill> = None;
    let kill = |reason: Kill, killed: &mut Option<Kill>| {
        if killed.is_none() {
            *killed = Some(reason);
            // SAFETY: the job handle is open.
            unsafe { TerminateJobObject(job.as_raw_handle(), KILLED_CODE) };
        }
    };
    loop {
        if let Some(reason) = job_message(&port, TICK).and_then(kill_reason) {
            kill(reason, &mut killed);
        }
        while let Ok(line) = rx.try_recv() {
            on_line(&line);
        }
        // SAFETY: the process handle is open.
        if unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } == WAIT_OBJECT_0 {
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            kill(Kill::Cancelled, &mut killed);
        } else if started.elapsed() >= spec.limits.time {
            kill(Kill::Time, &mut killed);
        } else if last_disk.elapsed() >= DISK_EVERY {
            last_disk = Instant::now();
            if disk_usage(spec.work_dir).map_or(true, |used| used > spec.limits.disk_bytes) {
                kill(Kill::Disk, &mut killed);
            }
        }
    }
    // A limit may have been hit just before it exited (an allocation refused,
    // a child refused): those notifications may still be queued.
    while let Some(msg) = job_message(&port, Duration::ZERO) {
        if killed.is_none() {
            killed = kill_reason(msg);
        }
    }
    let _ = lines.join();
    for line in rx.try_iter() {
        on_line(&line);
    }
    let stderr_tail = stderr.join().unwrap_or_default();

    let mut code = 0u32;
    // SAFETY: the process handle is open and the process has exited.
    check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
    // SAFETY: as in `job`; zeroed is a valid value to be overwritten.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the job handle is open; the pointer and size describe `info`.
    let peak = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&info) as u32,
            null_mut(),
        )
    };
    let peak_memory = if peak != 0 { info.PeakJobMemoryUsed as u64 } else { 0 };
    let ended = killed.map_or(Ended::Exited(code), Ended::Killed);
    Ok(Report { ended, stderr_tail, peak_memory })
}

/// Name the step an error came from.
fn step(what: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}
