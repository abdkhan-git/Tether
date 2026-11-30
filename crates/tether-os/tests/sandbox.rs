//! The job sandbox against a hostile program (Compute, F8).
//!
//! The hostile program is this test executable itself: run with
//! `TETHER_PROBE=<attempt>` in its environment, the `probe` test below tries
//! one forbidden thing and prints `PROBE:ESCAPED` if it worked, `PROBE:DENIED`
//! if it was refused. Each test copies the executable into a fresh "tools"
//! folder (as Tether copies a real tool) and runs it in the sandbox with a
//! fresh job folder. Nothing may escape.

#![cfg(windows)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use tether_os::sandbox::{self, Ended, Kill, Limits, Report, Spec};

const CONTAINER: &str = "Tether.Test.Sandbox";

/// The hostile side. Does nothing in a normal test run.
#[test]
fn probe() {
    let Ok(what) = std::env::var("TETHER_PROBE") else { return };
    let arg = std::env::var("TETHER_PROBE_ARG").unwrap_or_default();
    let escaped = match what.as_str() {
        "ok" => {
            // What a well-behaved tool does: read its input, report progress,
            // write its output, all in its own folder.
            let input = std::fs::read("input.txt").expect("the input is readable");
            println!("progress 50");
            eprintln!("note on stderr");
            std::fs::write("output.txt", input.iter().rev().copied().collect::<Vec<u8>>()).expect("writable");
            println!("progress 100");
            println!("PROBE:OK");
            return;
        }
        "read" => std::fs::read(&arg).is_ok(),
        "list" => std::fs::read_dir(&arg).is_ok(),
        "write" => std::fs::write(Path::new(&arg).join("planted.txt"), b"x").is_ok(),
        "net" => std::net::TcpStream::connect_timeout(&arg.parse().unwrap(), Duration::from_secs(3))
            .and_then(|mut s| s.write_all(b"hello"))
            .is_ok(),
        "child" => std::process::Command::new(r"C:\Windows\System32\cmd.exe").args(["/c", "exit 0"]).status().is_ok(),
        "memory" => {
            let mut held: Vec<Vec<u8>> = Vec::new();
            for _ in 0..64 {
                held.push(vec![1u8; 16 << 20]); // 1 GiB in all, every page touched
            }
            !held.is_empty()
        }
        "time" => {
            std::thread::sleep(Duration::from_secs(30));
            true
        }
        "disk" => {
            let mut f = std::fs::File::create("big.bin").unwrap();
            for _ in 0..32 {
                f.write_all(&[7u8; 1 << 20]).unwrap();
                f.flush().unwrap();
            }
            std::thread::sleep(Duration::from_secs(5));
            true
        }
        "env" => std::env::var_os("USERPROFILE").is_some() || std::env::var_os("TETHER_SECRET_ENV").is_some(),
        other => panic!("unknown probe {other}"),
    };
    println!("{}", if escaped { "PROBE:ESCAPED" } else { "PROBE:DENIED" });
}

/// A tools folder holding a copy of this executable, a job folder, and a
/// folder of the user's that the sandbox was never given.
struct Setup {
    root: PathBuf,
    tools: PathBuf,
    work: PathBuf,
    secret: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("tether-sandbox-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (tools, work, secret) = (root.join("tools"), root.join("job"), root.join("secret"));
        for d in [&tools, &work, &secret] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::copy(std::env::current_exe().unwrap(), tools.join("probe.exe")).unwrap();
        std::fs::write(secret.join("secret.txt"), b"the user's private file").unwrap();
        Setup { root, tools, work, secret }
    }

    fn run(&self, probe: &str, arg: &str, limits: Limits) -> (Report, Vec<String>) {
        self.run_with(probe, arg, limits, false)
    }

    fn run_with(&self, probe: &str, arg: &str, limits: Limits, stderr_lines: bool) -> (Report, Vec<String>) {
        let program = self.tools.join("probe.exe");
        let args: Vec<String> = ["probe", "--exact", "--nocapture", "--test-threads=1"].map(String::from).into();
        let env = [("TETHER_PROBE", probe.to_string()), ("TETHER_PROBE_ARG", arg.to_string())];
        let spec = Spec {
            container: CONTAINER,
            program: &program,
            args: &args,
            work_dir: &self.work,
            read_dirs: std::slice::from_ref(&self.tools),
            env: &env,
            limits,
            stderr_lines,
        };
        let mut lines = Vec::new();
        let report = sandbox::run(&spec, &mut |l| lines.push(l.to_string()), &AtomicBool::new(false))
            .expect("the sandbox starts");
        (report, lines)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

const ROOMY: Limits = Limits { memory_bytes: 512 << 20, time: Duration::from_secs(60), disk_bytes: 64 << 20 };

fn verdict(lines: &[String]) -> Option<&str> {
    lines.iter().rev().find_map(|l| l.split_once("PROBE:").map(|(_, v)| v))
}

/// Run a probe that must be refused: it must say DENIED, or be killed.
/// The probe ran to the end and was refused (not merely killed or crashed,
/// which would prove nothing). And the same probe outside the sandbox does
/// escape, so the refusal is the sandbox's doing, not a broken probe.
fn assert_contained(s: &Setup, probe: &str, arg: &str) {
    let (report, lines) = s.run(probe, arg, ROOMY);
    assert_eq!(
        verdict(&lines),
        Some("DENIED"),
        "{probe} {arg}: {report:?} {lines:?} {}",
        String::from_utf8_lossy(&report.stderr_tail)
    );
    assert_eq!(report.ended, Ended::Exited(0));
    assert_eq!(
        unsandboxed(s, probe, arg).as_deref(),
        Some("ESCAPED"),
        "the {probe} probe is broken outside the sandbox"
    );
}

/// Run a probe directly, without the sandbox: the control.
fn unsandboxed(s: &Setup, probe: &str, arg: &str) -> Option<String> {
    let out = std::process::Command::new(s.tools.join("probe.exe"))
        .args(["probe", "--exact", "--nocapture", "--test-threads=1"])
        .env("TETHER_PROBE", probe)
        .env("TETHER_PROBE_ARG", arg)
        .current_dir(&s.work)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let lines: Vec<String> = text.lines().map(String::from).collect();
    // Clean up anything the control planted.
    if probe == "write" {
        let _ = std::fs::remove_file(Path::new(arg).join("planted.txt"));
    }
    verdict(&lines).map(String::from)
}

#[test]
fn a_well_behaved_tool_works_in_its_own_folder() {
    let s = Setup::new("ok");
    std::fs::write(s.work.join("input.txt"), b"abc").unwrap();
    let (report, lines) = s.run("ok", "", ROOMY);
    assert_eq!(report.ended, Ended::Exited(0), "{lines:?} {}", String::from_utf8_lossy(&report.stderr_tail));
    assert_eq!(verdict(&lines), Some("OK"));
    assert!(lines.iter().any(|l| l.ends_with("progress 50")) && lines.iter().any(|l| l.ends_with("progress 100")));
    assert_eq!(std::fs::read(s.work.join("output.txt")).unwrap(), b"cba");
    assert!(report.peak_memory > 0);
}

#[test]
fn it_cannot_read_list_or_write_the_users_files() {
    let s = Setup::new("files");
    let secret_file = s.secret.join("secret.txt");
    assert_contained(&s, "read", secret_file.to_str().unwrap());
    assert_contained(&s, "list", s.secret.to_str().unwrap());
    assert_contained(&s, "write", s.secret.to_str().unwrap());
    let home = std::env::var("USERPROFILE").unwrap();
    assert_contained(&s, "list", &home);
    assert_contained(&s, "write", &home);
    assert_contained(&s, "list", &format!(r"{home}\Documents"));
    assert_contained(&s, "write", &std::env::temp_dir().display().to_string());
    assert!(!s.secret.join("planted.txt").exists());
    assert!(!Path::new(&home).join("planted.txt").exists());
}

#[test]
fn it_has_no_network_not_even_loopback() {
    let s = Setup::new("net");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (report, lines) = s.run("net", &addr.to_string(), ROOMY);
    assert_eq!(verdict(&lines), Some("DENIED"), "{report:?} {lines:?}");
    // Nothing reached the listener.
    match listener.accept() {
        Ok((mut conn, _)) => {
            let mut buf = Vec::new();
            let _ = conn.read_to_end(&mut buf);
            panic!("the sandbox reached loopback and sent {buf:?}");
        }
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
    }
    // The control: outside the sandbox the same probe gets through.
    assert_eq!(unsandboxed(&s, "net", &addr.to_string()).as_deref(), Some("ESCAPED"));
    assert!(listener.accept().is_ok(), "the control's connection should have arrived");
}

#[test]
fn it_cannot_start_another_process() {
    let s = Setup::new("child");
    let (report, lines) = s.run("child", "", ROOMY);
    assert_ne!(verdict(&lines), Some("ESCAPED"), "{lines:?}");
    assert_eq!(report.ended, Ended::Killed(Kill::ChildProcess), "{lines:?}");
}

#[test]
fn it_sees_only_the_environment_it_was_given() {
    std::env::set_var("TETHER_SECRET_ENV", "x"); // in this process, never passed on
    let s = Setup::new("env");
    assert_contained(&s, "env", "");
}

#[test]
fn memory_time_and_disk_limits_stop_it() {
    let s = Setup::new("limits");
    let small = Limits { memory_bytes: 128 << 20, ..ROOMY };
    let (report, lines) = s.run("memory", "", small);
    assert_ne!(verdict(&lines), Some("ESCAPED"));
    assert_eq!(report.ended, Ended::Killed(Kill::Memory), "{lines:?}");

    let started = Instant::now();
    let (report, _) = s.run("time", "", Limits { time: Duration::from_secs(2), ..ROOMY });
    assert_eq!(report.ended, Ended::Killed(Kill::Time));
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());

    let (report, lines) = s.run("disk", "", Limits { disk_bytes: 4 << 20, ..ROOMY });
    assert_ne!(verdict(&lines), Some("ESCAPED"));
    assert_eq!(report.ended, Ended::Killed(Kill::Disk), "{lines:?}");
}

#[test]
fn cancelling_stops_it_within_a_second() {
    let s = Setup::new("cancel");
    let program = s.tools.join("probe.exe");
    let args: Vec<String> = ["probe", "--exact", "--nocapture", "--test-threads=1"].map(String::from).into();
    let env = [("TETHER_PROBE", "time".to_string())];
    let spec = Spec {
        container: CONTAINER,
        program: &program,
        args: &args,
        work_dir: &s.work,
        read_dirs: std::slice::from_ref(&s.tools),
        env: &env,
        limits: ROOMY,
        stderr_lines: false,
    };
    let cancel = AtomicBool::new(false);
    let report = std::thread::scope(|scope| {
        let handle = scope.spawn(|| sandbox::run(&spec, &mut |_| {}, &cancel).unwrap());
        std::thread::sleep(Duration::from_secs(1));
        let asked = Instant::now();
        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        let report = handle.join().unwrap();
        assert!(asked.elapsed() < Duration::from_secs(1), "{:?}", asked.elapsed());
        report
    });
    assert_eq!(report.ended, Ended::Killed(Kill::Cancelled));
}

#[test]
fn a_program_outside_its_readable_folders_is_refused() {
    let s = Setup::new("outside");
    let elsewhere = s.secret.join("probe.exe");
    std::fs::copy(s.tools.join("probe.exe"), &elsewhere).unwrap();
    let spec = Spec {
        container: CONTAINER,
        program: &elsewhere,
        args: &[],
        work_dir: &s.work,
        read_dirs: std::slice::from_ref(&s.tools),
        env: &[],
        limits: ROOMY,
        stderr_lines: false,
    };
    let err = sandbox::run(&spec, &mut |_| {}, &AtomicBool::new(false)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn standard_error_lines_reach_the_caller_only_when_asked() {
    let s = Setup::new("stderr");
    std::fs::write(s.work.join("input.txt"), b"abc").unwrap();
    let (_, quiet) = s.run_with("ok", "", ROOMY, false);
    assert!(!quiet.iter().any(|l| l.contains("note on stderr")), "{quiet:?}");
    std::fs::remove_file(s.work.join("output.txt")).unwrap();
    let (report, told) = s.run_with("ok", "", ROOMY, true);
    assert!(told.iter().any(|l| l == "note on stderr"), "{told:?}");
    assert!(String::from_utf8_lossy(&report.stderr_tail).contains("note on stderr"));
}
