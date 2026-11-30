//! Run a program so that, even if its input takes it over, it can reach
//! nothing but its own job folder (Compute, F8; docs/compute-design.md).
//!
//! - **Windows:** an AppContainer with no capabilities (no network, no user
//!   files, no other processes, no user registry), given access only to the
//!   job folder (read and write) and the folders it is told it may read (the
//!   tool's copy). A Job Object limits memory, allows one process (no
//!   children), runs it at below-normal priority with no access to the
//!   clipboard, desktop or global atoms, and kills it when the job closes. The
//!   process is created suspended, put in the job, and only then resumed.
//!   Only its stdout and stderr pipes are inherited; its environment is minimal.
//! - **Time and disk** are enforced here on every platform: the program is
//!   killed at its time limit, and when its folder grows past its disk limit.
//! - **macOS and Linux:** not built yet. [`run`] refuses (fails closed), so a
//!   job type cannot be turned on there.
//!
//! [`run`] blocks until the program ends; run it on a thread of its own.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

#[cfg(windows)]
mod windows;

/// Most bytes of one output line handed to the caller; the rest is dropped.
pub const MAX_LINE_BYTES: usize = 4096;
/// Most bytes of standard error kept (the last ones), for diagnostics.
pub const MAX_STDERR_BYTES: usize = 8192;
/// A job folder with more entries than this counts as over its disk limit.
pub const MAX_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// All memory the program commits, together.
    pub memory_bytes: u64,
    /// Wall-clock time from start to end.
    pub time: Duration,
    /// Everything in the job folder, together.
    pub disk_bytes: u64,
}

/// What to run, and where.
#[derive(Debug, Clone)]
pub struct Spec<'a> {
    /// The sandbox's name, one per Tether profile, for example
    /// `Tether.Compute.default`. Letters, digits and dots only, at most 64.
    pub container: &'a str,
    /// The program: a copy in Tether's tools folder, inside one of `read_dirs`.
    pub program: &'a Path,
    /// Its arguments, built by Tether (never from a peer).
    pub args: &'a [String],
    /// The job folder: its working directory, and the only place it may write.
    pub work_dir: &'a Path,
    /// Folders it may read and run from (the tool's folder).
    pub read_dirs: &'a [PathBuf],
    /// Extra environment variables, on top of the minimum the OS needs.
    pub env: &'a [(&'a str, String)],
    pub limits: Limits,
    /// Also hand lines of standard error to `on_line` (some tools report
    /// progress there). They are kept in the report's tail either way.
    pub stderr_lines: bool,
}

/// Why the sandbox stopped a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kill {
    Time,
    Memory,
    Disk,
    /// It tried to start another process.
    ChildProcess,
    /// The caller asked to stop it.
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// It exited by itself with this code.
    Exited(u32),
    Killed(Kill),
}

#[derive(Debug, Clone)]
pub struct Report {
    pub ended: Ended,
    /// The last [`MAX_STDERR_BYTES`] of its standard error.
    pub stderr_tail: Vec<u8>,
    /// The most memory it had committed at once.
    pub peak_memory: u64,
}

/// Run `spec`'s program in the sandbox, handing each line it writes to
/// standard output to `on_line` (as lossy UTF-8, at most [`MAX_LINE_BYTES`]),
/// until it ends, is killed by a limit, or `cancel` becomes true.
pub fn run(spec: &Spec, on_line: &mut dyn FnMut(&str), cancel: &AtomicBool) -> io::Result<Report> {
    check_name(spec.container)?;
    #[cfg(windows)]
    {
        windows::run(spec, on_line, cancel)
    }
    #[cfg(not(windows))]
    {
        let _ = (on_line, cancel);
        Err(io::Error::new(io::ErrorKind::Unsupported, "the job sandbox is not built for this system yet"))
    }
}

/// Is the sandbox available here? A job type can be turned on only if it is.
pub fn supported() -> bool {
    cfg!(windows)
}

fn check_name(name: &str) -> io::Result<()> {
    let ok = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, "bad sandbox name"))
    }
}

/// Bytes used by everything under `dir`, not following links. `None` when
/// there are more than [`MAX_ENTRIES`] entries, which counts as too much.
pub fn disk_usage(dir: &Path) -> Option<u64> {
    let mut total = 0u64;
    let mut entries = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&d) else { continue };
        for entry in read.flatten() {
            entries += 1;
            if entries > MAX_ENTRIES {
                return None;
            }
            let Ok(meta) = entry.path().symlink_metadata() else { continue };
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Some(total)
}

/// Keep at most [`MAX_LINE_BYTES`] of a line, without its line ending.
#[cfg_attr(not(windows), allow(dead_code))]
fn bounded_line(bytes: &[u8]) -> String {
    let cut = &bytes[..bytes.len().min(MAX_LINE_BYTES)];
    String::from_utf8_lossy(cut).trim_end_matches(['\r', '\n']).to_string()
}

/// Quote one argument the way the Microsoft C runtime splits command lines.
#[cfg_attr(not(windows), allow(dead_code))]
fn quote_arg(arg: &str, out: &mut String) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat('\\').take(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat('\\').take(backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat('\\').take(backslashes * 2));
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(arg: &str) -> String {
        let mut s = String::new();
        quote_arg(arg, &mut s);
        s
    }

    #[test]
    fn arguments_are_quoted_as_the_c_runtime_reads_them() {
        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted(""), "\"\"");
        assert_eq!(quoted("two words"), "\"two words\"");
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quoted(r#"a\"b c"#), r#""a\\\"b c""#);
    }

    #[test]
    fn names_are_checked() {
        assert!(check_name("Tether.Compute.default").is_ok());
        for bad in ["", "a b", "x/y", "x\\y", &"a".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn disk_usage_counts_nested_files_and_long_lines_are_cut() {
        let dir = std::env::temp_dir().join(format!("tether-du-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("a/b")).unwrap();
        std::fs::write(dir.join("x"), [0u8; 1000]).unwrap();
        std::fs::write(dir.join("a/b/y"), [0u8; 24]).unwrap();
        assert_eq!(disk_usage(&dir), Some(1024));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(bounded_line(&[b'x'; 10_000]).len(), MAX_LINE_BYTES);
        assert_eq!(bounded_line(b"progress=50\r\n"), "progress=50");
    }
}
