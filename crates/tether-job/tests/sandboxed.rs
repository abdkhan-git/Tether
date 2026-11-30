//! `tether-job` run as the daemon will run it: a copy in a tools folder,
//! inside the job sandbox, in a job folder holding the input.

#![cfg(windows)]

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use tether_core::compute::{Edge, ImageFormat, Preset};
use tether_os::sandbox::{self, Ended, Limits, Spec};

struct Setup {
    root: PathBuf,
    tools: PathBuf,
    work: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("tether-job-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (tools, work) = (root.join("tools"), root.join("job"));
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::create_dir_all(work.join("input")).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_tether-job"), tools.join("tether-job.exe")).unwrap();
        Setup { root, tools, work }
    }

    fn run(&self, preset: Preset) -> (Ended, Vec<String>, String) {
        let program = self.tools.join("tether-job.exe");
        let args: Vec<String> = preset.job_args().unwrap().into_iter().map(String::from).collect();
        let spec = Spec {
            container: "Tether.Test.Jobs",
            program: &program,
            args: &args,
            work_dir: &self.work,
            read_dirs: std::slice::from_ref(&self.tools),
            env: &[],
            limits: Limits { memory_bytes: 1 << 30, time: Duration::from_secs(60), disk_bytes: 256 << 20 },
            stderr_lines: false,
        };
        let mut lines = Vec::new();
        let report = sandbox::run(&spec, &mut |l| lines.push(l.to_string()), &AtomicBool::new(false)).unwrap();
        (report.ended, lines, String::from_utf8_lossy(&report.stderr_tail).to_string())
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn an_archive_job_runs_in_the_sandbox_and_reports_progress() {
    let s = Setup::new("zip");
    std::fs::write(s.work.join("input/a.txt"), b"alpha").unwrap();
    std::fs::create_dir_all(s.work.join("input/sub")).unwrap();
    std::fs::write(s.work.join("input/sub/b.bin"), vec![9u8; 3 << 20]).unwrap();
    let (ended, lines, stderr) = s.run(Preset::ArchiveZip);
    assert_eq!(ended, Ended::Exited(0), "{lines:?} {stderr}");
    assert!(lines.iter().any(|l| l == "progress 1000"), "{lines:?}");
    assert_eq!(lines.last().map(String::as_str), Some("done 2 0 output.zip"));
    let mut zip = zip::ZipArchive::new(std::fs::File::open(s.work.join("output.zip")).unwrap()).unwrap();
    let mut a = String::new();
    zip.by_name("a.txt").unwrap().read_to_string(&mut a).unwrap();
    assert_eq!(a, "alpha");
}

#[test]
fn an_image_job_runs_in_the_sandbox() {
    let s = Setup::new("img");
    std::fs::remove_dir(s.work.join("input")).unwrap();
    let img = image::RgbImage::from_fn(2400, 1200, |x, _| image::Rgb([(x % 256) as u8, 0, 0]));
    img.save_with_format(s.work.join("input"), image::ImageFormat::Png).unwrap();
    let (ended, lines, stderr) = s.run(Preset::Image { format: ImageFormat::WebP, edge: Edge::Px1920 });
    assert_eq!(ended, Ended::Exited(0), "{lines:?} {stderr}");
    let out = image::open(s.work.join("output.webp")).unwrap();
    assert_eq!((out.width(), out.height()), (1920, 960));
}

#[test]
fn bad_input_and_bad_arguments_exit_with_their_codes() {
    let s = Setup::new("bad");
    std::fs::remove_dir(s.work.join("input")).unwrap();
    std::fs::write(s.work.join("input"), b"not an image").unwrap();
    let (ended, _, stderr) = s.run(Preset::Image { format: ImageFormat::Png, edge: Edge::Unchanged });
    assert_eq!(ended, Ended::Exited(tether_job::EXIT_BAD_INPUT as u32), "{stderr}");

    let program = s.tools.join("tether-job.exe");
    let args = ["archive".to_string(), "../../somewhere".to_string()];
    let spec = Spec {
        container: "Tether.Test.Jobs",
        program: &program,
        args: &args,
        work_dir: &s.work,
        read_dirs: std::slice::from_ref(&s.tools),
        env: &[],
        limits: Limits { memory_bytes: 256 << 20, time: Duration::from_secs(30), disk_bytes: 1 << 20 },
        stderr_lines: false,
    };
    let report = sandbox::run(&spec, &mut |_| {}, &AtomicBool::new(false)).unwrap();
    assert_eq!(report.ended, Ended::Exited(tether_job::EXIT_USAGE as u32));
}
