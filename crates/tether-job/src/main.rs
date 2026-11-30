//! `tether-job <preset arguments>`: one of Tether's own Compute jobs, run by
//! the daemon inside the job sandbox, in the job folder. See the library.

use std::io::Write;

use tether_core::compute::Preset;
use tether_job::{run, JobError, EXIT_BAD_INPUT, EXIT_FAILED, EXIT_USAGE};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(preset) = Preset::from_job_args(&args) else {
        eprintln!("tether-job: not a job: {args:?}");
        std::process::exit(EXIT_USAGE);
    };
    let dir = match std::env::current_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("tether-job: no working folder: {e}");
            std::process::exit(EXIT_FAILED);
        }
    };
    let stdout = std::io::stdout();
    let mut report = |permille: u16| {
        let mut out = stdout.lock();
        let _ = writeln!(out, "progress {permille}");
        let _ = out.flush();
    };
    match run(preset, &dir, &mut report) {
        Ok(done) => {
            println!("done {} {} {}", done.items, done.skipped, done.output.display());
        }
        Err(e) => {
            eprintln!("tether-job: {e}");
            std::process::exit(match e {
                JobError::BadInput(_) => EXIT_BAD_INPUT,
                JobError::Io(_) => EXIT_FAILED,
            });
        }
    }
}
