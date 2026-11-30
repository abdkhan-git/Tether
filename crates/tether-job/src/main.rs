//! `tether-job <preset arguments>`: one of Tether's own Compute jobs, run
//! inside the job sandbox, in the job folder. See the library. The daemon
//! runs the same code as `tetherd job <preset arguments>`.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(tether_job::main_with_args(&args));
}
