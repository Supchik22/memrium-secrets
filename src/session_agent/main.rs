//! `memrium_agent`: what a desktop session has to do besides drawing. It is the polkit authentication agent (the dialog
//! that asks for a password when a program wants more rights) and it mounts removable drives when they are plugged in.
//!
//! `memrium_agent --process PID` answers only for that process (and its children) and mounts nothing: for trying the
//! dialog inside another desktop, which already has an agent for the whole session.

mod drives;
mod polkit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let process = match args.as_slice() {
        [flag, pid] if flag == "--process" => match pid.parse() {
            Ok(pid) => Some(pid),
            Err(_) => {
                eprintln!("memrium_agent: not a process id: {pid}");
                std::process::exit(2);
            }
        },
        [] => None,
        _ => {
            eprintln!("usage: memrium_agent [--process PID]");
            std::process::exit(2);
        }
    };
    if process.is_none() && std::env::var_os("MEMRIUM_NO_AUTOMOUNT").is_none() {
        std::thread::spawn(|| {
            if let Err(e) = drives::watch() {
                eprintln!("agent: removable drives are not mounted: {e}");
            }
        });
    }
    if let Err(e) = polkit::serve(process) {
        eprintln!("agent: no password dialog for administrator actions: {e}");
        // drives are still looked after
        if process.is_none() {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        std::process::exit(1);
    }
}
