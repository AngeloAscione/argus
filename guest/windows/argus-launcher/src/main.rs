// Hide the console window when run interactively by Task Scheduler on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod windows;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "argus-launcher {}",
            argus_launcher::protocol::LAUNCHER_VERSION
        );
        return;
    }

    #[cfg(windows)]
    {
        std::process::exit(windows::run(args));
    }

    #[cfg(not(windows))]
    {
        let _ = args;
        eprintln!(
            "argus-launcher: Windows-only binary. Build for x86_64-pc-windows-gnu or \
             x86_64-pc-windows-msvc on a Windows host; the portable core is \
             checked with `cargo test` on any platform."
        );
        std::process::exit(2);
    }
}
