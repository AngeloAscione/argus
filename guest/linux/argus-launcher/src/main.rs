use argus_launcher::{
    DEFAULT_RESUME_TIMEOUT_SECONDS, DEFAULT_RUN_DIR, LAUNCHER_VERSION, MAX_RESUME_TIMEOUT_SECONDS,
    Options, run,
};
use std::path::PathBuf;

fn usage() -> String {
    format!(
        "argus-launcher {LAUNCHER_VERSION}

USAGE:
  argus-launcher [--run-dir DIR] [--allow-test-paths] [--resume-timeout-seconds N]

OPTIONS:
  --run-dir DIR                 Run directory containing job.json/started.json/resume.flag/result.json
                                (default: {DEFAULT_RUN_DIR}).
  --allow-test-paths            Test-only: allow sample_path outside /home/argus. Still requires an
                                absolute path with no '.'/'..' components and an executable file.
  --resume-timeout-seconds N    Maximum wait for resume.flag after started.json
                                (default: {DEFAULT_RESUME_TIMEOUT_SECONDS}, max: {MAX_RESUME_TIMEOUT_SECONDS}).
  -V, --version                 Print version.
  -h, --help                    Print this help."
    )
}

fn parse_u64(flag: &str, value: &str) -> u64 {
    match value.parse::<u64>() {
        Ok(number) => number,
        Err(_) => {
            eprintln!("argus-launcher: invalid value for {flag}: '{value}'");
            std::process::exit(2);
        }
    }
}

fn main() {
    let mut options = Options {
        run_dir: PathBuf::from(DEFAULT_RUN_DIR),
        allow_test_paths: false,
        resume_timeout_seconds: DEFAULT_RESUME_TIMEOUT_SECONDS,
    };

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--run-dir" => {
                let Some(value) = args.next() else {
                    eprintln!("argus-launcher: --run-dir requires a value");
                    std::process::exit(2);
                };
                options.run_dir = PathBuf::from(value);
            }
            "--allow-test-paths" => options.allow_test_paths = true,
            "--resume-timeout-seconds" => {
                let Some(value) = args.next() else {
                    eprintln!("argus-launcher: --resume-timeout-seconds requires a value");
                    std::process::exit(2);
                };
                options.resume_timeout_seconds = parse_u64("--resume-timeout-seconds", &value);
            }
            "--version" | "-V" => {
                println!("argus-launcher {LAUNCHER_VERSION}");
                return;
            }
            "--help" | "-h" => {
                println!("{}", usage());
                return;
            }
            other if other.starts_with("--run-dir=") => {
                options.run_dir = PathBuf::from(&other["--run-dir=".len()..]);
            }
            other if other.starts_with("--resume-timeout-seconds=") => {
                options.resume_timeout_seconds = parse_u64(
                    "--resume-timeout-seconds",
                    &other["--resume-timeout-seconds=".len()..],
                );
            }
            other => {
                eprintln!("argus-launcher: unknown argument: {other}");
                eprintln!("{}", usage());
                std::process::exit(2);
            }
        }
    }

    if options.run_dir.as_os_str().is_empty() {
        eprintln!("argus-launcher: --run-dir must not be empty");
        std::process::exit(2);
    }

    if let Err(error) = run(&options) {
        eprintln!("argus-launcher: {error}");
        std::process::exit(1);
    }
}
