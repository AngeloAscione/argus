use argus_config::ArgusConfig;
use argus_domain::{
    AnalysisRepository, ApiKeyRecord, AuthScope, BlobStore, ImageRecord, SampleSha256,
    generate_api_key,
};
use argus_store::{LocalBlobStore, PostgresStore, RetentionPolicy, run_retention};
use clap::{Parser, Subcommand};
use reqwest::Client;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;
use time::OffsetDateTime;
use uuid::Uuid;

/// Version inherited from the workspace SemVer version.
const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_API_URL: &str = "http://127.0.0.1:8080";

#[derive(Debug, Parser)]
#[command(
    name = "argusctl",
    version,
    about = "ARGUS operator CLI",
    arg_required_else_help = true
)]
struct Cli {
    /// API base URL (defaults to ARGUS_API_URL or http://127.0.0.1:8080).
    #[arg(long, global = true)]
    api_url: Option<String>,
    /// API key for HTTP commands (defaults to ARGUS_API_KEY).
    #[arg(long, global = true)]
    api_key: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the CLI and workspace version.
    Version,
    /// Submit a sample to the analysis API.
    Submit {
        /// Sample file.
        file: PathBuf,
        /// Guest profile.
        #[arg(long)]
        profile: Option<String>,
        /// Network mode (isolated or simulated).
        #[arg(long)]
        network_mode: Option<String>,
    },
    /// Fetch analysis status.
    Status { id: String },
    /// Download the bounded report JSON.
    Report {
        id: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Request cancellation of an analysis.
    Cancel { id: String },
    /// Download the STIX 2.1 bundle.
    ExportStix {
        id: String,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Run environment diagnostics.
    Doctor,
    /// Administrative commands using direct PostgreSQL access.
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Retention maintenance commands.
    Retention {
        #[command(subcommand)]
        command: RetentionCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Create a hashed API key (raw key is printed once).
    KeyCreate {
        /// Human-readable key name.
        #[arg(long)]
        name: String,
        /// Comma-separated scopes: submit,read,admin.
        #[arg(long, value_delimiter = ',', default_value = "submit,read")]
        scopes: Vec<String>,
        /// Optional expiration in days.
        #[arg(long)]
        expires_days: Option<u32>,
    },
    /// List API key metadata (never raw keys or hashes).
    KeyList,
    /// Revoke an API key by id.
    KeyRevoke { id: String },
    /// Register a golden image.
    ImageAdd {
        #[arg(long)]
        profile: String,
        #[arg(long)]
        image_id: String,
        #[arg(long)]
        sha256: String,
    },
    /// List registered golden images.
    ImageList,
}

#[derive(Debug, Subcommand)]
enum RetentionCommand {
    /// Run or preview retention cleanup.
    Cleanup {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        artifact_days: Option<u32>,
        #[arg(long)]
        analysis_days: Option<u32>,
        #[arg(long, default_value_t = 500)]
        batch_limit: u32,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, String> {
    let base_url = resolve_api_url(cli.api_url.as_deref());
    let api_key = cli.api_key.clone();
    match cli.command {
        Command::Version => {
            println!("argusctl {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Submit {
            file,
            profile,
            network_mode,
        } => {
            let client = api_client(api_key.as_deref())?;
            let filename = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("sample.bin")
                .to_string();
            let bytes = tokio::fs::read(&file)
                .await
                .map_err(|error| format!("cannot read {}: {error}", file.display()))?;
            if bytes.is_empty() {
                return Err("sample is empty".into());
            }
            let part = reqwest::multipart::Part::bytes(bytes).file_name(filename);
            let mut form = reqwest::multipart::Form::new().part("file", part);
            if let Some(profile) = profile {
                form = form.text("profile", profile);
            }
            if let Some(network_mode) = network_mode {
                form = form.text("network_mode", network_mode);
            }
            let response = client
                .post(format!("{base_url}/api/v1/analyses"))
                .multipart(form)
                .send()
                .await
                .map_err(http_error)?;
            print_response(response).await
        }
        Command::Status { id } => {
            let client = api_client(api_key.as_deref())?;
            let response = client
                .get(format!("{base_url}/api/v1/analyses/{id}"))
                .send()
                .await
                .map_err(http_error)?;
            print_response(response).await
        }
        Command::Report { id, output } => {
            let client = api_client(api_key.as_deref())?;
            let response = client
                .get(format!("{base_url}/api/v1/analyses/{id}/report"))
                .send()
                .await
                .map_err(http_error)?;
            write_or_print(response, output.as_deref()).await
        }
        Command::Cancel { id } => {
            let client = api_client(api_key.as_deref())?;
            let response = client
                .post(format!("{base_url}/api/v1/analyses/{id}/cancel"))
                .send()
                .await
                .map_err(http_error)?;
            print_response(response).await
        }
        Command::ExportStix { id, output } => {
            let client = api_client(api_key.as_deref())?;
            let response = client
                .get(format!("{base_url}/api/v1/analyses/{id}/stix"))
                .send()
                .await
                .map_err(http_error)?;
            write_or_print(response, output.as_deref()).await
        }
        Command::Doctor => doctor().await,
        Command::Admin { command } => admin(command).await,
        Command::Retention { command } => retention(command).await,
    }
}

fn resolve_api_url(explicit: Option<&str>) -> String {
    explicit
        .map(str::to_string)
        .or_else(|| {
            std::env::var("ARGUS_API_URL")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_API_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

fn api_client(explicit_key: Option<&str>) -> Result<Client, String> {
    let key = explicit_key
        .map(str::to_string)
        .or_else(|| {
            std::env::var("ARGUS_API_KEY")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| "API key required: pass --api-key or set ARGUS_API_KEY".to_string())?;
    Client::builder()
        .timeout(Duration::from_secs(60))
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|_| "API key contains invalid header characters".to_string())?;
            headers.insert(reqwest::header::AUTHORIZATION, value);
            headers
        })
        .build()
        .map_err(http_error)
}

fn http_error(error: reqwest::Error) -> String {
    format!("HTTP request failed: {error}")
}

async fn print_response(response: reqwest::Response) -> Result<ExitCode, String> {
    let status = response.status();
    let body = response.text().await.map_err(http_error)?;
    if status.is_success() {
        println!("{}", pretty_json_or_raw(&body));
        Ok(ExitCode::SUCCESS)
    } else {
        Err(format!("HTTP {}: {}", status.as_u16(), body))
    }
}

async fn write_or_print(
    response: reqwest::Response,
    output: Option<&Path>,
) -> Result<ExitCode, String> {
    let status = response.status();
    let bytes = response.bytes().await.map_err(http_error)?;
    if !status.is_success() {
        return Err(format!(
            "HTTP {}: {}",
            status.as_u16(),
            String::from_utf8_lossy(&bytes)
        ));
    }
    if let Some(path) = output {
        tokio::fs::write(path, &bytes)
            .await
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        println!("wrote {} bytes to {}", bytes.len(), path.display());
    } else {
        println!("{}", String::from_utf8_lossy(&bytes));
    }
    Ok(ExitCode::SUCCESS)
}

fn pretty_json_or_raw(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .and_then(|value| serde_json::to_string_pretty(&value))
        .unwrap_or_else(|_| body.to_string())
}

fn load_config() -> Result<ArgusConfig, String> {
    ArgusConfig::load().map_err(|error| format!("configuration error: {error}"))
}

async fn connect_store(config: &ArgusConfig) -> Result<PostgresStore, String> {
    PostgresStore::connect(&config.database_url)
        .await
        .map_err(|error| format!("PostgreSQL error: {error}"))
}

async fn admin(command: AdminCommand) -> Result<ExitCode, String> {
    let config = load_config()?;
    let store = connect_store(&config).await?;
    match command {
        AdminCommand::KeyCreate {
            name,
            scopes,
            expires_days,
        } => {
            if name.trim().is_empty() {
                return Err("--name must not be empty".into());
            }
            let mut parsed_scopes = Vec::new();
            for raw in scopes {
                let scope = AuthScope::from_str(raw.trim())?;
                if !parsed_scopes.contains(&scope) {
                    parsed_scopes.push(scope);
                }
            }
            if parsed_scopes.is_empty() {
                return Err("at least one scope is required".into());
            }
            let now = OffsetDateTime::now_utc();
            let expires_at = expires_days
                .map(|days| {
                    now.checked_add(time::Duration::days(i64::from(days)))
                        .ok_or_else(|| "expiry overflow".to_string())
                })
                .transpose()?;
            let (raw, prefix, hash) = generate_api_key();
            let record = ApiKeyRecord {
                id: Uuid::new_v4().to_string(),
                name,
                key_prefix: prefix,
                key_hash: hash,
                scopes: parsed_scopes
                    .iter()
                    .map(|scope| scope.to_string())
                    .collect(),
                created_at: now,
                expires_at,
                revoked_at: None,
            };
            store
                .insert_api_key(&record)
                .await
                .map_err(|error| format!("cannot insert API key: {error}"))?;
            let output = serde_json::json!({
                "id": record.id,
                "name": record.name,
                "key_prefix": record.key_prefix,
                "scopes": record.scopes,
                "expires_at": record.expires_at.map(|value| value.unix_timestamp()),
                "api_key": raw,
                "warning": "store the api_key now; it is not recoverable"
            });
            println!("{}", pretty_json_or_raw(&output.to_string()));
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::KeyList => {
            let keys = store
                .list_api_keys()
                .await
                .map_err(|error| format!("cannot list API keys: {error}"))?;
            let items: Vec<_> = keys
                .into_iter()
                .map(|key| {
                    serde_json::json!({
                        "id": key.id,
                        "name": key.name,
                        "key_prefix": key.key_prefix,
                        "scopes": key.scopes,
                        "created_at": key.created_at.unix_timestamp(),
                        "expires_at": key.expires_at.map(|value| value.unix_timestamp()),
                        "revoked_at": key.revoked_at.map(|value| value.unix_timestamp()),
                    })
                })
                .collect();
            println!(
                "{}",
                pretty_json_or_raw(&serde_json::json!({ "items": items }).to_string())
            );
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::KeyRevoke { id } => {
            let revoked = store
                .revoke_api_key(&id, OffsetDateTime::now_utc())
                .await
                .map_err(|error| format!("cannot revoke API key: {error}"))?;
            if revoked {
                println!("revoked API key {id}");
                Ok(ExitCode::SUCCESS)
            } else {
                Err(format!("API key {id} not found or already revoked"))
            }
        }
        AdminCommand::ImageAdd {
            profile,
            image_id,
            sha256,
        } => {
            if !config.qemu.profiles.contains_key(&profile) {
                return Err(format!("profile '{profile}' is not configured"));
            }
            let sha256 = SampleSha256::parse(&sha256)
                .map_err(|_| "sha256 must be a 64-character hex digest".to_string())?;
            let image = ImageRecord {
                profile,
                image_id,
                sha256,
                created_at: OffsetDateTime::now_utc(),
            };
            store
                .insert_image(&image)
                .await
                .map_err(|error| format!("cannot register image: {error}"))?;
            println!(
                "{}",
                pretty_json_or_raw(&serde_json::to_string(&image).map_err(|e| e.to_string())?)
            );
            Ok(ExitCode::SUCCESS)
        }
        AdminCommand::ImageList => {
            let images = store
                .list_images()
                .await
                .map_err(|error| format!("cannot list images: {error}"))?;
            println!(
                "{}",
                pretty_json_or_raw(&serde_json::json!({ "items": images }).to_string())
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn retention(command: RetentionCommand) -> Result<ExitCode, String> {
    let config = load_config()?;
    let store = connect_store(&config).await?;
    let blobs = LocalBlobStore::new(config.data_dir.join("objects"));
    match command {
        RetentionCommand::Cleanup {
            dry_run,
            artifact_days,
            analysis_days,
            batch_limit,
        } => {
            let policy = RetentionPolicy {
                artifact_days: artifact_days.unwrap_or(config.retention.artifact_days),
                analysis_days: analysis_days.unwrap_or(config.retention.analysis_days),
                batch_limit,
                dry_run,
            };
            let report = run_retention(&store, &blobs, &policy, OffsetDateTime::now_utc())
                .await
                .map_err(|error| format!("retention cleanup failed: {error}"))?;
            println!(
                "{}",
                pretty_json_or_raw(
                    &serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                )
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn doctor() -> Result<ExitCode, String> {
    let config = load_config()?;
    let mut checks = Vec::new();
    let mut failed = false;
    let mut check = |name: &str, ok: bool, detail: String| {
        println!("[{}] {name}: {detail}", if ok { "ok" } else { "fail" });
        if !ok {
            failed = true;
        }
        checks.push((name.to_string(), ok));
    };

    check(
        "config",
        true,
        format!(
            "auth_mode={} api_bind={} metrics_bind={}",
            config.auth.mode, config.api_bind_addr, config.metrics_bind_addr
        ),
    );
    let data_dir_ok = std::fs::create_dir_all(&config.data_dir).is_ok() && config.data_dir.is_dir();
    check(
        "data_dir",
        data_dir_ok,
        config.data_dir.display().to_string(),
    );
    let db = PostgresStore::connect(&config.database_url).await;
    check(
        "postgres",
        db.is_ok(),
        match &db {
            Ok(_) => "reachable".into(),
            Err(error) => error.to_string(),
        },
    );
    let blobs = LocalBlobStore::new(config.data_dir.join("objects"));
    check(
        "storage",
        blobs.ping().await.is_ok(),
        blobs.root().display().to_string(),
    );
    let qemu_path = &config.qemu.binary;
    let qemu_ok = std::process::Command::new(qemu_path)
        .arg("--version")
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);
    check("qemu", qemu_ok, qemu_path.display().to_string());
    let kvm_ok = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    check("kvm", kvm_ok, "/dev/kvm read/write".into());
    let profile = config
        .qemu
        .profile(&config.default_profile)
        .ok_or_else(|| "default profile missing".to_string())?;
    let image_ok = std::fs::File::open(&profile.golden_image).is_ok();
    check(
        "golden_image",
        image_ok,
        profile.golden_image.display().to_string(),
    );
    check(
        "api_bind",
        config.api_bind_addr.parse::<std::net::SocketAddr>().is_ok(),
        config.api_bind_addr.clone(),
    );
    if failed {
        Err(format!(
            "{} doctor check(s) failed",
            checks.iter().filter(|(_, ok)| !*ok).count()
        ))
    } else {
        println!("doctor: all checks passed");
        Ok(ExitCode::SUCCESS)
    }
}
