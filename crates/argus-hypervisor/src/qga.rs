use crate::guest::{GuestExecResult, GuestSession};
use argus_domain::HypervisorError;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::{Instant, sleep, timeout};

const FILE_CHUNK_SIZE: usize = 64 * 1024;

/// Minimal QEMU Guest Agent client over the QGA virtio-serial chardev socket.
pub struct QgaClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    request_timeout: Duration,
}

impl QgaClient {
    /// Connects to a QGA chardev socket, retrying until `timeout` elapses.
    pub async fn connect(path: &Path, timeout: Duration) -> Result<Self, HypervisorError> {
        let deadline = Instant::now() + timeout;
        loop {
            match UnixStream::connect(path).await {
                Ok(stream) => {
                    let (read, write) = stream.into_split();
                    return Ok(Self {
                        reader: BufReader::new(read),
                        writer: write,
                        request_timeout: timeout,
                    });
                }
                Err(error) => {
                    if Instant::now() >= deadline {
                        return Err(HypervisorError::GuestAgent(format!(
                            "cannot connect to QGA socket {}: {error}",
                            path.display()
                        )));
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Sends a request and reads the next JSON response.
    pub async fn request(
        &mut self,
        execute: &str,
        arguments: Option<Value>,
    ) -> Result<Value, HypervisorError> {
        let mut payload = json!({ "execute": execute });
        if let Some(arguments) = arguments {
            payload["arguments"] = arguments;
        }
        let mut line = serde_json::to_string(&payload)
            .map_err(|error| HypervisorError::GuestAgent(format!("cannot encode QGA: {error}")))?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|error| {
                HypervisorError::GuestAgent(format!("cannot write QGA request: {error}"))
            })?;
        self.writer
            .flush()
            .await
            .map_err(|error| HypervisorError::GuestAgent(format!("cannot flush QGA: {error}")))?;

        loop {
            let mut raw = String::new();
            let read = timeout(self.request_timeout, self.reader.read_line(&mut raw))
                .await
                .map_err(|_| {
                    HypervisorError::Timeout(format!("waiting for QGA response to {execute}"))
                })?
                .map_err(|error| {
                    HypervisorError::GuestAgent(format!("cannot read QGA response: {error}"))
                })?;
            if read == 0 {
                return Err(HypervisorError::GuestAgent(
                    "QGA connection closed before response".into(),
                ));
            }
            let trimmed = raw.trim().trim_start_matches('\u{fffd}');
            if trimmed.is_empty() {
                continue;
            }
            let message: Value = serde_json::from_str(trimmed).map_err(|error| {
                HypervisorError::GuestAgent(format!("invalid QGA JSON: {error}"))
            })?;
            if let Some(error) = message.get("error") {
                return Err(HypervisorError::GuestAgent(format!(
                    "{execute} failed: {error}"
                )));
            }
            if let Some(result) = message.get("return") {
                return Ok(result.clone());
            }
            if message.get("event").is_some() {
                continue;
            }
            return Err(HypervisorError::GuestAgent(format!(
                "unexpected QGA response for {execute}"
            )));
        }
    }

    /// Checks guest agent liveness.
    pub async fn ping(&mut self) -> Result<(), HypervisorError> {
        self.request("guest-ping", None).await.map(|_| ())
    }

    /// Starts a guest command and returns immediately with its guest PID.
    pub async fn start_exec(
        &mut self,
        path: &str,
        args: &[String],
    ) -> Result<u32, HypervisorError> {
        let response = self
            .request(
                "guest-exec",
                Some(json!({
                    "path": path,
                    "arg": args,
                    "capture-output": true
                })),
            )
            .await?;
        let pid = extract_u64(&response, "pid")?;
        u32::try_from(pid)
            .map_err(|_| HypervisorError::GuestAgent(format!("guest pid overflow: {pid}")))
    }

    /// Runs a command in the guest and polls until completion or timeout.
    pub async fn exec(
        &mut self,
        path: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<GuestExecResult, HypervisorError> {
        let pid = u64::from(self.start_exec(path, args).await?);
        let deadline = Instant::now() + timeout;

        loop {
            let status = self
                .request("guest-exec-status", Some(json!({ "pid": pid })))
                .await?;
            let exited = status
                .get("exited")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if exited {
                let exit_code = status
                    .get("exitcode")
                    .and_then(Value::as_i64)
                    .and_then(|value| i32::try_from(value).ok());
                let stdout = decode_optional_field(&status, "out-data")?;
                let stderr = decode_optional_field(&status, "err-data")?;
                return Ok(GuestExecResult {
                    exit_code,
                    stdout,
                    stderr,
                    timed_out: false,
                });
            }
            if Instant::now() >= deadline {
                return Ok(GuestExecResult {
                    exit_code: None,
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                    timed_out: true,
                });
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    /// Writes a host file into the guest using QGA chunked file-write.
    pub async fn write_file_from_path(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError> {
        let mut source = tokio::fs::File::open(host_path)
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot open host sample: {error}")))?;
        let handle = self.open_file(guest_path, "w").await?;

        let result = async {
            let mut buffer = vec![0_u8; FILE_CHUNK_SIZE];
            loop {
                let read = source
                    .read(&mut buffer)
                    .await
                    .map_err(|error| HypervisorError::Io(format!("cannot read sample: {error}")))?;
                if read == 0 {
                    break;
                }
                let encoded = STANDARD.encode(&buffer[..read]);
                let response = self
                    .request(
                        "guest-file-write",
                        Some(json!({ "handle": handle, "buf-b64": encoded })),
                    )
                    .await?;
                let written = extract_u64(&response, "count")?;
                if written != read as u64 {
                    return Err(HypervisorError::GuestAgent(format!(
                        "short guest file write: {written} of {read}"
                    )));
                }
            }
            Ok(())
        }
        .await;

        let close = self.close_file(handle).await;
        match (result, close) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Writes an in-memory byte slice into the guest using QGA chunked file-write.
    pub async fn write_bytes(
        &mut self,
        guest_path: &str,
        bytes: &[u8],
    ) -> Result<(), HypervisorError> {
        let handle = self.open_file(guest_path, "w").await?;
        let result = async {
            for chunk in bytes.chunks(FILE_CHUNK_SIZE) {
                let encoded = STANDARD.encode(chunk);
                let response = self
                    .request(
                        "guest-file-write",
                        Some(json!({ "handle": handle, "buf-b64": encoded })),
                    )
                    .await?;
                let written = extract_u64(&response, "count")?;
                if written != chunk.len() as u64 {
                    return Err(HypervisorError::GuestAgent(format!(
                        "short guest file write: {written} of {}",
                        chunk.len()
                    )));
                }
            }
            Ok(())
        }
        .await;

        let close = self.close_file(handle).await;
        match (result, close) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Copies a guest file to a host path using QGA chunked file-read.
    pub async fn download_file(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError> {
        let handle = self.open_file(guest_path, "r").await?;
        let mut destination = tokio::fs::File::create(host_path)
            .await
            .map_err(|error| HypervisorError::Io(format!("cannot create host file: {error}")))?;

        let result = async {
            loop {
                let response = self
                    .request(
                        "guest-file-read",
                        Some(json!({ "handle": handle, "count": FILE_CHUNK_SIZE })),
                    )
                    .await?;
                let encoded = response
                    .get("buf-b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        HypervisorError::GuestAgent("missing buf-b64 in guest-file-read".into())
                    })?;
                let chunk = STANDARD.decode(encoded).map_err(|error| {
                    HypervisorError::GuestAgent(format!("invalid base64 from guest: {error}"))
                })?;
                if !chunk.is_empty() {
                    destination.write_all(&chunk).await.map_err(|error| {
                        HypervisorError::Io(format!("cannot write host artifact: {error}"))
                    })?;
                }
                let eof = response
                    .get("eof")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let count = response
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(chunk.len() as u64);
                if eof {
                    break;
                }
                if count == 0 {
                    return Err(HypervisorError::GuestAgent(
                        "guest file read returned zero bytes before EOF".into(),
                    ));
                }
            }
            destination.sync_all().await.map_err(|error| {
                HypervisorError::Io(format!("cannot sync host artifact: {error}"))
            })?;
            Ok(())
        }
        .await;

        let close = self.close_file(handle).await;
        match (result, close) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
        }
    }

    /// Reads a small guest file into memory, bounded by `max_bytes`.
    pub async fn read_small_file(
        &mut self,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HypervisorError> {
        let handle = self.open_file(guest_path, "r").await?;
        let mut output = Vec::new();
        let result = async {
            loop {
                let response = self
                    .request(
                        "guest-file-read",
                        Some(json!({ "handle": handle, "count": FILE_CHUNK_SIZE })),
                    )
                    .await?;
                let encoded = response
                    .get("buf-b64")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        HypervisorError::GuestAgent("missing buf-b64 in guest-file-read".into())
                    })?;
                let chunk = STANDARD.decode(encoded).map_err(|error| {
                    HypervisorError::GuestAgent(format!("invalid base64 from guest: {error}"))
                })?;
                if output.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(HypervisorError::Guest(format!(
                        "guest file {guest_path} exceeds {max_bytes} bytes"
                    )));
                }
                output.extend_from_slice(&chunk);
                let eof = response
                    .get("eof")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if eof {
                    break;
                }
            }
            Ok(())
        }
        .await;
        let close = self.close_file(handle).await;
        match (result, close) {
            (Err(error), _) => Err(error),
            (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => Ok(output),
        }
    }

    async fn open_file(&mut self, path: &str, mode: &str) -> Result<i64, HypervisorError> {
        let response = self
            .request(
                "guest-file-open",
                Some(json!({ "path": path, "mode": mode })),
            )
            .await?;
        if let Some(handle) = response.as_i64() {
            return Ok(handle);
        }
        if let Some(handle) = response.get("handle").and_then(Value::as_i64) {
            return Ok(handle);
        }
        Err(HypervisorError::GuestAgent(format!(
            "missing file handle in guest-file-open response: {response}"
        )))
    }

    async fn close_file(&mut self, handle: i64) -> Result<(), HypervisorError> {
        self.request("guest-file-close", Some(json!({ "handle": handle })))
            .await
            .map(|_| ())
    }
}

#[async_trait]
impl GuestSession for QgaClient {
    async fn read_small_file(
        &mut self,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HypervisorError> {
        QgaClient::read_small_file(self, guest_path, max_bytes).await
    }

    async fn write_bytes(&mut self, guest_path: &str, bytes: &[u8]) -> Result<(), HypervisorError> {
        QgaClient::write_bytes(self, guest_path, bytes).await
    }

    async fn write_file_from_path(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError> {
        QgaClient::write_file_from_path(self, guest_path, host_path).await
    }

    async fn download_file(
        &mut self,
        guest_path: &str,
        host_path: &Path,
    ) -> Result<(), HypervisorError> {
        QgaClient::download_file(self, guest_path, host_path).await
    }

    async fn exec(
        &mut self,
        path: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<GuestExecResult, HypervisorError> {
        QgaClient::exec(self, path, args, timeout).await
    }

    async fn spawn(&mut self, path: &str, args: &[String]) -> Result<u32, HypervisorError> {
        self.start_exec(path, args).await
    }
}

fn extract_u64(value: &Value, field: &str) -> Result<u64, HypervisorError> {
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    if let Some(number) = value.get(field).and_then(Value::as_u64) {
        return Ok(number);
    }
    Err(HypervisorError::GuestAgent(format!(
        "missing {field} in QGA response: {value}"
    )))
}

fn decode_optional_field(value: &Value, field: &str) -> Result<Vec<u8>, HypervisorError> {
    let Some(encoded) = value.get(field).and_then(Value::as_str) else {
        return Ok(Vec::new());
    };
    STANDARD
        .decode(encoded)
        .map_err(|error| HypervisorError::GuestAgent(format!("invalid base64 in {field}: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::net::UnixListener;

    struct MockHandle {
        path: String,
        offset: usize,
    }

    async fn spawn_mock_qga(socket: &Path) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(socket).expect("bind mock qga");
        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut files: HashMap<String, Vec<u8>> = HashMap::new();
            let mut handles: HashMap<i64, MockHandle> = HashMap::new();
            let mut next_handle = 100_i64;

            loop {
                let mut line = String::new();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let request: Value = match serde_json::from_str(trimmed) {
                    Ok(value) => value,
                    Err(_) => break,
                };
                let execute = request
                    .get("execute")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = request.get("arguments").cloned().unwrap_or(Value::Null);

                let response = match execute {
                    "guest-ping" => json!({ "return": {} }),
                    "guest-file-open" => {
                        let path = args["path"].as_str().unwrap_or_default().to_string();
                        let mode = args["mode"].as_str().unwrap_or_default();
                        if mode.contains('w') {
                            files.insert(path.clone(), Vec::new());
                        }
                        if !files.contains_key(&path) {
                            json!({ "error": { "desc": "file not found" } })
                        } else {
                            let handle = next_handle;
                            next_handle += 1;
                            handles.insert(handle, MockHandle { path, offset: 0 });
                            json!({ "return": handle })
                        }
                    }
                    "guest-file-write" => {
                        let handle = args["handle"].as_i64().unwrap_or_default();
                        let decoded = STANDARD
                            .decode(args["buf-b64"].as_str().unwrap_or_default())
                            .unwrap_or_default();
                        if let Some(entry) = handles.get_mut(&handle)
                            && let Some(file) = files.get_mut(&entry.path)
                        {
                            file.extend_from_slice(&decoded);
                            json!({ "return": { "count": decoded.len() } })
                        } else {
                            json!({ "error": { "desc": "invalid handle" } })
                        }
                    }
                    "guest-file-read" => {
                        let handle = args["handle"].as_i64().unwrap_or_default();
                        let count = args["count"].as_u64().unwrap_or(0) as usize;
                        if let Some(entry) = handles.get_mut(&handle)
                            && let Some(file) = files.get(&entry.path)
                        {
                            let start = entry.offset.min(file.len());
                            let end = (start + count).min(file.len());
                            let chunk = &file[start..end];
                            entry.offset = end;
                            json!({
                                "return": {
                                    "buf-b64": STANDARD.encode(chunk),
                                    "count": chunk.len(),
                                    "eof": end >= file.len()
                                }
                            })
                        } else {
                            json!({ "error": { "desc": "invalid handle" } })
                        }
                    }
                    "guest-file-close" => json!({ "return": {} }),
                    "guest-exec" => json!({ "return": { "pid": 42 } }),
                    "guest-exec-status" => json!({
                        "return": {
                            "exited": true,
                            "exitcode": 0,
                            "out-data": STANDARD.encode(b"ok")
                        }
                    }),
                    _ => json!({ "error": { "desc": "unsupported mock command" } }),
                };

                let encoded = serde_json::to_string(&response).expect("encode response");
                write.write_all(encoded.as_bytes()).await.expect("write");
                write.write_all(b"\n").await.expect("newline");
                write.flush().await.expect("flush");
            }
        })
    }

    #[tokio::test]
    async fn qga_client_roundtrips_files_and_exec() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("qga.sock");
        let server = spawn_mock_qga(&socket).await;

        let mut client = QgaClient::connect(&socket, Duration::from_secs(2))
            .await
            .expect("connect");
        client.ping().await.expect("ping");

        client
            .write_bytes(r"C:\ProgramData\ARGUS\run\job.json", br#"{"ok":true}"#)
            .await
            .expect("write bytes");
        let read_back = client
            .read_small_file(r"C:\ProgramData\ARGUS\run\job.json", 1024)
            .await
            .expect("read small file");
        assert_eq!(read_back, br#"{"ok":true}"#);

        let host_source = dir.path().join("sample.bin");
        tokio::fs::write(&host_source, b"sample-payload")
            .await
            .expect("write host sample");
        client
            .write_file_from_path(r"C:\Users\Public\Downloads\argus-sample.bin", &host_source)
            .await
            .expect("write file from path");

        let host_dest = dir.path().join("downloaded.bin");
        client
            .download_file(r"C:\Users\Public\Downloads\argus-sample.bin", &host_dest)
            .await
            .expect("download file");
        assert_eq!(
            tokio::fs::read(&host_dest).await.expect("read host dest"),
            b"sample-payload"
        );

        let result = client
            .exec(
                "certutil.exe",
                &["-hashfile".into(), "sample".into()],
                Duration::from_secs(2),
            )
            .await
            .expect("exec");
        assert!(!result.timed_out);
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.stdout, b"ok");

        drop(client);
        server.abort();
    }

    #[tokio::test]
    async fn qga_request_times_out_when_agent_does_not_answer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("silent.sock");
        let listener = UnixListener::bind(&socket).expect("bind silent");
        let server = tokio::spawn(async move {
            let _accepted = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let mut client = QgaClient::connect(&socket, Duration::from_millis(150))
            .await
            .expect("connect");
        let result = client.ping().await;
        assert!(matches!(result, Err(HypervisorError::Timeout(_))));

        server.abort();
    }
}
