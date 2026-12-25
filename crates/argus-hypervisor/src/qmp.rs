use argus_domain::HypervisorError;
use serde_json::{Value, json};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::{Instant, sleep, timeout};

/// Minimal QMP client over a Unix socket.
pub struct QmpClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    next_id: u64,
    request_timeout: Duration,
}

impl QmpClient {
    /// Connects to a QMP server socket, retrying until `timeout` elapses.
    pub async fn connect(path: &Path, timeout: Duration) -> Result<Self, HypervisorError> {
        let deadline = Instant::now() + timeout;
        loop {
            match UnixStream::connect(path).await {
                Ok(stream) => {
                    let (read, write) = stream.into_split();
                    return Ok(Self {
                        reader: BufReader::new(read),
                        writer: write,
                        next_id: 1,
                        request_timeout: timeout,
                    });
                }
                Err(error) => {
                    if Instant::now() >= deadline {
                        return Err(HypervisorError::Qmp(format!(
                            "cannot connect to QMP socket {}: {error}",
                            path.display()
                        )));
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Performs the QMP capabilities handshake.
    pub async fn negotiate(&mut self) -> Result<(), HypervisorError> {
        self.command("qmp_capabilities", None).await.map(|_| ())
    }

    /// Sends a QMP command and waits for the matching response id.
    pub async fn command(
        &mut self,
        execute: &str,
        arguments: Option<Value>,
    ) -> Result<Value, HypervisorError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let mut payload = json!({ "execute": execute, "id": id });
        if let Some(arguments) = arguments {
            payload["arguments"] = arguments;
        }
        let mut line = serde_json::to_string(&payload)
            .map_err(|error| HypervisorError::Qmp(format!("cannot encode QMP command: {error}")))?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|error| HypervisorError::Qmp(format!("cannot write QMP command: {error}")))?;
        self.writer
            .flush()
            .await
            .map_err(|error| HypervisorError::Qmp(format!("cannot flush QMP command: {error}")))?;

        loop {
            let mut raw = String::new();
            let read = timeout(self.request_timeout, self.reader.read_line(&mut raw))
                .await
                .map_err(|_| {
                    HypervisorError::Timeout(format!("waiting for QMP response to {execute}"))
                })?
                .map_err(|error| {
                    HypervisorError::Qmp(format!("cannot read QMP response: {error}"))
                })?;
            if read == 0 {
                return Err(HypervisorError::Qmp(
                    "QMP connection closed before response".into(),
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let message: Value = serde_json::from_str(trimmed)
                .map_err(|error| HypervisorError::Qmp(format!("invalid QMP JSON: {error}")))?;
            if message.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = message.get("error") {
                return Err(HypervisorError::Qmp(format!("{execute} failed: {error}")));
            }
            return Ok(message.get("return").cloned().unwrap_or(Value::Null));
        }
    }

    /// Sends a QMP `quit` request without waiting for a response.
    pub async fn quit(&mut self) -> Result<(), HypervisorError> {
        let id = self.next_id;
        let mut line = serde_json::to_string(&json!({ "execute": "quit", "id": id }))
            .map_err(|error| HypervisorError::Qmp(format!("cannot encode quit: {error}")))?;
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|error| HypervisorError::Qmp(format!("cannot write quit: {error}")))?;
        self.writer
            .flush()
            .await
            .map_err(|error| HypervisorError::Qmp(format!("cannot flush quit: {error}")))?;
        Ok(())
    }
}
