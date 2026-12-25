//! Loopback-only simulated egress services for `network_mode = "simulated"`.
//!
//! QEMU user-mode networking exposes these listeners to the guest through
//! explicit `guestfwd` rules only; no Internet/NAT route is created. The HTTP
//! listener returns a fixed small response. The TLS listener reads a bounded
//! ClientHello so capture/parser can extract SNI, then closes the stream.

use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout};

const MAX_READ_BYTES: usize = 16 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK";

/// Ports reserved for simulated guest forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SimulatorPorts {
    pub http: u16,
    pub tls: u16,
}

pub(crate) struct SimulatorHandle {
    ports: SimulatorPorts,
    shutdown: watch::Sender<bool>,
    join: JoinHandle<()>,
}

impl SimulatorHandle {
    pub async fn start() -> io::Result<Self> {
        let http_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let tls_listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let ports = SimulatorPorts {
            http: http_listener.local_addr()?.port(),
            tls: tls_listener.local_addr()?.port(),
        };
        let (shutdown, shutdown_rx) = watch::channel(false);
        let join = tokio::spawn(async move {
            let http = accept_loop(http_listener, HttpMode::Http, shutdown_rx.clone());
            let tls = accept_loop(tls_listener, HttpMode::Tls, shutdown_rx);
            tokio::join!(http, tls);
        });
        Ok(Self {
            ports,
            shutdown,
            join,
        })
    }

    pub fn ports(&self) -> SimulatorPorts {
        self.ports
    }
}

impl Drop for SimulatorHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.join.abort();
    }
}

#[derive(Clone, Copy)]
enum HttpMode {
    Http,
    Tls,
}

async fn accept_loop(listener: TcpListener, mode: HttpMode, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        tokio::spawn(async move {
                            match mode {
                                HttpMode::Http => handle_http(stream).await,
                                HttpMode::Tls => handle_tls(stream).await,
                            }
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        }
    }
}

async fn handle_http(mut stream: TcpStream) {
    let mut buffer = Vec::new();
    for _ in 0..4 {
        let read = timeout(IDLE_TIMEOUT, stream.read_buf(&mut buffer)).await;
        let Ok(Ok(read)) = read else {
            break;
        };
        if read == 0 {
            break;
        }
        if buffer.len() > MAX_READ_BYTES {
            break;
        }
        let has_end = buffer.windows(4).any(|window| window == b"\r\n\r\n")
            || buffer.windows(2).any(|window| window == b"\n\n");
        if has_end {
            if stream.write_all(HTTP_RESPONSE).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
            buffer.clear();
        }
    }
    let _ = stream.shutdown().await;
}

async fn handle_tls(mut stream: TcpStream) {
    let mut buffer = vec![0_u8; MAX_READ_BYTES];
    let _ = timeout(IDLE_TIMEOUT, stream.read(&mut buffer)).await;
    let _ = stream.shutdown().await;
}
