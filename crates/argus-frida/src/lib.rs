//! Safe-ish FFI adapter for the Frida host engine.
//!
//! This is the only crate allowed to use unsafe code (AGENTS FFI exception).
//! It uses the stable Frida C API directly because the high-level bindings do
//! not expose raw script messages without lossy/tagged deserialization.
//! Every Frida message is treated as untrusted and streamed into the bounded
//! `FridaTraceWriter` from `argus-collectors`.

use argus_collectors::frida::{
    FridaApiDef, FridaAttachRequest, FridaCollector, FridaCollectorError, FridaLimits,
    FridaTraceSession, FridaTraceSummary, FridaTraceWriter, MAX_FRIDA_MESSAGE_BYTES,
};
use async_trait::async_trait;
use frida_sys::*;
use serde::Deserialize;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CONFIG_MARKER: &str = "/*__ARGUS_CONFIG__*/null";
const MAX_API_DEFS: usize = 512;
const CALLBACK_QUEUE_CAPACITY: usize = 512;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(15);
const DISPOSE_WAIT: Duration = Duration::from_secs(2);

const EMBEDDED_API_LIST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../guest/linux/frida/api-list.json"
));
const EMBEDDED_SCRIPT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../guest/linux/frida/argus-trace.js"
));

#[derive(Debug, Deserialize)]
struct ApiListFile {
    schema_version: String,
    apis: Vec<FridaApiDef>,
}

/// Host Frida collector configured with an API list and limits.
#[derive(Clone)]
pub struct FridaClient {
    mode: String,
    limits: FridaLimits,
    api_defs: Vec<FridaApiDef>,
    script_template: String,
}

impl FridaClient {
    /// Builds a client using the embedded Linux API list and trace script.
    pub fn from_embedded(mode: &str, limits: FridaLimits) -> Result<Self, FridaCollectorError> {
        Self::from_api_list_json(mode, limits, EMBEDDED_API_LIST)
    }

    /// Builds a client using an operator-supplied API list JSON file.
    pub fn from_api_list_file(
        mode: &str,
        limits: FridaLimits,
        path: &Path,
    ) -> Result<Self, FridaCollectorError> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            FridaCollectorError::Config(format!("cannot read Frida API list: {error}"))
        })?;
        Self::from_api_list_json(mode, limits, &text)
    }

    /// Builds a client from an API list JSON document.
    pub fn from_api_list_json(
        mode: &str,
        limits: FridaLimits,
        json: &str,
    ) -> Result<Self, FridaCollectorError> {
        if mode != "summary" && mode != "detailed" {
            return Err(FridaCollectorError::Config(
                "frida.mode must be 'summary' or 'detailed'".into(),
            ));
        }
        let parsed: ApiListFile = serde_json::from_str(json)
            .map_err(|error| FridaCollectorError::Config(format!("invalid API list: {error}")))?;
        if parsed.schema_version != "1.0" {
            return Err(FridaCollectorError::Config(
                "unsupported Frida API list schema_version".into(),
            ));
        }
        if parsed.apis.is_empty() || parsed.apis.len() > MAX_API_DEFS {
            return Err(FridaCollectorError::Config(
                "Frida API list must contain 1..=512 definitions".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for api in &parsed.apis {
            validate_api_def(api)?;
            if !seen.insert(api.id.clone()) {
                return Err(FridaCollectorError::Config(format!(
                    "duplicate Frida API id '{}'",
                    api.id
                )));
            }
        }
        Ok(Self {
            mode: mode.into(),
            limits,
            api_defs: parsed.apis,
            script_template: EMBEDDED_SCRIPT.into(),
        })
    }

    /// Renders the guest script with configuration embedded at load time.
    pub fn render_script(&self) -> Result<String, FridaCollectorError> {
        if !self.script_template.contains(CONFIG_MARKER) {
            return Err(FridaCollectorError::Config(
                "Frida trace script is missing the config marker".into(),
            ));
        }
        let config = serde_json::json!({
            "schema_version": "1.0",
            "mode": self.mode,
            "limits": self.limits,
            "apis": self.api_defs,
        });
        let config_json = serde_json::to_string(&config).map_err(|error| {
            FridaCollectorError::Config(format!("cannot encode config: {error}"))
        })?;
        Ok(self
            .script_template
            .replacen(CONFIG_MARKER, &config_json, 1))
    }
}

fn validate_api_def(api: &FridaApiDef) -> Result<(), FridaCollectorError> {
    let valid_name = |value: &str, max: usize| {
        !value.is_empty()
            && value.len() <= max
            && value.bytes().all(|byte| !byte.is_ascii_control())
    };
    if !valid_name(&api.id, 128) || !valid_name(&api.symbol, 128) {
        return Err(FridaCollectorError::Config(
            "Frida API id/symbol is empty or too long".into(),
        ));
    }
    if let Some(module) = &api.module
        && !valid_name(module, 128)
    {
        return Err(FridaCollectorError::Config(
            "Frida API module name is too long".into(),
        ));
    }
    if api.category.len() > 64 {
        return Err(FridaCollectorError::Config(
            "Frida API category is too long".into(),
        ));
    }
    if api.arg_types.len() > 32 {
        return Err(FridaCollectorError::Config(
            "Frida API has too many argument types".into(),
        ));
    }
    Ok(())
}

#[async_trait]
impl FridaCollector for FridaClient {
    async fn attach(
        &self,
        request: FridaAttachRequest,
    ) -> Result<Box<dyn FridaTraceSession>, FridaCollectorError> {
        let script = self.render_script()?;
        let limits = self.limits.clone();
        let handle = tokio::task::spawn_blocking(move || start_session(request, script, limits))
            .await
            .map_err(|error| {
                FridaCollectorError::Engine(format!("Frida thread join failed: {error}"))
            })??;
        Ok(Box::new(handle))
    }
}

struct CallbackState {
    sender: SyncSender<Vec<u8>>,
    dropped: AtomicU64,
}

unsafe extern "C" fn on_frida_message(
    _script: *mut FridaScript,
    message: *const c_char,
    _data: *mut GBytes,
    user_data: gpointer,
) {
    if message.is_null() || user_data.is_null() {
        return;
    }
    // SAFETY: user_data points to the CallbackState owned by the session thread
    // until after the script is unref'd.
    let state = unsafe { &*(user_data as *const CallbackState) };
    let bytes = unsafe { CStr::from_ptr(message) }.to_bytes();
    if bytes.len() > MAX_FRIDA_MESSAGE_BYTES {
        state.dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    match state.sender.try_send(bytes.to_vec()) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            state.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

enum Command {
    Finalize(SyncSender<Result<FridaTraceSummary, FridaCollectorError>>),
    Abort,
}

/// Live Frida session owning the background FFI thread.
struct FridaSessionHandle {
    command_tx: SyncSender<Command>,
    join: Option<JoinHandle<()>>,
    trace_path: PathBuf,
}

impl FridaSessionHandle {
    #[allow(dead_code)]
    fn trace_path(&self) -> &Path {
        &self.trace_path
    }
}

#[async_trait]
impl FridaTraceSession for FridaSessionHandle {
    async fn finalize(mut self: Box<Self>) -> Result<FridaTraceSummary, FridaCollectorError> {
        let (response_tx, response_rx) = sync_channel(1);
        if self
            .command_tx
            .send(Command::Finalize(response_tx))
            .is_err()
        {
            if let Some(join) = self.join.take() {
                let _ = tokio::task::spawn_blocking(move || join.join()).await;
            }
            return Err(FridaCollectorError::Engine(
                "Frida session thread is not running".into(),
            ));
        }
        let join = self.join.take();
        tokio::task::spawn_blocking(move || {
            let result = match response_rx.recv_timeout(FINALIZE_TIMEOUT) {
                Ok(result) => result,
                Err(_) => Err(FridaCollectorError::Engine(
                    "Frida finalize timed out".into(),
                )),
            };
            if let Some(join) = join {
                let _ = join.join();
            }
            result
        })
        .await
        .map_err(|error| FridaCollectorError::Engine(format!("Frida join failed: {error}")))?
    }
}

impl Drop for FridaSessionHandle {
    fn drop(&mut self) {
        if let Some(join) = self.join.take() {
            let _ = self.command_tx.send(Command::Abort);
            let _ = join.join();
        }
    }
}

fn start_session(
    request: FridaAttachRequest,
    script_source: String,
    limits: FridaLimits,
) -> Result<FridaSessionHandle, FridaCollectorError> {
    let writer = FridaTraceWriter::create(&request.trace_path, limits)
        .map_err(|error| FridaCollectorError::Io(error.to_string()))?;
    let address = CString::new(request.address)
        .map_err(|_| FridaCollectorError::Config("invalid Frida address".into()))?;
    let source = CString::new(script_source)
        .map_err(|_| FridaCollectorError::Config("Frida script contains NUL".into()))?;
    let trace_path = request.trace_path;
    let (startup_tx, startup_rx) = sync_channel(1);
    let (command_tx, command_rx) = sync_channel::<Command>(8);
    let pid = request.pid;
    let join = std::thread::Builder::new()
        .name("argus-frida".into())
        .spawn(move || {
            run_frida_thread(pid, address, source, writer, command_rx, startup_tx);
        })
        .map_err(|error| FridaCollectorError::Engine(format!("cannot spawn thread: {error}")))?;

    match startup_rx.recv_timeout(STARTUP_TIMEOUT) {
        Ok(Ok(())) => Ok(FridaSessionHandle {
            command_tx,
            join: Some(join),
            trace_path,
        }),
        Ok(Err(error)) => {
            let _ = join.join();
            Err(error)
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            let _ = command_tx.send(Command::Abort);
            Err(FridaCollectorError::Engine(
                "Frida startup timed out".into(),
            ))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = join.join();
            Err(FridaCollectorError::Engine(
                "Frida startup thread exited".into(),
            ))
        }
    }
}

struct FfiHandles {
    manager: *mut FridaDeviceManager,
    device: *mut FridaDevice,
    session: *mut FridaSession,
    script: *mut FridaScript,
    callback: *mut CallbackState,
}

fn run_frida_thread(
    pid: u32,
    address: CString,
    source: CString,
    mut writer: FridaTraceWriter,
    command_rx: std::sync::mpsc::Receiver<Command>,
    startup_tx: SyncSender<Result<(), FridaCollectorError>>,
) {
    let (message_tx, message_rx) = sync_channel::<Vec<u8>>(CALLBACK_QUEUE_CAPACITY);
    let handles = match start_ffi(pid, &address, &source, message_tx) {
        Ok(handles) => handles,
        Err(error) => {
            let _ = startup_tx.send(Err(error));
            return;
        }
    };

    // Do not let the worker resume the sample until the script has finished
    // configuring and reported its hook count via argus.frida.ready.
    let ready_deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut ready = false;
    let mut ready_error = None;
    while !ready && Instant::now() < ready_deadline {
        match message_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(message) => {
                if let Err(error) = writer.ingest_json(&message) {
                    ready_error = Some(FridaCollectorError::Io(error.to_string()));
                    break;
                }
                if message_is_ready(&message) {
                    ready = true;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    if !ready {
        let error = ready_error.unwrap_or_else(|| {
            FridaCollectorError::Engine("Frida script did not report ready".into())
        });
        let _ = startup_tx.send(Err(error));
        // SAFETY: handles were just created by start_ffi.
        unsafe {
            cleanup_ffi(handles);
        }
        return;
    }
    let _ = startup_tx.send(Ok(()));

    let mut finalize_tx = None;
    let mut io_error = None;
    loop {
        while let Ok(message) = message_rx.try_recv() {
            if let Err(error) = writer.ingest_json(&message) {
                io_error = Some(error.to_string());
                break;
            }
        }
        if io_error.is_some() {
            break;
        }
        match command_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Command::Finalize(response_tx)) => {
                finalize_tx = Some(response_tx);
                let control = CString::new(r#"{"type":"argus.control","action":"dispose"}"#)
                    .expect("static control JSON");
                // SAFETY: handles.script is valid until cleanup_ffi.
                unsafe {
                    frida_script_post(handles.script, control.as_ptr(), null_mut());
                }
                let deadline = Instant::now() + DISPOSE_WAIT;
                while !writer.has_final_summary() && Instant::now() < deadline {
                    match message_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(message) => {
                            if let Err(error) = writer.ingest_json(&message) {
                                io_error = Some(error.to_string());
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
                break;
            }
            Ok(Command::Abort) => break,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    // SAFETY: callback state is valid until cleanup_ffi drops it after unref.
    let callback_dropped = unsafe {
        if handles.callback.is_null() {
            0
        } else {
            (*handles.callback).dropped.load(Ordering::Relaxed)
        }
    };
    // SAFETY: all handles were produced by start_ffi and are cleaned up once.
    unsafe {
        cleanup_ffi(handles);
    }
    let result = match io_error {
        Some(error) => Err(FridaCollectorError::Io(error)),
        None => match writer.finish() {
            Ok(mut summary) => {
                if callback_dropped > 0 {
                    summary.host_dropped_records = summary
                        .host_dropped_records
                        .saturating_add(callback_dropped);
                    summary.truncated = true;
                }
                Ok(summary)
            }
            Err(error) => Err(FridaCollectorError::Io(error.to_string())),
        },
    };
    if let Some(response_tx) = finalize_tx {
        let _ = response_tx.send(result);
    }
}

fn message_is_ready(raw: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return false;
    };
    value.get("type").and_then(serde_json::Value::as_str) == Some("send")
        && value
            .get("payload")
            .and_then(|payload| payload.get("type"))
            .and_then(serde_json::Value::as_str)
            == Some("argus.frida.ready")
}

fn start_ffi(
    pid: u32,
    address: &CString,
    source: &CString,
    message_tx: SyncSender<Vec<u8>>,
) -> Result<FfiHandles, FridaCollectorError> {
    // SAFETY: Frida C API calls below are bracketed by null checks and every
    // allocated object is released by cleanup_ffi on success or error.
    unsafe {
        frida_init();
        let manager = frida_device_manager_new();
        if manager.is_null() {
            return Err(FridaCollectorError::Engine(
                "cannot create Frida device manager".into(),
            ));
        }
        let mut error: *mut GError = null_mut();
        let device = frida_device_manager_add_remote_device_sync(
            manager,
            address.as_ptr(),
            null_mut(),
            null_mut(),
            &mut error,
        );
        if device.is_null() {
            let message = take_gerror(error);
            frida_unref(manager as gpointer);
            return Err(FridaCollectorError::Engine(format!(
                "cannot connect to Frida device: {message}"
            )));
        }

        let mut error: *mut GError = null_mut();
        let session = frida_device_attach_sync(device, pid, null_mut(), null_mut(), &mut error);
        if session.is_null() {
            let message = take_gerror(error);
            frida_unref(device as gpointer);
            frida_unref(manager as gpointer);
            return Err(FridaCollectorError::Engine(format!(
                "cannot attach to PID {pid}: {message}"
            )));
        }

        let options = frida_script_options_new();
        let name = CString::new("argus-trace").expect("static script name");
        frida_script_options_set_name(options, name.as_ptr());
        let mut error: *mut GError = null_mut();
        let script = frida_session_create_script_sync(
            session,
            source.as_ptr(),
            options,
            null_mut(),
            &mut error,
        );
        frida_unref(options as gpointer);
        if script.is_null() {
            let message = take_gerror(error);
            frida_session_detach_sync(session, null_mut(), null_mut());
            frida_unref(session as gpointer);
            frida_unref(device as gpointer);
            frida_unref(manager as gpointer);
            return Err(FridaCollectorError::Engine(format!(
                "cannot create Frida script: {message}"
            )));
        }

        let callback = Box::into_raw(Box::new(CallbackState {
            sender: message_tx,
            dropped: AtomicU64::new(0),
        }));
        let handler: GCallback = Some(std::mem::transmute::<*const (), unsafe extern "C" fn()>(
            on_frida_message as *const (),
        ));
        _frida_g_signal_connect_data(
            script as gpointer,
            c"message".as_ptr(),
            handler,
            callback as gpointer,
            None,
            0,
        );

        let mut error: *mut GError = null_mut();
        frida_script_load_sync(script, null_mut(), &mut error);
        if !error.is_null() {
            let message = take_gerror(error);
            frida_unref(script as gpointer);
            drop(Box::from_raw(callback));
            frida_session_detach_sync(session, null_mut(), null_mut());
            frida_unref(session as gpointer);
            frida_unref(device as gpointer);
            frida_unref(manager as gpointer);
            return Err(FridaCollectorError::Engine(format!(
                "cannot load Frida script: {message}"
            )));
        }

        Ok(FfiHandles {
            manager,
            device,
            session,
            script,
            callback,
        })
    }
}

unsafe fn cleanup_ffi(handles: FfiHandles) {
    // SAFETY: called once with handles created by start_ffi. Callback state is
    // released only after the script object no longer emits signal callbacks.
    unsafe {
        if !handles.script.is_null() {
            frida_script_unload_sync(handles.script, null_mut(), null_mut());
        }
        if !handles.session.is_null() && frida_session_is_detached(handles.session) == 0 {
            frida_session_detach_sync(handles.session, null_mut(), null_mut());
        }
        if !handles.script.is_null() {
            frida_unref(handles.script as gpointer);
        }
        if !handles.callback.is_null() {
            drop(Box::from_raw(handles.callback));
        }
        if !handles.session.is_null() {
            frida_unref(handles.session as gpointer);
        }
        if !handles.device.is_null() {
            frida_unref(handles.device as gpointer);
        }
        if !handles.manager.is_null() {
            frida_device_manager_close_sync(handles.manager, null_mut(), null_mut());
            frida_unref(handles.manager as gpointer);
        }
    }
}

fn take_gerror(error: *mut GError) -> String {
    if error.is_null() {
        return "unknown Frida error".into();
    }
    // SAFETY: GError was returned by Frida and is owned by the caller.
    unsafe {
        let message = if (*error).message.is_null() {
            "unknown Frida error".into()
        } else {
            CStr::from_ptr((*error).message)
                .to_string_lossy()
                .into_owned()
        };
        _frida_g_error_free(error);
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn embedded_config_renders_valid_script() {
        let _guard = ENV_LOCK.lock().expect("lock");
        let client =
            FridaClient::from_embedded("detailed", FridaLimits::default()).expect("client");
        let script = client.render_script().expect("render");
        assert!(script.contains("\"mode\":\"detailed\""));
        assert!(script.contains("\"symbol\":\"open\""));
        assert!(!script.contains(CONFIG_MARKER));
    }

    #[test]
    fn rejects_invalid_configuration() {
        let _guard = ENV_LOCK.lock().expect("lock");
        assert!(FridaClient::from_embedded("verbose", FridaLimits::default()).is_err());
        assert!(
            FridaClient::from_api_list_json(
                "detailed",
                FridaLimits::default(),
                r#"{"schema_version":"1.0","apis":[]}"#
            )
            .is_err()
        );
        assert!(
            FridaClient::from_api_list_json(
                "detailed",
                FridaLimits::default(),
                r#"{"schema_version":"2.0","apis":[{"id":"x","symbol":"open"}]}"#
            )
            .is_err()
        );
    }
}
