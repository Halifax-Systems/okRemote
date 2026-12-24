use ok_model::*;
use ok_store::{StoreError, Vault};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tauri::Emitter;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Serialize)]
pub struct CmdErr {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
}

impl CmdErr {
    pub fn new(code: &str, message: impl Into<String>) -> Self { Self { code: code.into(), message: message.into(), detail: None } }
}

impl From<StoreError> for CmdErr {
    fn from(e: StoreError) -> Self {
        let msg = e.to_string();
        match e {
            StoreError::Locked => Self::new("locked", msg),
            StoreError::ReadOnly => Self::new("read_only", msg),
            StoreError::WrongPassphrase => Self::new("wrong_passphrase", msg),
            StoreError::NotAVault => Self::new("not_a_vault", msg),
            StoreError::Corrupt(_) => Self::new("corrupt", msg),
            StoreError::TooNew => Self::new("too_new", msg),
            StoreError::NotFound => Self::new("not_found", msg),
            StoreError::Invalid(_) => Self::new("invalid", msg),
            StoreError::Conflict(cur) => CmdErr { code: "conflict".into(), message: msg, detail: Some(cur) },
            StoreError::Storage(_) => Self::new("storage", msg),
        }
    }
}
impl From<std::io::Error> for CmdErr { fn from(e: std::io::Error) -> Self { Self::new("io", e.to_string()) } }
impl From<serde_json::Error> for CmdErr { fn from(e: serde_json::Error) -> Self { Self::new("error", e.to_string()) } }

pub type CmdResult<T> = Result<T, CmdErr>;

pub enum SessionInput { Data(Vec<u8>), Resize(u32, u32), Close }

pub struct SessionHandle {
    pub tx: mpsc::UnboundedSender<SessionInput>,
    pub title: String,
    pub ws: Option<String>,
    pub conn_id: Option<String>,
}

pub struct PendingImport { pub parsed: ok_import::Parsed, pub source: String }

pub struct Inner {
    pub config_dir: PathBuf,
    pub settings: Mutex<Value>,
    pub vaults: Mutex<HashMap<String, Arc<Mutex<Vault>>>>,
    pub sessions: Mutex<HashMap<String, SessionHandle>>,
    pub prompts: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    pub imports: Mutex<HashMap<String, PendingImport>>,
    pub startup_paths: Mutex<Vec<String>>,
    pub rdp: Mutex<HashMap<String, mpsc::UnboundedSender<crate::rdp::RdpIn>>>,
    pub tunnels: crate::tunnel::Manager,
    pub app: tauri::AppHandle,
    /// Number of prompts waiting for the user; connection timeouts pause while it is non-zero.
    pub open_prompts: AtomicUsize,
    /// Serialises read-modify-write of the device known-hosts file.
    pub device_hostkeys_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState { type Target = Inner; fn deref(&self) -> &Inner { &self.0 } }

pub fn default_settings() -> Value {
    json!({
        "theme": "system", "accent": "#9fcdba", "density": "comfortable", "ui_scale": 1,
        "startup_mode": "last", "pinned_workspace": null, "recent_workspaces": [], "last_open_workspaces": [],
        "auto_lock_minutes": 15, "lock_on_sleep": true, "confirm_tab_close": true, "backup_retention": 10,
        "clipboard_clear_seconds": 30, "check_updates_on_startup": false, "update_include_prereleases": true,
        "terminal": {
            "fontFamily": default_font(), "fontSize": 13, "fontWeight": "normal", "lineHeight": 1.15,
            "scheme": "OkRemote Dark", "cursorStyle": "block", "cursorBlink": true, "scrollback": 10000,
            "opacity": 1, "bell": "visual", "copyOnSelect": false, "rightClickPaste": true,
            "confirmMultilinePaste": true, "highlightRules": []
        },
        "custom_schemes": [], "keybindings": {}, "sidebar_width": 290, "sidebar_collapsed": false,
        "recents": [], "last_tabs": [], "restore_tabs": "ask", "expanded": [],
        "approved_programs": []
    })
}

fn default_font() -> &'static str {
    if cfg!(target_os = "macos") { "Menlo" } else if cfg!(target_os = "windows") { "Cascadia Mono, Consolas" } else { "DejaVu Sans Mono" }
}

/// Defaults overlaid with the stored object; the terminal block merges field by field.
pub fn merge_settings(stored: &Value) -> Value {
    let mut base = default_settings();
    if let (Some(b), Some(s)) = (base.as_object_mut(), stored.as_object()) {
        for (k, v) in s {
            if k == "terminal" {
                if let (Some(bt), Some(st)) = (b.get_mut("terminal").and_then(Value::as_object_mut), v.as_object()) {
                    for (tk, tv) in st { bt.insert(tk.clone(), tv.clone()); }
                }
            } else {
                b.insert(k.clone(), v.clone());
            }
        }
        if b.get("accent").and_then(Value::as_str).is_some_and(|a| a == "#3b82f6" || a == "#d97757") {
            b.insert("accent".into(), json!("#9fcdba"));
        }
    }
    base
}

impl AppState {
    pub fn vault(&self, ws: &str) -> CmdResult<Arc<Mutex<Vault>>> {
        self.vaults.lock().unwrap().get(ws).cloned().ok_or_else(|| CmdErr::new("not_found", "workspace is not open"))
    }

    pub fn with_vault<T>(&self, ws: &str, f: impl FnOnce(&mut Vault) -> Result<T, StoreError>) -> CmdResult<T> {
        let v = self.vault(ws)?;
        let mut g = v.lock().unwrap();
        Ok(f(&mut g)?)
    }

    pub fn settings_get(&self) -> Value { self.settings.lock().unwrap().clone() }

    pub fn setting_u64(&self, key: &str, default: u64) -> u64 {
        self.settings.lock().unwrap().get(key).and_then(Value::as_u64).unwrap_or(default)
    }

    pub fn device_hostkeys_path(&self) -> PathBuf { self.config_dir.join("known_hosts.json") }

    /// Keys trusted on this device. A missing file is an empty list; an unreadable one is an error.
    pub fn device_hostkeys_checked(&self) -> CmdResult<Vec<HostKey>> {
        match std::fs::read_to_string(self.device_hostkeys_path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e.into()),
            Ok(s) => serde_json::from_str(&s).map_err(|e| CmdErr::new("hostkeys", format!("{} is damaged ({e}); fix or remove it", self.device_hostkeys_path().display()))),
        }
    }

    /// Keys trusted on this device, for lookups; an unreadable file counts as empty, so unknown keys are asked about.
    pub fn device_hostkeys(&self) -> Vec<HostKey> { self.device_hostkeys_checked().unwrap_or_default() }

    /// Edits the device known-hosts file under a lock. Refuses to overwrite a file it cannot read.
    pub fn update_device_hostkeys(&self, f: impl FnOnce(&mut Vec<HostKey>)) -> CmdResult<()> {
        let _g = self.device_hostkeys_lock.lock().unwrap();
        let mut keys = self.device_hostkeys_checked()?;
        f(&mut keys);
        write_atomic(&self.device_hostkeys_path(), serde_json::to_string_pretty(&keys)?.as_bytes())?;
        Ok(())
    }

    /// Trusts a key on this device, replacing any earlier key of the same type for that host and port.
    pub fn trust_device_hostkey(&self, entry: HostKey) -> CmdResult<()> {
        self.update_device_hostkeys(|all| {
            all.retain(|k| !(k.host == entry.host && k.port == entry.port && k.key_type == entry.key_type));
            all.push(entry);
        })
    }

    /// Ask the user a question and wait (up to 600 s) for the answer. `None` means cancelled.
    pub async fn ask(&self, kind: &str, mut payload: Value) -> Option<Value> {
        let id = ok_crypto::random_token();
        let (tx, rx) = oneshot::channel();
        self.prompts.lock().unwrap().insert(id.clone(), tx);
        // The guard cleans up even when the waiting future is dropped (a cancelled or timed-out connect).
        let _guard = PromptGuard::new(self, &id);
        payload["id"] = json!(id);
        payload["kind"] = json!(kind);
        let _ = self.app.emit("prompt", payload);
        let r = tokio::time::timeout(std::time::Duration::from_secs(600), rx).await;
        match r { Ok(Ok(v)) if !v.is_null() => Some(v), _ => None }
    }

    /// Awaits `fut`, failing after `limit` of time during which no prompt was open.
    /// Time the user spends answering a host-key or credential prompt does not count.
    pub async fn timeout_excluding_prompts<F: std::future::Future>(&self, limit: Duration, fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let step = Duration::from_millis(250);
        let mut waited = Duration::ZERO;
        loop {
            match tokio::time::timeout(step, &mut fut).await {
                Ok(v) => return Some(v),
                Err(_) => {
                    if self.open_prompts.load(Ordering::SeqCst) == 0 { waited += step; }
                    if waited >= limit { return None; }
                }
            }
        }
    }
}

struct PromptGuard { state: AppState, id: String }

impl PromptGuard {
    fn new(state: &AppState, id: &str) -> Self {
        state.open_prompts.fetch_add(1, Ordering::SeqCst);
        PromptGuard { state: state.clone(), id: id.to_string() }
    }
}

impl Drop for PromptGuard {
    fn drop(&mut self) {
        let still_open = self.state.prompts.lock().unwrap().remove(&self.id).is_some();
        self.state.open_prompts.fetch_sub(1, Ordering::SeqCst);
        if still_open { let _ = self.state.app.emit("prompt-closed", json!({"id": self.id})); }
    }
}

/// Writes `data` to a temporary file next to `path`, flushes it to disk, then renames it into place.
pub fn write_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(p) = path.parent() { std::fs::create_dir_all(p)?; }
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    // Created private to the owner (0600 on Unix): exports may hold plaintext passwords and settings are not for other accounts.
    // The mode below only applies to a new file, so a leftover from an interrupted save must not be reused.
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let mut f = opts.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(tmp, path)
}
