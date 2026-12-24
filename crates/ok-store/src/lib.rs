//! SQLite vault (spec section 4): schema, key hierarchy, versioned saves, host keys, audit, backup.
use chrono::Utc;
use ok_crypto::{aad, derive_kek, open, seal, Key, KdfParams, CANARY_PLAINTEXT};
use ok_model::*;
use rusqlite::{params, Connection as Db, OpenFlags, OptionalExtension};
use serde::Serialize;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const APPLICATION_ID: i64 = 0x4F4B524D;
pub const SCHEMA_VERSION: i64 = 1;
/// Shortest passphrase accepted when a vault is created or its passphrase is changed.
pub const MIN_PASSPHRASE_CHARS: usize = 8;
/// Every SQLite file starts with these 16 bytes; a file without them is not a vault at all.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
/// Applied to every connection. `synchronous=FULL` syncs the journal on each commit, so an acknowledged save survives power loss;
/// `secure_delete` overwrites deleted rows; `trusted_schema=OFF` and `cell_size_check` make SQLite distrust a hostile or damaged file.
const PRAGMAS: &str = "PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA trusted_schema = OFF; PRAGMA cell_size_check = ON;";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("the workspace is locked")] Locked,
    #[error("the workspace is open read-only")] ReadOnly,
    #[error("wrong passphrase")] WrongPassphrase,
    #[error("not an okRemote vault file")] NotAVault,
    #[error("the vault file is damaged ({0}); restore it from a backup")] Corrupt(String),
    #[error("this vault was written by a newer version of okRemote")] TooNew,
    #[error("not found")] NotFound,
    #[error("{0}")] Invalid(String),
    #[error("the item was changed elsewhere")] Conflict(Value),
    #[error("{0}")] Storage(String),
}

impl From<rusqlite::Error> for StoreError { fn from(e: rusqlite::Error) -> Self { Self::Storage(e.to_string()) } }
impl From<ok_crypto::CryptoError> for StoreError {
    fn from(e: ok_crypto::CryptoError) -> Self { match e { ok_crypto::CryptoError::Auth => Self::WrongPassphrase, o => Self::Storage(o.to_string()) } }
}
impl From<std::io::Error> for StoreError { fn from(e: std::io::Error) -> Self { Self::Storage(e.to_string()) } }
impl From<serde_json::Error> for StoreError { fn from(e: serde_json::Error) -> Self { Self::Storage(e.to_string()) } }

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceInfo {
    pub id: String,
    pub name: String,
    pub path: String,
    pub locked: bool,
    pub read_only: bool,
}

pub struct Vault {
    db: Db,
    path: PathBuf,
    pub id: String,
    pub name: String,
    key: Option<Key>,
    read_only: bool,
    actor: String,
}

/// The KDF parameters and wrapped key of a vault (see [`Vault::unlock_material`]).
pub struct UnlockMaterial { id: String, params: KdfParams, wrapped: String }

impl UnlockMaterial {
    /// Runs the KDF and unwraps the vault key. Slow by design; call it without holding the vault lock.
    pub fn derive(&self, passphrase: &str) -> Result<Key> {
        let kek = derive_kek(passphrase, &self.params).map_err(|e| StoreError::Storage(e.to_string()))?;
        let mut raw = open(&kek, &self.wrapped, &aad(&self.id, "wrapped_key")).map_err(|_| StoreError::WrongPassphrase)?;
        let key = Key::from_bytes(&raw);
        raw.zeroize();
        Ok(key?)
    }
}

fn check_passphrase(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(StoreError::Invalid(format!("the passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")));
    }
    Ok(())
}

/// Vault files hold plaintext host names and notes, so on Unix keep them private to the owner.
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)); }
    #[cfg(not(unix))]
    { let _ = path; }
}

/// SQLite's full `integrity_check` on a closed file, opened read-only.
fn check_file_integrity(path: &Path) -> Result<()> {
    let db = Db::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let problems = integrity_problems(&db)?;
    if problems.is_empty() { Ok(()) } else { Err(StoreError::Corrupt(problems.join("; "))) }
}

fn integrity_problems(db: &Db) -> Result<Vec<String>> {
    let mut out = vec![];
    let mut st = db.prepare("PRAGMA integrity_check(20)").map_err(|e| StoreError::Corrupt(e.to_string()))?;
    for row in st.query_map([], |r| r.get::<_, String>(0)).map_err(|e| StoreError::Corrupt(e.to_string()))? {
        let line = row.map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if line != "ok" { out.push(line); }
    }
    let mut st = db.prepare("PRAGMA foreign_key_check").map_err(|e| StoreError::Corrupt(e.to_string()))?;
    let n = st.query_map([], |_| Ok(())).map_err(|e| StoreError::Corrupt(e.to_string()))?.count();
    if n > 0 { out.push(format!("{n} rows point at a folder that does not exist")); }
    Ok(out)
}

/// Result of [`Vault::verify`].
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// Problems found by SQLite's integrity check, or an empty list.
    pub database_problems: Vec<String>,
    /// Whether the stored key and canary decrypt (false when locked, see `secrets_checked`).
    pub key_ok: bool,
    /// Number of sealed secrets that were decrypted and authenticated.
    pub secrets_checked: usize,
    /// Records whose sealed secret failed authentication or was not valid JSON.
    pub secret_failures: Vec<String>,
    /// False when the vault was locked, so secrets could not be checked.
    pub secrets_verified: bool,
}
impl VerifyReport {
    pub fn is_ok(&self) -> bool { self.database_problems.is_empty() && self.secret_failures.is_empty() && (!self.secrets_verified || self.key_ok) }
}

/// Columns of the CSV written by [`Vault::export_csv`]. The names match what the CSV importer reads, so an export can be imported again.
pub const CSV_COLUMNS: [&str; 10] = ["name", "host", "port", "protocol", "username", "password", "domain", "folder", "tags", "notes"];

const SCHEMA: &str = "
CREATE TABLE workspace (id TEXT PRIMARY KEY, name TEXT NOT NULL, schema_version INTEGER NOT NULL, kdf_params TEXT NOT NULL, wrapped_key TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE folders (id TEXT PRIMARY KEY, parent_id TEXT REFERENCES folders(id) ON DELETE CASCADE, name TEXT NOT NULL, color TEXT, icon TEXT, defaults TEXT NOT NULL DEFAULT '{}', secret_blob TEXT, sort INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1);
CREATE INDEX folders_parent ON folders(parent_id);
CREATE TABLE connections (id TEXT PRIMARY KEY, folder_id TEXT REFERENCES folders(id) ON DELETE CASCADE, name TEXT NOT NULL, protocol TEXT NOT NULL, host TEXT NOT NULL DEFAULT '', port INTEGER, options TEXT NOT NULL DEFAULT '{}', tags TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '', icon TEXT, secret_blob TEXT, sort INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 1);
CREATE INDEX connections_folder ON connections(folder_id);
CREATE TABLE tunnels (id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'profile', spec TEXT NOT NULL DEFAULT '{}', chain TEXT NOT NULL DEFAULT '[]', version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE terminal_profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL, spec TEXT NOT NULL DEFAULT '{}', version INTEGER NOT NULL DEFAULT 1);
CREATE TABLE host_keys (host TEXT NOT NULL, port INTEGER NOT NULL, key_type TEXT NOT NULL, fingerprint TEXT NOT NULL, first_seen TEXT NOT NULL, trusted_by TEXT NOT NULL, PRIMARY KEY (host, port, key_type));
CREATE TABLE audit_log (id TEXT PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}');
CREATE INDEX audit_at ON audit_log(at);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE groups (id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE group_members (group_id TEXT, user_id TEXT);
CREATE TABLE folder_keys (folder_id TEXT, user_id TEXT, wrapped_key TEXT);
CREATE TABLE grants (id TEXT PRIMARY KEY, folder_id TEXT, subject TEXT, role TEXT);
";

fn now() -> String { Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string() }

const FOLDER_COLS: &str = "id,parent_id,name,color,icon,defaults,secret_blob IS NOT NULL,sort,version";
const CONN_COLS: &str = "id,folder_id,name,protocol,host,port,options,tags,notes,icon,secret_blob IS NOT NULL,sort,version";

fn json_object(s: &str) -> Options { serde_json::from_str::<Value>(s).ok().and_then(|v| v.as_object().cloned()).unwrap_or_default() }

fn folder_row(r: &rusqlite::Row) -> rusqlite::Result<Folder> {
    Ok(Folder {
        id: r.get(0)?, parent_id: r.get(1)?, name: r.get(2)?, color: r.get(3)?, icon: r.get(4)?,
        defaults: json_object(&r.get::<_, String>(5)?), has_secret: r.get(6)?, sort: r.get(7)?, version: r.get(8)?,
    })
}

fn conn_row(r: &rusqlite::Row) -> rusqlite::Result<Connection> {
    Ok(Connection {
        id: r.get(0)?, folder_id: r.get(1)?, name: r.get(2)?,
        protocol: Protocol::parse(&r.get::<_, String>(3)?).unwrap_or(Protocol::Ssh),
        host: r.get(4)?, port: r.get::<_, Option<i64>>(5)?.map(|p| p as u16),
        options: json_object(&r.get::<_, String>(6)?),
        tags: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
        notes: r.get(8)?, icon: r.get(9)?, has_secret: r.get(10)?, sort: r.get(11)?, version: r.get(12)?,
    })
}

/// `path` with `suffix` appended to the file name (for SQLite's `-wal` and `-shm` side files).
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}
pub fn os_actor() -> String {
    std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_else(|_| "local".into())
}

impl Vault {
    pub fn create(path: &Path, name: &str, passphrase: &str) -> Result<Vault> {
        if path.exists() { return Err(StoreError::Invalid("a file already exists at that path".into())); }
        check_passphrase(passphrase)?;
        if let Some(p) = path.parent() { std::fs::create_dir_all(p)?; }
        let r = Self::create_new(path, name, passphrase);
        if r.is_err() {
            // Leave nothing behind, so the user can try again with the same path.
            for s in ["", "-wal", "-shm"] { let _ = std::fs::remove_file(with_suffix(path, s)); }
        }
        r
    }

    fn create_new(path: &Path, name: &str, passphrase: &str) -> Result<Vault> {
        let params = ok_crypto::calibrate();
        let kek = derive_kek(passphrase, &params)?;
        let vault_key = Key::random();
        let id = new_id();
        let wrapped = seal(&kek, vault_key.as_bytes(), &aad(&id, "wrapped_key"));
        let canary = seal(&vault_key, CANARY_PLAINTEXT, &aad(&id, "canary"));
        let mut db = Db::open(path)?;
        db.execute_batch(&format!("PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = {SCHEMA_VERSION}; PRAGMA journal_mode = WAL; {PRAGMAS}"))?;
        let tx = db.transaction()?;
        tx.execute_batch(SCHEMA)?;
        tx.execute("INSERT INTO workspace VALUES (?,?,?,?,?,?)",
            params![id, name, SCHEMA_VERSION, serde_json::to_string(&params)?, wrapped, now()])?;
        tx.execute("INSERT INTO settings VALUES ('canary', ?)", params![canary])?;
        tx.commit()?;
        restrict_permissions(path);
        let v = Vault { db, path: path.into(), id, name: name.into(), key: Some(vault_key), read_only: false, actor: os_actor() };
        v.db.busy_timeout(std::time::Duration::from_secs(5))?;
        v.audit("workspace.create", &v.id.clone(), json!({"name": name}))?;
        Ok(v)
    }

    /// Opens a vault file locked, or unlocked when `cached_key` passes the canary check.
    pub fn open(path: &Path, cached_key: Option<Key>) -> Result<Vault> {
        if !path.is_file() { return Err(StoreError::Storage(format!("{} was not found", path.display()))); }
        // A file that does not start with the SQLite header is not a vault; one that does, but cannot be read below, is a damaged vault.
        let mut head = [0u8; 16];
        let got = std::fs::File::open(path)?.read(&mut head)?;
        if got < 16 || &head != SQLITE_MAGIC { return Err(StoreError::NotAVault); }
        // Without SQLITE_OPEN_CREATE, so a wrong path never leaves an empty database behind.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let db = Db::open_with_flags(path, flags).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0)).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if app != APPLICATION_ID { return Err(StoreError::NotAVault); }
        // Cheap page-level check on every open: refuse to work on a damaged file instead of writing more into it.
        let quick: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0)).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        if quick != "ok" { return Err(StoreError::Corrupt(quick)); }
        let ver: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let read_only = ver > SCHEMA_VERSION;
        if ver < SCHEMA_VERSION {
            let stamp = Utc::now().format("%Y%m%d-%H%M%S");
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("vault");
            // VACUUM INTO includes pages still in the WAL file, which a plain file copy would miss.
            let dest = path.with_file_name(format!("{stem}.pre-migration-{stamp}.okvault"));
            db.execute("VACUUM INTO ?", params![dest.to_string_lossy()])?;
            restrict_permissions(&dest);
            db.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))?;
        }
        db.execute_batch(PRAGMAS)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        let (id, name): (String, String) = db.query_row("SELECT id, name FROM workspace", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| StoreError::NotAVault)?;
        let mut v = Vault { db, path: path.into(), id, name, key: None, read_only, actor: os_actor() };
        if let Some(k) = cached_key { let _ = v.unlock_with_key(k); }
        Ok(v)
    }

    fn check_canary(&self, key: &Key) -> bool {
        let blob: Option<String> = self.db.query_row("SELECT value FROM settings WHERE key='canary'", [], |r| r.get(0)).optional().ok().flatten();
        blob.and_then(|b| open(key, &b, &aad(&self.id, "canary")).ok()).as_deref() == Some(CANARY_PLAINTEXT)
    }

    pub fn unlock_with_key(&mut self, key: Key) -> Result<()> {
        if !self.check_canary(&key) { return Err(StoreError::WrongPassphrase); }
        self.key = Some(key);
        Ok(())
    }

    pub fn unlock(&mut self, passphrase: &str) -> Result<()> {
        let m = self.unlock_material()?;
        let key = m.derive(passphrase)?;
        self.unlock_with_key(key)
    }

    /// What is needed to derive the vault key from a passphrase. Lets callers run the slow KDF without holding a lock on the vault.
    pub fn unlock_material(&self) -> Result<UnlockMaterial> {
        let (kdf, wrapped): (String, String) = self.db.query_row("SELECT kdf_params, wrapped_key FROM workspace", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(UnlockMaterial { id: self.id.clone(), params: serde_json::from_str(&kdf)?, wrapped })
    }

    pub fn lock(&mut self) { self.key = None; }
    pub fn is_locked(&self) -> bool { self.key.is_none() }
    pub fn is_read_only(&self) -> bool { self.read_only }
    pub fn path(&self) -> &Path { &self.path }
    pub fn export_key(&self) -> Result<String> { Ok(self.key()?.to_base64()) }
    pub fn info(&self) -> WorkspaceInfo {
        WorkspaceInfo { id: self.id.clone(), name: self.name.clone(), path: self.path.display().to_string(), locked: self.is_locked(), read_only: self.read_only }
    }

    fn key(&self) -> Result<&Key> { self.key.as_ref().ok_or(StoreError::Locked) }
    fn writable(&self) -> Result<()> {
        self.key()?;
        if self.read_only { Err(StoreError::ReadOnly) } else { Ok(()) }
    }

    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        self.writable()?;
        check_passphrase(new)?;
        let (kdf, wrapped): (String, String) = self.db.query_row("SELECT kdf_params, wrapped_key FROM workspace", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let params: KdfParams = serde_json::from_str(&kdf)?;
        let kek = derive_kek(old, &params).map_err(|e| StoreError::Storage(e.to_string()))?;
        open(&kek, &wrapped, &aad(&self.id, "wrapped_key")).map_err(|_| StoreError::WrongPassphrase)?;
        let np = ok_crypto::calibrate();
        let nk = derive_kek(new, &np).map_err(|e| StoreError::Storage(e.to_string()))?;
        let rewrapped = seal(&nk, self.key()?.as_bytes(), &aad(&self.id, "wrapped_key"));
        // Prove the new passphrase works before committing: re-derive from the stored parameters and unwrap. A failure rolls back and leaves the old passphrase in force.
        let id = self.id.clone();
        let vault_key = self.key()?.clone();
        self.atomic(|v| {
            v.db.execute("UPDATE workspace SET kdf_params=?, wrapped_key=?", params![serde_json::to_string(&np)?, rewrapped])?;
            let m = v.unlock_material()?;
            let check = m.derive(new).map_err(|_| StoreError::Storage("the new passphrase could not be verified; nothing was changed".into()))?;
            if check.as_bytes() != vault_key.as_bytes() { return Err(StoreError::Storage("the new passphrase could not be verified; nothing was changed".into())); }
            v.audit("workspace.passphrase", &id, json!({}))
        })
    }

    pub fn rename(&mut self, name: &str) -> Result<()> {
        self.writable()?;
        self.db.execute("UPDATE workspace SET name=?", params![name])?;
        self.name = name.into();
        Ok(())
    }

    // ------------------------------------------------------------ audit

    pub fn audit(&self, action: &str, target: &str, detail: Value) -> Result<()> {
        if self.read_only { return Ok(()); }
        self.db.execute("INSERT INTO audit_log VALUES (?,?,?,?,?,?)",
            params![new_id(), now(), self.actor, action, target, detail.to_string()])?;
        Ok(())
    }

    pub fn audit_list(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let mut st = self.db.prepare("SELECT id, at, actor, action, target_id, detail FROM audit_log ORDER BY at DESC, id DESC LIMIT ?")?;
        let rows = st.query_map(params![limit as i64], |r| {
            let d: String = r.get(5)?;
            Ok(AuditEntry { id: r.get(0)?, at: r.get(1)?, actor: r.get(2)?, action: r.get(3)?, target_id: r.get(4)?, detail: serde_json::from_str(&d).unwrap_or(Value::Null) })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ------------------------------------------------------------ snapshot

    pub fn snapshot(&self) -> Result<Snapshot> {
        self.key()?;
        let mut snap = Snapshot::default();
        let mut st = self.db.prepare(&format!("SELECT {FOLDER_COLS} FROM folders"))?;
        snap.folders = st.query_map([], folder_row)?.collect::<std::result::Result<_, _>>()?;
        let mut st = self.db.prepare(&format!("SELECT {CONN_COLS} FROM connections"))?;
        snap.connections = st.query_map([], conn_row)?.collect::<std::result::Result<_, _>>()?;
        let mut st = self.db.prepare("SELECT id,name,spec,chain,version FROM tunnels")?;
        snap.tunnels = st.query_map([], |r| {
            let spec: Value = serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null);
            Ok(TunnelProfile {
                id: r.get(0)?, name: r.get(1)?,
                chain: serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default(),
                forwards: serde_json::from_value(spec.get("forwards").cloned().unwrap_or(json!([]))).unwrap_or_default(),
                auto_start: spec.get("auto_start").and_then(Value::as_bool).unwrap_or(false),
                version: r.get(4)?,
            })
        })?.collect::<std::result::Result<_, _>>()?;
        let mut st = self.db.prepare("SELECT id,name,spec,version FROM terminal_profiles")?;
        snap.terminal_profiles = st.query_map([], |r| Ok(TerminalProfile {
            id: r.get(0)?, name: r.get(1)?, spec: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null), version: r.get(3)?,
        }))?.collect::<std::result::Result<_, _>>()?;
        Ok(snap)
    }

    // ------------------------------------------------------------ saves

    fn check_cycle(&self, id: &str, parent: Option<&str>) -> Result<()> {
        let mut cur = parent.map(str::to_string);
        for _ in 0..4096 {
            let Some(c) = cur else { return Ok(()) };
            if c == id { return Err(StoreError::Invalid("A folder cannot be moved into itself".into())); }
            cur = self.db.query_row("SELECT parent_id FROM folders WHERE id=?", params![c], |r| r.get(0)).optional()?.flatten();
        }
        Ok(())
    }

    /// One folder by id (a single-row query, so bulk saves stay linear).
    pub fn folder_get(&self, id: &str) -> Result<Option<Folder>> {
        self.key()?;
        Ok(self.db.query_row(&format!("SELECT {FOLDER_COLS} FROM folders WHERE id=?"), params![id], folder_row).optional()?)
    }
    /// One connection by id.
    pub fn conn_get(&self, id: &str) -> Result<Option<Connection>> {
        self.key()?;
        Ok(self.db.query_row(&format!("SELECT {CONN_COLS} FROM connections WHERE id=?"), params![id], conn_row).optional()?)
    }

    /// Runs `f` in one transaction: all of its writes land, or none do.
    pub fn atomic<T>(&self, f: impl FnOnce(&Vault) -> Result<T>) -> Result<T> {
        // Already inside an outer transaction: join it instead of failing on a nested BEGIN.
        if !self.db.is_autocommit() { return f(self); }
        let tx = self.db.unchecked_transaction()?;
        let out = f(self)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn folder_save(&self, mut f: Folder) -> Result<Folder> {
        self.writable()?;
        f.name = f.name.trim().to_string();
        if f.name.is_empty() { return Err(StoreError::Invalid("folder name is required".into())); }
        self.check_cycle(&f.id, f.parent_id.as_deref())?;
        let before = self.folder_get(&f.id)?;
        let defaults = serde_json::to_string(&f.defaults)?;
        if f.version == 0 {
            self.db.execute("INSERT INTO folders (id,parent_id,name,color,icon,defaults,sort,version) VALUES (?,?,?,?,?,?,?,1)",
                params![f.id, f.parent_id, f.name, f.color, f.icon, defaults, f.sort])?;
            f.version = 1;
            self.audit("folder.create", &f.id, json!({"after": f}))?;
        } else {
            let n = self.db.execute("UPDATE folders SET parent_id=?,name=?,color=?,icon=?,defaults=?,sort=?,version=version+1 WHERE id=? AND version=?",
                params![f.parent_id, f.name, f.color, f.icon, defaults, f.sort, f.id, f.version])?;
            if n == 0 {
                return Err(match before { Some(cur) => StoreError::Conflict(serde_json::to_value(cur)?), None => StoreError::NotFound });
            }
            f.version += 1;
            self.audit("folder.edit", &f.id, json!({"before": before, "after": f}))?;
        }
        f.has_secret = self.db.query_row("SELECT secret_blob IS NOT NULL FROM folders WHERE id=?", params![f.id], |r| r.get(0))?;
        Ok(f)
    }

    pub fn conn_save(&self, mut c: Connection) -> Result<Connection> {
        self.writable()?;
        c.name = c.name.trim().to_string();
        if c.name.is_empty() { return Err(StoreError::Invalid("connection name is required".into())); }
        let before = self.conn_get(&c.id)?;
        let (opts, tags) = (serde_json::to_string(&c.options)?, serde_json::to_string(&c.tags)?);
        if c.version == 0 {
            self.db.execute("INSERT INTO connections (id,folder_id,name,protocol,host,port,options,tags,notes,icon,sort,version) VALUES (?,?,?,?,?,?,?,?,?,?,?,1)",
                params![c.id, c.folder_id, c.name, c.protocol.as_str(), c.host, c.port.map(i64::from), opts, tags, c.notes, c.icon, c.sort])?;
            c.version = 1;
            self.audit("connection.create", &c.id, json!({"after": c}))?;
        } else {
            let n = self.db.execute("UPDATE connections SET folder_id=?,name=?,protocol=?,host=?,port=?,options=?,tags=?,notes=?,icon=?,sort=?,version=version+1 WHERE id=? AND version=?",
                params![c.folder_id, c.name, c.protocol.as_str(), c.host, c.port.map(i64::from), opts, tags, c.notes, c.icon, c.sort, c.id, c.version])?;
            if n == 0 {
                return Err(match before { Some(cur) => StoreError::Conflict(serde_json::to_value(cur)?), None => StoreError::NotFound });
            }
            c.version += 1;
            self.audit("connection.edit", &c.id, json!({"before": before, "after": c}))?;
        }
        c.has_secret = self.db.query_row("SELECT secret_blob IS NOT NULL FROM connections WHERE id=?", params![c.id], |r| r.get(0))?;
        Ok(c)
    }

    pub fn folder_delete(&self, id: &str) -> Result<()> {
        self.writable()?;
        let snap = self.snapshot()?;
        let before = snap.folder(id).cloned();
        // Record what the cascade removes, so the audit log shows every connection that went with the folder.
        let inside = |fid: Option<&str>| snap.ancestors(fid).iter().any(|a| a.id == id);
        let folders: Vec<&str> = snap.folders.iter().filter(|f| f.id != id && inside(Some(&f.id))).map(|f| f.id.as_str()).collect();
        let conns: Vec<Value> = snap.connections.iter().filter(|c| inside(c.folder_id.as_deref()))
            .map(|c| json!({"id": c.id, "name": c.name, "host": c.host})).collect();
        self.atomic(|v| {
            v.db.execute("DELETE FROM folders WHERE id=?", params![id])?;
            v.audit("folder.delete", id, json!({"before": before, "removed_folders": folders, "removed_connections": conns}))
        })
    }

    pub fn conn_delete(&self, id: &str) -> Result<()> {
        self.writable()?;
        let before = self.conn_get(id)?;
        self.db.execute("DELETE FROM connections WHERE id=?", params![id])?;
        self.audit("connection.delete", id, json!({"before": before}))
    }

    // ------------------------------------------------------------ secrets

    fn table(owner: &str) -> Result<&'static str> {
        match owner { "folder" => Ok("folders"), "connection" => Ok("connections"), _ => Err(StoreError::Invalid("unknown owner kind".into())) }
    }

    /// The record's own stored secret (no inheritance). Not audited here; callers audit reveal/copy.
    pub fn secret_get(&self, owner: &str, id: &str) -> Result<Secret> {
        let key = self.key()?;
        let blob: Option<String> = self.db
            .query_row(&format!("SELECT secret_blob FROM {} WHERE id=?", Self::table(owner)?), params![id], |r| r.get(0))
            .optional()?.ok_or(StoreError::NotFound)?;
        match blob {
            None => Ok(Secret::default()),
            Some(b) => Ok(serde_json::from_slice(&open(key, &b, &aad(id, "secret"))?)?),
        }
    }

    pub fn secret_set(&self, owner: &str, id: &str, secret: Option<Secret>) -> Result<()> {
        self.writable()?;
        let key = self.key()?;
        let s = secret.map(Secret::normalized).filter(|s| !s.is_empty());
        let cleared = s.is_none();
        let blob = match &s { None => None, Some(s) => Some(seal(key, &serde_json::to_vec(s)?, &aad(id, "secret"))) };
        let n = self.db.execute(&format!("UPDATE {} SET secret_blob=? WHERE id=?", Self::table(owner)?), params![blob, id])?;
        if n == 0 { return Err(StoreError::NotFound); }
        self.audit("secret.change", id, json!({"owner": owner, "cleared": cleared}))
    }

    /// Patch: Some(Some(v)) sets, Some(None) clears, absent leaves unchanged.
    pub fn secret_patch(&self, owner: &str, id: &str, patch: &serde_json::Map<String, Value>) -> Result<()> {
        let mut s = self.secret_get(owner, id)?;
        for f in SECRET_FIELDS {
            match patch.get(f) {
                Some(Value::String(v)) => s.set(f, Some(v.clone())),
                Some(Value::Null) => s.set(f, None),
                _ => {}
            }
        }
        self.secret_set(owner, id, Some(s))
    }

    /// Effective secret as a connection would see it: own fields, then nearest ancestor first.
    pub fn secret_effective(&self, snap: &Snapshot, conn_id: &str) -> Result<Secret> {
        let c = snap.connection(conn_id).ok_or(StoreError::NotFound)?;
        let mut s = self.secret_get("connection", conn_id)?;
        for f in snap.ancestors(c.folder_id.as_deref()) {
            s.inherit_from(&self.secret_get("folder", &f.id)?);
        }
        Ok(s)
    }

    /// Where each field comes from, without revealing secret values.
    pub fn secret_summary(&self, snap: &Snapshot, owner: &str, id: &str) -> Result<Value> {
        let own = self.secret_get(owner, id)?;
        let start = if owner == "folder" { snap.folder(id).and_then(|f| f.parent_id.clone()) } else { snap.connection(id).and_then(|c| c.folder_id.clone()) };
        let chain = snap.ancestors(start.as_deref());
        let mut out = serde_json::Map::new();
        for f in SECRET_FIELDS {
            let show_value = matches!(f, "username" | "domain");
            if let Some(v) = own.get(f) {
                out.insert(f.into(), json!({"own": true, "inherited_from": null, "value": show_value.then(|| v.clone())}));
                continue;
            }
            let mut found = Value::Null;
            for a in &chain {
                if let Some(v) = self.secret_get("folder", &a.id)?.get(f) {
                    found = json!({"own": false, "inherited_from": a.name, "value": show_value.then(|| v.clone())});
                    break;
                }
            }
            out.insert(f.into(), if found.is_null() { json!({"own": false, "inherited_from": null, "value": null}) } else { found });
        }
        Ok(Value::Object(out))
    }

    // ------------------------------------------------------------ tunnels & profiles

    pub fn tunnel_save(&self, mut t: TunnelProfile) -> Result<TunnelProfile> {
        self.writable()?;
        let spec = serde_json::to_string(&json!({"forwards": t.forwards, "auto_start": t.auto_start}))?;
        let chain = serde_json::to_string(&t.chain)?;
        if t.version == 0 {
            self.db.execute("INSERT INTO tunnels (id,name,kind,spec,chain,version) VALUES (?,?,'profile',?,?,1)", params![t.id, t.name, spec, chain])?;
            t.version = 1;
        } else {
            let n = self.db.execute("UPDATE tunnels SET name=?,spec=?,chain=?,version=version+1 WHERE id=? AND version=?", params![t.name, spec, chain, t.id, t.version])?;
            if n == 0 {
                let cur = self.snapshot()?.tunnels.into_iter().find(|x| x.id == t.id);
                return Err(match cur { Some(c) => StoreError::Conflict(serde_json::to_value(c)?), None => StoreError::NotFound });
            }
            t.version += 1;
        }
        self.audit("tunnel.save", &t.id, json!({"after": t}))?;
        Ok(t)
    }
    pub fn tunnel_delete(&self, id: &str) -> Result<()> {
        self.writable()?;
        self.db.execute("DELETE FROM tunnels WHERE id=?", params![id])?;
        self.audit("tunnel.delete", id, json!({}))
    }
    pub fn profile_save(&self, mut p: TerminalProfile) -> Result<TerminalProfile> {
        self.writable()?;
        let spec = serde_json::to_string(&p.spec)?;
        if p.version == 0 {
            self.db.execute("INSERT INTO terminal_profiles VALUES (?,?,?,1)", params![p.id, p.name, spec])?;
            p.version = 1;
        } else {
            let n = self.db.execute("UPDATE terminal_profiles SET name=?,spec=?,version=version+1 WHERE id=? AND version=?", params![p.name, spec, p.id, p.version])?;
            if n == 0 {
                let cur = self.snapshot()?.terminal_profiles.into_iter().find(|x| x.id == p.id);
                return Err(match cur { Some(c) => StoreError::Conflict(serde_json::to_value(c)?), None => StoreError::NotFound });
            }
            p.version += 1;
        }
        self.audit("profile.save", &p.id, json!({"name": p.name}))?;
        Ok(p)
    }
    pub fn profile_delete(&self, id: &str) -> Result<()> {
        self.writable()?;
        self.db.execute("DELETE FROM terminal_profiles WHERE id=?", params![id])?;
        self.audit("profile.delete", id, json!({}))
    }

    // ------------------------------------------------------------ host keys

    pub fn hostkeys(&self) -> Result<Vec<HostKey>> {
        let mut st = self.db.prepare("SELECT host,port,key_type,fingerprint,first_seen,trusted_by FROM host_keys ORDER BY host, port")?;
        let rows = st.query_map([], |r| Ok(HostKey { host: r.get(0)?, port: r.get::<_, i64>(1)? as u16, key_type: r.get(2)?, fingerprint: r.get(3)?, first_seen: r.get(4)?, trusted_by: r.get(5)? }))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
    pub fn hostkey_trust(&self, host: &str, port: u16, key_type: &str, fp: &str) -> Result<()> {
        self.writable()?;
        let host = host.to_lowercase();
        self.db.execute("INSERT OR REPLACE INTO host_keys VALUES (?,?,?,?,?,?)", params![host, port, key_type, fp, now(), self.actor])?;
        self.audit("hostkey.trust", &format!("{host}:{port}"), json!({"key_type": key_type, "fingerprint": fp}))
    }
    pub fn hostkey_delete(&self, host: &str, port: u16, key_type: &str) -> Result<()> {
        self.writable()?;
        let host = host.to_lowercase();
        self.db.execute("DELETE FROM host_keys WHERE host=? AND port=? AND key_type=?", params![host, port, key_type])?;
        self.audit("hostkey.remove", &format!("{host}:{port}"), json!({"key_type": key_type}))
    }

    // ------------------------------------------------------------ verify and export

    /// Checks the file end to end: SQLite's integrity check, then (when unlocked) that the canary and every sealed secret decrypt and authenticate.
    pub fn verify(&self) -> Result<VerifyReport> {
        let database_problems = integrity_problems(&self.db)?;
        let mut r = VerifyReport { database_problems, key_ok: false, secrets_checked: 0, secret_failures: vec![], secrets_verified: false };
        let Some(key) = self.key.as_ref() else { return Ok(r) };
        r.secrets_verified = true;
        r.key_ok = self.check_canary(key);
        for (table, label) in [("folders", "folder"), ("connections", "connection")] {
            let mut st = self.db.prepare(&format!("SELECT id, name, secret_blob FROM {table} WHERE secret_blob IS NOT NULL"))?;
            let rows: Vec<(String, String, String)> = st.query_map([], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)))?.collect::<std::result::Result<_, _>>()?;
            for (id, name, blob) in rows {
                r.secrets_checked += 1;
                let good = open(key, &blob, &aad(&id, "secret")).ok().and_then(|b| serde_json::from_slice::<Secret>(&b).ok()).is_some();
                if !good { r.secret_failures.push(format!("{label} '{name}' ({id})")); }
            }
        }
        Ok(r)
    }

    /// Writes every connection as one CSV row and returns how many were written. Folder credentials are folded into the rows they apply to, since a flat file cannot express inheritance.
    /// With `include_passwords` the file holds PLAINTEXT passwords. Private keys and key passphrases are never exported.
    pub fn export_csv<W: std::io::Write>(&self, out: W, include_passwords: bool) -> Result<usize> {
        self.key()?;
        let snap = self.snapshot()?;
        let mut conns: Vec<&Connection> = snap.connections.iter().collect();
        conns.sort_by_cached_key(|c| (snap.folder_path(c.folder_id.as_deref()).to_lowercase(), c.sort, c.name.to_lowercase()));
        let mut w = csv::WriterBuilder::new().terminator(csv::Terminator::CRLF).from_writer(out);
        w.write_record(CSV_COLUMNS).map_err(|e| StoreError::Storage(e.to_string()))?;
        for c in &conns {
            let s = self.secret_effective(&snap, &c.id)?;
            let rec = [
                c.name.clone(), c.host.clone(), c.effective_port().to_string(), c.protocol.as_str().to_string(),
                s.username.clone().unwrap_or_default(),
                if include_passwords { s.password.clone().unwrap_or_default() } else { String::new() },
                s.domain.clone().unwrap_or_default(),
                snap.folder_path(c.folder_id.as_deref()), c.tags.join(";"), c.notes.clone(),
            ];
            w.write_record(&rec).map_err(|e| StoreError::Storage(e.to_string()))?;
        }
        w.flush()?;
        self.audit("export.csv", &self.id.clone(), json!({"connections": conns.len(), "passwords": include_passwords}))?;
        Ok(conns.len())
    }

    // ------------------------------------------------------------ backup

    /// VACUUM INTO a new file; safe while open.
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        if let Some(p) = dest.parent() { std::fs::create_dir_all(p)?; }
        self.db.execute("VACUUM INTO ?", params![dest.to_string_lossy()])?;
        restrict_permissions(dest);
        // A backup nobody has checked is only a hope: reopen it and run SQLite's full integrity check before calling it a backup.
        if let Err(e) = check_file_integrity(dest) {
            let _ = std::fs::remove_file(dest);
            return Err(e);
        }
        Ok(())
    }

    /// Timestamped backup under `<config>/backups/<id>/`, pruned to `keep` newest (0 = off).
    pub fn backup_rotating(&self, config_dir: &Path, keep: usize) -> Result<Option<PathBuf>> {
        if keep == 0 { return Ok(None); }
        let dir = config_dir.join("backups").join(&self.id);
        // Millisecond names: two backups in the same second would otherwise collide (VACUUM INTO refuses an existing file).
        let file = dir.join(format!("{}.okvault", Utc::now().format("%Y%m%d-%H%M%S-%3f")));
        self.backup_to(&file)?;
        let mut all: Vec<_> = std::fs::read_dir(&dir)?.filter_map(|e| e.ok()).map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "okvault")).collect();
        all.sort();
        while all.len() > keep { let _ = std::fs::remove_file(all.remove(0)); }
        Ok(Some(dir))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_vault(dir: &Path) -> Vault { Vault::create(&dir.join("t.okvault"), "T", "correct horse").unwrap() }

    #[test]
    fn create_lock_unlock_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let mut v = fast_vault(d.path());
        let f = v.folder_save(Folder { id: new_id(), parent_id: None, name: "Example".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        v.secret_set("folder", &f.id, Some(Secret::default().with("username", "root").with("password", "pw"))).unwrap();
        v.lock();
        assert!(matches!(v.snapshot(), Err(StoreError::Locked)));
        drop(v);
        let mut v = Vault::open(&d.path().join("t.okvault"), None).unwrap();
        assert!(v.is_locked());
        assert!(matches!(v.unlock("nope"), Err(StoreError::WrongPassphrase)));
        v.unlock("correct horse").unwrap();
        assert_eq!(v.secret_get("folder", &f.id).unwrap().password.as_deref(), Some("pw"));
        assert!(v.folder_get(&f.id).unwrap().unwrap().has_secret);
        let k = v.export_key().unwrap();
        let v2 = Vault::open(&d.path().join("t.okvault"), Some(Key::from_base64(&k).unwrap())).unwrap();
        assert!(!v2.is_locked());
    }

    #[test]
    fn version_conflicts_and_cycles() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let a = v.folder_save(Folder { id: new_id(), parent_id: None, name: "a".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        let b = v.folder_save(Folder { id: new_id(), parent_id: Some(a.id.clone()), name: "b".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        let mut stale = a.clone();
        v.folder_save(Folder { name: "a2".into(), ..a.clone() }).unwrap();
        stale.name = "mine".into();
        assert!(matches!(v.folder_save(stale), Err(StoreError::Conflict(_))));
        assert!(v.folder_save(Folder { parent_id: Some(b.id.clone()), ..v.folder_get(&a.id).unwrap().unwrap() }).is_err());
        assert!(matches!(v.folder_save(Folder { name: " ".into(), ..b }), Err(StoreError::Invalid(_))));
    }

    #[test]
    fn secrets_inherit_and_cascade() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let f = v.folder_save(Folder { id: new_id(), parent_id: None, name: "F".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        let c = v.conn_save(Connection { id: new_id(), folder_id: Some(f.id.clone()), name: "c".into(), protocol: Protocol::Ssh, host: "h".into(), port: None, options: Default::default(), tags: vec![], notes: "".into(), icon: None, has_secret: false, sort: 0, version: 0 }).unwrap();
        v.secret_set("folder", &f.id, Some(Secret::default().with("username", "fu").with("password", "fp"))).unwrap();
        let patch = json!({"username": "me"}); 
        v.secret_patch("connection", &c.id, patch.as_object().unwrap()).unwrap();
        let snap = v.snapshot().unwrap();
        let eff = v.secret_effective(&snap, &c.id).unwrap();
        assert_eq!((eff.username.as_deref(), eff.password.as_deref()), (Some("me"), Some("fp")));
        let sum = v.secret_summary(&snap, "connection", &c.id).unwrap();
        assert_eq!(sum["password"]["inherited_from"], "F");
        assert!(sum["password"]["value"].is_null());
        v.secret_patch("connection", &c.id, json!({"username": null}).as_object().unwrap()).unwrap();
        assert!(!v.conn_get(&c.id).unwrap().unwrap().has_secret);
        v.folder_delete(&f.id).unwrap();
        assert!(v.conn_get(&c.id).unwrap().is_none());
        let log = v.audit_list(100).unwrap();
        assert!(log.iter().any(|e| e.action == "secret.change"));
        assert!(!serde_json::to_string(&log).unwrap().contains("fp"));
    }

    #[test]
    fn ciphertext_not_portable_between_rows() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let mk = |n: &str| v.folder_save(Folder { id: new_id(), parent_id: None, name: n.into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        let (a, b) = (mk("a"), mk("b"));
        v.secret_set("folder", &a.id, Some(Secret::default().with("password", "x"))).unwrap();
        v.db.execute("UPDATE folders SET secret_blob=(SELECT secret_blob FROM folders WHERE id=?) WHERE id=?", params![a.id, b.id]).unwrap();
        assert!(v.secret_get("folder", &b.id).is_err());
    }

    #[test]
    fn backups_rotate_and_hostkeys() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        v.hostkey_trust("Example.COM", 22, "ssh-ed25519", "SHA256:abc").unwrap();
        assert_eq!(v.hostkeys().unwrap()[0].host, "example.com");
        v.hostkey_delete("example.com", 22, "ssh-ed25519").unwrap();
        assert!(v.hostkeys().unwrap().is_empty());
        assert!(v.backup_rotating(d.path(), 0).unwrap().is_none());
        let dir = v.backup_rotating(d.path(), 1).unwrap().unwrap();
        assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
        assert!(matches!(Vault::open(&d.path().join("missing"), None), Err(_)));
        assert!(!d.path().join("missing").exists(), "opening a missing path must not create a file");
        v.backup_rotating(d.path(), 5).unwrap();
        v.backup_rotating(d.path(), 5).unwrap();
    }

    fn folder(name: &str, parent: Option<String>) -> Folder {
        Folder { id: new_id(), parent_id: parent, name: name.into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }
    }
    fn conn(name: &str, folder: Option<String>) -> Connection {
        Connection { id: new_id(), folder_id: folder, name: name.into(), protocol: Protocol::Ssh, host: "h".into(), port: None, options: Default::default(), tags: vec![], notes: "".into(), icon: None, has_secret: false, sort: 0, version: 0 }
    }

    #[test]
    fn atomic_rolls_back_and_nests() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let f = folder("keep", None);
        let r: Result<()> = v.atomic(|v| {
            v.folder_save(f.clone())?;
            v.atomic(|v| v.conn_save(conn("inner", None)).map(|_| ()))?;
            v.folder_save(f.clone()).map(|_| ()) // same id again: fails
        });
        assert!(r.is_err());
        let snap = v.snapshot().unwrap();
        assert!(snap.folders.iter().all(|x| x.name != "keep"));
        assert!(snap.connections.iter().all(|x| x.name != "inner"));
    }

    #[test]
    fn delete_audit_lists_cascaded_connections() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let top = v.folder_save(folder("top", None)).unwrap();
        let sub = v.folder_save(folder("sub", Some(top.id.clone()))).unwrap();
        let c = v.conn_save(conn("deep", Some(sub.id.clone()))).unwrap();
        v.folder_delete(&top.id).unwrap();
        let log = v.audit_list(10).unwrap();
        let e = log.iter().find(|e| e.action == "folder.delete").unwrap();
        assert_eq!(e.detail["removed_connections"][0]["id"], c.id.as_str());
        assert_eq!(e.detail["removed_folders"][0], sub.id.as_str());
    }

    #[test]
    fn tunnel_and_profile_conflicts() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let t = v.tunnel_save(TunnelProfile { id: new_id(), name: "t".into(), chain: vec![], forwards: vec![], auto_start: false, version: 0 }).unwrap();
        v.tunnel_save(TunnelProfile { name: "t2".into(), ..t.clone() }).unwrap();
        assert!(matches!(v.tunnel_save(t), Err(StoreError::Conflict(_))));
        let p = v.profile_save(TerminalProfile { id: new_id(), name: "p".into(), spec: Value::Null, version: 0 }).unwrap();
        v.profile_save(TerminalProfile { name: "p2".into(), ..p.clone() }).unwrap();
        assert!(matches!(v.profile_save(p), Err(StoreError::Conflict(_))));
    }

    #[test]
    fn unlock_material_and_empty_passphrase() {
        let d = tempfile::tempdir().unwrap();
        let mut v = fast_vault(d.path());
        assert!(matches!(v.change_passphrase("correct horse", ""), Err(StoreError::Invalid(_))));
        let m = v.unlock_material().unwrap();
        assert!(matches!(m.derive("nope"), Err(StoreError::WrongPassphrase)));
        let k = m.derive("correct horse").unwrap();
        v.lock();
        v.unlock_with_key(k).unwrap();
        assert!(!v.is_locked());
    }

    fn new_conn(v: &Vault, folder: Option<&str>, name: &str, host: &str) -> Connection {
        v.conn_save(Connection { id: new_id(), folder_id: folder.map(String::from), name: name.into(), protocol: Protocol::Ssh, host: host.into(), port: None, options: Default::default(), tags: vec!["a".into(), "b".into()], notes: "line1\nsays \"hi\", ok".into(), icon: None, has_secret: false, sort: 0, version: 0 }).unwrap()
    }

    #[test]
    fn passphrase_minimum_and_change_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(Vault::create(&d.path().join("s.okvault"), "T", "short"), Err(StoreError::Invalid(_))));
        assert!(!d.path().join("s.okvault").exists());
        let mut v = fast_vault(d.path());
        assert!(matches!(v.change_passphrase("correct horse", "1234567"), Err(StoreError::Invalid(_))));
        assert!(matches!(v.change_passphrase("wrong one", "a new passphrase"), Err(StoreError::WrongPassphrase)));
        v.change_passphrase("correct horse", "a new passphrase").unwrap();
        drop(v);
        let mut v = Vault::open(&d.path().join("t.okvault"), None).unwrap();
        assert!(matches!(v.unlock("correct horse"), Err(StoreError::WrongPassphrase)));
        v.unlock("a new passphrase").unwrap();
        assert!(v.verify().unwrap().is_ok());
    }

    #[test]
    fn tampered_wrapped_key_or_canary_never_unlocks() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("t.okvault");
        drop(fast_vault(d.path()));
        let flip = |sql: &str| {
            let db = Db::open(&path).unwrap();
            let (col, table, key) = if sql == "wrapped" { ("wrapped_key", "workspace", "") } else { ("value", "settings", "WHERE key='canary'") };
            let cur: String = db.query_row(&format!("SELECT {col} FROM {table} {key}"), [], |r| r.get(0)).unwrap();
            // Replace a character in the middle of the base64 text with a different valid one.
            let mut b: Vec<u8> = cur.into_bytes();
            let i = b.len() / 2;
            b[i] = if b[i] == b'A' { b'B' } else { b'A' };
            db.execute(&format!("UPDATE {table} SET {col}=?1 {key}"), params![String::from_utf8(b).unwrap()]).unwrap();
        };
        flip("wrapped");
        let mut v = Vault::open(&path, None).unwrap();
        assert!(matches!(v.unlock("correct horse"), Err(StoreError::WrongPassphrase)));
        drop(v);
        // Fresh vault: tamper only with the canary. The key unwraps, but the canary check must still refuse.
        let d2 = tempfile::tempdir().unwrap();
        let path2 = d2.path().join("t.okvault");
        let v = Vault::create(&path2, "T", "correct horse").unwrap();
        let k = v.export_key().unwrap();
        drop(v);
        let db = Db::open(&path2).unwrap();
        db.execute("UPDATE settings SET value='xc20p:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE key='canary'", []).unwrap();
        drop(db);
        let mut v = Vault::open(&path2, None).unwrap();
        assert!(v.unlock_with_key(Key::from_base64(&k).unwrap()).is_err());
    }

    #[test]
    fn verify_detects_a_damaged_secret() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let c = new_conn(&v, None, "web", "10.0.0.1");
        v.secret_set("connection", &c.id, Some(Secret::default().with("password", "pw"))).unwrap();
        let r = v.verify().unwrap();
        assert!(r.is_ok() && r.key_ok && r.secrets_checked == 1, "{r:?}");
        let blob: String = v.db.query_row("SELECT secret_blob FROM connections WHERE id=?", params![c.id], |r| r.get(0)).unwrap();
        let mut b = blob.into_bytes();
        let i = b.len() - 3;
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        v.db.execute("UPDATE connections SET secret_blob=? WHERE id=?", params![String::from_utf8(b).unwrap(), c.id]).unwrap();
        let r = v.verify().unwrap();
        assert!(!r.is_ok());
        assert_eq!(r.secret_failures.len(), 1);
        assert!(r.secret_failures[0].contains("web"));
        assert!(v.secret_get("connection", &c.id).is_err());
    }

    #[test]
    fn locked_vault_verifies_structure_only() {
        let d = tempfile::tempdir().unwrap();
        let mut v = fast_vault(d.path());
        v.lock();
        let r = v.verify().unwrap();
        assert!(r.database_problems.is_empty() && !r.secrets_verified && r.is_ok());
    }

    #[test]
    fn damaged_and_foreign_files_are_refused_with_the_right_error() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("t.okvault");
        drop(fast_vault(d.path()));
        // Not SQLite at all.
        let junk = d.path().join("junk.okvault");
        std::fs::write(&junk, b"this is a text file, not a vault").unwrap();
        assert!(matches!(Vault::open(&junk, None), Err(StoreError::NotAVault)));
        std::fs::write(d.path().join("empty.okvault"), b"").unwrap();
        assert!(matches!(Vault::open(&d.path().join("empty.okvault"), None), Err(StoreError::NotAVault)));
        // A valid vault with its pages overwritten with garbage after the header.
        let mut bytes = std::fs::read(&path).unwrap();
        let n = bytes.len();
        for b in bytes[4096..n].iter_mut().step_by(7) { *b ^= 0xA5; }
        let bad = d.path().join("bad.okvault");
        std::fs::write(&bad, &bytes).unwrap();
        assert!(matches!(Vault::open(&bad, None), Err(StoreError::Corrupt(_))), "a vault with damaged pages must not open");
        // Truncated mid-page.
        let cut = d.path().join("cut.okvault");
        std::fs::write(&cut, &std::fs::read(&path).unwrap()[..6000]).unwrap();
        assert!(matches!(Vault::open(&cut, None), Err(StoreError::Corrupt(_))));
        // A vault of some other application is not a vault.
        let other = d.path().join("other.db");
        { let db = Db::open(&other).unwrap(); db.execute_batch("CREATE TABLE x(a); PRAGMA application_id = 12345;").unwrap(); }
        assert!(matches!(Vault::open(&other, None), Err(StoreError::NotAVault)));
    }

    #[test]
    fn backups_are_verified_and_private() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        new_conn(&v, None, "web", "10.0.0.1");
        let dest = d.path().join("b").join("copy.okvault");
        v.backup_to(&dest).unwrap();
        let mut copy = Vault::open(&dest, None).unwrap();
        copy.unlock("correct horse").unwrap();
        assert_eq!(copy.snapshot().unwrap().connections.len(), 1);
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&dest).unwrap().permissions().mode() & 0o077, 0); assert_eq!(std::fs::metadata(d.path().join("t.okvault")).unwrap().permissions().mode() & 0o077, 0); }
    }

    #[test]
    fn csv_export_escapes_inherits_and_guards_passwords() {
        let d = tempfile::tempdir().unwrap();
        let v = fast_vault(d.path());
        let f = v.folder_save(Folder { id: new_id(), parent_id: None, name: "Prod".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        let g = v.folder_save(Folder { id: new_id(), parent_id: Some(f.id.clone()), name: "Web".into(), color: None, icon: None, defaults: Default::default(), has_secret: false, sort: 0, version: 0 }).unwrap();
        v.secret_set("folder", &f.id, Some(Secret::default().with("username", "admin").with("password", "p,\"w\"").with("private_key", "KEYDATA").with("key_passphrase", "KP"))).unwrap();
        let c = new_conn(&v, Some(&g.id), "w1", "10.0.0.2");
        new_conn(&v, None, "root-level", "10.0.0.3");
        v.secret_patch("connection", &c.id, json!({"username": "me"}).as_object().unwrap()).unwrap();
        let mut buf = vec![];
        assert_eq!(v.export_csv(&mut buf, true).unwrap(), 2);
        let text = String::from_utf8(buf).unwrap();
        assert!(!text.contains("KEYDATA") && !text.contains("KP\r"), "private keys must never be exported");
        let mut rdr = csv::Reader::from_reader(text.as_bytes());
        assert_eq!(rdr.headers().unwrap().iter().collect::<Vec<_>>(), CSV_COLUMNS);
        let rows: Vec<csv::StringRecord> = rdr.records().map(|r| r.unwrap()).collect();
        assert_eq!(rows.len(), 2);
        let w1 = rows.iter().find(|r| &r[0] == "w1").unwrap();
        assert_eq!((&w1[1], &w1[2], &w1[3], &w1[4], &w1[5], &w1[7], &w1[8]), ("10.0.0.2", "22", "ssh", "me", "p,\"w\"", "Prod/Web", "a;b"));
        assert_eq!(&w1[9], "line1\nsays \"hi\", ok");
        let root = rows.iter().find(|r| &r[0] == "root-level").unwrap();
        assert_eq!((&root[4], &root[5], &root[7]), ("", "", ""));
        // Without passwords the password column is empty and the secret never appears.
        let mut buf = vec![];
        v.export_csv(&mut buf, false).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(!text.contains("w\"\"")); assert!(text.contains("admin") || text.contains("me"));
        let mut rdr = csv::Reader::from_reader(text.as_bytes());
        assert!(rdr.records().all(|r| r.unwrap()[5].is_empty()));
        // The export is audited, without any values.
        let log = v.audit_list(50).unwrap();
        let e = log.iter().find(|e| e.action == "export.csv").unwrap();
        assert!(!e.detail.to_string().contains("p,"));
    }

    #[test]
    fn csv_export_needs_an_unlocked_vault() {
        let d = tempfile::tempdir().unwrap();
        let mut v = fast_vault(d.path());
        v.lock();
        assert!(matches!(v.export_csv(vec![], true), Err(StoreError::Locked)));
    }

}
