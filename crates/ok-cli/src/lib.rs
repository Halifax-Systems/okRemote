//! Headless commands of the `okremote` program: `export-csv` and `verify`. They run without opening a window.
//!
//! [`run`] returns `None` when the arguments are not a command (so the desktop app starts), or the process exit code:
//! 0 success, 1 the operation failed or the vault has problems, 2 the command line was wrong.
use ok_store::{StoreError, Vault, VerifyReport};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const USAGE: &str = "\
okRemote command line

USAGE
  okremote export-csv <VAULT> [-o FILE] [--passwords] [--force] [--passphrase-file FILE]
  okremote verify <VAULT> [--passphrase-file FILE]
  okremote --help | --version
  okremote [VAULT]                  open the desktop app (optionally with a vault)

export-csv   Write every connection as CSV (name, host, port, protocol, username, password,
             domain, folder, tags, notes). Folder credentials are applied to the connections
             inside them. Private keys are never exported.
  -o, --output FILE      write to FILE instead of standard output; refuses to overwrite
  --force                allow -o to replace an existing file
  --passwords            include passwords. THEY ARE WRITTEN AS PLAIN TEXT: keep the file private
                         and delete it when you are done. Without this flag the password column is empty.
verify       Check the vault end to end: SQLite integrity, and that every sealed secret decrypts and
             authenticates. Exits 1 if anything is wrong.

PASSPHRASE
  Asked for on the terminal without echo. For scripts use --passphrase-file FILE (first line is the
  passphrase) or the OKREMOTE_PASSPHRASE environment variable. Never put the passphrase on the command line.
";

/// Runs a headless command, or returns `None` if `args` (the program's arguments without its name) are not one.
pub fn run(args: &[String]) -> Option<i32> {
    let first = args.first()?.as_str();
    if !matches!(first, "export-csv" | "verify" | "help" | "--help" | "-h" | "--version" | "-V") { return None; }
    attach_console();
    let env = |k: &str| std::env::var(k).ok();
    let (mut out, mut err) = (std::io::stdout().lock(), std::io::stderr().lock());
    Some(run_with(args, &env, &mut out, &mut err, &prompt_passphrase))
}

/// [`run`] with its inputs and outputs passed in, so it can be tested.
pub fn run_with(
    args: &[String], env: &dyn Fn(&str) -> Option<String>, out: &mut dyn Write, err: &mut dyn Write,
    prompt: &dyn Fn(&mut dyn Write) -> std::io::Result<String>,
) -> i32 {
    match args.first().map(String::as_str) {
        Some("help" | "--help" | "-h") => { let _ = out.write_all(USAGE.as_bytes()); 0 }
        Some("--version" | "-V") => { let _ = writeln!(out, "okremote {}", env!("CARGO_PKG_VERSION")); 0 }
        Some(cmd @ ("export-csv" | "verify")) => match parse(cmd, &args[1..]) {
            Err(m) => { let _ = writeln!(err, "okremote {cmd}: {m}\n\nRun 'okremote --help' for usage."); 2 }
            Ok(o) => match if cmd == "verify" { verify(&o, env, out, err, prompt) } else { export(&o, env, out, err, prompt) } {
                Ok(code) => code,
                Err(m) => { let _ = writeln!(err, "okremote {cmd}: {m}"); 1 }
            },
        },
        _ => 2,
    }
}

#[derive(Debug, Default, PartialEq)]
struct Opts { vault: PathBuf, output: Option<PathBuf>, passwords: bool, force: bool, passphrase_file: Option<PathBuf> }

fn parse(cmd: &str, args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut vault: Option<PathBuf> = None;
    let mut i = 0;
    let value = |i: &mut usize, flag: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i).cloned().ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-o" | "--output" if cmd == "export-csv" => o.output = Some(value(&mut i, a)?.into()),
            "--passwords" if cmd == "export-csv" => o.passwords = true,
            "--force" if cmd == "export-csv" => o.force = true,
            "--passphrase-file" => o.passphrase_file = Some(value(&mut i, a)?.into()),
            _ if a.starts_with("--output=") && cmd == "export-csv" => o.output = Some(a["--output=".len()..].into()),
            _ if a.starts_with("--passphrase-file=") => o.passphrase_file = Some(a["--passphrase-file=".len()..].into()),
            _ if a.starts_with("--passphrase") => return Err("the passphrase cannot be given on the command line; use --passphrase-file, OKREMOTE_PASSPHRASE or the prompt".into()),
            _ if a.starts_with('-') && a.len() > 1 => return Err(format!("unknown option {a}")),
            _ => { if vault.replace(a.into()).is_some() { return Err("only one vault file can be given".into()); } }
        }
        i += 1;
    }
    o.vault = vault.ok_or("which vault file? give its path")?;
    Ok(o)
}

fn passphrase(o: &Opts, env: &dyn Fn(&str) -> Option<String>, err: &mut dyn Write, prompt: &dyn Fn(&mut dyn Write) -> std::io::Result<String>) -> Result<String, String> {
    if let Some(f) = &o.passphrase_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::metadata(f).map(|m| m.permissions().mode() & 0o077 != 0).unwrap_or(false) {
                let _ = writeln!(err, "warning: {} is readable by other users; run chmod 600 on it", f.display());
            }
        }
        let mut raw = std::fs::read_to_string(f).map_err(|e| format!("cannot read {}: {e}", f.display()))?;
        let line = raw.lines().next().unwrap_or("").to_string();
        raw.zeroize();
        return Ok(line);
    }
    if let Some(p) = env("OKREMOTE_PASSPHRASE").filter(|p| !p.is_empty()) { return Ok(p); }
    prompt(err).map_err(|e| format!("cannot read the passphrase ({e}); use --passphrase-file or OKREMOTE_PASSPHRASE when there is no terminal"))
}

fn prompt_passphrase(err: &mut dyn Write) -> std::io::Result<String> {
    if !std::io::stdin().is_terminal() && !std::io::stderr().is_terminal() {
        return Err(std::io::Error::other("no terminal"));
    }
    let _ = err.flush();
    rpassword::prompt_password("Vault passphrase: ")
}

fn open_unlocked(o: &Opts, env: &dyn Fn(&str) -> Option<String>, err: &mut dyn Write, prompt: &dyn Fn(&mut dyn Write) -> std::io::Result<String>) -> Result<Vault, String> {
    let mut v = Vault::open(&o.vault, None).map_err(|e| e.to_string())?;
    let mut pass = passphrase(o, env, err, prompt)?;
    let r = v.unlock(&pass);
    pass.zeroize();
    match r {
        Ok(()) => Ok(v),
        Err(StoreError::WrongPassphrase) => Err("wrong passphrase".into()),
        Err(e) => Err(e.to_string()),
    }
}

fn export(o: &Opts, env: &dyn Fn(&str) -> Option<String>, out: &mut dyn Write, err: &mut dyn Write, prompt: &dyn Fn(&mut dyn Write) -> std::io::Result<String>) -> Result<i32, String> {
    if let Some(p) = &o.output {
        if p.exists() && !o.force { return Err(format!("{} already exists (use --force to replace it)", p.display())); }
    }
    let v = open_unlocked(o, env, err, prompt)?;
    let mut buf: Vec<u8> = Vec::new();
    let n = v.export_csv(&mut buf, o.passwords).map_err(|e| e.to_string());
    let result = n.and_then(|n| match &o.output {
        Some(p) => write_private(p, &buf).map(|_| n).map_err(|e| format!("cannot write {}: {e}", p.display())),
        None => out.write_all(&buf).and_then(|_| out.flush()).map(|_| n).map_err(|e| e.to_string()),
    });
    buf.zeroize();
    let n = result?;
    let _ = writeln!(err, "Exported {n} connection{}{}.", if n == 1 { "" } else { "s" }, o.output.as_ref().map(|p| format!(" to {}", p.display())).unwrap_or_default());
    if o.passwords {
        let _ = writeln!(err, "WARNING: the export contains PLAINTEXT passwords. Keep it private, do not email or commit it, and delete it when you are done.");
    }
    Ok(0)
}

fn verify(o: &Opts, env: &dyn Fn(&str) -> Option<String>, out: &mut dyn Write, err: &mut dyn Write, prompt: &dyn Fn(&mut dyn Write) -> std::io::Result<String>) -> Result<i32, String> {
    let v = open_unlocked(o, env, err, prompt)?;
    let r: VerifyReport = v.verify().map_err(|e| e.to_string())?;
    let _ = writeln!(out, "database integrity : {}", if r.database_problems.is_empty() { "ok".to_string() } else { r.database_problems.join("; ") });
    let _ = writeln!(out, "vault key          : {}", if r.key_ok { "ok" } else { "FAILED" });
    let _ = writeln!(out, "sealed secrets     : {} checked, {} failed", r.secrets_checked, r.secret_failures.len());
    for f in &r.secret_failures { let _ = writeln!(out, "  damaged: {f}"); }
    let _ = writeln!(out, "{}", if r.is_ok() { "RESULT: the vault is intact." } else { "RESULT: PROBLEMS FOUND. Do not keep editing this vault; restore the newest good backup." });
    Ok(if r.is_ok() { 0 } else { 1 })
}

/// Writes `data` to `path` through a private temporary file and a rename, so a failure never leaves half a file. Mode 0600 on Unix.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut name = path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    // The mode below only applies to a new file, so a leftover from an interrupted save must not be reused.
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let res = (|| { let mut f = opts.open(&tmp)?; f.write_all(data)?; f.sync_all()?; drop(f); std::fs::rename(&tmp, path) })();
    if res.is_err() { let _ = std::fs::remove_file(&tmp); }
    res
}

/// The release app is a Windows GUI program with no console of its own; borrow the parent's so output shows in the terminal it was started from.
#[cfg(windows)]
fn attach_console() {
    extern "system" { fn AttachConsole(process_id: u32) -> i32; }
    // SAFETY: plain Win32 call; failure (no parent console) is fine and simply leaves output detached.
    unsafe { AttachConsole(u32::MAX); }
}
#[cfg(not(windows))]
fn attach_console() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(a: &[&str]) -> Vec<String> { a.iter().map(|x| x.to_string()).collect() }
    fn no_env(_: &str) -> Option<String> { None }
    fn no_prompt(_: &mut dyn Write) -> std::io::Result<String> { Err(std::io::Error::other("no terminal")) }

    fn call(args: &[&str], env: &dyn Fn(&str) -> Option<String>) -> (i32, String, String) {
        let (mut o, mut e) = (vec![], vec![]);
        let code = run_with(&s(args), env, &mut o, &mut e, &no_prompt);
        (code, String::from_utf8(o).unwrap(), String::from_utf8(e).unwrap())
    }

    fn make_vault(dir: &Path) -> PathBuf {
        let p = dir.join("v.okvault");
        let v = Vault::create(&p, "T", "correct horse").unwrap();
        let c = v.conn_save(ok_model::Connection { id: ok_model::new_id(), folder_id: None, name: "web".into(), protocol: ok_model::Protocol::Ssh, host: "10.0.0.1".into(), port: None, options: Default::default(), tags: vec![], notes: String::new(), icon: None, has_secret: false, sort: 0, version: 0 }).unwrap();
        v.secret_set("connection", &c.id, Some(ok_model::Secret::default().with("username", "root").with("password", "hunter2"))).unwrap();
        p
    }

    #[test]
    fn only_known_commands_are_taken() {
        assert!(run(&s(&["--workspace", "x.okvault"])).is_none());
        assert!(run(&s(&["some.okvault"])).is_none());
        assert!(run(&[]).is_none());
    }

    #[test]
    fn parse_rules() {
        assert_eq!(parse("export-csv", &s(&["v.okvault", "-o", "a.csv", "--passwords"])).unwrap(), Opts { vault: "v.okvault".into(), output: Some("a.csv".into()), passwords: true, ..Default::default() });
        assert!(parse("export-csv", &s(&[])).is_err());
        assert!(parse("export-csv", &s(&["a", "b"])).is_err());
        assert!(parse("export-csv", &s(&["a", "-o"])).is_err());
        assert!(parse("verify", &s(&["a", "--passwords"])).is_err());
        assert!(parse("verify", &s(&["a", "--passphrase", "secret"])).unwrap_err().contains("cannot be given on the command line"));
        assert!(parse("verify", &s(&["a", "--passphrase=secret"])).unwrap_err().contains("cannot be given on the command line"));
    }

    #[test]
    fn export_without_passwords_by_default_and_with_them_on_request() {
        let d = tempfile::tempdir().unwrap();
        let v = make_vault(d.path());
        let env = |k: &str| (k == "OKREMOTE_PASSPHRASE").then(|| "correct horse".to_string());
        let (code, out, err) = call(&["export-csv", v.to_str().unwrap()], &env);
        assert_eq!(code, 0, "{err}");
        assert!(out.starts_with("name,host,port,protocol,username,password,domain,folder,tags,notes"));
        assert!(out.contains("web,10.0.0.1,22,ssh,root,,"), "{out}");
        assert!(!out.contains("hunter2") && !err.contains("PLAINTEXT"));
        let (code, out, err) = call(&["export-csv", v.to_str().unwrap(), "--passwords"], &env);
        assert_eq!(code, 0);
        assert!(out.contains("hunter2"));
        assert!(err.contains("PLAINTEXT passwords"), "{err}");
    }

    #[test]
    fn output_file_is_private_and_not_overwritten_without_force() {
        let d = tempfile::tempdir().unwrap();
        let v = make_vault(d.path());
        let f = d.path().join("out.csv");
        let pf = d.path().join("pass.txt");
        std::fs::write(&pf, "correct horse\n").unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&pf, std::fs::Permissions::from_mode(0o600)).unwrap(); }
        // A leftover temporary file with open permissions must not make the export readable by others.
        let stale = d.path().join("out.csv.tmp");
        std::fs::write(&stale, "").unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap(); }
        let args = ["export-csv", v.to_str().unwrap(), "-o", f.to_str().unwrap(), "--passwords", "--passphrase-file", pf.to_str().unwrap()];
        let (code, _, err) = call(&args, &no_env);
        assert_eq!(code, 0, "{err}");
        assert!(std::fs::read_to_string(&f).unwrap().contains("hunter2"));
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o077, 0); }
        let (code, _, err) = call(&args, &no_env);
        assert_eq!(code, 1);
        assert!(err.contains("already exists"), "{err}");
        let mut forced = args.to_vec(); forced.push("--force");
        assert_eq!(call(&forced, &no_env).0, 0);
        assert!(!d.path().join("out.csv.tmp").exists());
    }

    #[test]
    fn wrong_passphrase_and_missing_terminal_fail_cleanly() {
        let d = tempfile::tempdir().unwrap();
        let v = make_vault(d.path());
        let bad = |k: &str| (k == "OKREMOTE_PASSPHRASE").then(|| "nope nope nope".to_string());
        let (code, out, err) = call(&["export-csv", v.to_str().unwrap(), "--passwords"], &bad);
        assert_eq!((code, out.as_str()), (1, ""));
        assert!(err.contains("wrong passphrase"), "{err}");
        let (code, _, err) = call(&["verify", v.to_str().unwrap()], &no_env);
        assert_eq!(code, 1);
        assert!(err.contains("--passphrase-file"), "{err}");
        let (code, _, err) = call(&["export-csv", d.path().join("missing.okvault").to_str().unwrap()], &bad);
        assert_eq!(code, 1);
        assert!(err.contains("not found"), "{err}");
    }

    #[test]
    fn verify_passes_an_intact_vault_and_fails_a_damaged_one() {
        let d = tempfile::tempdir().unwrap();
        let v = make_vault(d.path());
        let env = |k: &str| (k == "OKREMOTE_PASSPHRASE").then(|| "correct horse".to_string());
        let (code, out, _) = call(&["verify", v.to_str().unwrap()], &env);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("1 checked, 0 failed") && out.contains("the vault is intact"));
        let db = damage_pages(&v);
        assert!(db);
        let (code, out, err) = call(&["verify", v.to_str().unwrap()], &env);
        assert_eq!(code, 1, "{out}{err}");
    }

    /// Damages the file's pages (after the 4 KiB first page) so it fails SQLite's own checks.
    fn damage_pages(v: &Path) -> bool {
        let mut b = std::fs::read(v).unwrap();
        let n = b.len();
        for x in b[4096..n].iter_mut().step_by(7) { *x ^= 0xA5; }
        std::fs::write(v, b).is_ok()
    }
}
