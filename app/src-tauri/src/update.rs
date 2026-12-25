//! Updates from the project's GitHub Releases. The check only says whether a newer version exists.
//! Installing is a separate step the user starts, and accepts only files signed with the project's update key.

use crate::state::{CmdErr, CmdResult};
use semver::Version;
use serde::{Deserialize, Serialize};
use tauri::Emitter;
use tauri_plugin_updater::{Error as UpdaterError, UpdaterExt};

const RELEASES_API: &str = "https://api.github.com/repos/Halifax-Systems/okRemote/releases?per_page=30";
const RELEASES_PAGE: &str = "https://github.com/Halifax-Systems/okRemote/releases/";

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    published_at: Option<String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct UpdateInfo {
    pub current: String,
    /// Highest published version, if any release could be read.
    pub latest: Option<String>,
    pub newer: bool,
    /// Release page of `latest`; always under the project's GitHub releases.
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub prerelease: bool,
    /// Whether this copy can replace itself. Portable and development copies cannot, and link to the release page.
    pub can_install: bool,
}

fn can_install() -> bool {
    !crate::config_dir().ends_with("data") && tauri::utils::platform::bundle_type().is_some()
}

fn parse_tag(tag: &str) -> Option<Version> {
    Version::parse(tag.trim().trim_start_matches(['v', 'V'])).ok()
}

/// Picks the highest non-draft release. Pre-releases count only when `include_pre` is set
/// or the running version is itself a pre-release.
fn pick(current: &str, releases: Vec<Release>, include_pre: bool) -> UpdateInfo {
    let cur = parse_tag(current);
    let allow_pre = include_pre || cur.as_ref().is_some_and(|v| !v.pre.is_empty());
    let best = releases.into_iter()
        .filter(|r| !r.draft && (allow_pre || !r.prerelease))
        .filter_map(|r| parse_tag(&r.tag_name).map(|v| (v, r)))
        .max_by(|a, b| a.0.cmp(&b.0));
    match best {
        None => UpdateInfo { current: current.into(), latest: None, newer: false, url: None, published_at: None, prerelease: false, can_install: false },
        Some((v, r)) => UpdateInfo {
            current: current.into(),
            latest: Some(v.to_string()),
            newer: cur.is_some_and(|c| v > c),
            // Never pass on a link that points anywhere else.
            url: Some(if r.html_url.starts_with(RELEASES_PAGE) { r.html_url } else { RELEASES_PAGE.trim_end_matches('/').to_string() }),
            published_at: r.published_at,
            prerelease: r.prerelease,
            can_install: can_install(),
        },
    }
}

/// Asks GitHub for the project's releases and compares the newest with the running version.
pub async fn check(include_pre: bool) -> CmdResult<UpdateInfo> {
    let current = env!("CARGO_PKG_VERSION");
    let fail = |m: String| CmdErr::new("update", m);
    let client = reqwest::Client::builder()
        .user_agent(format!("okRemote/{current}"))
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| fail(e.to_string()))?;
    let resp = client.get(RELEASES_API)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send().await
        .map_err(|e| fail(format!("could not reach GitHub: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(fail(match status.as_u16() {
            403 | 429 => "GitHub's rate limit was reached; try again later".into(),
            s => format!("GitHub answered with HTTP {s}"),
        }));
    }
    let body = resp.text().await.map_err(|e| fail(e.to_string()))?;
    let releases: Vec<Release> = serde_json::from_str(&body).map_err(|e| fail(format!("unexpected answer from GitHub: {e}")))?;
    Ok(pick(current, releases, include_pre))
}

/// Installs the newest release: reads `latest.json` from that release's files, downloads the package for this
/// platform and package type, checks its signature and signed version, and installs it. Windows closes the app
/// to run the installer; elsewhere the new version starts after a restart.
pub async fn install(app: tauri::AppHandle, include_pre: bool) -> CmdResult<()> {
    let fail = |m: String| CmdErr::new("update", m);
    if !can_install() { return Err(fail("this copy of okRemote cannot update itself; use the release page".into())); }
    let info = check(include_pre).await?;
    let latest = match info.latest { Some(v) if info.newer => v, _ => return Err(fail("okRemote is already up to date".into())) };
    let manifest = format!("{RELEASES_PAGE}download/v{latest}/latest.json").parse().map_err(|_| fail("bad release address".into()))?;
    let explain = |e: UpdaterError| fail(match e {
        UpdaterError::ReleaseNotFound | UpdaterError::TargetNotFound(_) | UpdaterError::TargetsNotFound(_) =>
            format!("version {latest} has no automatic update for this system; use the release page"),
        UpdaterError::Minisign(_) => "the downloaded file is not signed by the okRemote project, so it was not installed".into(),
        e => e.to_string(),
    });
    let update = app.updater_builder().endpoints(vec![manifest]).map_err(explain)?
        .build().map_err(explain)?
        .check().await.map_err(explain)?
        .ok_or_else(|| fail("okRemote is already up to date".into()))?;
    if update.version != latest { return Err(fail(format!("the release files are for version {}, not {latest}", update.version))); }
    let mut done: u64 = 0;
    let mut shown = None;
    let bytes = update.download(|n, total| {
        done += n as u64;
        let percent = total.filter(|t| *t > 0).map(|t| (done * 100 / t).min(100));
        if percent != shown { shown = percent; let _ = app.emit("update_progress", percent); }
    }, || {}).await.map_err(explain)?;
    // Installing waits for the installer, or for the system's password prompt on Linux packages.
    #[cfg(target_os = "linux")]
    if tauri::utils::platform::bundle_type() == Some(tauri::utils::config::BundleType::Rpm) {
        return tauri::async_runtime::spawn_blocking(move || install_rpm(&bytes)).await.map_err(|e| fail(e.to_string()))?.map_err(fail);
    }
    tauri::async_runtime::spawn_blocking(move || update.install(bytes)).await
        .map_err(|e| fail(e.to_string()))?.map_err(explain)
}

/// Installs an rpm whose update signature has already been checked by the download. RPM 6 (Fedora) refuses packages
/// without a GPG signature by default, which the plugin's plain `rpm -U` cannot get past.
#[cfg(target_os = "linux")]
fn install_rpm(verified: &[u8]) -> Result<(), String> {
    let dir = tempfile::Builder::new().prefix("okremote-update").tempdir().map_err(|e| e.to_string())?;
    let file = dir.path().join("okremote.rpm");
    std::fs::write(&file, verified).map_err(|e| e.to_string())?;
    let out = std::process::Command::new("pkexec").args(["rpm", "-U", "--nosignature"]).arg(&file).output()
        .map_err(|e| format!("could not ask for permission to install ({e}); use the release page"))?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(126 | 127) => Err("permission to install was not given".into()),
        _ => Err(format!("rpm could not install the package: {}", String::from_utf8_lossy(&out.stderr).trim())),
    }
}
