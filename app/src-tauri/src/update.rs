//! Manual update check against the project's GitHub Releases. Nothing is downloaded or installed:
//! the result only says whether a newer version exists and links to its release page.

use crate::state::{CmdErr, CmdResult};
use semver::Version;
use serde::{Deserialize, Serialize};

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
        None => UpdateInfo { current: current.into(), latest: None, newer: false, url: None, published_at: None, prerelease: false },
        Some((v, r)) => UpdateInfo {
            current: current.into(),
            latest: Some(v.to_string()),
            newer: cur.is_some_and(|c| v > c),
            // Never pass on a link that points anywhere else.
            url: Some(if r.html_url.starts_with(RELEASES_PAGE) { r.html_url } else { RELEASES_PAGE.trim_end_matches('/').to_string() }),
            published_at: r.published_at,
            prerelease: r.prerelease,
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
