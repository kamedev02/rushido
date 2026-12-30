//! Finds out from GitHub whether a newer release exists. It only tells: the user downloads and installs it.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::*;

const HOST: &str = "api.github.com";
const LATEST: &str = "/repos/kamedev02/rushido/releases/latest";
const RELEASES: &str = "https://github.com/kamedev02/rushido/releases/tag/";
/// The answer is a few KB; more than this is not one.
const MAX_ANSWER: usize = 1 << 20;

/// A release, ordered by version and then by build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Release {
    version: [u32; 3],
    build: u32,
}

impl Release {
    /// Reads a tag of `release.yml`, `v1.9.1-build.3`.
    fn from_tag(tag: &str) -> Option<Self> {
        let (version, build) = tag.strip_prefix('v')?.split_once("-build.")?;
        Some(Self { version: numbers(version)?, build: build.parse().ok()? })
    }

    /// Its page. Made from the numbers, so an answer cannot lead anywhere else.
    pub fn url(self) -> String {
        let [a, b, c] = self.version;
        format!("{RELEASES}v{a}.{b}.{c}-build.{}", self.build)
    }
}

impl std::fmt::Display for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let [a, b, c] = self.version;
        write!(f, "{a}.{b}.{c} (build {})", self.build)
    }
}

fn numbers(version: &str) -> Option<[u32; 3]> {
    let parts: Vec<u32> = version.split('.').map(|n| n.parse().ok()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// The build number given by `release.yml`; none in a program built by hand.
fn own_build() -> Option<u32> {
    option_env!("RUSHIDO_BUILD")?.parse().ok()
}

/// This program's version, "1.9.1 (build 3)" or "1.9.1".
pub fn own_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    own_build().map_or(version.to_owned(), |b| format!("{version} (build {b})"))
}

/// A program built by hand has no build number: for it only a higher version is newer.
fn is_newer(found: Release, version: [u32; 3], build: Option<u32>) -> bool {
    found > Release { version, build: build.unwrap_or(u32::MAX) }
}

/// The latest release if it is newer than this program. Blocks for as long as the network takes.
pub fn check() -> Result<Option<Release>, String> {
    let (status, body) = get(HOST, LATEST)?;
    match status {
        200 => {}
        404 => return Ok(None), // nothing released
        s => return Err(format!("GitHub: HTTP {s}")),
    }
    let answer: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("GitHub: {e}"))?;
    let tag = answer["tag_name"].as_str().unwrap_or_default();
    let found = Release::from_tag(tag).ok_or_else(|| format!("GitHub: tag {tag:?}"))?;
    let own = numbers(env!("CARGO_PKG_VERSION")).ok_or("version")?;
    Ok(is_newer(found, own, own_build()).then_some(found))
}

struct Handle(*mut c_void);

impl Handle {
    fn new(h: *mut c_void) -> Result<Self, String> {
        if h.is_null() { Err(last_error()) } else { Ok(Self(h)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a handle opened by WinHTTP, closed only here
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn last_error() -> String {
    // SAFETY: no arguments
    format!("WinHTTP {}", unsafe { GetLastError() })
}

fn done(ok: i32) -> Result<(), String> {
    if ok == 0 { Err(last_error()) } else { Ok(()) }
}

/// HTTPS GET through Windows (its proxy settings and certificates): status and body.
fn get(host: &str, path: &str) -> Result<(u32, Vec<u8>), String> {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (agent, host, verb, path) = (wide("RuShido"), wide(host), wide("GET"), wide(path));
    // SAFETY: the strings end with 0 and outlive the calls, the handles are open, the buffers have the lengths given
    unsafe {
        let session = Handle::new(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0))?;
        done(WinHttpSetTimeouts(session.0, 10_000, 10_000, 10_000, 10_000))?;
        let connection = Handle::new(WinHttpConnect(session.0, host.as_ptr(), 443, 0))?;
        let request = Handle::new(WinHttpOpenRequest(connection.0, verb.as_ptr(), path.as_ptr(), null(), null(), null(), WINHTTP_FLAG_SECURE))?;
        done(WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0))?;
        done(WinHttpReceiveResponse(request.0, null_mut()))?;
        let (mut status, mut size) = (0u32, 4u32);
        let what = WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER;
        done(WinHttpQueryHeaders(request.0, what, null(), (&raw mut status).cast(), &mut size, null_mut()))?;
        let mut body = Vec::new();
        let mut part = [0u8; 8192];
        loop {
            let mut read = 0;
            done(WinHttpReadData(request.0, part.as_mut_ptr().cast(), part.len() as u32, &mut read))?;
            if read == 0 {
                return Ok((status, body));
            }
            body.extend_from_slice(&part[..read as usize]);
            if body.len() > MAX_ANSWER {
                return Err("GitHub: answer too long".into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        let r = Release::from_tag("v1.9.1-build.3").unwrap();
        assert_eq!(r.to_string(), "1.9.1 (build 3)");
        assert_eq!(r.url(), "https://github.com/kamedev02/rushido/releases/tag/v1.9.1-build.3");
        for bad in ["", "v1.9.1", "1.9.1-build.3", "v1.9-build.3", "v1.9.1-build.x", "v1.9.1-build.3/../../evil", "v1.9.1.0-build.3"] {
            assert_eq!(Release::from_tag(bad), None, "{bad}");
        }
    }

    #[test]
    fn newer() {
        let newer = |tag, build| is_newer(Release::from_tag(tag).unwrap(), [1, 9, 1], build);
        assert!(newer("v1.9.1-build.4", Some(3)));
        assert!(newer("v1.9.1-build.10", Some(9)));
        assert!(newer("v1.10.0-build.4", Some(12)));
        assert!(!newer("v1.9.1-build.3", Some(3)));
        assert!(!newer("v1.9.0-build.20", Some(3)));
        assert!(!newer("v1.9.1-build.4", None));
        assert!(newer("v1.9.2-build.1", None));
    }

    #[test]
    #[ignore = "asks GitHub"]
    fn github_answers() {
        println!("{:?}", check().unwrap());
        assert_eq!(get(HOST, "/repos/kamedev02/rushido/releases/tags/none").unwrap().0, 404);
    }
}
