//! Pinned release selection and bounded replay of publisher-supplied Python changes.
use super::*;
use std::io::Write;

const VERSION_LIMIT: usize = 8;
const CHANGE_LIMIT: usize = 64 * 1024;
const CHANGE_ASSET: &str = "violet-change.json";
const POLICY_ASSET: &str = "violet-install.json";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAsset {
    url: String,
    digest: String,
    size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub repo: String,
    pub tag: String,
    pub commit: String,
    pub asset: ReleaseAsset,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub repo: String,
    pub version: String,
    pub commit: Option<String>,
    pub digest: String,
    pub bytes: u64,
    /// A published artifact digest was checked (for a change, this is its verified result).
    pub verified: bool,
    pub base_commit: Option<String>,
    pub fresh_only: bool,
}

pub(super) fn is_commit(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn asset_digest(value: Option<&json::Val>) -> Result<Option<String>, String> {
    match value {
        None | Some(json::Val::Null) => Ok(None),
        Some(value) => value
            .as_str()
            .and_then(|v| v.strip_prefix("sha256:"))
            .filter(|v| valid_sha256(v))
            .map(|v| Some(v.to_string()))
            .ok_or_else(|| "Invalid published SHA-256".into()),
    }
}

fn safe_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && !tag.chars().any(|c| c.is_control() || c.is_whitespace())
        && tag
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn escaped_ref(name: &str) -> String {
    let mut encoded = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    encoded
}

fn github_json(url: &str) -> Result<json::Val, String> {
    let resp = http_get_follow(
        url,
        &[
            ("Accept", "application/vnd.github+json"),
            ("User-Agent", "VioletOS"),
        ],
    )?;
    if resp.status != 200 {
        return Err(format!("GitHub returned HTTP {}", resp.status));
    }
    json::parse(&resp.body).map_err(|_| "Malformed GitHub response".into())
}

/// Look up the actual ref, and peel an annotated tag to its commit. The release
/// API's target_commitish can be just a mutable branch and is not sufficient.
pub(super) fn resolve_ref(repo: &str, namespace: &str, name: &str) -> Result<String, String> {
    if !safe_tag(name) || !matches!(namespace, "heads" | "tags") {
        return Err("Invalid source ref".into());
    }
    let url = format!(
        "https://api.github.com/repos/{repo}/git/ref/{namespace}/{}",
        escaped_ref(name)
    );
    let mut response = github_json(&url)?;
    for _ in 0..5 {
        let object = response
            .get("object")
            .ok_or("Source ref is missing its object")?;
        let sha = object
            .get("sha")
            .and_then(json::Val::as_str)
            .filter(|v| is_commit(v))
            .ok_or("Invalid source object")?
            .to_string();
        match object.get("type").and_then(json::Val::as_str) {
            Some("commit") => return Ok(sha),
            Some("tag") if namespace == "tags" => {
                response = github_json(&format!(
                    "https://api.github.com/repos/{repo}/git/tags/{sha}"
                ))?;
            }
            _ => return Err("Source ref is not a commit".into()),
        }
    }
    Err("Too many nested source tags".into())
}

fn change_asset(rel: &json::Val) -> Option<ReleaseAsset> {
    let tag = rel.get("tag_name")?.as_str()?.to_string();
    let assets = rel.get("assets")?.as_arr()?;
    let asset = assets
        .iter()
        .find(|asset| asset.get("name").and_then(json::Val::as_str) == Some(CHANGE_ASSET))?;
    let url = asset.get("browser_download_url")?.as_str()?;
    let size = asset.get("size")?.as_u64()?;
    let digest = asset_digest(asset.get("digest")).ok()??;
    if !valid_download_url(url) || size == 0 || size > CHANGE_LIMIT as u64 {
        return None;
    }
    Some(ReleaseAsset {
        name: CHANGE_ASSET.into(),
        url: url.into(),
        size,
        kind: AssetKind::Change,
        tag: Some(tag),
        digest: Some(digest),
        policy: None,
    })
}

pub(super) fn policy_asset(rel: &json::Val) -> Result<Option<PolicyAsset>, String> {
    let Some(assets) = rel.get("assets").and_then(json::Val::as_arr) else {
        return Ok(None);
    };
    let Some(asset) = assets
        .iter()
        .find(|asset| asset.get("name").and_then(json::Val::as_str) == Some(POLICY_ASSET))
    else {
        return Ok(None);
    };
    let url = asset
        .get("browser_download_url")
        .and_then(json::Val::as_str)
        .filter(|url| valid_download_url(url))
        .ok_or("Invalid install policy URL")?;
    let size = asset
        .get("size")
        .and_then(json::Val::as_u64)
        .filter(|n| *n > 0 && *n <= 4096)
        .ok_or("Invalid install policy size")?;
    let digest =
        asset_digest(asset.get("digest"))?.ok_or("Install policy needs a published digest")?;
    Ok(Some(PolicyAsset {
        url: url.into(),
        digest,
        size,
    }))
}

fn parse_policy(bytes: &[u8], pkg: &str, digest: &str) -> Result<bool, String> {
    let root = json::parse(bytes).map_err(|_| "Invalid install policy")?;
    if root.get("schema").and_then(json::Val::as_u64) != Some(1)
        || root.get("package").and_then(json::Val::as_str) != Some(pkg)
        || root.get("artifact_sha256").and_then(json::Val::as_str) != Some(digest)
    {
        return Err("Install policy does not match this artifact".into());
    }
    match root.get("update_policy").and_then(json::Val::as_str) {
        Some("fresh-install-only") => Ok(true),
        Some("replace") => Ok(false),
        _ => Err("Unsupported install policy".into()),
    }
}

pub(super) fn fresh_only(pkg: &str, asset: &ReleaseAsset) -> Result<bool, String> {
    let Some(policy) = &asset.policy else {
        return Ok(false);
    };
    let digest = asset
        .digest
        .as_deref()
        .ok_or("Install policy needs a verified artifact")?;
    let bytes = read_bounded(&policy.url, 4096)?.ok_or("Missing install policy")?;
    if bytes.len() as u64 != policy.size || sha256_hex(&bytes) != policy.digest {
        return Err("Install policy SHA-256 or size mismatch".into());
    }
    parse_policy(&bytes, pkg, digest)
}

pub(super) fn guard_update(existing: bool, prior: bool, selected: bool) -> Result<(), String> {
    if existing && (prior || selected) {
        Err(
            "This release supports fresh installs only; updating could lose access to app data"
                .into(),
        )
    } else {
        Ok(())
    }
}

fn candidates(data: &[u8], pkg_id: &str, arch: TargetArch) -> Result<Vec<ReleaseAsset>, String> {
    let json = json::parse(data).map_err(|_| "Malformed GitHub release list")?;
    let releases = json.as_arr().ok_or("Malformed GitHub release list")?;
    let mut out = Vec::new();
    for release in releases.iter().take(VERSION_LIMIT) {
        if release.get("draft") == Some(&json::Val::Bool(true)) {
            continue;
        }
        if !release
            .get("tag_name")
            .and_then(json::Val::as_str)
            .is_some_and(safe_tag)
        {
            continue;
        }
        if let Some(asset) = pick_asset_in_release(release, pkg_id, arch)? {
            if asset.digest.is_some() {
                out.push(asset);
            }
        }
        if policy_asset(release)?.is_none() {
            if let Some(asset) = change_asset(release) {
                out.push(asset);
            }
        }
    }
    Ok(out)
}

pub fn fetch_versions(repo: &str, pkg_id: &str) -> Result<Vec<Version>, String> {
    let repo = normalize_repo(repo).ok_or("Invalid GitHub repository")?;
    let resp = http_get_follow(
        &format!("https://api.github.com/repos/{repo}/releases?per_page={VERSION_LIMIT}"),
        &[
            ("User-Agent", "VioletOS"),
            ("Accept", "application/vnd.github+json"),
        ],
    )?;
    if resp.status != 200 {
        return Err(format!("GitHub returned HTTP {}", resp.status));
    }
    let mut pinned = Vec::new();
    let mut resolved: Vec<(String, String)> = Vec::new();
    for asset in candidates(&resp.body, pkg_id, TargetArch::current())? {
        let tag = asset.tag.clone().expect("candidate has a tag");
        let commit = match resolved.iter().find(|(key, _)| key == &tag) {
            Some((_, commit)) => commit.clone(),
            None => {
                let commit = resolve_ref(&repo, "tags", &tag)?;
                resolved.push((tag.clone(), commit.clone()));
                commit
            }
        };
        pinned.push(Version {
            repo: repo.clone(),
            tag,
            commit,
            asset,
        });
    }
    Ok(pinned)
}

pub(super) fn verify_asset(asset: &ReleaseAsset, length: u64, digest: &str) -> Result<(), String> {
    if asset.size != length {
        return Err("Download size does not match published asset".into());
    }
    if asset
        .digest
        .as_ref()
        .is_some_and(|expected| expected != digest)
    {
        return Err("Download SHA-256 does not match published asset".into());
    }
    Ok(())
}

/// Bounded download for the small change manifest and exact source files.
fn read_bounded(url: &str, limit: usize) -> Result<Option<Vec<u8>>, String> {
    let (status, length, stream) = violet::http::get_stream_follow(
        url,
        &[("User-Agent", "VioletOS")],
        &[("User-Agent", "VioletOS")],
        MAX_REDIRECTS,
    )
    .map_err(|e| format!("Network error: {e}"))?;
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(format!("Download returned HTTP {status}"));
    }
    if length.is_some_and(|n| n > limit as u64) {
        return Err("File exceeds size limit".into());
    }
    let mut bytes = Vec::new();
    stream
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Download interrupted: {e}"))?;
    if bytes.len() > limit || length.is_some_and(|n| n != bytes.len() as u64) {
        return Err("Invalid download length".into());
    }
    Ok(Some(bytes))
}

struct Change {
    base: String,
    base_sha: String,
    result_sha: String,
    before: String,
    after: String,
}

impl Change {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > CHANGE_LIMIT {
            return Err("Change descriptor exceeds size limit".into());
        }
        let root = json::parse(bytes).map_err(|_| "Invalid change descriptor")?;
        if root.get("schema").and_then(json::Val::as_u64) != Some(1) {
            return Err("Unsupported change schema".into());
        }
        let field = |key| {
            root.get(key)
                .and_then(json::Val::as_str)
                .ok_or_else(|| format!("Missing change field {key}"))
        };
        let base = field("base_commit")?;
        let base_sha = field("base_sha256")?;
        let result_sha = field("result_sha256")?;
        if !is_commit(base) || !valid_sha256(base_sha) || !valid_sha256(result_sha) {
            return Err("Invalid change provenance".into());
        }
        let before = field("before")?;
        let after = field("after")?;
        if before.is_empty() || before == after || before.len() > 16_384 || after.len() > 32_768 {
            return Err("Invalid change replacement".into());
        }
        Ok(Self {
            base: base.into(),
            base_sha: base_sha.into(),
            result_sha: result_sha.into(),
            before: before.into(),
            after: after.into(),
        })
    }

    fn replay(&self, raw: &[u8], manifest: Option<&str>) -> Result<Vec<u8>, String> {
        let base = prepare_python_program(raw, manifest).ok_or("Invalid base Python app")?;
        if sha256_hex(&base) != self.base_sha {
            return Err("Base program SHA-256 mismatch".into());
        }
        let text = std::str::from_utf8(raw).map_err(|_| "Invalid base source")?;
        // windows() detects overlapping matches too, avoiding an ambiguous patch.
        let mut hits = raw
            .windows(self.before.len())
            .enumerate()
            .filter(|(_, w)| *w == self.before.as_bytes());
        let at = hits
            .next()
            .map(|(at, _)| at)
            .ok_or("Change no longer matches its base")?;
        if hits.next().is_some() {
            return Err("Change matches multiple locations".into());
        }
        let result = format!(
            "{}{}{}",
            &text[..at],
            self.after,
            &text[at + self.before.len()..]
        );
        let payload = prepare_python_program(result.as_bytes(), manifest)
            .ok_or("Invalid changed Python app")?;
        if sha256_hex(&payload) != self.result_sha {
            return Err("Reproduced program SHA-256 mismatch".into());
        }
        Ok(payload)
    }
}

pub(super) fn replay_release(
    repo: &str,
    asset: &ReleaseAsset,
) -> Result<(Vec<u8>, String), String> {
    let descriptor = read_bounded(&asset.url, CHANGE_LIMIT)?.ok_or("Missing change descriptor")?;
    verify_asset(asset, descriptor.len() as u64, &sha256_hex(&descriptor))?;
    let change = Change::parse(&descriptor)?;
    let base_url = format!("https://raw.githubusercontent.com/{repo}/{}", change.base);
    let raw = read_bounded(&format!("{base_url}/main.py"), MAX_ELF_BYTES)?
        .ok_or("Missing base main.py")?;
    let manifest = read_bounded(&format!("{base_url}/manifest.txt"), u16::MAX as usize)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| "Malformed base manifest")?;
    let payload = change.replay(&raw, manifest.as_deref())?;
    Ok((payload, change.base))
}

fn receipt_path(pkg: &str, prefix: char) -> Option<PathBuf> {
    if is_reserved_pkg(pkg)
        || pkg.is_empty()
        || pkg.len() > 12
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    if cfg!(target_os = "macos") && std::env::var_os("VIOLET_FAKE_DATA").is_none() {
        return None;
    }
    let parent = cache_path();
    Some(parent.parent()?.join(format!("{prefix}-{pkg}")))
}

fn encode_receipt(r: &Receipt) -> String {
    let mut out = String::from("{");
    for (index, (name, value)) in [
        ("repo", r.repo.as_str()),
        ("version", r.version.as_str()),
        ("commit", r.commit.as_deref().unwrap_or("")),
        ("sha256", r.digest.as_str()),
        ("base_commit", r.base_commit.as_deref().unwrap_or("")),
    ]
    .iter()
    .enumerate()
    {
        if index > 0 {
            out.push(',');
        }
        json::push_escaped(&mut out, name);
        out.push(':');
        json::push_escaped(&mut out, value);
    }
    out.push_str(&format!(
        ",\"bytes\":{},\"verified\":{},\"fresh_only\":{}}}",
        r.bytes, r.verified, r.fresh_only
    ));
    out
}

fn decode_receipt(bytes: &[u8]) -> Option<Receipt> {
    if bytes.len() > 1024 {
        return None;
    }
    let root = json::parse(bytes).ok()?;
    let field = |name| root.get(name)?.as_str();
    let repo = field("repo")?;
    let version = field("version")?;
    let digest = field("sha256")?;
    let commit = field("commit")?;
    let base_commit = field("base_commit")?;
    let size = root.get("bytes")?.as_u64()?;
    if normalize_repo(repo)?.as_str() != repo
        || !safe_tag(version)
        || !valid_sha256(digest)
        || (!commit.is_empty() && !is_commit(commit))
        || (!base_commit.is_empty() && !is_commit(base_commit))
        || size == 0
        || size > MAX_BUNDLE_BYTES as u64
    {
        return None;
    }
    Some(Receipt {
        repo: repo.into(),
        version: version.into(),
        digest: digest.into(),
        bytes: size,
        commit: (!commit.is_empty()).then(|| commit.to_string()),
        base_commit: (!base_commit.is_empty()).then(|| base_commit.to_string()),
        verified: root.get("verified") == Some(&json::Val::Bool(true)),
        fresh_only: root.get("fresh_only") == Some(&json::Val::Bool(true)),
    })
}

pub fn load_receipt(pkg: &str) -> Option<Receipt> {
    decode_receipt(&fs::read(receipt_path(pkg, 'p')?).ok()?)
}

pub fn protected_update(pkg: &str) -> bool {
    receipt_path(pkg, 'r').is_some_and(|path| path.exists())
        || load_receipt(pkg).is_some_and(|receipt| receipt.fresh_only)
}

/// A separate per-package guard survives a failed receipt write after installation.
/// Record it before the installer commits; it is cleared only after a successful
/// removal or a new unprotected install into a previously empty package slot.
pub(super) fn persist_update_guard(pkg: &str) -> Result<(), String> {
    if cfg!(target_os = "macos") && std::env::var_os("VIOLET_FAKE_DATA").is_none() {
        return Ok(());
    }
    let path = receipt_path(pkg, 'r').ok_or("Invalid update protection package")?;
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create(path)?;
        file.write_all(b"fresh-install-only\n")?;
        file.sync_all()
    };
    write().map_err(|e| format!("Could not record update protection: {e}"))
}

pub(super) fn clear_update_guard(pkg: &str) {
    if let Some(path) = receipt_path(pkg, 'r') {
        let _ = fs::remove_file(path);
    }
}

pub(super) fn remove_receipt(pkg: &str) {
    if let Some(path) = receipt_path(pkg, 'p') {
        let _ = fs::remove_file(path);
    }
    clear_update_guard(pkg);
}

pub(super) fn save_receipt(pkg: &str, receipt: &Receipt) {
    let (Some(path), Some(tmp)) = (receipt_path(pkg, 'p'), receipt_path(pkg, 'q')) else {
        return;
    };
    if fs::write(&tmp, encode_receipt(receipt))
        .and_then(|_| fs::rename(&tmp, &path))
        .is_err()
    {
        // The app was installed successfully. An old receipt must not be shown as its replacement.
        let _ = fs::remove_file(tmp);
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_base_and_result_are_verified_before_installing() {
        let base = b"#!/bin/python3\nprint('Checklist')\n";
        let result = b"#!/bin/python3\nprint('Checklist Plus')\n";
        let manifest = "caps: net\n";
        let base_hash = sha256_hex(&prepare_python_program(base, Some(manifest)).unwrap());
        let result_hash = sha256_hex(&prepare_python_program(result, Some(manifest)).unwrap());
        let json = format!(
            r#"{{"schema":1,"base_commit":"{}","base_sha256":"{base_hash}","result_sha256":"{result_hash}","before":"Checklist","after":"Checklist Plus"}}"#,
            "a".repeat(40)
        );
        let change = Change::parse(json.as_bytes()).unwrap();
        assert_eq!(
            change.replay(base, Some(manifest)).unwrap(),
            prepare_python_program(result, Some(manifest)).unwrap()
        );
        assert!(change.replay(base, None).is_err());
        assert!(change
            .replay(b"#!/bin/python3\nprint('different')\n", Some(manifest))
            .is_err());
        let wrong = Change {
            result_sha: "0".repeat(64),
            ..change
        };
        assert!(wrong.replay(base, Some(manifest)).is_err());
    }

    #[test]
    fn ambiguous_and_overlapping_changes_are_rejected() {
        let base = b"#!/bin/python3\nprint('aaa')\n";
        let change = Change {
            base: "a".repeat(40),
            base_sha: sha256_hex(base),
            result_sha: "b".repeat(64),
            before: "aa".into(),
            after: "b".into(),
        };
        assert_eq!(
            change.replay(base, None).unwrap_err(),
            "Change matches multiple locations"
        );
    }

    #[test]
    fn browsable_versions_require_published_digest_and_valid_tag() {
        let digest = "a".repeat(64);
        let release = format!(
            r#"[{{"tag_name":"v1","assets":[{{"name":"checklist-aarch64.elf","browser_download_url":"https://example.com/a.elf","size":200,"digest":"sha256:{digest}"}},{{"name":"violet-change.json","browser_download_url":"https://example.com/change.json","size":120,"digest":"sha256:{digest}"}}]}},{{"tag_name":"v0","assets":[{{"name":"checklist.elf","browser_download_url":"https://example.com/a.elf","size":100}}]}}]"#
        );
        let found = candidates(release.as_bytes(), "checklist", TargetArch::Aarch64).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].tag.as_deref(), Some("v1"));
        assert_eq!(found[1].kind, AssetKind::Change);
        assert!(verify_asset(&found[0], 200, &digest).is_ok());
        assert!(verify_asset(&found[0], 201, &digest).is_err());
        assert!(verify_asset(&found[0], 200, &"b".repeat(64)).is_err());
        assert_eq!(escaped_ref("release/1"), "release%2F1");
        assert!(!safe_tag("release/../branch"));
        assert!(json::parse(format!("{}0{}", "[".repeat(80), "]".repeat(80)).as_bytes()).is_err());
        let policy = format!(
            r#"{{"schema":1,"package":"checklist","update_policy":"fresh-install-only","artifact_sha256":"{digest}"}}"#
        );
        assert_eq!(
            parse_policy(policy.as_bytes(), "checklist", &digest),
            Ok(true)
        );
        assert!(parse_policy(policy.as_bytes(), "another", &digest).is_err());
        assert!(guard_update(true, false, true).is_err());
        assert!(guard_update(true, true, false).is_err());
        assert!(guard_update(false, true, true).is_ok());
    }

    #[test]
    fn receipt_round_trip_and_tamper_rejection() {
        let receipt = Receipt {
            repo: "example/checklist".into(),
            version: "v0.2".into(),
            commit: Some("a".repeat(40)),
            digest: "b".repeat(64),
            bytes: 50,
            verified: true,
            base_commit: Some("c".repeat(40)),
            fresh_only: true,
        };
        let encoded = encode_receipt(&receipt);
        assert_eq!(decode_receipt(encoded.as_bytes()), Some(receipt));
        assert!(decode_receipt(encoded.replace(&"b".repeat(64), "bad").as_bytes()).is_none());
        assert!(decode_receipt(b"{}").is_none());
    }
}
