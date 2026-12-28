//! Public GitHub distribution. No credentials, configurable URLs or redirects for metadata.
use crate::release::{BINARY, LIMIT, version};
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::{fs, os::unix::fs::MetadataExt, path::Path, time::Duration};
const REPO: &str = "Demetrius98/keenetic-domain-monitor";

pub fn enrollment(root: &Path, key: &Path) -> bool {
    // This profile belongs to new installations only. Never switch a key-based installation.
    if !matches!(key.symlink_metadata(),Err(ref e) if e.kind()==std::io::ErrorKind::NotFound) {
        return false;
    }
    let p = root.join("github-v1");
    [root, p.as_path()].iter().all(|path| {
        path.symlink_metadata()
            .is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink())
    }) && p.is_file()
        && fs::read_to_string(p).is_ok_and(|s| s.trim() == REPO)
}
pub fn verify_bytes(bytes: &[u8], sha: &str) -> Result<()> {
    ensure!(
        (64..=LIMIT).contains(&bytes.len())
            && bytes.starts_with(b"\x7fELF\x02\x01")
            && bytes[18..20] == [183, 0],
        "Ожидалась сборка Linux ARM64"
    );
    let actual = ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    ensure!(
        actual.eq_ignore_ascii_case(sha),
        "SHA-256 файла не совпадает с данными GitHub"
    );
    Ok(())
}
// The installer obtains the expected digest directly from GitHub, never from the web app.
pub fn authenticate(row: &Value, ver: &str, bytes: &[u8]) -> Result<()> {
    ensure!(
        version(ver).is_some()
            && row["tag_name"] == format!("v{ver}")
            && row["draft"] == false
            && row["prerelease"] == ver.contains("-beta."),
        "Версия выпуска не совпадает"
    );
    let item = row["assets"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|x| x["name"] == BINARY && x["state"] == "uploaded")
        })
        .context("В выпуске нет сборки ARM64")?;
    ensure!(
        item["size"].as_u64() == Some(bytes.len() as u64),
        "Неверный размер файла"
    );
    verify_bytes(
        bytes,
        check_digest(item).context("GitHub не предоставил SHA-256")?,
    )
}
#[allow(dead_code)] // Only the recovery executable and network test fetch a second copy.
pub async fn verify_release(ver: &str, bytes: &[u8]) -> Result<()> {
    ensure!(version(ver).is_some(), "Неверный номер версии");
    let body = github(&format!("tags/v{ver}"), 512 * 1024).await?;
    authenticate(&serde_json::from_slice(&body)?, ver, bytes)
}
pub fn check_digest(row: &Value) -> Option<&str> {
    row.get("digest")?
        .as_str()?
        .strip_prefix("sha256:")
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[derive(Debug)]
struct Temporary;
impl std::fmt::Display for Temporary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Нет связи с GitHub. Проверьте интернет и время на роутере"
        )
    }
}
impl std::error::Error for Temporary {}
pub async fn github(path: &str, limit: usize) -> Result<Vec<u8>> {
    for wait in [2, 5] {
        match request(path, limit).await {
            Err(e) if e.is::<Temporary>() => tokio::time::sleep(Duration::from_secs(wait)).await,
            result => return result,
        }
    }
    request(path, limit).await
}
async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    #[cfg(test)]
    if let Ok(reply) =
        regression::RESPONSES.try_with(|responses| responses.borrow_mut().pop_front())
    {
        return Ok(reply.expect("unexpected GitHub request"));
    }
    request.send().await.map_err(|_| Temporary.into())
}

async fn request(path: &str, limit: usize) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(10))
        .user_agent("Keenetic-Domain-Monitor")
        .build()?;
    let asset = path.starts_with("assets/");
    let mut r = send(
        client
            .get(format!(
                "https://api.github.com/repos/{REPO}/releases{sep}{path}",
                sep = if path.starts_with("?") { "" } else { "/" }
            ))
            .header(
                "Accept",
                if asset {
                    "application/octet-stream"
                } else {
                    "application/vnd.github+json"
                },
            ),
    )
    .await?;
    // Only follow redirects to GitHub release asset hosts.
    if asset && r.status().is_redirection() {
        let u = r
            .headers()
            .get("location")
            .and_then(|s| s.to_str().ok())
            .and_then(|v| url::Url::parse(v).ok())
            .context("Не получена ссылка на сборку")?;
        ensure!(
            u.scheme() == "https"
                && u.port().is_none()
                && u.username().is_empty()
                && u.password().is_none()
                && matches!(
                    u.host_str(),
                    Some(
                        "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                            | "github-releases.githubusercontent.com"
                    )
                ),
            "Неизвестный адрес загрузки GitHub"
        );
        r = send(client.get(u)).await?
    }
    match r.status().as_u16() {
        200 => (),
        408 | 500 | 502 | 503 | 504 => return Err(Temporary.into()),
        401 | 403 | 404 => {
            bail!("GitHub не дал доступ. Проверьте доступность релиза и лимит запросов")
        }
        code => bail!("GitHub вернул HTTP {code}"),
    }
    let mut body = Vec::new();
    while let Some(b) = r.chunk().await.map_err(|_| Temporary)? {
        ensure!(
            body.len() + b.len() <= limit,
            "Слишком большой ответ GitHub"
        );
        body.extend_from_slice(&b)
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn public_asset_identity_and_digest() {
        let mut bytes = vec![0u8; 100];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        bytes[18] = 183;
        let sha = ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut row = json!({"tag_name":"v0.5.0","draft":false,"prerelease":false,
            "assets":[{"name":BINARY,"state":"uploaded","size":100,"digest":format!("sha256:{sha}")}]});
        assert!(authenticate(&row, "0.5.0", &bytes).is_ok());
        assert!(authenticate(&row, "0.5.1", &bytes).is_err());
        row["draft"] = json!(true);
        assert!(authenticate(&row, "0.5.0", &bytes).is_err());
        row["draft"] = json!(false);
        bytes[50] = 2;
        assert!(authenticate(&row, "0.5.0", &bytes).is_err());
    }
}

#[cfg(test)]
#[path = "../tests/rust/github.rs"]
pub(crate) mod regression;
