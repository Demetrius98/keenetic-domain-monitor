use super::*;
use serde_json::json;
use std::cell::RefCell;
use std::collections::VecDeque;

tokio::task_local! {
    pub(crate) static RESPONSES: RefCell<VecDeque<reqwest::Response>>;
}

pub(crate) async fn replay<T>(
    replies: Vec<reqwest::Response>,
    action: impl Future<Output = T>,
) -> T {
    RESPONSES
        .scope(RefCell::new(replies.into()), async {
            let result = action.await;
            RESPONSES.with(|rs| assert!(rs.borrow().is_empty(), "unused GitHub replies"));
            result
        })
        .await
}

pub(crate) fn reply(status: u16, body: impl Into<Vec<u8>>) -> reqwest::Response {
    http::Response::builder()
        .status(status)
        .body(body.into())
        .unwrap()
        .into()
}

#[tokio::test(start_paused = true)]
async fn transient_retries_are_bounded_and_permanent_failures_stop() -> Result<()> {
    let start = tokio::time::Instant::now();
    let data = replay(
        vec![reply(503, ""), reply(408, ""), reply(200, "[]")],
        github("?per_page=50", 2),
    )
    .await?;
    assert_eq!(data, b"[]");
    assert_eq!(start.elapsed(), Duration::from_secs(7));
    let err = replay(
        vec![reply(500, ""), reply(502, ""), reply(504, "")],
        github("tags/v1.0.0", 20),
    )
    .await
    .unwrap_err();
    assert!(err.is::<Temporary>() && err.to_string().contains("Нет связи"));
    for code in [401, 403, 404, 429] {
        assert!(
            replay(vec![reply(code, "")], github("tags/v1.0.0", 20))
                .await
                .is_err()
        );
    }
    assert!(
        replay(vec![reply(200, "123")], github("assets/10", 2))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn download_follows_only_permitted_asset_redirects() -> Result<()> {
    let redirect = |url: &str| {
        reqwest::Response::from(
            http::Response::builder()
                .status(302)
                .header("location", url)
                .body(Vec::<u8>::new())
                .unwrap(),
        )
    };
    for url in [
        "http://objects.githubusercontent.com/file",
        "https://example.org/file",
        "https://objects.githubusercontent.com:9443/file",
        "https://user@objects.githubusercontent.com/file",
    ] {
        assert!(
            replay(vec![redirect(url)], github("assets/10", 2))
                .await
                .is_err()
        );
    }
    let url = "https://release-assets.githubusercontent.com/file";
    assert!(
        replay(vec![redirect(url)], github("tags/v1.0.0", 2))
            .await
            .is_err()
    );
    assert_eq!(
        replay(
            vec![redirect(url), reply(200, "ok")],
            github("assets/10", 2)
        )
        .await?,
        b"ok"
    );
    Ok(())
}

#[tokio::test]
async fn metadata_must_match_size_digest_and_architecture() -> Result<()> {
    let mut bin = vec![0; 100];
    bin[..6].copy_from_slice(b"\x7fELF\x02\x01");
    bin[18] = 183;
    let sha = ring::digest::digest(&ring::digest::SHA256, &bin)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut meta = json!({"tag_name":"v1.0.0","draft":false,"prerelease":false,
        "assets":[{"name":BINARY,"state":"uploaded","size":100,"digest":format!("sha256:{sha}")}]});
    replay(
        vec![reply(200, meta.to_string())],
        verify_release("1.0.0", &bin),
    )
    .await?;
    meta["assets"][0]["size"] = json!(101);
    assert!(
        authenticate(&meta, "1.0.0", &bin)
            .unwrap_err()
            .to_string()
            .contains("размер")
    );
    bin[18] = 62;
    assert!(
        verify_bytes(&bin, &sha)
            .unwrap_err()
            .to_string()
            .contains("ARM64")
    );
    assert!(verify_release("invalid", &[]).await.is_err());
    Ok(())
}
