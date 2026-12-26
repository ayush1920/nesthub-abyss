use nesthub::{build_router, init_app_state, AppConfig};
use nesthub_abyss::AbyssExtension;
use serde_json::{json, Value};
use std::sync::Arc;

async fn spawn_server(
    tag: &str,
    with_abyss: bool,
) -> (String, String, std::path::PathBuf, tokio::task::JoinHandle<()>) {
    let base = std::env::temp_dir().join(format!(
        "nesthub_abyss_it_{tag}_{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let dl = base.join("dl");
    let data = base.join("data");
    let temp = base.join("temp");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&dl).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&temp).unwrap();

    let config = AppConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        username: "testop".to_string(),
        password: "TestPassword!123".to_string(),
        env_user_set: true,
        env_pass_set: true,
        download_dir: dl,
        data_dir: data,
        temp_dir: temp,
        aria2_rpc_url: "http://127.0.0.1:1/jsonrpc".to_string(),
        aria2_rpc_secret: String::new(),
    };
    let exts: Vec<Arc<dyn nesthub::ext::DownloadExtension>> = if with_abyss {
        vec![Arc::new(AbyssExtension::new())]
    } else {
        vec![]
    };
    let state = init_app_state(config, false, exts).await;
    let token = state.auth.issue_token("testop").unwrap();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), token, base, handle)
}

#[tokio::test]
async fn core_runs_without_abyss_extension() {
    let (base_url, token, dir, handle) = spawn_server("core_only", false).await;
    let client = reqwest::Client::new();

    let ext_res: Value = client
        .get(format!("{base_url}/api/extensions"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ext_res["ok"], true);
    assert_eq!(ext_res["extensions"].as_array().unwrap().len(), 0);

    let abyss_route = client
        .post(format!("{base_url}/api/abyss/inspect"))
        .bearer_auth(&token)
        .json(&json!({ "url": "https://abyssplayer.com/?v=SampleVid1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(abyss_route.status(), reqwest::StatusCode::NOT_FOUND);

    let abyss_asset = client
        .get(format!("{base_url}/ext/abyss/app.js"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(abyss_asset.status(), reqwest::StatusCode::NOT_FOUND);

    let dl_res = client
        .post(format!("{base_url}/api/downloads"))
        .bearer_auth(&token)
        .json(&json!({
            "url": "https://abyssplayer.com/?v=SampleVid1",
            "mode": "abyss"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(dl_res.status(), reqwest::StatusCode::BAD_REQUEST);
    let body: Value = dl_res.json().await.unwrap();
    assert!(body["error"].as_str().unwrap_or("").contains("not installed"));

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn abyss_extension_mounts_routes_assets_auth_and_validation() {
    let (base_url, token, dir, handle) = spawn_server("with_abyss", true).await;
    let client = reqwest::Client::new();

    // 1. Auth middleware protects extension routes automatically.
    let unauth = client
        .post(format!("{base_url}/api/abyss/inspect"))
        .json(&json!({ "url": "https://abyssplayer.com/?v=SampleVid1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Extension manifest advertises Abyss dynamically.
    let manifest: Value = client
        .get(format!("{base_url}/api/extensions"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(manifest["ok"], true);
    let items = manifest["extensions"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], "abyss");
    assert_eq!(items[0]["label"], "Abyss");
    assert_eq!(items[0]["path"], "/abyss/");
    assert_eq!(items[0]["max_connections"], 16);
    assert_eq!(items[0]["has_css"], true);
    assert_eq!(items[0]["has_view"], true);
    assert_eq!(items[0]["has_js"], true);
    assert!(items[0]["description"]
        .as_str()
        .unwrap_or("")
        .contains("AES-256-CTR"));

    // 3. Dashboard page and extension static bundle load cleanly behind auth.
    for path in [
        "/abyss/",
        "/ext/abyss/style.css",
        "/ext/abyss/view.html",
        "/ext/abyss/app.js",
    ] {
        let r = client
            .get(format!("{base_url}{path}"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::OK, "failed {path}");
        assert!(!r.text().await.unwrap().is_empty(), "empty {path}");
    }

    // 4. Invalid URL/slug returns 400 cleanly instead of panicking or hitting network.
    let bad_insp = client
        .post(format!("{base_url}/api/abyss/inspect"))
        .bearer_auth(&token)
        .json(&json!({ "url": "https://example.com/player.html" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_insp.status(), reqwest::StatusCode::BAD_REQUEST);

    let bad_dl = client
        .post(format!("{base_url}/api/downloads"))
        .bearer_auth(&token)
        .json(&json!({
            "url": "https://example.com/x",
            "mode": "abyss"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_dl.status(), reqwest::StatusCode::BAD_REQUEST);

    handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
