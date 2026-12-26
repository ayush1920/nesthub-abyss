pub mod abyss;

use crate::abyss::{
    canonical_player_url, extract_slug, fetch_abyss_metadata, looks_like_abyss_input,
    run_abyss_download, AbyssOptions, MAX_WORKERS,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use nesthub::{
    ext::{
        BoxFuture, DownloadExtension, ExtConnPreset, ExtHost, ExtJobContext, ExtJobPlan,
        ExtResumePlan, ExtUiBundle,
    },
    models::{DownloadJob, DownloadOutcome},
};
use serde::Deserialize;
use serde_json::{json, Value};

const ABYSS_CSS: &str = include_str!("../static/style.css");
const ABYSS_VIEW_HTML: &str = include_str!("../static/view.html");
const ABYSS_APP_JS: &str = include_str!("../static/app.js");

#[derive(Default)]
pub struct AbyssExtension;

impl AbyssExtension {
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Deserialize)]
struct AbyssInspectRequest {
    url: String,
    #[serde(default)]
    referer: Option<String>,
}

fn parse_opts(raw: &Value) -> AbyssOptions {
    if raw.is_null() {
        AbyssOptions::default()
    } else {
        serde_json::from_value(raw.clone()).unwrap_or_default()
    }
}

async fn api_abyss_inspect(
    State(host): State<ExtHost>,
    Json(body): Json<AbyssInspectRequest>,
) -> Response {
    match fetch_abyss_metadata(&host.http_client, body.url.trim(), body.referer.as_deref()).await {
        Ok(meta) => Json(json!({
            "ok": true,
            "slug": meta.slug,
            "title": meta.title,
            "md5_id": meta.md5_id,
            "player_url": meta.player_url,
            "domains": meta.domains,
            "sources": meta.sources,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "ok": false, "error": e }))).into_response(),
    }
}

impl DownloadExtension for AbyssExtension {
    fn id(&self) -> &'static str {
        "abyss"
    }

    fn label(&self) -> &'static str {
        "Abyss"
    }

    fn description(&self) -> &'static str {
        "Native Rust AES-256-CTR Abyss/Hydrax extractor and parallel /sora/ downloader (480p / 720p / 1080p)."
    }

    fn route_path(&self) -> &'static str {
        "/abyss/"
    }

    fn max_connections(&self) -> usize {
        MAX_WORKERS
    }

    fn conn_presets(&self) -> Vec<ExtConnPreset> {
        vec![1, 2, 4, 8, 12, 16]
            .into_iter()
            .map(|n| ExtConnPreset {
                value: n.to_string(),
                label: format!("{n}x"),
            })
            .collect()
    }

    fn ui_bundle(&self) -> Option<ExtUiBundle> {
        Some(ExtUiBundle {
            css: Some(ABYSS_CSS),
            view_html: Some(ABYSS_VIEW_HTML),
            app_js: Some(ABYSS_APP_JS),
        })
    }

    fn routes(&self, host: ExtHost) -> Router {
        Router::new()
            .route("/api/abyss/inspect", post(api_abyss_inspect))
            .with_state(host)
    }

    fn matches_input(&self, url: &str, ext_opts: Option<&Value>) -> bool {
        let has_slug = ext_opts
            .and_then(|v| v.get("slug"))
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        looks_like_abyss_input(url) || has_slug
    }

    fn prepare_job<'a>(
        &'a self,
        _host: &'a ExtHost,
        url: &'a str,
        raw_opts: &'a Value,
    ) -> BoxFuture<'a, Result<ExtJobPlan, String>> {
        let opts = parse_opts(raw_opts);
        let raw_url = url.trim().to_string();
        Box::pin(async move {
            let slug = opts
                .slug
                .as_deref()
                .and_then(extract_slug)
                .or_else(|| extract_slug(&raw_url))
                .ok_or_else(|| "Invalid Abyss URL or video slug".to_string())?;
            let canonical_url = canonical_player_url(&slug);
            let mut merged = opts;
            merged.slug = Some(slug.clone());
            let ext_opts = serde_json::to_value(&merged).unwrap_or_else(|_| json!({ "slug": slug }));
            Ok(ExtJobPlan {
                canonical_url,
                ext_opts: ext_opts.clone(),
                ext_meta: Some(ext_opts),
                default_connections: Some(8),
            })
        })
    }

    fn prepare_resume<'a>(
        &'a self,
        _host: &'a ExtHost,
        job: &'a DownloadJob,
        new_url: Option<&'a str>,
        patch_opts: Option<&'a Value>,
        _allow_resume: bool,
    ) -> BoxFuture<'a, Result<ExtResumePlan, String>> {
        let base_meta = job.ext_meta.clone().unwrap_or(Value::Null);
        let patch = patch_opts.cloned();
        let next_url = new_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        Box::pin(async move {
            let mut merged = parse_opts(&base_meta);
            if let Some(p) = patch {
                let po = parse_opts(&p);
                if po.quality.is_some() {
                    merged.quality = po.quality;
                }
                if po.slug.is_some() {
                    merged.slug = po.slug;
                }
                if po.referer.is_some() {
                    merged.referer = po.referer;
                }
            }
            let canonical_url = next_url
                .as_deref()
                .and_then(extract_slug)
                .map(|s| canonical_player_url(&s));
            let val = serde_json::to_value(&merged).ok();
            Ok(ExtResumePlan {
                canonical_url,
                ext_opts: val.clone(),
                ext_meta: val,
            })
        })
    }

    fn run_job(
        &self,
        ctx: ExtJobContext,
        ext_opts: Value,
    ) -> BoxFuture<'_, Result<DownloadOutcome, String>> {
        let opts = parse_opts(&ext_opts);
        Box::pin(async move { run_abyss_download(ctx, opts).await })
    }
}
