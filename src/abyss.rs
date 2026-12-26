use aes::cipher::{KeyIvInit, StreamCipher};
use base64::{engine::general_purpose::STANDARD as B64STD, Engine as _};
use chrono::Utc;
use md5::{Digest, Md5};
use nesthub::{
    aria2::unique_filename,
    ext::ExtJobContext,
    hls::{compute_file_hashes, probe_media_streams},
    models::{DownloadOutcome, JobStatus},
    ssrf::{ensure_filename_extension, sanitize_filename, validate_public_url},
};
use reqwest::{
    header::{HeaderMap, HeaderValue, RANGE, REFERER, USER_AGENT},
    Client, StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::HashSet,
    io::SeekFrom,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    fs::{self, OpenOptions},
    io::{AsyncSeekExt, AsyncWriteExt},
    sync::Mutex,
};
use url::Url;

type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;

pub const DEFAULT_FRAGMENT_SIZE: u64 = 2_097_152;
pub const MAX_PIECE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_WORKERS: usize = 16;

const DEFAULT_PLAYER_ORIGINS: &[&str] = &["https://abyssplayer.com", "https://mobomark2021.com"];
const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36";

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct AbyssOptions {
    #[serde(default)]
    pub quality: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub referer: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DatasEnvelope {
    slug: String,
    md5_id: Value,
    user_id: Value,
    media: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DecryptedMedia {
    #[serde(default)]
    mp4: Option<AbyssMp4Section>,
}

#[derive(Debug, Clone, Deserialize)]
struct AbyssMp4Section {
    #[serde(default)]
    sources: Vec<RawAbyssSource>,
    #[serde(default)]
    domains: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawAbyssSource {
    label: String,
    res_id: i64,
    size: u64,
    #[serde(default)]
    codec: Option<String>,
    #[serde(default)]
    status: Option<bool>,
    #[serde(rename = "partSize", default)]
    part_size: Option<u64>,
    #[serde(default)]
    sub: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbyssSourceInfo {
    pub label: String,
    pub res_id: i64,
    pub size: u64,
    pub codec: String,
    pub part_size: u64,
    pub segment_count: usize,
    pub sub: String,
    pub domain: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbyssMetadata {
    pub slug: String,
    pub title: String,
    pub md5_id: String,
    pub player_url: String,
    pub domains: Vec<String>,
    pub sources: Vec<AbyssSourceInfo>,
}

#[derive(Debug, Clone)]
struct DownloadPiece {
    index: usize,
    seg_url: String,
    file_offset: u64,
    seg_offset: u64,
    expected_len: u64,
    use_range: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AbyssResumeState {
    slug: String,
    res_id: i64,
    expected_size: u64,
    part_file: String,
    total_pieces: usize,
    done: Vec<usize>,
}

fn value_to_id_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string().trim_matches('"').to_string(),
    }
}

pub fn looks_like_abyss_input(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(u) = Url::parse(trimmed) else {
        return false;
    };
    let host = u.host_str().unwrap_or("").to_ascii_lowercase();
    if matches!(
        host.as_str(),
        "abyssplayer.com"
            | "www.abyssplayer.com"
            | "mobomark2021.com"
            | "www.mobomark2021.com"
            | "abyss.to"
            | "www.abyss.to"
            | "abysscdn.com"
            | "www.abysscdn.com"
            | "short.ink"
            | "playhydrax.com"
            | "www.playhydrax.com"
            | "zplayer.io"
    ) || host.ends_with(".abyss.to")
        || host.ends_with(".abyssplayer.com")
    {
        return true;
    }
    if u.path().contains("/video-player/player.html")
        && u.query_pairs().any(|(k, v)| k == "v" && !v.trim().is_empty())
    {
        return true;
    }
    false
}

pub fn extract_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let is_valid_slug = |s: &str| {
        let len = s.len();
        (4..=48).contains(&len)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if let Ok(u) = Url::parse(trimmed) {
        for (k, v) in u.query_pairs() {
            if matches!(k.as_ref(), "v" | "id" | "slug") && is_valid_slug(v.trim()) {
                return Some(v.trim().to_string());
            }
        }
        let segs: Vec<&str> = u
            .path_segments()
            .map(|it| it.filter(|s| !s.is_empty()).collect())
            .unwrap_or_default();
        if let Some(last) = segs.last() {
            let low = last.to_ascii_lowercase();
            if !matches!(
                low.as_str(),
                "player.html" | "embed" | "v" | "watch" | "index.html" | "assets"
            ) && is_valid_slug(last)
            {
                return Some((*last).to_string());
            }
        }
        return None;
    }
    if is_valid_slug(trimmed) {
        return Some(trimmed.to_string());
    }
    None
}

pub fn canonical_player_url(slug: &str) -> String {
    format!("https://abyssplayer.com/?v={slug}")
}

/// Computes the exact MD5 hex key used for Abyss `datas.media` AES-256-CTR decryption.
pub fn expand_key(user_id: &str, slug: &str, md5_id: &str) -> [u8; 32] {
    let seed = format!("{user_id}:{slug}:{md5_id}");
    let hex_str = hex::encode(Md5::digest(seed.as_bytes()));
    let mut out = [0u8; 32];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

/// Computes the exact digit-mapped MD5 hex key used for `/sora/` segment token encryption.
pub fn size_key(size: u64) -> [u8; 32] {
    let bytes: Vec<u8> = size
        .to_string()
        .bytes()
        .map(|b| if b.is_ascii_digit() { b - b'0' } else { b })
        .collect();
    let hex_str = hex::encode(Md5::digest(&bytes));
    let mut out = [0u8; 32];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

/// Encrypts a `/mp4/{md5_id}/{res_id}/{size}/{part_size}/{index}` path into the double-base64
/// unpadded `/sora/` token expected by Abyss edge hosts.
pub fn encrypt_sora_token(path_str: &str, key_ascii: &[u8; 32]) -> Result<String, String> {
    let mut buf = path_str.as_bytes().to_vec();
    let mut cipher = Aes256Ctr::new_from_slices(key_ascii, &key_ascii[..16])
        .map_err(|e| format!("Invalid AES-CTR key: {e}"))?;
    cipher.apply_keystream(&mut buf);
    let first = B64STD.encode(&buf).trim_end_matches('=').to_string();
    let second = B64STD
        .encode(first.as_bytes())
        .trim_end_matches('=')
        .to_string();
    Ok(second)
}

/// Decodes Abyss base64 `datas` identically to browser `JSON.parse(atob(datas))` (preserving
/// raw bytes 0..=255 as Latin-1 code points before AES-256-CTR decryption).
pub fn parse_datas_from_html(html: &str) -> Result<(String, AbyssMetadata), String> {
    let title = extract_html_title(html).unwrap_or_default();
    let marker = "const datas = \"";
    let start = html
        .find(marker)
        .map(|i| i + marker.len())
        .or_else(|| {
            let alt = "datas = \"";
            html.find(alt).map(|i| i + alt.len())
        })
        .ok_or_else(|| "Abyss embed page did not contain encrypted `datas` payload".to_string())?;
    let rest = &html[start..];
    let end = rest
        .find('"')
        .ok_or_else(|| "Malformed `datas` string in Abyss embed page".to_string())?;
    let b64 = rest[..end].trim();
    let raw_bytes = B64STD
        .decode(b64)
        .map_err(|e| format!("Invalid base64 in Abyss `datas`: {e}"))?;

    // Map each byte 0..=255 to U+0000..=U+00FF so serde_json mimics JS JSON.parse(atob(...)).
    let latin1: String = raw_bytes.iter().map(|&b| b as char).collect();
    let env: DatasEnvelope = serde_json::from_str(&latin1)
        .map_err(|e| format!("Failed to parse Abyss `datas` JSON: {e}"))?;

    let user_id = value_to_id_string(&env.user_id);
    let md5_id = value_to_id_string(&env.md5_id);
    let key = expand_key(&user_id, &env.slug, &md5_id);
    let mut ct: Vec<u8> = env.media.chars().map(|c| (c as u32 & 0xff) as u8).collect();
    let mut cipher = Aes256Ctr::new_from_slices(&key, &key[..16])
        .map_err(|e| format!("Invalid Abyss decrypt key: {e}"))?;
    cipher.apply_keystream(&mut ct);

    let plain = String::from_utf8(ct)
        .map_err(|e| format!("Decrypted Abyss payload was not valid UTF-8: {e}"))?;
    let decoded: DecryptedMedia = serde_json::from_str(&plain)
        .map_err(|e| format!("Failed to parse decrypted Abyss media JSON: {e}"))?;

    let mp4 = decoded
        .mp4
        .ok_or_else(|| "Abyss metadata contained no `mp4` section".to_string())?;
    let mut sources = Vec::new();
    for s in mp4.sources {
        if s.status == Some(false) || s.size == 0 {
            continue;
        }
        let sub = s.sub.clone().unwrap_or_default();
        let domain = resolve_domain_for_sub(&mp4.domains, &sub);
        if domain.is_empty() {
            continue;
        }
        let part_size = s
            .part_size
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_FRAGMENT_SIZE);
        let segment_count = ((s.size as u128 + part_size as u128 - 1) / part_size as u128) as usize;
        sources.push(AbyssSourceInfo {
            label: s.label,
            res_id: s.res_id,
            size: s.size,
            codec: s.codec.unwrap_or_else(|| "h264".to_string()),
            part_size,
            segment_count,
            sub,
            domain,
        });
    }
    sources.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| b.res_id.cmp(&a.res_id)));
    if sources.is_empty() {
        return Err("No playable MP4 sources found in Abyss metadata".to_string());
    }

    let final_title = if !title.trim().is_empty() {
        title.trim().to_string()
    } else {
        format!("abyss_{}", env.slug)
    };
    let meta = AbyssMetadata {
        player_url: canonical_player_url(&env.slug),
        slug: env.slug,
        title: final_title.clone(),
        md5_id,
        domains: mp4.domains,
        sources,
    };
    Ok((final_title, meta))
}

fn resolve_domain_for_sub(domains: &[String], sub: &str) -> String {
    if !sub.is_empty() {
        if let Some(d) = domains.iter().find(|d| d.contains(sub)) {
            return d.clone();
        }
        return format!("{sub}.sssrr.org");
    }
    domains.first().cloned().unwrap_or_default()
}

fn extract_html_title(html: &str) -> Option<String> {
    let low = html.to_ascii_lowercase();
    let open = low.find("<title")?;
    let after_open = html[open..].find('>')? + open + 1;
    let close = low[after_open..].find("</title>")? + after_open;
    let raw = html[after_open..close].trim();
    if raw.is_empty() {
        None
    } else {
        Some(
            raw.replace("&amp;", "&")
                .replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">"),
        )
    }
}

fn build_headers(referer: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_UA));
    if let Ok(v) = HeaderValue::from_str(referer) {
        h.insert(REFERER, v);
    }
    h
}

pub async fn fetch_abyss_metadata(
    client: &Client,
    raw_input: &str,
    referer_hint: Option<&str>,
) -> Result<AbyssMetadata, String> {
    let slug = extract_slug(raw_input)
        .ok_or_else(|| "Could not find an Abyss video slug in the supplied URL".to_string())?;
    let mut candidate_origins: Vec<String> = DEFAULT_PLAYER_ORIGINS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut referer = referer_hint
        .map(str::trim)
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
        .map(ToString::to_string)
        .unwrap_or_else(|| "https://abyssplayer.com/".to_string());

    if let Ok(parsed) = Url::parse(raw_input.trim()) {
        if let Some(host) = parsed.host_str() {
            let low = host.to_ascii_lowercase();
            if matches!(low.as_str(), "abyssplayer.com" | "mobomark2021.com") {
                let custom_orig = format!("{}://{low}", parsed.scheme());
                if !candidate_origins.contains(&custom_orig) {
                    candidate_origins.insert(0, custom_orig);
                }
            } else if parsed.path().contains("/video-player/player.html") {
                referer = format!("{}://{low}/", parsed.scheme());
            }
        }
    }

    let mut last_err = String::new();
    for origin in candidate_origins {
        let player_url = format!("{origin}/?v={slug}");
        let valid = match validate_public_url(&player_url).await {
            Ok(u) => u,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let resp = match client
            .get(valid.clone())
            .headers(build_headers(&referer))
            .timeout(Duration::from_secs(20))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("Failed to fetch {player_url}: {e}");
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = format!("{player_url} returned HTTP {}", resp.status());
            continue;
        }
        let html = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                last_err = format!("Failed to read {player_url}: {e}");
                continue;
            }
        };
        match parse_datas_from_html(&html) {
            Ok((_title, mut meta)) => {
                meta.player_url = player_url;
                return Ok(meta);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(if last_err.is_empty() {
        "Unable to fetch Abyss player metadata".to_string()
    } else {
        last_err
    })
}

pub fn pick_source<'a>(meta: &'a AbyssMetadata, quality: Option<&str>) -> Option<&'a AbyssSourceInfo> {
    let q = quality
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "best".to_string());
    if q == "best" || q == "high" || q == "h" {
        return meta.sources.first();
    }
    if q == "worst" || q == "low" || q == "l" {
        return meta.sources.last();
    }
    if q == "medium" || q == "med" || q == "m" {
        let idx = meta.sources.len() / 2;
        return meta.sources.get(idx).or_else(|| meta.sources.first());
    }
    if let Ok(res_id) = q.parse::<i64>() {
        if let Some(s) = meta.sources.iter().find(|s| s.res_id == res_id) {
            return Some(s);
        }
    }
    meta.sources
        .iter()
        .find(|s| s.label.eq_ignore_ascii_case(&q) || s.label.to_ascii_lowercase().starts_with(&q))
        .or_else(|| meta.sources.first())
}

fn build_pieces(meta: &AbyssMetadata, src: &AbyssSourceInfo) -> Result<Vec<DownloadPiece>, String> {
    let sk = size_key(src.size);
    let mut pieces = Vec::new();
    let mut file_offset = 0u64;
    for seg_idx in 0..src.segment_count {
        let seg_len = src.size.saturating_sub(file_offset).min(src.part_size);
        let path = format!(
            "/mp4/{}/{}/{}/{}/{}",
            meta.md5_id, src.res_id, src.size, src.part_size, seg_idx
        );
        let tok = encrypt_sora_token(&path, &sk)?;
        let seg_url = format!("https://{}/sora/{}/{}", src.domain, src.size, tok);

        if seg_len > MAX_PIECE_BYTES {
            let mut seg_off = 0u64;
            while seg_off < seg_len {
                let len = (seg_len - seg_off).min(MAX_PIECE_BYTES);
                pieces.push(DownloadPiece {
                    index: pieces.len(),
                    seg_url: seg_url.clone(),
                    file_offset: file_offset + seg_off,
                    seg_offset: seg_off,
                    expected_len: len,
                    use_range: true,
                });
                seg_off += len;
            }
        } else {
            pieces.push(DownloadPiece {
                index: pieces.len(),
                seg_url,
                file_offset,
                seg_offset: 0,
                expected_len: seg_len,
                use_range: false,
            });
        }
        file_offset += seg_len;
    }
    Ok(pieces)
}

async fn save_state(path: &Path, state: &AbyssResumeState) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent).await;
    }
    if let Ok(bytes) = serde_json::to_vec(state) {
        let tmp = path.with_extension("json.tmp");
        if fs::write(&tmp, &bytes).await.is_ok() {
            let _ = fs::rename(&tmp, path).await;
        }
    }
}

async fn load_state(path: &Path) -> Option<AbyssResumeState> {
    let bytes = fs::read(path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

async fn download_piece_bytes(
    client: &Client,
    piece: &DownloadPiece,
    referer: &str,
    cancel_flag: &AtomicBool,
    pause_flag: &AtomicBool,
) -> Result<Vec<u8>, String> {
    let valid = validate_public_url(&piece.seg_url).await?;
    let mut last_err = String::new();
    for attempt in 1..=5 {
        if cancel_flag.load(Ordering::Relaxed) {
            return Err("Cancelled by user".to_string());
        }
        if pause_flag.load(Ordering::Relaxed) {
            return Err("__PAUSED__".to_string());
        }
        let mut hdrs = build_headers(referer);
        if piece.use_range {
            let end = piece.seg_offset + piece.expected_len - 1;
            let rv = format!("bytes={}-{}", piece.seg_offset, end);
            if let Ok(hv) = HeaderValue::from_str(&rv) {
                hdrs.insert(RANGE, hv);
            }
        }
        match client
            .get(valid.clone())
            .headers(hdrs)
            .timeout(Duration::from_secs(45))
            .send()
            .await
        {
            Ok(resp) => {
                let st = resp.status();
                if st == StatusCode::OK || st == StatusCode::PARTIAL_CONTENT {
                    match resp.bytes().await {
                        Ok(b) => {
                            if b.len() as u64 == piece.expected_len {
                                return Ok(b.to_vec());
                            }
                            last_err = format!(
                                "Piece {} short read ({}/{} bytes)",
                                piece.index,
                                b.len(),
                                piece.expected_len
                            );
                        }
                        Err(e) => {
                            last_err = format!("Piece {} read error: {e}", piece.index);
                        }
                    }
                } else {
                    last_err = format!("Piece {} HTTP {}", piece.index, st);
                    if st == StatusCode::NOT_FOUND || st == StatusCode::FORBIDDEN {
                        if attempt >= 3 {
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                last_err = format!("Piece {} request error: {e}", piece.index);
            }
        }
        tokio::time::sleep(Duration::from_millis(350 * attempt as u64)).await;
    }
    Err(last_err)
}

pub async fn run_abyss_download(
    ctx: ExtJobContext,
    opts: AbyssOptions,
) -> Result<DownloadOutcome, String> {
    let client = ctx.host.http_client.clone();
    let download_dir = ctx.host.download_dir.clone();
    let temp_dir = ctx.host.temp_dir.clone();
    let _ = fs::create_dir_all(&download_dir).await;
    let _ = fs::create_dir_all(&temp_dir).await;

    ctx.emit_update(|job| {
        job.status = JobStatus::Inspecting;
        job.resolved_mode = "abyss".to_string();
        job.updated_at = Utc::now().to_rfc3339();
    });

    let meta = fetch_abyss_metadata(&client, &ctx.url, opts.referer.as_deref()).await?;
    let source = pick_source(&meta, opts.quality.as_deref())
        .ok_or_else(|| "Selected quality is unavailable".to_string())?
        .clone();
    let pieces = build_pieces(&meta, &source)?;
    let total_pieces = pieces.len();

    let state_path = temp_dir.join(format!("abyss_{}.state.json", ctx.job_id));
    let existing_state = if ctx.allow_resume {
        load_state(&state_path).await.filter(|s| {
            s.slug == meta.slug && s.res_id == source.res_id && s.expected_size == source.size
        })
    } else {
        None
    };

    let final_filename = if let Some(ref st) = existing_state {
        st.part_file
            .strip_suffix(".part")
            .unwrap_or(&st.part_file)
            .to_string()
    } else {
        let base_raw = ctx
            .filename
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(meta.title.as_str());
        let mut clean = sanitize_filename(base_raw, ".mp4");
        clean = ensure_filename_extension(&clean, "mp4");
        unique_filename(&download_dir, &clean)
    };
    let final_path = download_dir.join(&final_filename);
    let part_name = format!("{final_filename}.part");
    let part_path = download_dir.join(&part_name);

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(existing_state.is_none())
        .open(&part_path)
        .await
        .map_err(|e| format!("Failed to open {}: {e}", part_path.display()))?;
    let _ = file.set_len(source.size).await;
    let file_arc = Arc::new(Mutex::new(file));

    let done_set_init: HashSet<usize> = existing_state
        .as_ref()
        .map(|s| s.done.iter().copied().collect())
        .unwrap_or_default();
    let initial_bytes: u64 = pieces
        .iter()
        .filter(|p| done_set_init.contains(&p.index))
        .map(|p| p.expected_len)
        .sum();
    let done_count = Arc::new(AtomicUsize::new(done_set_init.len()));
    let bytes_done = Arc::new(AtomicU64::new(initial_bytes));
    let done_state = Arc::new(Mutex::new(AbyssResumeState {
        slug: meta.slug.clone(),
        res_id: source.res_id,
        expected_size: source.size,
        part_file: part_name.clone(),
        total_pieces,
        done: done_set_init.iter().copied().collect(),
    }));

    let initial_done_count = done_set_init.len();
    let label_mode = format!("abyss ({})", source.label);
    let title_for_job = meta.title.clone();
    let fn_for_job = final_filename.clone();
    let temp_for_job = part_name.clone();
    let total_sz = source.size;
    ctx.emit_update(move |job| {
        job.status = JobStatus::Downloading;
        job.title = title_for_job;
        job.filename = fn_for_job;
        job.temp_target = Some(temp_for_job);
        job.resolved_mode = label_mode;
        job.segments_total = total_pieces;
        job.segments_done = initial_done_count;
        job.total_bytes = Some(total_sz);
        job.bytes_downloaded = initial_bytes;
        job.progress_pct = if total_sz > 0 {
            (initial_bytes as f64 / total_sz as f64) * 100.0
        } else {
            0.0
        };
        job.updated_at = Utc::now().to_rfc3339();
    });

    let pending: Vec<DownloadPiece> = pieces
        .into_iter()
        .filter(|p| !done_set_init.contains(&p.index))
        .collect();
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(pending)));
    let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let referer = meta.player_url.clone();
    let started_at = Instant::now();
    let mut handles = Vec::new();
    let max_spawn = ctx
        .desired_connections
        .load(Ordering::Relaxed)
        .clamp(1, MAX_WORKERS);
    let worker_count = max_spawn.max(1);

    for _worker_id in 0..worker_count {
        let client = client.clone();
        let queue = queue.clone();
        let file_arc = file_arc.clone();
        let done_state = done_state.clone();
        let done_count = done_count.clone();
        let bytes_done = bytes_done.clone();
        let cancel_flag = ctx.cancel_flag.clone();
        let pause_flag = ctx.pause_flag.clone();
        let first_err = first_err.clone();
        let state_path = state_path.clone();
        let referer = referer.clone();
        let update = ctx.update.clone();

        handles.push(tokio::spawn(async move {
            loop {
                if cancel_flag.load(Ordering::Relaxed) || pause_flag.load(Ordering::Relaxed) {
                    break;
                }
                if first_err.lock().await.is_some() {
                    break;
                }
                let piece = match queue.lock().await.pop_front() {
                    Some(p) => p,
                    None => break,
                };
                match download_piece_bytes(&client, &piece, &referer, &cancel_flag, &pause_flag)
                    .await
                {
                    Ok(buf) => {
                        {
                            let mut f = file_arc.lock().await;
                            if let Err(e) = f.seek(SeekFrom::Start(piece.file_offset)).await {
                                let mut fe = first_err.lock().await;
                                if fe.is_none() {
                                    *fe = Some(format!("Seek failed: {e}"));
                                }
                                break;
                            }
                            if let Err(e) = f.write_all(&buf).await {
                                let mut fe = first_err.lock().await;
                                if fe.is_none() {
                                    *fe = Some(format!("Write failed: {e}"));
                                }
                                break;
                            }
                        }
                        let cur_done = done_count.fetch_add(1, Ordering::Relaxed) + 1;
                        let cur_bytes = bytes_done.fetch_add(piece.expected_len, Ordering::Relaxed)
                            + piece.expected_len;
                        if cur_done % 4 == 0 || cur_done == total_pieces {
                            let snap = {
                                let mut st = done_state.lock().await;
                                st.done.push(piece.index);
                                st.clone()
                            };
                            save_state(&state_path, &snap).await;
                        } else {
                            done_state.lock().await.done.push(piece.index);
                        }
                        let elapsed = started_at.elapsed().as_secs_f64().max(0.2);
                        let speed = ((cur_bytes.saturating_sub(initial_bytes)) as f64 / elapsed)
                            as u64;
                        let pct = if total_sz > 0 {
                            (cur_bytes as f64 / total_sz as f64 * 100.0).clamp(0.0, 100.0)
                        } else {
                            0.0
                        };
                        update(Box::new(move |job| {
                            job.segments_done = cur_done;
                            job.bytes_downloaded = cur_bytes;
                            job.speed_bps = speed;
                            job.progress_pct = pct;
                            job.updated_at = Utc::now().to_rfc3339();
                        }));
                    }
                    Err(e) if e == "__PAUSED__" => {
                        queue.lock().await.push_front(piece);
                        break;
                    }
                    Err(e) => {
                        let mut fe = first_err.lock().await;
                        if fe.is_none() {
                            *fe = Some(e);
                        }
                        break;
                    }
                }
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let snap = done_state.lock().await.clone();
    save_state(&state_path, &snap).await;

    if ctx.cancel_flag.load(Ordering::Relaxed) {
        let _ = fs::remove_file(&part_path).await;
        let _ = fs::remove_file(&state_path).await;
        return Err("Cancelled by user".to_string());
    }
    if ctx.pause_flag.load(Ordering::Relaxed) {
        ctx.emit_update(|job| {
            job.status = JobStatus::Paused;
            job.speed_bps = 0;
            job.updated_at = Utc::now().to_rfc3339();
        });
        return Err("Paused by user".to_string());
    }
    if let Some(err) = first_err.lock().await.clone() {
        return Err(err);
    }

    {
        let mut f = file_arc.lock().await;
        f.flush()
            .await
            .map_err(|e| format!("Flush failed: {e}"))?;
    }
    drop(file_arc);

    let actual_len = fs::metadata(&part_path)
        .await
        .map_err(|e| format!("Stat failed: {e}"))?
        .len();
    if actual_len != source.size {
        return Err(format!(
            "Downloaded size mismatch ({actual_len}/{} bytes)",
            source.size
        ));
    }

    fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| format!("Rename failed: {e}"))?;
    let _ = fs::remove_file(&state_path).await;

    let (verified_bytes, crc32, sha256) = match compute_file_hashes(&final_path).await {
        Ok((b, c, s)) => (Some(b), Some(c), Some(s)),
        Err(_) => (Some(actual_len), None, None),
    };
    let verified_streams = probe_media_streams(&final_path)
        .await
        .ok()
        .map(|(s, _)| s);

    Ok(DownloadOutcome {
        file_name: final_filename,
        file_size: actual_len,
        crc32,
        sha256,
        verified_bytes,
        verified_streams,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_slug_from_supported_urls() {
        assert_eq!(
            extract_slug("https://example.com/video-player/player.html?v=SampleVid1"),
            Some("SampleVid1".to_string())
        );
        assert_eq!(
            extract_slug("https://abyssplayer.com/?v=OtherVid2"),
            Some("OtherVid2".to_string())
        );
        assert_eq!(
            extract_slug("https://short.ink/AbCdEf123"),
            Some("AbCdEf123".to_string())
        );
        assert_eq!(extract_slug("SampleVid1"), Some("SampleVid1".to_string()));
        assert!(looks_like_abyss_input(
            "https://example.com/video-player/player.html?v=SampleVid1"
        ));
        assert!(looks_like_abyss_input("https://abyssplayer.com/?v=SampleVid1"));
        assert!(!looks_like_abyss_input("https://example.com/video.mp4"));
    }

    #[test]
    fn roundtrips_datas_and_sora_token() {
        let user_id = "15562";
        let slug = "testSlug1";
        let md5_id = "123456";
        let inner = r#"{"mp4":{"sources":[{"label":"1080p","res_id":5,"size":2097152,"codec":"h264","status":true,"sub":"abc123"}],"domains":["abc123.sssrr.org"]}}"#;
        let key = expand_key(user_id, slug, md5_id);
        let mut ct = inner.as_bytes().to_vec();
        let mut cipher = Aes256Ctr::new_from_slices(&key, &key[..16]).unwrap();
        cipher.apply_keystream(&mut ct);
        let media_latin1: String = ct.iter().map(|&b| b as char).collect();
        let env = serde_json::json!({
            "slug": slug,
            "md5_id": 123456,
            "user_id": 15562,
            "media": media_latin1
        });
        let env_latin1: Vec<u8> = serde_json::to_string(&env)
            .unwrap()
            .chars()
            .map(|c| c as u8)
            .collect();
        let b64 = B64STD.encode(&env_latin1);
        let html = format!(r#"<html><head><title>Clip.mp4</title></head><script>const datas = "{b64}";</script></html>"#);
        let (title, meta) = parse_datas_from_html(&html).expect("decrypt");
        assert_eq!(title, "Clip.mp4");
        assert_eq!(meta.sources.len(), 1);
        assert_eq!(meta.sources[0].domain, "abc123.sssrr.org");

        let sk = size_key(2097152);
        let tok = encrypt_sora_token("/mp4/123456/5/2097152/2097152/0", &sk).unwrap();
        assert!(!tok.is_empty() && !tok.contains('='));
    }

    #[test]
    fn splits_large_parts_into_range_pieces() {
        let meta = AbyssMetadata {
            slug: "s".to_string(),
            title: "t".to_string(),
            md5_id: "1".to_string(),
            player_url: "https://abyssplayer.com/?v=s".to_string(),
            domains: vec!["x.sssrr.org".to_string()],
            sources: Vec::new(),
        };
        let src = AbyssSourceInfo {
            label: "480p".to_string(),
            res_id: 3,
            size: 20 * 1024 * 1024,
            codec: "h264".to_string(),
            part_size: 16 * 1024 * 1024,
            segment_count: 2,
            sub: "x".to_string(),
            domain: "x.sssrr.org".to_string(),
        };
        let pieces = build_pieces(&meta, &src).unwrap();
        assert_eq!(pieces.len(), 3);
        assert!(pieces[0].use_range && pieces[0].expected_len == MAX_PIECE_BYTES);
        assert!(pieces[1].use_range && pieces[1].file_offset == MAX_PIECE_BYTES);
        assert!(!pieces[2].use_range && pieces[2].expected_len == 4 * 1024 * 1024);
    }
}
