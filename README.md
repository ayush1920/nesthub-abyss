# nesthub-abyss

External Abyss / AbyssPlayer v5 / Hydrax extension for [NestHub](https://github.com/ayush1920/NestHub), plus a standalone `yt-dlp` extractor plugin.

## What's Included

- **Native Rust `DownloadExtension` (`src/lib.rs`, `src/abyss.rs`)**
  - Decrypts `datas.media` using `MD5(user_id:slug:md5_id)` + `AES-256-CTR`.
  - Builds double-base64 `/sora/{size}/{token}` segment URLs using Abyss's digit-mapped MD5 size key.
  - Streams plaintext MP4 segments directly (`480p` / `720p` / `1080p`) with 8 MiB `Range` splitting for large `partSize` streams (e.g. `480p`), concurrent downloads, pause/resume state persistence, SSRF URL validation, and `ffprobe` / CRC32 / SHA-256 verification.
  - Exposes `POST /api/abyss/inspect` and auto-matches `abyssplayer.com`, `mobomark2021.com`, `abyss.to`, `short.ink`, `abysscdn.com`, and generic `/video-player/player.html?v=...` wrapper pages.
  - Ships Neutral Carbon UI assets (`static/style.css`, `static/view.html`, `static/app.js`) under `/abyss/`.
- **External `yt-dlp` plugin (`yt_dlp_plugins/extractor/abyss.py`)**
  - Registers `AbyssIE` and custom `abyss` protocol downloader (`AbyssFD`).
  - Install under `~/.config/yt-dlp/plugins/abyss_extractor/` so `yt_dlp_plugins/extractor/abyss.py` is discovered automatically.
  - Requires `cryptography` (installed on Ubuntu via `python3-cryptography`).

## Running: Core Only vs. Core + Abyss

### Option A — Core Only (no Abyss)
```bash
cd /path/to/NestHub
cargo run
```
Starts NestHub without `/abyss/` or `/api/abyss/*` (`GET /api/extensions` returns `[]`).

### Option B — Core + Abyss
Clone this repo into `NestHub/extensions/abyss` (gitignored by `NestHub`):
```bash
git clone https://github.com/ayush1920/nesthub-abyss.git extensions/abyss
cargo run --manifest-path extensions/abyss/Cargo.toml
```
Or register `Arc::new(nesthub_abyss::AbyssExtension::new())` in `nesthub::run_server(...)` alongside any other NestHub extensions.

Open **`http://127.0.0.1:8090/abyss/`** after signing in.

## Testing

```bash
cargo test --manifest-path extensions/abyss/Cargo.toml
```
Runs both Abyss unit tests and `tests/extension_integration.rs` (verifying core-only mode without Abyss initialized and full Abyss extension mounting behind auth).

## Standalone `yt-dlp`
```bash
yt-dlp -F "https://abyssplayer.com/?v=VIDEO_SLUG"
yt-dlp -f best "https://short.ink/VIDEO_SLUG"
```
