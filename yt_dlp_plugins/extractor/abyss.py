"""External yt-dlp extractor plugin for Abyss / AbyssPlayer v5 / Hydrax embeds."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import time
import urllib.parse
import urllib.request

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from yt_dlp import downloader as ytdl_downloader
from yt_dlp.downloader.common import FileDownloader
from yt_dlp.extractor.common import InfoExtractor
from yt_dlp.utils import ExtractorError

DEFAULT_FRAGMENT_SIZE = 2_097_152
DEFAULT_PLAYER_ORIGINS = ("https://abyssplayer.com", "https://mobomark2021.com")
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)


def _expand_key(user_id: str, slug: str, md5_id: str) -> bytes:
    return hashlib.md5(f"{user_id}:{slug}:{md5_id}".encode("utf-8")).hexdigest().encode("utf-8")


def _size_key(size: int) -> bytes:
    raw = bytes(int(ch) if ch.isdigit() else ord(ch) for ch in str(size))
    return hashlib.md5(raw).hexdigest().encode("utf-8")


def _aes_ctr_crypt(data: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CTR(key[:16])).encryptor()
    return cipher.update(data) + cipher.finalize()


def _encrypt_sora_token(path_str: str, size: int) -> str:
    enc = _aes_ctr_crypt(path_str.encode("utf-8"), _size_key(size))
    first = base64.b64encode(enc).decode("ascii").rstrip("=")
    return base64.b64encode(first.encode("ascii")).decode("ascii").rstrip("=")


def _resolve_domain(domains: list[str], sub: str) -> str:
    if sub:
        for d in domains:
            if sub in d:
                return d
        return f"{sub}.sssrr.org"
    return domains[0] if domains else ""


def _parse_datas(html: str) -> dict:
    m = re.search(r'(?:const\s+)?datas\s*=\s*"([^"]+)"', html)
    if not m:
        raise ExtractorError("Abyss embed page did not contain encrypted `datas` payload")
    envelope = json.loads(base64.b64decode(m.group(1)).decode("latin1"))
    key = _expand_key(str(envelope["user_id"]), str(envelope["slug"]), str(envelope["md5_id"]))
    ct = bytes(ord(c) & 0xFF for c in envelope["media"])
    decrypted = json.loads(_aes_ctr_crypt(ct, key).decode("utf-8"))
    return {"envelope": envelope, "media": decrypted}


class AbyssFD(FileDownloader):
    """Downloads plaintext /sora/ MP4 segments exposed by AbyssPlayer v5."""

    def real_download(self, filename: str, info_dict: dict) -> bool:
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(info_dict["url"]).query)
        domain = params["domain"][0]
        md5_id = params["md5_id"][0]
        res_id = params["res_id"][0]
        total_size = int(params["size"][0])
        part_size = int(params["part_size"][0])
        referer = params.get("referer", ["https://abyssplayer.com/"])[0]

        total_segs = math.ceil(total_size / part_size)
        tmp_name = self.temp_name(filename)
        start_time = time.time()
        downloaded = 0

        self.report_destination(filename)
        with open(tmp_name, "wb") as out:
            for idx in range(total_segs):
                path = f"/mp4/{md5_id}/{res_id}/{total_size}/{part_size}/{idx}"
                token = _encrypt_sora_token(path, total_size)
                seg_url = f"https://{domain}/sora/{total_size}/{token}"
                expected = min(part_size, total_size - downloaded)
                seg_written = 0
                last_err = None
                for attempt in range(1, 6):
                    seg_start_pos = downloaded
                    out.seek(seg_start_pos)
                    seg_written = 0
                    req = urllib.request.Request(
                        seg_url,
                        headers={"Referer": referer, "User-Agent": DEFAULT_UA},
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=45) as resp:
                            while True:
                                chunk = resp.read(1024 * 1024)
                                if not chunk:
                                    break
                                out.write(chunk)
                                seg_written += len(chunk)
                                cur_total = seg_start_pos + seg_written
                                elapsed = max(time.time() - start_time, 0.001)
                                self._hook_progress(
                                    {
                                        "status": "downloading",
                                        "filename": filename,
                                        "tmpfilename": tmp_name,
                                        "downloaded_bytes": cur_total,
                                        "total_bytes": total_size,
                                        "fragment_index": idx + 1,
                                        "fragment_count": total_segs,
                                        "elapsed": elapsed,
                                        "speed": cur_total / elapsed,
                                    },
                                    info_dict,
                                )
                        if seg_written == expected:
                            break
                        last_err = RuntimeError(f"Short read {seg_written}/{expected}")
                    except Exception as exc:  # noqa: BLE001
                        last_err = exc
                    time.sleep(0.35 * attempt)
                if seg_written != expected:
                    self.report_error(f"Abyss segment {idx}/{total_segs} failed: {last_err}")
                    return False
                downloaded += seg_written
                out.truncate(downloaded)

        if os.path.getsize(tmp_name) != total_size:
            self.report_error("Abyss downloaded size mismatch")
            return False
        self.try_rename(tmp_name, filename)
        self._hook_progress(
            {
                "status": "finished",
                "filename": filename,
                "downloaded_bytes": downloaded,
                "total_bytes": total_size,
                "elapsed": max(time.time() - start_time, 0.001),
            },
            info_dict,
        )
        return True


# Register custom `abyss` protocol handler in yt-dlp's downloader map.
ytdl_downloader.PROTOCOL_MAP["abyss"] = AbyssFD


class AbyssIE(InfoExtractor):
    IE_NAME = "abyss"
    _VALID_URL = (
        r"(?x)https?://(?:"
        r"(?:www\.)?(?:abyssplayer\.com|mobomark2021\.com|abyss\.to|abysscdn\.com|playhydrax\.com|zplayer\.io)/.*[?&](?:v|id|slug)=(?P<id_q>[A-Za-z0-9_-]{4,48})"
        r"|short\.ink/(?P<id_s>[A-Za-z0-9_-]{4,48})"
        r"|[^/]+/video-player/player\.html\?.*?\bv=(?P<id_w>[A-Za-z0-9_-]{4,48})"
        r")"
    )

    def _real_extract(self, url: str) -> dict:
        m = self._match_valid_url(url)
        slug = m.group("id_q") or m.group("id_s") or m.group("id_w")
        from urllib.parse import urlsplit
        parts = urlsplit(url)
        referer = f"{parts.scheme}://{parts.netloc}/" if "/video-player/player.html" in parts.path and parts.netloc else "https://abyssplayer.com/"

        parsed = None
        player_url = None
        html = ""
        last_err = None
        for origin in DEFAULT_PLAYER_ORIGINS:
            cand = f"{origin}/?v={slug}"
            try:
                html = self._download_webpage(
                    cand,
                    slug,
                    headers={"Referer": referer, "User-Agent": DEFAULT_UA},
                )
                parsed = _parse_datas(html)
                player_url = cand
                break
            except Exception as exc:  # noqa: BLE001
                last_err = exc
        if not parsed or not player_url:
            raise ExtractorError(f"Could not extract Abyss metadata for {slug}: {last_err}")

        env = parsed["envelope"]
        mp4 = (parsed["media"] or {}).get("mp4") or {}
        domains = mp4.get("domains") or []
        formats = []
        for src in mp4.get("sources") or []:
            if src.get("status") is False or not src.get("size"):
                continue
            domain = _resolve_domain(domains, src.get("sub") or "")
            if not domain:
                continue
            label = str(src.get("label") or f"{src.get('res_id')}")
            height_m = re.match(r"(\d+)", label)
            height = int(height_m.group(1)) if height_m else None
            part_size = int(src.get("partSize") or DEFAULT_FRAGMENT_SIZE)
            qs = urllib.parse.urlencode(
                {
                    "domain": domain,
                    "md5_id": str(env["md5_id"]),
                    "res_id": str(src["res_id"]),
                    "size": str(src["size"]),
                    "part_size": str(part_size),
                    "referer": player_url,
                }
            )
            formats.append(
                {
                    "format_id": label,
                    "url": f"abyss://segment?{qs}",
                    "protocol": "abyss",
                    "ext": "mp4",
                    "vcodec": src.get("codec") or "h264",
                    "height": height,
                    "filesize": int(src["size"]),
                }
            )

        if not formats:
            raise ExtractorError("No playable Abyss MP4 formats found")

        title = self._html_search_regex(r"<title[^>]*>([^<]+)</title>", html, "title", default=slug)
        title = re.sub(r"\.mp4$", "", title.strip(), flags=re.IGNORECASE) or slug
        return {
            "id": slug,
            "title": title,
            "formats": formats,
        }
