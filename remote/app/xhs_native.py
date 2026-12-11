"""小红书（Xiaohongshu）原生官方解析器（支持 Netscape Cookie 文件与文案提取）。

仅直连小红书官方域名及官方 CDN，绝不经过第三方解析站；
仅对 HTTPS 官方页面域发送登录 Cookie，绝不向明文 HTTP、短链或静态 CDN 发送凭据。
"""

from __future__ import annotations

import html
import http.cookiejar
import json
import mimetypes
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .config import MAX_HTML_BYTES, MAX_SINGLE_FILE_MB

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/132.0.0.0 Safari/537.36"
)

MOBILE_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

OFFICIAL_PAGE_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "xiaohongshu.com",
    "xiaohongshu.cn",
    "xhslink.com",
    "rednote.com",  # 小红书国际版官方域名（含子域，如 www.rednote.com）
)

# 仅允许发送登录态 Cookie 的官方主站域名（严格排除 xhslink.com 短链与 CDN 域）
COOKIE_ELIGIBLE_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "xiaohongshu.com",
    "xiaohongshu.cn",
)

OFFICIAL_MEDIA_DOMAIN_SUFFIXES: tuple[str, ...] = (
    "xhscdn.com",
    "xhscdn.net",
    "xiaohongshu.com",
    "xiaohongshu.cn",
)

PRESERVED_QUERY_KEYS: tuple[str, ...] = (
    "xsec_token",
    "xsec_source",
)

CONTENT_TYPE_EXT_MAP: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/gif": ".gif",
    "image/avif": ".avif",
    "image/heic": ".heic",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
}


class OfficialDomainError(ValueError):
    """重定向或媒体地址偏离小红书官方域名白名单时抛出。"""


def _hostname_matches_suffixes(hostname: str | None, suffixes: tuple[str, ...]) -> bool:
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    return bool(host) and any(host == s or host.endswith(f".{s}") for s in suffixes)


def is_official_xhs_page_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() in {"http", "https"} and _hostname_matches_suffixes(
        parsed.hostname, OFFICIAL_PAGE_DOMAIN_SUFFIXES
    )


def is_cookie_eligible_xhs_url(url: str) -> bool:
    """仅 HTTPS 下的 xiaohongshu.com / xiaohongshu.cn 允许携带登录态 Cookie。"""
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() == "https" and _hostname_matches_suffixes(
        parsed.hostname, COOKIE_ELIGIBLE_DOMAIN_SUFFIXES
    )


def is_official_xhs_media_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() in {"http", "https"} and _hostname_matches_suffixes(
        parsed.hostname, OFFICIAL_MEDIA_DOMAIN_SUFFIXES
    )


def extract_xhs_note_id(url: str) -> str | None:
    if not is_official_xhs_page_url(url):
        return None
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or ""
    for pat in (
        r"^/explore/([A-Za-z0-9]{8,64})(?:/|$)",
        r"^/discovery/item/([A-Za-z0-9]{8,64})(?:/|$)",
        r"^/user/profile/[^/]+/([A-Za-z0-9]{8,64})(?:/|$)",
    ):
        m = re.match(pat, path)
        if m:
            return m.group(1)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    for key in ("noteId", "note_id", "id"):
        vals = query.get(key)
        if vals and re.fullmatch(r"[A-Za-z0-9]{8,64}", vals[0]):
            return vals[0]
    return None


def normalize_xhs_url(url: str, note_id: str | None = None) -> str:
    if not is_official_xhs_page_url(url):
        raise OfficialDomainError(f"拒绝非小红书官方链接: {url}")
    resolved_id = note_id or extract_xhs_note_id(url)
    if not resolved_id:
        return url.strip()
    parsed = urllib.parse.urlsplit(url)
    kept = [
        (k, v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
        if k in PRESERVED_QUERY_KEYS and v
    ]
    canonical = f"https://www.xiaohongshu.com/explore/{resolved_id}"
    return f"{canonical}?{urllib.parse.urlencode(kept)}" if kept else canonical


class _OfficialOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, validator: Callable[[str], bool], kind: str) -> None:
        super().__init__()
        self._validator = validator
        self._kind = kind

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not self._validator(resolved):
            raise OfficialDomainError(f"拒绝{self._kind}重定向到非小红书官方域名: {resolved}")
        next_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        # 重定向到非 HTTPS 主站时移除 Cookie 头
        if next_req is not None and not is_cookie_eligible_xhs_url(resolved):
            next_req.remove_header("Cookie")
        return next_req


def _load_netscape_cookiejar(cookie_file: Path | None) -> http.cookiejar.CookieJar | None:
    if not cookie_file or not cookie_file.exists():
        return None
    jar = http.cookiejar.MozillaCookieJar()
    try:
        jar.load(str(cookie_file), ignore_discard=True, ignore_expires=True)
        return jar
    except Exception:
        return None


class _HttpsOfficialCookieProcessor(urllib.request.HTTPCookieProcessor):
    """仅对 HTTPS 官方主站请求注入 Cookie，根除重定向降级至 HTTP 时的凭据外泄。"""

    def http_request(self, request):
        if is_cookie_eligible_xhs_url(request.full_url):
            return super().http_request(request)
        return request

    https_request = http_request


def _build_opener(
    *,
    proxy: str | None = None,
    validator: Callable[[str], bool] = is_official_xhs_page_url,
    kind: str = "页面",
    cookiejar: http.cookiejar.CookieJar | None = None,
) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_OfficialOnlyRedirectHandler(validator, kind)]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    if cookiejar is not None:
        handlers.append(_HttpsOfficialCookieProcessor(cookiejar))
    return urllib.request.build_opener(*handlers)


def _build_headers(
    referer: str = "https://www.xiaohongshu.com/",
    *,
    mobile: bool = False,
    allow_cookie: bool = False,
) -> dict[str, str]:
    headers = {
        "User-Agent": MOBILE_UA if mobile else DESKTOP_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": referer,
    }
    if allow_cookie:
        env_cookie = os.environ.get("XHS_COOKIE", "").strip()
        if env_cookie:
            headers["Cookie"] = env_cookie
    return headers


def _replace_js_undefined(js_text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(js_text)
    in_str: str | None = None
    escaped = False
    while i < n:
        ch = js_text[i]
        if in_str is not None:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if js_text.startswith("undefined", i):
            prev_ch = js_text[i - 1] if i > 0 else ""
            next_ch = js_text[i + 9] if i + 9 < n else ""
            if not (prev_ch.isalnum() or prev_ch in ("_", "$")) and not (next_ch.isalnum() or next_ch in ("_", "$")):
                out.append("null")
                i += 9
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_json(text: str, start_idx: int) -> str | None:
    n = len(text)
    if start_idx >= n or text[start_idx] != "{":
        return None
    depth = 0
    in_str: str | None = None
    escaped = False
    for idx in range(start_idx, n):
        ch = text[idx]
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_idx : idx + 1]
    return None


def _normalize_media_url(raw_url: str) -> str:
    u = html.unescape(raw_url.strip())
    u = u.replace("\\u002F", "/").replace("\\u002f", "/").replace("\\/", "/")
    if u.startswith("//"):
        u = f"https:{u}"
    return u


def _is_watermarked(url: str, hint: str = "") -> bool:
    combined = f"{url} {hint}".lower()
    return any(m in combined for m in ("watermark", "playwm", "/wm/", "_wm_", "crd_wm", "wm_webp", "wm=1"))


def _safe_int(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _locate_note_dict(state: dict[str, Any], note_id: str | None = None) -> dict[str, Any] | None:
    note_section = state.get("note")
    if isinstance(note_section, dict):
        detail_map = note_section.get("noteDetailMap")
        if isinstance(detail_map, dict) and detail_map:
            if note_id and isinstance(detail_map.get(note_id), dict):
                entry = detail_map[note_id]
                if isinstance(entry.get("note"), dict) and entry["note"]:
                    return entry["note"]
            for key, entry in detail_map.items():
                if isinstance(entry, dict) and isinstance(entry.get("note"), dict) and entry["note"]:
                    inner = entry["note"]
                    if not note_id or key == note_id or inner.get("noteId") == note_id or inner.get("id") == note_id:
                        return inner
            for entry in detail_map.values():
                if isinstance(entry, dict) and isinstance(entry.get("note"), dict) and entry["note"]:
                    return entry["note"]
        if isinstance(note_section.get("note"), dict) and note_section["note"]:
            return note_section["note"]
        if any(k in note_section for k in ("video", "imageList", "image_list", "title", "desc")):
            return note_section

    note_data = state.get("noteData")
    if isinstance(note_data, dict):
        for cand in (
            note_data.get("data", {}).get("noteData") if isinstance(note_data.get("data"), dict) else None,
            note_data.get("noteData"),
            note_data.get("data"),
        ):
            if isinstance(cand, dict) and any(k in cand for k in ("video", "imageList", "image_list", "title", "desc")):
                return cand

    best: dict[str, Any] | None = None

    def _walk(obj: Any) -> None:
        nonlocal best
        if isinstance(obj, dict):
            if any(k in obj for k in ("video", "imageList", "image_list")):
                oid = obj.get("noteId") or obj.get("id")
                if note_id and oid == note_id:
                    best = obj
                    return
                if best is None:
                    best = obj
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for it in obj:
                _walk(it)

    _walk(state)
    return best


def _collect_streams(container: Any, rejected: list[str]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(
        raw_url: str,
        *,
        backups: list[str] | None = None,
        codec: str = "unknown",
        width: int = 0,
        height: int = 0,
        bitrate: int = 0,
        is_origin: bool = False,
        hint: str = "",
    ) -> None:
        url = _normalize_media_url(raw_url)
        if not url:
            return
        if not is_official_xhs_media_url(url):
            rejected.append(url)
            return
        if url in seen:
            return
        seen.add(url)
        safe_b: list[str] = []
        for b in backups or []:
            if isinstance(b, str) and b.strip():
                bn = _normalize_media_url(b)
                if is_official_xhs_media_url(bn) and bn != url and bn not in safe_b:
                    safe_b.append(bn)
        candidates.append({
            "url": url,
            "backup_urls": safe_b,
            "vcodec": codec,
            "width": width,
            "height": height,
            "bitrate": bitrate,
            "watermarked": _is_watermarked(url, hint),
            "is_origin": is_origin,
        })

    def _walk(node: Any, codec_hint: str = "unknown") -> None:
        if isinstance(node, list):
            for it in node:
                _walk(it, codec_hint)
            return
        if not isinstance(node, dict):
            return
        origin_key = node.get("originVideoKey") or node.get("origin_video_key")
        if isinstance(origin_key, str) and origin_key.strip():
            kc = origin_key.strip().lstrip("/")
            if kc.startswith(("http://", "https://")):
                _add(kc, codec="origin", is_origin=True, hint="originVideoKey")
            else:
                _add(
                    f"https://sns-video-bd.xhscdn.com/{kc}",
                    backups=[f"https://sns-video-al.xhscdn.com/{kc}"],
                    codec="origin",
                    is_origin=True,
                    hint="originVideoKey",
                )

        raw_u = node.get("url")
        is_vid = False
        if isinstance(raw_u, str) and raw_u.strip():
            lu = raw_u.lower()
            is_img = any(e in lu for e in (".jpg", ".jpeg", ".png", ".webp", ".gif")) or any(
                h in lu for h in ("sns-webpic", "sns-img", "ci.xiaohongshu.com")
            )
            if not is_img and (
                ".mp4" in lu
                or "sns-video" in lu
                or codec_hint in ("h264", "h265", "hevc", "av1")
                or any(k in node for k in ("videoCodec", "videoBitrate", "avgBitrate"))
            ):
                is_vid = True
        m_url = (
            node.get("masterUrl")
            or node.get("master_url")
            or node.get("playUrl")
            or node.get("play_url")
            or (raw_u if is_vid else None)
        )
        if isinstance(m_url, str) and m_url.strip():
            b_list = node.get("backupUrls") or node.get("backup_urls") or []
            _add(
                m_url,
                backups=b_list if isinstance(b_list, list) else [],
                codec=str(node.get("videoCodec") or node.get("codec") or codec_hint).lower(),
                width=_safe_int(node.get("width")),
                height=_safe_int(node.get("height")),
                bitrate=_safe_int(node.get("videoBitrate") or node.get("avgBitrate") or node.get("bitrate")),
                hint=str(node.get("qualityType") or node.get("streamDesc") or ""),
            )
        for k, v in node.items():
            if k in ("backupUrls", "backup_urls"):
                continue
            nc = k.lower() if k.lower() in ("h264", "h265", "hevc", "av1") else codec_hint
            if isinstance(v, (dict, list)):
                _walk(v, nc)

    _walk(container)
    codec_rank = {"origin": 4, "h264": 3, "h265": 2, "hevc": 2, "av1": 1}
    candidates.sort(
        key=lambda x: (
            0 if x["watermarked"] else 1,
            x["width"] * x["height"] if x["width"] * x["height"] > 0 else (1280 * 720 if x["is_origin"] else 0),
            x["bitrate"],
            1 if x["is_origin"] else 0,
            codec_rank.get(x["vcodec"], 0),
        ),
        reverse=True,
    )
    return candidates


def _extract_image(img_obj: dict[str, Any], idx: int, rejected: list[str]) -> dict[str, Any]:
    scored: list[tuple[int, str]] = []

    def _consider(raw: Any, prio: int, scene: str = "") -> None:
        if not isinstance(raw, str) or not raw.strip():
            return
        u = _normalize_media_url(raw)
        if not is_official_xhs_media_url(u):
            rejected.append(u)
            return
        scored.append((prio - (50 if _is_watermarked(u, scene) else 0), u))

    for entry in img_obj.get("infoList") or img_obj.get("info_list") or []:
        if isinstance(entry, dict):
            sc = str(entry.get("imageScene") or entry.get("scene") or "").upper()
            prio = 100 if ("DFT" in sc and "WM" not in sc) else (20 if "WM" in sc else (60 if "PRV" in sc else 80))
            _consider(entry.get("url"), prio, sc)
    _consider(img_obj.get("urlDefault") or img_obj.get("url_default"), 95, "urlDefault")
    _consider(img_obj.get("url"), 85, "url")
    _consider(img_obj.get("urlPre") or img_obj.get("url_pre"), 55, "urlPre")
    if not scored:
        fid = img_obj.get("fileId") or img_obj.get("traceId")
        if isinstance(fid, str) and fid.strip():
            _consider(f"https://ci.xiaohongshu.com/{fid.strip().lstrip('/')}?imageView2/2/format/png", 70, "fileId")

    scored.sort(key=lambda pair: pair[0], reverse=True)
    ordered: list[str] = []
    for _, u in scored:
        if u not in ordered:
            ordered.append(u)

    is_live = bool(img_obj.get("livePhoto") or img_obj.get("live_photo"))
    live_streams: list[dict[str, Any]] = []
    if img_obj.get("stream"):
        live_streams = _collect_streams(img_obj["stream"], rejected)
        if live_streams:
            is_live = True

    return {"index": idx, "is_live_photo": is_live, "image_urls": ordered, "live_streams": live_streams}


def _guess_ext(content_type: str | None, url: str, default: str) -> str:
    if content_type:
        mime = content_type.split(";", 1)[0].strip().lower()
        if mime in CONTENT_TYPE_EXT_MAP:
            return CONTENT_TYPE_EXT_MAP[mime]
        g = mimetypes.guess_extension(mime)
        if g:
            return ".jpg" if g in (".jpe", ".jpeg") else g
    path_low = urllib.parse.urlsplit(url).path.lower()
    for ext in (".mp4", ".mov", ".jpg", ".jpeg", ".png", ".webp", ".gif", ".avif"):
        if path_low.endswith(ext):
            return ".jpg" if ext == ".jpeg" else ext
    return default


def _stream_to_file(resp: Any, target: Path, max_bytes: int) -> int:
    total = 0
    with target.open("wb") as fh:
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(f"媒体文件超过安全体积上限 ({max_bytes // (1024 * 1024)} MB)")
            fh.write(chunk)
    return total


def _download_media(
    urls: list[str],
    output_dir: Path,
    base_name: str,
    default_ext: str,
    opener: urllib.request.OpenerDirector,
    referer: str,
) -> Path:
    last_err: Exception | None = None
    max_bytes = MAX_SINGLE_FILE_MB * 1024 * 1024
    safe_base = re.sub(r"[^A-Za-z0-9_-]", "_", base_name) or "media"
    for u in urls:
        if not is_official_xhs_media_url(u):
            raise OfficialDomainError(f"拒绝从非小红书官方 CDN 下载: {u}")
        # CDN 媒体请求绝不携带登录态 Cookie
        req = urllib.request.Request(u, headers=_build_headers(referer=referer, allow_cookie=False))
        part = output_dir / f"{safe_base}.part"
        try:
            with opener.open(req, timeout=120) as resp:
                final_u = resp.geturl()
                if not is_official_xhs_media_url(final_u):
                    raise OfficialDomainError(f"媒体重定向偏离官方域名: {final_u}")
                ext = _guess_ext(resp.headers.get("Content-Type") if resp.headers else None, final_u, default_ext)
                out = output_dir / f"{safe_base}{ext}"
                written = _stream_to_file(resp, part, max_bytes=max_bytes)
            if written == 0:
                raise RuntimeError(f"下载为空: {u}")
            part.replace(out)
            return out
        except OfficialDomainError:
            part.unlink(missing_ok=True)
            raise
        except Exception as exc:
            part.unlink(missing_ok=True)
            last_err = exc
    raise RuntimeError(f"小红书官方 CDN 全部候选下载失败: {last_err}")


def _parse_initial_state_note(page_html: str, note_id: str | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """从页面 HTML 的 window.__INITIAL_STATE__ 中提取并定位小红书笔记字典。"""
    marker = re.search(r"window\.__INITIAL_STATE__\s*=\s*", page_html)
    if not marker:
        return None, "页面未包含 window.__INITIAL_STATE__（可能需要小红书登录 Cookie）"
    brace = page_html.find("{", marker.end())
    raw_obj = _extract_balanced_json(page_html, brace) if brace != -1 else None
    if not raw_obj:
        return None, "未能解析小红书 __INITIAL_STATE__ JSON"
    state = json.loads(_replace_js_undefined(raw_obj))
    note = _locate_note_dict(state, note_id=note_id)
    if not note:
        return None, "未找到小红书笔记数据（可能需登录 Cookie 或笔记不可见）"
    return note, None


def download_xiaohongshu(
    url: str,
    work_dir: Path,
    *,
    cookie_file: Path | None = None,
    proxy: str | None = None,
) -> dict[str, Any]:
    """原生解析并下载小红书视频、图文、实况图及正文文案。"""
    if not is_official_xhs_page_url(url):
        raise OfficialDomainError(f"拒绝非小红书官方链接: {url}")

    # 1. 短链跳转使用不带 Cookie 的纯净 opener（避免把 Cookie 发给明文 http://xhslink.com）
    parsed_in = urllib.parse.urlsplit(url)
    host = (parsed_in.hostname or "").lower()
    if extract_xhs_note_id(url) and not _hostname_matches_suffixes(host, ("xhslink.com",)):
        resolved = url
    else:
        short_opener = _build_opener(proxy=proxy, validator=is_official_xhs_page_url, kind="短链", cookiejar=None)
        req = urllib.request.Request(url, headers=_build_headers(mobile=True, allow_cookie=False))
        with short_opener.open(req, timeout=20) as resp:
            resolved = resp.geturl()
        if not is_official_xhs_page_url(resolved):
            raise OfficialDomainError(f"短链跳转偏离官方域: {resolved}")

    # 2. 页面抓取：仅在 HTTPS 官方主站域下才加载 CookieJar 与 XHS_COOKIE
    jar = _load_netscape_cookiejar(cookie_file)
    page_opener = _build_opener(proxy=proxy, validator=is_official_xhs_page_url, kind="页面", cookiejar=jar)
    anon_opener = _build_opener(proxy=proxy, validator=is_official_xhs_page_url, kind="页面", cookiejar=None)

    canonical = normalize_xhs_url(resolved)
    # 先尝试桌面 UA（保留带 Cookie 访问 xiaohongshu.com 桌面页的原路径）；
    # 若跳到登录页（如 rednote.com/login）或未能定位笔记数据，则自动以手机 UA 重试。
    attempts: list[tuple[str, bool]] = [(canonical, False), (canonical, True)]
    if resolved != canonical:
        attempts.extend([(resolved, True), (resolved, False)])

    page_html = ""
    final_url = canonical
    note: dict[str, Any] | None = None
    last_err: Exception | None = None
    for target, use_mobile in attempts:
        try:
            send_cookie = is_cookie_eligible_xhs_url(target)
            opener = page_opener if send_cookie else anon_opener
            req = urllib.request.Request(
                target,
                headers=_build_headers(
                    referer="https://www.xiaohongshu.com/",
                    mobile=use_mobile,
                    allow_cookie=send_cookie,
                ),
            )
            with opener.open(req, timeout=20) as resp:
                final_url = resp.geturl()
                if not is_official_xhs_page_url(final_url):
                    raise OfficialDomainError(f"页面重定向偏离官方域: {final_url}")
                body = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="replace")
            candidate_id = extract_xhs_note_id(final_url) or extract_xhs_note_id(target) or extract_xhs_note_id(resolved)
            parsed_note, err_msg = _parse_initial_state_note(body, note_id=candidate_id)
            if parsed_note:
                page_html = body
                note = parsed_note
                break
            last_err = RuntimeError(err_msg or "未找到小红书笔记数据（可能需登录 Cookie 或笔记不可见）")
        except OfficialDomainError:
            raise
        except Exception as exc:
            last_err = exc

    if not note:
        raise RuntimeError(f"抓取小红书页面失败: {last_err}")

    resolved_id = extract_xhs_note_id(final_url) or extract_xhs_note_id(resolved)

    raw_note_id = str(note.get("noteId") or note.get("id") or resolved_id or "xhs")
    note_id = re.sub(r"[^A-Za-z0-9_-]", "", raw_note_id) or "xhs"
    title = str(note.get("title") or "").strip()
    desc = str(note.get("desc") or "").strip()
    if not title and desc:
        title = desc.splitlines()[0].strip()
    if not title:
        tm = re.search(r"<title[^>]*>([^<]+)</title>", page_html, re.IGNORECASE)
        if tm:
            title = re.sub(r"\s*[-–|]\s*(?:小红书|rednote)\s*$", "", html.unescape(tm.group(1)).strip(), flags=re.IGNORECASE)
    title = title or f"xiaohongshu_{note_id}"

    user = note.get("user") if isinstance(note.get("user"), dict) else {}
    author = str(user.get("nickname") or user.get("nickName") or user.get("name") or "")

    rejected: list[str] = []
    video_streams = _collect_streams(note["video"], rejected) if note.get("video") else []
    raw_images = note.get("imageList") or note.get("image_list") or note.get("images") or []
    images = [_extract_image(it, i, rejected) for i, it in enumerate(raw_images, start=1) if isinstance(it, dict)]

    live_items = [im for im in images if im["is_live_photo"]]
    static_items = [im for im in images if not im["is_live_photo"] and im["image_urls"]]
    raw_type = str(note.get("type") or "").lower()
    if video_streams:
        note_type = "mixed" if (live_items or (raw_type != "video" and len(static_items) > 1)) else "video"
    elif live_items:
        note_type = "mixed" if static_items else "live_photo"
    elif images and any(im["image_urls"] for im in images):
        note_type = "image"
    else:
        raise RuntimeError("小红书笔记中未解析到可用官方视频或图片")

    work_dir.mkdir(parents=True, exist_ok=True)
    # 媒体 CDN 下载绝不携带登录态 CookieJar
    media_opener = _build_opener(proxy=proxy, validator=is_official_xhs_media_url, kind="媒体", cookiejar=None)
    # xhscdn.com 会对非 xiaohongshu 主站 Referer（如 rednote.com）返回 403，
    # 仅在最终页面为 HTTPS xiaohongshu 主站时沿用 final_url，否则回退官方主站 Referer
    referer = final_url if is_cookie_eligible_xhs_url(final_url) else "https://www.xiaohongshu.com/"

    files: list[Path] = []
    role_hints: dict[Path, str] = {}
    warnings: list[str] = []

    if video_streams:
        urls: list[str] = []
        for s in video_streams:
            if s["url"] not in urls:
                urls.append(s["url"])
            for b in s.get("backup_urls", []):
                if b not in urls:
                    urls.append(b)
        vpath = _download_media(urls, work_dir, f"video_{note_id}", ".mp4", media_opener, referer)
        files.append(vpath)
        role_hints[vpath] = "video"

    if note_type in ("image", "live_photo", "mixed"):
        for im in images:
            idx = im["index"]
            if im["is_live_photo"] and im["live_streams"]:
                lurls: list[str] = []
                for s in im["live_streams"]:
                    if s["url"] not in lurls:
                        lurls.append(s["url"])
                    for b in s.get("backup_urls", []):
                        if b not in lurls:
                            lurls.append(b)
                try:
                    lp = _download_media(lurls, work_dir, f"live_{idx:02d}", ".mp4", media_opener, referer)
                    files.append(lp)
                    role_hints[lp] = "live"
                except OfficialDomainError:
                    raise
                except Exception as exc:
                    warnings.append(f"实况图 #{idx} 视频拉取失败，保留静态图: {exc}")
            if im["image_urls"]:
                try:
                    ip = _download_media(im["image_urls"], work_dir, f"img_{idx:02d}", ".jpg", media_opener, referer)
                    files.append(ip)
                    role_hints[ip] = "image"
                except OfficialDomainError:
                    raise
                except Exception as exc:
                    warnings.append(f"图片 #{idx} 下载失败: {exc}")

    if desc and (note_type != "video" or len(desc) >= 40):
        cap_path = work_dir / "caption.txt"
        lines = [f"标题: {title}"]
        if author:
            lines.append(f"作者: {author}")
        lines.append(f"链接: {canonical}")
        lines.append("")
        lines.append(desc)
        cap_path.write_text("\n".join(lines), encoding="utf-8")
        files.append(cap_path)
        role_hints[cap_path] = "caption"

    if not files:
        raise RuntimeError(f"小红书笔记下载为空: {'; '.join(warnings)}")

    return {
        "platform": "xiaohongshu",
        "item_id": note_id,
        "title": title,
        "author": author,
        "content_type": note_type,
        "strategy": "xhs_native",
        "files": files,
        "role_hints": role_hints,
        "warnings": warnings,
    }
