"""全平台内容下载适配器矩阵。

覆盖策略：
- 微信视频号：显式抛出 LocalRequiredError（加密流无法在远端无头服务器解密）
- 小红书：原生官方解析（视频/图文/实况图+文案）-> yt-dlp -> gallery-dl
- 抖音：yt-dlp (curl_cffi 指纹) -> 原生 iesdouyin SSR（视频/图文）-> gallery-dl
- 微信公众号文章：wxfetch（Markdown + 下载全部原图，散开同前缀平铺）
- Spotify 单曲：读取公开页面元数据 -> yt-dlp 匹配公开 YouTube 音轨转 MP3 -> mutagen 写 ID3 标签
- 图集优先平台（X/Twitter, Instagram, Pixiv, Pinterest, Tumblr, Reddit, Weibo）：
  优先 gallery-dl（多图/轮播/视频）-> 失败回退 yt-dlp
- 视频/音频优先平台（YouTube, B站, TikTok, 快手, Twitch, Vimeo, Facebook, SoundCloud, 小宇宙等）：
  优先 yt-dlp（内建 Deno + 本地回环 bgutil YouTube PO Token + curl_cffi + ffmpeg）-> 失败回退 gallery-dl；
  B 站额外支持匿名 buvid + html5 playurl 原生官方回退（防 412）
- 静态直链文件：防 SSRF 校验 + 流式直下（带体积上限与 HTML 伪装拦截）
- 通用网页/知乎：yt-dlp -> gallery-dl -> 静态页面 <video>/<og:video> -> trafilatura 提取正文 Markdown
"""

from __future__ import annotations

import html
import http.cookiejar
import json
import mimetypes
import os
import re
import shutil
import subprocess
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .config import (
    BIN_DIR,
    DENO_BIN,
    GALLERY_DL_BIN,
    MAX_HTML_BYTES,
    MAX_SINGLE_FILE_MB,
    POT_PROVIDER_URL,
    WXFETCH_BIN,
    YTDLP_BIN,
    find_cookie_file,
)
from .naming import IMAGE_EXTS, VIDEO_EXTS, sanitize_ext, sanitize_stem
from .url_router import UnsafeUrlError, validate_public_url
from .xhs_native import OfficialDomainError, download_xiaohongshu

DESKTOP_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/132.0.0.0 Safari/537.36"
)
IOS_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
)

GALLERY_FIRST_PLATFORMS: frozenset[str] = frozenset(
    {"twitter", "instagram", "pixiv", "pinterest", "tumblr", "reddit", "weibo"}
)
ALLOWED_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h"})

# B 站官方域名白名单（仅直连官方域与自有 CDN，绝不经过第三方解析站）
BILIBILI_SHORT_DOMAIN_SUFFIXES: tuple[str, ...] = ("b23.tv", "bili2233.cn")
BILIBILI_OFFICIAL_PAGE_SUFFIXES: tuple[str, ...] = ("bilibili.com", "b23.tv", "bili2233.cn")
BILIBILI_OFFICIAL_API_SUFFIXES: tuple[str, ...] = ("bilibili.com",)
BILIBILI_OFFICIAL_MEDIA_SUFFIXES: tuple[str, ...] = (
    "bilivideo.com",
    "bilivideo.cn",
    "bilivideo.net",
    "hdslb.com",
    "acgvideo.com",
    "bilibili.com",
)


class LocalRequiredError(RuntimeError):
    """远端无头服务器物理不可直下，需改由本机处理的明确异常。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class _PublicOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """在每一次 HTTP 重定向前校验目标地址为公网安全地址，防止经 302 触发 SSRF。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        validate_public_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁用自动重定向，用于短链逐跳解析 Location（避免跟随到易触发 412 的落地网页）。"""

    def _return_response(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = _return_response
    http_error_302 = _return_response
    http_error_303 = _return_response
    http_error_307 = _return_response
    http_error_308 = _return_response


class _DomainRestrictedRedirectHandler(_PublicOnlyRedirectHandler):
    """同时校验重定向目标为公网地址且位于指定官方域名白名单内，并在跳出 API 域时剔除 Cookie。"""

    def __init__(
        self,
        validator: Callable[[str], bool],
        kind: str,
        *,
        cookie_validator: Callable[[str], bool] | None = None,
    ) -> None:
        super().__init__()
        self._validator = validator
        self._kind = kind
        self._cookie_validator = cookie_validator

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not self._validator(resolved):
            raise OfficialDomainError(f"拒绝{self._kind}重定向到非官方域名: {resolved}")
        next_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if next_req is not None and (self._cookie_validator is None or not self._cookie_validator(resolved)):
            next_req.remove_header("Cookie")
        return next_req


def _host_matches_suffixes(hostname: str | None, suffixes: tuple[str, ...]) -> bool:
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    return bool(host) and any(host == s or host.endswith(f".{s}") for s in suffixes)


def _is_official_bilibili_page_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() in {"http", "https"} and _host_matches_suffixes(
        parsed.hostname, BILIBILI_OFFICIAL_PAGE_SUFFIXES
    )


def _is_official_bilibili_api_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() == "https" and _host_matches_suffixes(
        parsed.hostname, BILIBILI_OFFICIAL_API_SUFFIXES
    )


def _is_official_bilibili_media_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url.strip())
    except Exception:
        return False
    return parsed.scheme.lower() in {"http", "https"} and _host_matches_suffixes(
        parsed.hostname, BILIBILI_OFFICIAL_MEDIA_SUFFIXES
    )


def _build_bilibili_opener(
    *,
    proxy: str | None = None,
    validator: Callable[[str], bool] | None = None,
    kind: str = "页面",
    follow_redirects: bool = True,
    cookie_validator: Callable[[str], bool] | None = None,
) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = []
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    elif validator is not None:
        handlers.append(_DomainRestrictedRedirectHandler(validator, kind, cookie_validator=cookie_validator))
    else:
        handlers.append(_PublicOnlyRedirectHandler())
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def validate_proxy_url(proxy: str | None) -> str | None:
    if not proxy:
        return None
    p = proxy.strip()
    parsed = urllib.parse.urlsplit(p)
    if parsed.scheme.lower() not in ALLOWED_PROXY_SCHEMES or not parsed.hostname:
        raise ValueError("代理地址仅支持 http/https/socks5/socks5h 且必须包含合法主机名")
    return p


def validate_items_expr(items: str | None) -> str | None:
    if not items:
        return None
    clean = items.strip()
    if clean.startswith("-") or not re.fullmatch(r"[0-9:, -]{1,64}", clean):
        raise ValueError(f"非法的播放列表分集范围 --items: {items}")
    return clean


def _build_safe_opener(proxy: str | None = None) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [_PublicOnlyRedirectHandler()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    return urllib.request.build_opener(*handlers)


def _subprocess_env(proxy: str | None = None) -> dict[str, str]:
    """通过子进程环境变量传递代理，避免代理密码暴露在命令行参数表中。"""
    env = os.environ.copy()
    if proxy:
        env["HTTP_PROXY"] = proxy
        env["HTTPS_PROXY"] = proxy
        env["NO_PROXY"] = "127.0.0.1,localhost,::1"
    return env


def _pot_service_alive() -> bool:
    try:
        req = urllib.request.Request(f"{POT_PROVIDER_URL}/ping", method="GET")
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status == 200
    except Exception:
        return False


def _collect_new_files(root: Path, exclude_exts: set[str] | None = None) -> list[Path]:
    """按路径有序收集沙箱目录下所有常规非空文件（严格跳过符号链接与沙箱外路径）。"""
    skip = exclude_exts or {".part", ".ytdl", ".tmp", ".temp"}
    found: list[Path] = []
    if not root.exists():
        return found
    root_resolved = root.resolve()
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        try:
            resolved = p.resolve()
        except OSError:
            continue
        if root_resolved not in resolved.parents:
            continue
        if p.suffix.lower() in skip or p.name.endswith(".part"):
            continue
        if p.stat().st_size > 0:
            found.append(p)
    return found


def _read_title_from_info_json(root: Path) -> tuple[str | None, str | None, str | None]:
    for jf in sorted(root.rglob("*.json")):
        if jf.is_symlink():
            continue
        try:
            data = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            if isinstance(data, dict):
                title = data.get("title") or data.get("fulltitle") or data.get("description") or data.get("content")
                item_id = data.get("id") or data.get("tweet_id") or data.get("post_id") or data.get("shortcode")
                author = data.get("uploader") or data.get("channel") or data.get("author")
                if isinstance(author, dict):
                    author = author.get("name") or author.get("nick")
                if title:
                    title_line = str(title).strip().splitlines()[0][:100]
                    return title_line, str(item_id) if item_id else None, str(author) if author else None
        except Exception:
            continue
    return None, None, None


def _run_ytdlp(
    url: str,
    platform: str,
    work_dir: Path,
    *,
    quality: int | None = None,
    audio: str | None = None,
    subs: bool = False,
    playlist: bool = False,
    items: str | None = None,
    proxy: str | None = None,
) -> dict[str, Any]:
    """通用 yt-dlp 执行器（自动注入 Deno、FFmpeg、YouTube PO Token、Cookie 与防风控多轮重试）。"""
    dl_dir = work_dir / "ytdlp"
    dl_dir.mkdir(parents=True, exist_ok=True)
    cookie_file = find_cookie_file(platform)
    safe_items = validate_items_expr(items)

    base_cmd = [
        YTDLP_BIN,
        "--no-warnings",
        "--ffmpeg-location", str(BIN_DIR),
        "--write-info-json",
        "-P", str(dl_dir),
        "-o", "%(playlist_index)02d_%(title).60s_%(id)s.%(ext)s" if playlist else "%(title).60s_%(id)s.%(ext)s",
    ]
    if Path(DENO_BIN).exists():
        base_cmd.extend(["--js-runtimes", f"deno:{DENO_BIN}"])
    if not playlist:
        base_cmd.append("--no-playlist")
    elif safe_items:
        base_cmd.extend(["-I", safe_items])
    if cookie_file:
        base_cmd.extend(["--cookies", str(cookie_file)])

    if audio:
        base_cmd.extend(["-x", "--audio-format", audio, "--audio-quality", "0"])
    elif quality:
        base_cmd.extend(["-f", f"bv*[height<={quality}]+ba/b[height<={quality}]/best", "--merge-output-format", "mp4"])
    else:
        base_cmd.extend(["-f", "bv*[height<=2160]+ba/bv*+ba/b", "--merge-output-format", "mp4"])

    if subs:
        base_cmd.extend(["--write-subs", "--sub-langs", "zh.*,en.*"])

    strategies: list[tuple[str, list[str]]] = []
    if platform == "youtube":
        if _pot_service_alive():
            strategies.append((
                "ytdlp_pot",
                ["--extractor-args", f"youtubepot-bgutilhttp:base_url={POT_PROVIDER_URL}"],
            ))
            strategies.append((
                "ytdlp_pot_mweb",
                [
                    "--extractor-args", f"youtubepot-bgutilhttp:base_url={POT_PROVIDER_URL}",
                    "--extractor-args", "youtube:player_client=mweb,web_safari",
                ],
            ))
        strategies.append(("ytdlp_impersonate", ["--impersonate", "chrome"]))
        strategies.append(("ytdlp_web_safari", ["--extractor-args", "youtube:player_client=web_safari"]))
    elif platform in {"douyin", "tiktok", "bilibili", "xiaohongshu", "kuaishou", "weibo"}:
        strategies.append(("ytdlp_impersonate", ["--impersonate", "chrome"]))
        strategies.append(("ytdlp_default", []))
    else:
        strategies.append(("ytdlp_default", []))
        strategies.append(("ytdlp_impersonate", ["--impersonate", "chrome"]))

    env = _subprocess_env(proxy)
    last_err = ""
    for name, extra in strategies:
        for p in dl_dir.glob("*"):
            if p.is_symlink() or p.is_file():
                p.unlink(missing_ok=True)
            elif p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
        cmd = [*base_cmd, *extra, "--", url]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=360, env=env)
        title, item_id, author = _read_title_from_info_json(dl_dir)
        media_files = _collect_new_files(dl_dir, exclude_exts={".part", ".ytdl", ".tmp", ".temp", ".json"})
        if res.returncode == 0 and media_files:
            for jf in dl_dir.rglob("*.info.json"):
                jf.unlink(missing_ok=True)
            return {
                "platform": platform,
                "item_id": item_id,
                "title": title or media_files[0].stem,
                "author": author or "",
                "content_type": "audio" if audio else "video",
                "strategy": name,
                "files": media_files,
                "role_hints": {},
                "warnings": [],
            }
        last_err = (res.stderr or res.stdout or "").strip()[-600:]

    raise RuntimeError(f"yt-dlp 下载失败 ({platform}): {last_err}")


def _run_gallery_dl(
    url: str,
    platform: str,
    work_dir: Path,
    *,
    proxy: str | None = None,
) -> dict[str, Any]:
    """通用 gallery-dl 执行器（适合 X/Twitter、IG、Pixiv、Reddit、微博、Pinterest 等多图/混排平台）。"""
    dl_dir = work_dir / "gallery"
    dl_dir.mkdir(parents=True, exist_ok=True)
    cookie_file = find_cookie_file(platform)

    cmd = [
        GALLERY_DL_BIN,
        "--directory", str(dl_dir),
        "--write-info-json",
        "--range", "1-50",
        "-o", "extractor.twitter.videos=true",
        "-o", "extractor.twitter.retweets=false",
        "-o", "extractor.instagram.videos=true",
        "-o", "extractor.reddit.videos=true",
    ]
    if cookie_file:
        cmd.extend(["--cookies", str(cookie_file)])
    cmd.extend(["--", url])

    res = subprocess.run(cmd, capture_output=True, text=True, timeout=480, env=_subprocess_env(proxy))
    media_files = _collect_new_files(dl_dir, exclude_exts={".part", ".tmp", ".json"})
    if not media_files:
        err = (res.stderr or res.stdout or "").strip()[-600:]
        raise RuntimeError(f"gallery-dl 未获取到媒体 ({platform}): {err}")

    warnings: list[str] = []
    if res.returncode != 0:
        tail = (res.stderr or res.stdout or "").strip()[-300:]
        warnings.append(f"gallery-dl 部分资源可能未完整抓取 (exit={res.returncode}): {tail}")

    title, item_id, author = _read_title_from_info_json(dl_dir)

    role_hints: dict[Path, str] = {}
    caption_text = ""
    for jf in sorted(dl_dir.rglob("*.json")):
        if jf.is_symlink():
            continue
        try:
            d = json.loads(jf.read_text(encoding="utf-8", errors="replace"))
            if isinstance(d, dict):
                body = d.get("content") or d.get("description") or d.get("caption") or d.get("selftext")
                if isinstance(body, str) and len(body.strip()) >= 15:
                    caption_text = body.strip()
                    break
        except Exception:
            continue

    if caption_text:
        cap_file = dl_dir / "caption.txt"
        cap_lines = [f"标题: {title or ''}", f"作者: {author or ''}", f"链接: {url}", "", caption_text]
        cap_file.write_text("\n".join(cap_lines), encoding="utf-8")
        media_files.append(cap_file)
        role_hints[cap_file] = "caption"

    for jf in dl_dir.rglob("*.json"):
        jf.unlink(missing_ok=True)

    has_vid = any(p.suffix.lower() in VIDEO_EXTS for p in media_files)
    has_img = any(p.suffix.lower() in IMAGE_EXTS for p in media_files)
    ctype = "mixed" if (has_vid and has_img) else ("video" if has_vid else "image")

    return {
        "platform": platform,
        "item_id": item_id,
        "title": title or media_files[0].stem,
        "author": author or "",
        "content_type": ctype,
        "strategy": "gallery_dl",
        "files": media_files,
        "role_hints": role_hints,
        "warnings": warnings,
    }


def _stream_response_to_file(resp: Any, out_path: Path, max_bytes: int) -> int:
    total = 0
    with out_path.open("wb") as fh:
        while True:
            chunk = resp.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RuntimeError(f"下载文件超过单文件安全上限 ({max_bytes // (1024 * 1024)} MB)")
            fh.write(chunk)
    return total


def _download_douyin_ssr(url: str, work_dir: Path, *, proxy: str | None = None) -> dict[str, Any]:
    """抖音官方 iesdouyin SSR 兜底（同时兼容短视频与图文多图）。"""
    opener = _build_safe_opener(proxy)
    max_bytes = MAX_SINGLE_FILE_MB * 1024 * 1024

    aweme_id: str | None = None
    for pat in (r"/(?:video|share/video|note)/(\d+)", r"[?&]modal_id=(\d+)"):
        m = re.search(pat, url)
        if m:
            aweme_id = m.group(1)
            break
    if not aweme_id:
        req = urllib.request.Request(url, headers={"User-Agent": IOS_UA})
        with opener.open(req, timeout=15) as resp:
            final_url = resp.geturl()
        for pat in (r"/(?:video|share/video|note)/(\d+)", r"[?&]modal_id=(\d+)"):
            m = re.search(pat, final_url)
            if m:
                aweme_id = m.group(1)
                break
    if not aweme_id:
        raise RuntimeError(f"无法提取抖音 aweme_id: {url}")

    share_url = f"https://www.iesdouyin.com/share/video/{aweme_id}/"
    req = urllib.request.Request(share_url, headers={"User-Agent": IOS_UA})
    with opener.open(req, timeout=20) as resp:
        page_html = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="replace")

    tm = re.search(r"<title[^>]*>([^<]+)</title>", page_html)
    title = html.unescape(tm.group(1)).strip() if tm else f"douyin_{aweme_id}"
    title = re.sub(r"\s*[-–|]\s*抖音\s*$", "", title) or f"douyin_{aweme_id}"

    dl_dir = work_dir / "douyin_ssr"
    dl_dir.mkdir(parents=True, exist_ok=True)
    files: list[Path] = []
    role_hints: dict[Path, str] = {}

    def _unescape_js_url(raw: str) -> str:
        return (
            raw.replace("\\u002F", "/")
            .replace("\\u002f", "/")
            .replace("\\u0026", "&")
            .replace("\\/", "/")
        )

    play_m = re.search(r'"play_addr"\s*:\s*\{([^}]+)\}', page_html)
    if play_m:
        raw_urls = [_unescape_js_url(u) for u in re.findall(r'https?[^"]+', play_m.group(1))]
        pref = next((u for u in raw_urls if "playwm" not in u and "watermark" not in u), raw_urls[0] if raw_urls else None)
        if pref:
            pref = pref.replace("playwm", "play")
            validate_public_url(pref)
            out_v = dl_dir / f"video_{aweme_id}.mp4"
            dl_req = urllib.request.Request(pref, headers={"User-Agent": IOS_UA, "Referer": share_url})
            with opener.open(dl_req, timeout=120) as r:
                written = _stream_response_to_file(r, out_v, max_bytes=max_bytes)
            if written > 1024:
                files.append(out_v)
                role_hints[out_v] = "video"
            else:
                out_v.unlink(missing_ok=True)

    if not files:
        img_urls = re.findall(r'https?://p\d+[^\s"\\]+?\.(?:jpeg|jpg|png|webp)[^\s"\\]*', page_html)
        dedup: list[str] = []
        for u in img_urls:
            clean = _unescape_js_url(u)
            if "avatar" in clean or "aweme-avatar" in clean:
                continue
            if clean not in dedup:
                dedup.append(clean)
        for idx, iu in enumerate(dedup[:30], start=1):
            try:
                validate_public_url(iu)
                dl_req = urllib.request.Request(iu, headers={"User-Agent": IOS_UA, "Referer": share_url})
                with opener.open(dl_req, timeout=45) as r:
                    ct = (r.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                    ext = sanitize_ext(mimetypes.guess_extension(ct) or ".jpg", fallback=".jpg")
                    if ext in {".jpe", ".jpeg"}:
                        ext = ".jpg"
                    out_i = dl_dir / f"img_{idx:02d}{ext}"
                    written = _stream_response_to_file(r, out_i, max_bytes=max_bytes)
                if written > 1024:
                    files.append(out_i)
                    role_hints[out_i] = "image"
                else:
                    out_i.unlink(missing_ok=True)
            except Exception:
                continue

    if not files:
        raise RuntimeError("抖音 SSR 未解析到有效视频或图片（可能需要登录 Cookie 或遭遇风控）")

    return {
        "platform": "douyin",
        "item_id": aweme_id,
        "title": title,
        "author": "",
        "content_type": "video" if any(r == "video" for r in role_hints.values()) else "image",
        "strategy": "douyin_ssr",
        "files": files,
        "role_hints": role_hints,
        "warnings": [],
    }


def _resolve_bilibili_url(url: str, *, proxy: str | None = None) -> str:
    """解析 b23.tv / bili2233.cn 短链至 bilibili.com 官方地址（逐跳校验 SSRF 与官方域名，不访问落地网页）。"""
    cur_url = url.strip()
    validate_public_url(cur_url)
    if not _is_official_bilibili_page_url(cur_url):
        raise OfficialDomainError(f"拒绝非 B 站官方链接: {cur_url}")

    parsed = urllib.parse.urlsplit(cur_url)
    if not _host_matches_suffixes(parsed.hostname, BILIBILI_SHORT_DOMAIN_SUFFIXES):
        return cur_url

    opener = _build_bilibili_opener(proxy=proxy, kind="短链", follow_redirects=False)
    for _ in range(5):
        req = urllib.request.Request(cur_url, headers={"User-Agent": DESKTOP_UA})
        with opener.open(req, timeout=15) as resp:
            loc = resp.headers.get("Location")
            status = getattr(resp, "status", None) or getattr(resp, "code", None)
        if not loc or (status is not None and int(status) not in {301, 302, 303, 307, 308}):
            break
        next_url = urllib.parse.urljoin(cur_url, loc.strip())
        validate_public_url(next_url)
        if not _is_official_bilibili_page_url(next_url):
            raise OfficialDomainError(f"拒绝 B 站短链重定向到非官方域名: {next_url}")
        cur_url = next_url
        next_host = urllib.parse.urlsplit(cur_url).hostname
        if _host_matches_suffixes(next_host, BILIBILI_OFFICIAL_API_SUFFIXES):
            return cur_url

    final_host = urllib.parse.urlsplit(cur_url).hostname
    if not _host_matches_suffixes(final_host, BILIBILI_OFFICIAL_API_SUFFIXES):
        raise RuntimeError(f"B 站短链未跳转到 bilibili.com 官方地址: {cur_url}")
    return cur_url


def _parse_bilibili_target(url: str) -> tuple[str | None, str | None, int]:
    """从 bilibili.com 链接提取 (bvid, aid, page_num)，默认单条第 1 P。"""
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or ""

    bvid: str | None = None
    aid: str | None = None
    for pat in (
        r"/(?:video|s/video)/(BV[0-9A-Za-z]{8,16})(?:/|$)",
        r"\b(BV[0-9A-Za-z]{8,16})\b",
    ):
        m = re.search(pat, path)
        if m:
            bvid = m.group(1)
            break

    if not bvid:
        m_av = re.search(r"/(?:video|s/video)/av(\d+)(?:/|$)", path, re.I)
        if m_av:
            aid = m_av.group(1)

    page_num = 1
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    p_vals = qs.get("p")
    if p_vals and p_vals[0].isdigit():
        val = int(p_vals[0])
        if val >= 1:
            page_num = val

    return bvid, aid, page_num


def _bilibili_api_get_json(
    api_opener: urllib.request.OpenerDirector,
    api_url: str,
    *,
    referer: str = "https://www.bilibili.com/",
    buvid_cookie: str | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """向 B 站 HTTPS 官方 API 发起 GET 并解析 JSON（不读取任何本地登录 Cookie）。"""
    if not _is_official_bilibili_api_url(api_url):
        raise OfficialDomainError(f"拒绝访问非 B 站官方 HTTPS API: {api_url}")
    validate_public_url(api_url)
    headers = {
        "User-Agent": DESKTOP_UA,
        "Referer": referer,
        "Accept": "application/json, text/plain, */*",
    }
    if buvid_cookie:
        headers["Cookie"] = buvid_cookie
    req = urllib.request.Request(api_url, headers=headers)
    with api_opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"B 站 API 返回非 JSON 响应 ({api_url}): {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"B 站 API 响应格式异常: {api_url}")
    return data


def _download_bilibili_html5(
    url: str,
    work_dir: Path,
    *,
    quality: int | None = None,
    proxy: str | None = None,
) -> dict[str, Any]:
    """B 站匿名 buvid + html5 playurl 原生官方回退（仅单条/单分 P，纯匿名设备标识，防 412）。"""
    resolved_url = _resolve_bilibili_url(url, proxy=proxy)
    bvid, aid, page_num = _parse_bilibili_target(resolved_url)
    if not bvid and not aid:
        raise RuntimeError(f"未能从 B 站链接提取 BV/av 号: {resolved_url}")

    api_opener = _build_bilibili_opener(
        proxy=proxy,
        validator=_is_official_bilibili_api_url,
        kind="API",
        follow_redirects=True,
        cookie_validator=_is_official_bilibili_api_url,
    )

    # 1. 从官方 finger/spi 获取匿名设备标识 b_3 / b_4（非登录态 Cookie）
    spi_resp = _bilibili_api_get_json(api_opener, "https://api.bilibili.com/x/frontend/finger/spi")
    if spi_resp.get("code") != 0 or not isinstance(spi_resp.get("data"), dict):
        raise RuntimeError(f"获取 B 站匿名 buvid 失败: code={spi_resp.get('code')}")
    spi_data = spi_resp["data"]
    b3 = re.sub(r"[\r\n;\s]+", "", str(spi_data.get("b_3") or ""))
    b4 = re.sub(r"[\r\n;\s]+", "", str(spi_data.get("b_4") or ""))
    cookie_parts = [p for p in (f"buvid3={b3}" if b3 else "", f"buvid4={b4}" if b4 else "") if p]
    if not cookie_parts:
        raise RuntimeError("B 站 finger/spi 未返回有效的 b_3/b_4")
    buvid_cookie = "; ".join(cookie_parts)

    # 2. 调用 view API 获取视频标题、作者与对应分 P 的 cid
    view_query = urllib.parse.urlencode({"bvid": bvid} if bvid else {"aid": aid})
    view_resp = _bilibili_api_get_json(
        api_opener,
        f"https://api.bilibili.com/x/web-interface/view?{view_query}",
        buvid_cookie=buvid_cookie,
    )
    if view_resp.get("code") != 0 or not isinstance(view_resp.get("data"), dict):
        raise RuntimeError(f"获取 B 站视频元信息失败: code={view_resp.get('code')}, msg={view_resp.get('message')}")
    vdata = view_resp["data"]

    bvid = str(vdata.get("bvid") or bvid or "").strip()
    if not bvid:
        raise RuntimeError("B 站 view API 未返回有效 BV 号")
    title = str(vdata.get("title") or "").strip() or bvid
    owner = vdata.get("owner") if isinstance(vdata.get("owner"), dict) else {}
    author = str(owner.get("name") or "").strip()

    cid: int | None = None
    part_title = ""
    pages = vdata.get("pages") if isinstance(vdata.get("pages"), list) else []
    if not pages:
        try:
            pl_resp = _bilibili_api_get_json(
                api_opener,
                f"https://api.bilibili.com/x/player/pagelist?{urllib.parse.urlencode({'bvid': bvid})}",
                buvid_cookie=buvid_cookie,
            )
            if pl_resp.get("code") == 0 and isinstance(pl_resp.get("data"), list):
                pages = pl_resp["data"]
        except Exception:
            pages = []

    if pages:
        matched = next((p for p in pages if isinstance(p, dict) and p.get("page") == page_num), None)
        if matched is None and 1 <= page_num <= len(pages) and isinstance(pages[page_num - 1], dict):
            matched = pages[page_num - 1]
        if matched is None:
            raise RuntimeError(f"B 站分 P 超出范围: p={page_num}, 总分 P={len(pages)}")
        raw_cid = matched.get("cid")
        if raw_cid is not None:
            cid = int(raw_cid)
        part_title = str(matched.get("part") or "").strip()
    elif page_num == 1 and vdata.get("cid") is not None:
        cid = int(vdata["cid"])

    if not cid:
        raise RuntimeError(f"未能获取 B 站视频 cid (bvid={bvid}, p={page_num})")

    if len(pages) > 1 and page_num > 1 and part_title and part_title != title:
        title = f"{title}_P{page_num}_{part_title}"

    # 3. 请求 html5 playurl 获取 mp4 合流下载地址
    if quality is None:
        qn = 80
    elif quality <= 360:
        qn = 16
    elif quality <= 480:
        qn = 32
    elif quality <= 720:
        qn = 64
    else:
        qn = 80

    play_params = urllib.parse.urlencode(
        {
            "bvid": bvid,
            "cid": cid,
            "qn": qn,
            "platform": "html5",
            "high_quality": 1,
        }
    )
    play_resp = _bilibili_api_get_json(
        api_opener,
        f"https://api.bilibili.com/x/player/playurl?{play_params}",
        referer=f"https://www.bilibili.com/video/{bvid}",
        buvid_cookie=buvid_cookie,
    )
    if play_resp.get("code") != 0 or not isinstance(play_resp.get("data"), dict):
        raise RuntimeError(f"获取 B 站 html5 playurl 失败: code={play_resp.get('code')}, msg={play_resp.get('message')}")
    durl_list = play_resp["data"].get("durl")
    if not isinstance(durl_list, list) or not durl_list or not isinstance(durl_list[0], dict):
        raise RuntimeError("B 站 html5 playurl 未返回有效 durl 媒体地址")

    warnings: list[str] = []
    if len(durl_list) > 1:
        warnings.append(f"B 站 html5 durl 返回 {len(durl_list)} 段，原生回退仅下载首段")

    first_seg = durl_list[0]
    candidate_urls: list[str] = []
    for raw_u in [first_seg.get("url"), *(first_seg.get("backup_url") or [])]:
        if isinstance(raw_u, str):
            u = raw_u.strip()
            if u and u not in candidate_urls:
                candidate_urls.append(u)
    if not candidate_urls:
        raise RuntimeError("B 站 html5 playurl durl[0] 缺少可用下载地址")

    # 4. 校验官方 CDN 域名并流式下载到沙箱目录（媒体请求不携带任何 Cookie）
    dl_dir = work_dir / "bilibili_html5"
    dl_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{bvid}_p{page_num}" if page_num > 1 else bvid
    out_path = dl_dir / f"{stem}.mp4"
    max_bytes = MAX_SINGLE_FILE_MB * 1024 * 1024
    media_opener = _build_bilibili_opener(
        proxy=proxy,
        validator=_is_official_bilibili_media_url,
        kind="媒体",
        follow_redirects=True,
        cookie_validator=None,
    )

    dl_errors: list[str] = []
    saw_official_candidate = False
    for cand in candidate_urls:
        if not _is_official_bilibili_media_url(cand):
            dl_errors.append(f"非官方 CDN 域已跳过: {cand}")
            continue
        saw_official_candidate = True
        try:
            validate_public_url(cand)
            dl_req = urllib.request.Request(
                cand,
                headers={"User-Agent": DESKTOP_UA, "Referer": "https://www.bilibili.com/"},
            )
            with media_opener.open(dl_req, timeout=180) as resp:
                ct = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if ct in {"text/html", "application/xhtml+xml", "application/json", "text/plain"}:
                    raise RuntimeError(f"媒体地址返回非视频内容 ({ct})")
                raw_cl = (resp.headers.get("Content-Length") or "").strip()
                expected_len = int(raw_cl) if raw_cl.isdigit() and int(raw_cl) > 0 else None
                if expected_len is not None and expected_len > max_bytes:
                    raise RuntimeError(f"视频体积超过单文件上限 ({MAX_SINGLE_FILE_MB} MB)")
                written = _stream_response_to_file(resp, out_path, max_bytes=max_bytes)
            if written <= 1024:
                out_path.unlink(missing_ok=True)
                raise RuntimeError(f"下载文件异常过小 ({written} bytes)")
            if expected_len is not None and written != expected_len:
                out_path.unlink(missing_ok=True)
                raise RuntimeError(f"下载不完整 ({written}/{expected_len} bytes)")
            return {
                "platform": "bilibili",
                "item_id": bvid,
                "title": title,
                "author": author,
                "content_type": "video",
                "strategy": "bilibili_html5_native",
                "files": [out_path],
                "role_hints": {out_path: "video"},
                "warnings": warnings,
            }
        except (OfficialDomainError, UnsafeUrlError):
            out_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            out_path.unlink(missing_ok=True)
            dl_errors.append(str(exc))

    if not saw_official_candidate:
        raise OfficialDomainError("B 站 playurl 返回的全部下载地址均不在官方 CDN 白名单内")
    raise RuntimeError("B 站 html5 媒体下载失败: " + " | ".join(dl_errors))


def _download_wechat_article(url: str, work_dir: Path, *, proxy: str | None = None) -> dict[str, Any]:
    """使用 wxfetch 抓取微信公众号文章为 Markdown 并下载全部正文原图（散开同前缀平铺）。"""
    wx_dir = work_dir / "wechat"
    img_dir = wx_dir / "images"
    wx_dir.mkdir(parents=True, exist_ok=True)
    img_dir.mkdir(parents=True, exist_ok=True)
    md_path = wx_dir / "article.md"

    res = subprocess.run(
        [
            WXFETCH_BIN,
            "-f", "markdown",
            "--front-matter",
            "--download-images",
            "--images-dir", str(img_dir),
            "-o", str(md_path),
            "--",
            url,
        ],
        capture_output=True,
        text=True,
        timeout=120,
        env=_subprocess_env(proxy),
    )
    if res.returncode != 0 or not md_path.exists() or md_path.stat().st_size == 0:
        err = (res.stderr or res.stdout or "").strip()
        raise RuntimeError(f"公众号文章抓取失败: {err}")

    md_text = md_path.read_text(encoding="utf-8", errors="replace")
    title = ""
    author = ""
    for line in md_text.splitlines()[:25]:
        if line.startswith("title:"):
            title = line.split(":", 1)[1].strip().strip('"\'')
        elif line.startswith("account:") or line.startswith("author:"):
            if not author:
                author = line.split(":", 1)[1].strip().strip('"\'')
        elif not title and line.startswith("# "):
            title = line[2:].strip()

    m_id = re.search(r"/s/([A-Za-z0-9_-]{6,})", url)
    item_id = m_id.group(1) if m_id else None

    files: list[Path] = [md_path]
    role_hints: dict[Path, str] = {md_path: "article"}
    for img in _collect_new_files(img_dir):
        files.append(img)
        role_hints[img] = "image"

    return {
        "platform": "wechat_article",
        "item_id": item_id,
        "title": title or "wechat_article",
        "author": author,
        "content_type": "article",
        "strategy": "wxfetch",
        "files": files,
        "role_hints": role_hints,
        "warnings": [],
    }


def _download_spotify_track(url: str, work_dir: Path, *, proxy: str | None = None) -> dict[str, Any]:
    """读取 Spotify 公开页面元数据 -> 通过 yt-dlp 搜索公开 YouTube 音轨转 MP3 并写 ID3 标签。"""
    if "/track/" not in url:
        raise RuntimeError("Spotify 自动模式目前仅支持单曲链接 (/track/)，歌单/专辑请确认曲目范围。")

    opener = _build_safe_opener(proxy)
    req = urllib.request.Request(url, headers={"User-Agent": DESKTOP_UA, "Accept-Language": "en-US,en;q=0.9"})
    with opener.open(req, timeout=20) as resp:
        page_html = resp.read(MAX_HTML_BYTES).decode("utf-8", errors="replace")

    def _meta(prop: str) -> str:
        m = re.search(
            rf'<meta[^>]+(?:property|name)=["\']{re.escape(prop)}["\'][^>]+content=["\']([^"\']+)["\']',
            page_html,
            re.I,
        )
        if not m:
            m = re.search(
                rf'<meta[^>]+content=["\']([^"\']+)["\'][^>]+(?:property|name)=["\']{re.escape(prop)}["\']',
                page_html,
                re.I,
            )
        return html.unescape(m.group(1)).strip() if m else ""

    track_title = _meta("og:title")
    og_desc = _meta("og:description")
    artist = ""
    if og_desc:
        m_art = re.search(r"(?:Spotify\.\s*)?([^·•]+?)\s*[·•]", og_desc)
        if m_art:
            artist = m_art.group(1).strip()
    if not track_title:
        raise RuntimeError("未能从 Spotify 公开页面解析到曲目标题。")

    query = f"{artist} - {track_title} audio" if artist else f"{track_title} audio"
    res = _run_ytdlp(f"ytsearch1:{query}", "youtube", work_dir, audio="mp3", proxy=proxy)
    mp3_files = [p for p in res["files"] if p.suffix.lower() == ".mp3"]
    if mp3_files:
        try:
            from mutagen.easyid3 import EasyID3  # type: ignore

            try:
                audio_tag = EasyID3(str(mp3_files[0]))
            except Exception:
                from mutagen.mp3 import MP3  # type: ignore

                m = MP3(str(mp3_files[0]))
                m.add_tags()
                m.save()
                audio_tag = EasyID3(str(mp3_files[0]))
            audio_tag["title"] = track_title
            if artist:
                audio_tag["artist"] = artist
            audio_tag.save()
        except Exception:
            pass

    m_tid = re.search(r"/track/([A-Za-z0-9]+)", url)
    res["platform"] = "spotify"
    res["item_id"] = m_tid.group(1) if m_tid else res.get("item_id")
    res["title"] = f"{artist}_{track_title}" if artist else track_title
    res["author"] = artist
    res["strategy"] = "spotify_public_ytmatch"
    return res


def _download_direct_file(url: str, work_dir: Path, *, proxy: str | None = None) -> dict[str, Any]:
    """直接下载静态文件直链（防 SSRF、先 unquote 清洗扩展名、拦截 HTML 伪装、限制体积）。"""
    validate_public_url(url)
    dl_dir = work_dir / "direct"
    dl_dir.mkdir(parents=True, exist_ok=True)
    opener = _build_safe_opener(proxy)
    req = urllib.request.Request(url, headers={"User-Agent": DESKTOP_UA})

    parsed = urllib.parse.urlsplit(url)
    decoded_path = urllib.parse.unquote(parsed.path).replace("\\", "/")
    leaf = decoded_path.rsplit("/", 1)[-1] or "download.bin"
    raw_stem, raw_ext = (leaf.rsplit(".", 1)[0], "." + leaf.rsplit(".", 1)[1]) if "." in leaf else (leaf, "")
    stem = sanitize_stem(raw_stem, fallback="file")
    ext = sanitize_ext(raw_ext, fallback="")

    max_bytes = MAX_SINGLE_FILE_MB * 1024 * 1024
    with opener.open(req, timeout=180) as resp:
        validate_public_url(resp.geturl())
        ct = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ct in {"text/html", "application/xhtml+xml"}:
            raise RuntimeError(f"直链目标返回了 HTML 网页 ({ct}) 而非媒体文件，已拦截。")
        if not ext and ct:
            ext = sanitize_ext(mimetypes.guess_extension(ct) or ".bin", fallback=".bin")
        out = dl_dir / f"{stem}{ext or '.bin'}"
        if out.resolve().parent != dl_dir.resolve():
            raise ValueError(f"非法落盘路径: {out}")
        written = _stream_response_to_file(resp, out, max_bytes=max_bytes)

    if written == 0:
        out.unlink(missing_ok=True)
        raise RuntimeError(f"直链文件下载为空: {url}")

    return {
        "platform": "direct",
        "item_id": None,
        "title": stem,
        "author": "",
        "content_type": "file",
        "strategy": "direct_http",
        "files": [out],
        "role_hints": {},
        "warnings": [],
    }


def _download_web_article_or_media(url: str, platform: str, work_dir: Path, *, proxy: str | None = None) -> dict[str, Any]:
    """通用网页最后兜底：先探测静态 <video>/og:video，否则用 trafilatura 提取干净正文为 Markdown。"""
    import requests
    import trafilatura
    from bs4 import BeautifulSoup

    validate_public_url(url)
    session = requests.Session()
    cookie_file = find_cookie_file(platform)
    if cookie_file:
        jar = http.cookiejar.MozillaCookieJar()
        try:
            jar.load(str(cookie_file), ignore_discard=True, ignore_expires=True)
            session.cookies = jar  # type: ignore[assignment]
        except Exception:
            pass

    proxies = {"http": proxy, "https": proxy} if proxy else None
    resp = session.get(
        url,
        headers={"User-Agent": DESKTOP_UA, "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"},
        timeout=25,
        proxies=proxies,
        stream=True,
        allow_redirects=False,
    )
    try:
        hops = 0
        while resp.is_redirect or resp.is_permanent_redirect:
            hops += 1
            if hops > 5:
                raise RuntimeError("网页重定向次数过多")
            loc = resp.headers.get("Location")
            if not loc:
                break
            next_url = urllib.parse.urljoin(resp.url, loc)
            validate_public_url(next_url)
            resp.close()
            resp = session.get(
                next_url,
                headers={"User-Agent": DESKTOP_UA, "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"},
                timeout=25,
                proxies=proxies,
                stream=True,
                allow_redirects=False,
            )

        resp.raise_for_status()
        chunks: list[bytes] = []
        total = 0
        for chunk in resp.iter_content(chunk_size=65536):
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_HTML_BYTES:
                raise RuntimeError(f"网页体积超过 {MAX_HTML_BYTES // (1024 * 1024)} MB 限制")
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        final_page_url = resp.url
        enc = resp.encoding or "utf-8"
    finally:
        resp.close()

    if enc.lower() == "iso-8859-1":
        try:
            from charset_normalizer import from_bytes  # type: ignore

            best = from_bytes(raw_bytes).best()
            enc = (best.encoding if best and best.encoding else None) or "utf-8"
        except Exception:
            enc = "utf-8"
    page_html = raw_bytes.decode(enc, errors="replace")

    soup = BeautifulSoup(page_html, "lxml")
    title = (soup.title.string.strip() if soup.title and soup.title.string else "") or "web_article"
    title_clean = re.sub(r"[\r\n]+", " ", title).strip()

    vid_candidates: list[str] = []
    for meta in soup.find_all("meta", attrs={"property": re.compile(r"^og:video", re.I)}):
        c = meta.get("content")
        if isinstance(c, str) and c.startswith(("http://", "https://")) and any(e in c.lower() for e in (".mp4", ".webm", ".mov")):
            vid_candidates.append(c)
    for tag in soup.find_all(["video", "source"]):
        src = tag.get("src")
        if isinstance(src, str) and src.strip():
            full = urllib.parse.urljoin(final_page_url, src.strip())
            if any(e in full.lower() for e in (".mp4", ".webm", ".mov")):
                vid_candidates.append(full)

    if vid_candidates:
        try:
            r = _download_direct_file(vid_candidates[0], work_dir, proxy=proxy)
            r["platform"] = platform
            r["title"] = title_clean
            r["strategy"] = "static_html_video"
            return r
        except UnsafeUrlError:
            raise
        except Exception:
            pass

    extracted = trafilatura.extract(
        page_html,
        url=final_page_url,
        include_links=True,
        include_images=True,
        include_tables=True,
        output_format="markdown",
    )
    if not extracted or len(extracted.strip()) < 30:
        raise RuntimeError(f"未能从网页提取到媒体或有效正文 ({final_page_url})")

    art_dir = work_dir / "article"
    art_dir.mkdir(parents=True, exist_ok=True)
    md_path = art_dir / "article.md"
    yaml_title = json.dumps(title_clean, ensure_ascii=False)
    header = f"---\ntitle: {yaml_title}\nsource: {final_page_url}\nplatform: {platform}\n---\n\n# {title_clean}\n\n"
    md_path.write_text(header + extracted.strip() + "\n", encoding="utf-8")
    return {
        "platform": platform,
        "item_id": None,
        "title": title_clean,
        "author": "",
        "content_type": "article",
        "strategy": "trafilatura_markdown",
        "files": [md_path],
        "role_hints": {md_path: "article"},
        "warnings": [],
    }


def dispatch_download(
    url: str,
    platform: str,
    work_dir: Path,
    *,
    quality: int | None = None,
    audio: str | None = None,
    subs: bool = False,
    playlist: bool = False,
    items: str | None = None,
    proxy: str | None = None,
) -> dict[str, Any]:
    """统一平台调度入口：先做公网安全校验，再按平台选最优引擎与清晰降级链。"""
    safe_proxy = validate_proxy_url(proxy)
    validate_public_url(url)

    if platform == "wechat_channels":
        raise LocalRequiredError(
            "WECHAT_CHANNELS_LOCAL_REQUIRED",
            "微信视频号采用加密流，无法在远端无头 Linux 服务器仅凭链接直接解密；请改用支持本机微信客户端解密的本地工具处理。",
        )

    if platform == "direct":
        return _download_direct_file(url, work_dir, proxy=safe_proxy)

    if platform == "wechat_article":
        return _download_wechat_article(url, work_dir, proxy=safe_proxy)

    if platform == "spotify":
        return _download_spotify_track(url, work_dir, proxy=safe_proxy)

    errors: list[str] = []

    if platform == "xiaohongshu":
        if not (audio or subs):
            try:
                return download_xiaohongshu(url, work_dir / "xhs", cookie_file=find_cookie_file("xiaohongshu"), proxy=safe_proxy)
            except OfficialDomainError:
                raise
            except Exception as exc:
                errors.append(f"xhs_native: {exc}")
        for fn in (
            lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
            lambda: _run_gallery_dl(url, platform, work_dir, proxy=safe_proxy),
        ):
            try:
                return fn()
            except Exception as exc:
                errors.append(str(exc))
        raise RuntimeError("小红书全部路线失败（如遇登录墙请同步 xiaohongshu.txt Cookie）: " + " | ".join(errors))

    if platform == "douyin":
        for fn in (
            lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
            lambda: _download_douyin_ssr(url, work_dir, proxy=safe_proxy),
            lambda: _run_gallery_dl(url, platform, work_dir, proxy=safe_proxy),
        ):
            try:
                return fn()
            except Exception as exc:
                errors.append(str(exc))
        raise RuntimeError("抖音全部路线失败（如遇风控或登录墙请同步 douyin.txt Cookie）: " + " | ".join(errors))

    if platform in GALLERY_FIRST_PLATFORMS and not (audio or subs):
        for fn in (
            lambda: _run_gallery_dl(url, platform, work_dir, proxy=safe_proxy),
            lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
        ):
            try:
                return fn()
            except Exception as exc:
                errors.append(str(exc))
        if platform in {"reddit", "weibo"}:
            try:
                return _download_web_article_or_media(url, platform, work_dir, proxy=safe_proxy)
            except Exception as exc:
                errors.append(f"web_fallback: {exc}")
        raise RuntimeError(f"{platform} 全部路线失败（部分平台需同步对应 Cookie）: " + " | ".join(errors))

    if platform == "zhihu":
        for fn in (
            lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
            lambda: _download_web_article_or_media(url, platform, work_dir, proxy=safe_proxy),
        ):
            try:
                return fn()
            except Exception as exc:
                errors.append(str(exc))
        raise RuntimeError("知乎抓取失败: " + " | ".join(errors))

    if platform == "bilibili":
        for fn in (
            lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
            lambda: _run_gallery_dl(url, platform, work_dir, proxy=safe_proxy),
        ):
            try:
                return fn()
            except Exception as exc:
                errors.append(str(exc))
        if not (audio or subs or playlist):
            try:
                return _download_bilibili_html5(url, work_dir, quality=quality, proxy=safe_proxy)
            except (OfficialDomainError, UnsafeUrlError):
                raise
            except Exception as exc:
                errors.append(f"bilibili_html5_native: {exc}")
        raise RuntimeError("B 站下载失败: " + " | ".join(errors))

    for fn in (
        lambda: _run_ytdlp(url, platform, work_dir, quality=quality, audio=audio, subs=subs, playlist=playlist, items=items, proxy=safe_proxy),
        lambda: _run_gallery_dl(url, platform, work_dir, proxy=safe_proxy),
    ):
        try:
            return fn()
        except Exception as exc:
            errors.append(str(exc))

    if platform == "generic":
        try:
            return _download_web_article_or_media(url, platform, work_dir, proxy=safe_proxy)
        except Exception as exc:
            errors.append(f"web_fallback: {exc}")

    raise RuntimeError(f"{platform} 下载失败: " + " | ".join(errors))
