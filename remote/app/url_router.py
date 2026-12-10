"""分享口令 URL 提取、全平台识别与 SSRF 公网地址校验。"""

from __future__ import annotations

import html
import ipaddress
import re
import socket
import urllib.parse

# 常见直接媒体/文档扩展名
DIRECT_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".mp4", ".mkv", ".mov", ".webm", ".avi", ".flv", ".m4v",
        ".mp3", ".m4a", ".wav", ".flac", ".ogg", ".opus", ".aac",
        ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".avif", ".heic", ".svg",
        ".pdf", ".epub", ".zip", ".rar", ".7z", ".tar", ".gz",
    }
)

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "metadata.google.internal"}
)


class UnsafeUrlError(ValueError):
    """目标 URL 指向非公网/内网/回环/元数据地址或非法协议时抛出。"""


def _clean_raw_url(raw: str) -> str:
    """清理从分享口令中截出的 URL 尾部标点及中文紧贴符号，保留全部合法查询参数。"""
    cleaned = html.unescape(raw.strip())
    cleaned = cleaned.rstrip(".,;:!?)]}'\"@")
    while cleaned.endswith(")") and cleaned.count(")") > cleaned.count("("):
        cleaned = cleaned[:-1]
    return cleaned


def extract_url_from_text(text: str) -> str | None:
    """从整段 App 分享口令、Markdown 链接或纯 URL 中精准提取首个有效 http(s) 链接。"""
    if not text or not text.strip():
        return None

    candidates = re.findall(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", text)
    cleaned_list: list[str] = []
    for raw in candidates:
        c = _clean_raw_url(raw)
        try:
            parsed = urllib.parse.urlsplit(c)
            if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                cleaned_list.append(c)
        except Exception:
            continue

    if not cleaned_list:
        return None

    priority_hints = (
        "xhslink.com/", "xiaohongshu.com/", "xiaohongshu.cn/",
        "v.douyin.com/", "douyin.com/", "iesdouyin.com/",
        "b23.tv/", "bilibili.com/", "bili2233.cn/",
        "youtu.be/", "youtube.com/",
        "x.com/", "twitter.com/", "fxtwitter.com/", "vxtwitter.com/", "fixupx.com/", "t.co/",
        "tiktok.com/", "instagram.com/", "instagr.am/",
        "mp.weixin.qq.com/", "weixin.qq.com/sph", "channels.weixin.qq.com/",
        "open.spotify.com/", "weibo.com/", "weibo.cn/", "kuaishou.com/",
        "reddit.com/", "redd.it/", "pixiv.net/", "pinterest.com/", "pin.it/",
        "tumblr.com/", "twitch.tv/", "vimeo.com/", "facebook.com/", "fb.watch/",
        "soundcloud.com/", "xiaoyuzhoufm.com/", "zhihu.com/",
    )
    for cand in cleaned_list:
        low = cand.lower()
        if any(h in low for h in priority_hints):
            return cand
    return cleaned_list[0]


def _host_matches(host: str, *suffixes: str) -> bool:
    h = host.lower().rstrip(".")
    return bool(h) and any(h == s or h.endswith(f".{s}") for s in suffixes)


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and _is_forbidden_ip(str(mapped)):
        return True
    return bool(
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _looks_like_obfuscated_ip(host: str) -> bool:
    """识别并拒绝十进制整数、十六进制、八进制前导零或缩写 IPv4（如 2130706433、0x7f000001、127.1、0177.0.0.1）。"""
    if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", host):
        return True
    parts = host.split(".")
    if all(re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", seg) for seg in parts):
        if len(parts) != 4:
            return True
        if any(seg.startswith(("0x", "0X")) or (len(seg) > 1 and seg.startswith("0")) for seg in parts):
            return True
    return False


def validate_public_url(url: str, *, resolve_dns: bool = True) -> None:
    """防 SSRF 校验：仅允许 http/https 公网地址，拒绝回环、私网、链路本地与云元数据端点。"""
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        raise UnsafeUrlError(f"仅支持 http/https 协议，已拒绝: {parsed.scheme}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise UnsafeUrlError("URL 缺少有效主机名")
    if host in BLOCKED_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        raise UnsafeUrlError(f"拒绝访问本地或内部主机名: {host}")

    if _looks_like_obfuscated_ip(host):
        raise UnsafeUrlError(f"拒绝非标准数字/进制 IP 主机名: {host}")

    # 直接 IP 字面量校验（注意不能吞掉继承自 ValueError 的 UnsafeUrlError）
    parsed_ip = None
    try:
        parsed_ip = ipaddress.ip_address(host)
    except ValueError:
        parsed_ip = None

    if parsed_ip is not None:
        if _is_forbidden_ip(str(parsed_ip)):
            raise UnsafeUrlError(f"拒绝访问非公网 IP 地址: {host}")
        return

    if not resolve_dns:
        return

    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror:
        # 域名暂无法解析（例如需要通过代理访问的海外域），放行交由下游网络层处理
        return

    for info in infos:
        addr = info[4][0]
        if _is_forbidden_ip(addr):
            raise UnsafeUrlError(f"拒绝访问解析至非公网 IP ({addr}) 的目标主机: {host}")


def detect_platform(url: str) -> str:
    """根据 URL 域名与路径识别所属平台。"""
    parsed = urllib.parse.urlsplit(url.strip())
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()

    if _host_matches(host, "weixin.qq.com") and (path.startswith("/sph") or "channels" in host):
        return "wechat_channels"
    if _host_matches(host, "channels.weixin.qq.com"):
        return "wechat_channels"
    if _host_matches(host, "mp.weixin.qq.com"):
        return "wechat_article"
    if _host_matches(host, "xiaohongshu.com", "xiaohongshu.cn", "xhslink.com"):
        return "xiaohongshu"
    if _host_matches(host, "douyin.com", "iesdouyin.com"):
        return "douyin"
    if _host_matches(host, "bilibili.com", "b23.tv", "bili2233.cn"):
        return "bilibili"
    if _host_matches(host, "youtube.com", "youtu.be", "youtube-nocookie.com"):
        return "youtube"
    if _host_matches(host, "tiktok.com"):
        return "tiktok"
    if _host_matches(host, "twitter.com", "x.com", "fxtwitter.com", "vxtwitter.com", "fixupx.com"):
        return "twitter"
    if _host_matches(host, "instagram.com", "instagr.am"):
        return "instagram"
    if _host_matches(host, "kuaishou.com", "chenzhongtech.com"):
        return "kuaishou"
    if _host_matches(host, "weibo.com", "weibo.cn", "m.weibo.cn"):
        return "weibo"
    if _host_matches(host, "reddit.com", "redd.it"):
        return "reddit"
    if _host_matches(host, "pixiv.net"):
        return "pixiv"
    if _host_matches(host, "pinterest.com", "pin.it"):
        return "pinterest"
    if _host_matches(host, "tumblr.com"):
        return "tumblr"
    if _host_matches(host, "twitch.tv"):
        return "twitch"
    if _host_matches(host, "vimeo.com"):
        return "vimeo"
    if _host_matches(host, "facebook.com", "fb.watch", "fb.com"):
        return "facebook"
    if _host_matches(host, "soundcloud.com"):
        return "soundcloud"
    if _host_matches(host, "xiaoyuzhoufm.com"):
        return "xiaoyuzhou"
    if _host_matches(host, "spotify.com"):
        return "spotify"
    if _host_matches(host, "zhihu.com"):
        return "zhihu"

    leaf = urllib.parse.unquote(path).rsplit("/", 1)[-1]
    ext = "." + leaf.rsplit(".", 1)[-1] if "." in leaf else ""
    if ext in DIRECT_FILE_EXTENSIONS:
        return "direct"

    return "generic"


def normalize_input_url(url: str) -> str:
    """将常见第三方镜像域名规范化回官方域名（如 fxtwitter/vxtwitter/fixupx -> x.com）。"""
    parsed = urllib.parse.urlsplit(url.strip())
    host = (parsed.hostname or "").lower()
    if _host_matches(host, "fxtwitter.com", "vxtwitter.com", "fixupx.com"):
        return urllib.parse.urlunsplit((parsed.scheme, "x.com", parsed.path, parsed.query, parsed.fragment))
    return url.strip()
