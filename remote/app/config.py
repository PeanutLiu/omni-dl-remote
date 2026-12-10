"""全局路径、默认配置、安全上限与 Cookie 解析规则。"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

BASE_DIR = Path(os.environ.get("OMNI_DL_HOME", "/opt/omni-dl"))
BIN_DIR = BASE_DIR / "bin"
VENV_BIN = BASE_DIR / ".venv" / "bin"
SECRETS_DIR = BASE_DIR / "secrets"
STATE_DIR = BASE_DIR / "state"
JOBS_DIR = STATE_DIR / "jobs"
TMP_ROOT = Path(os.environ.get("OMNI_DL_TMP", str(BASE_DIR / "tmp")))

# Google Drive 目标配置（平铺进指定单文件夹，不建子目录）
DEFAULT_RCLONE_REMOTE = os.environ.get("OMNI_DL_RCLONE_REMOTE", "gdrive")
DEFAULT_GDRIVE_DIR = os.environ.get("OMNI_DL_GDRIVE_DIR", "MyDownloads")

# VPS 磁盘水位安全红线与单文件体积上限
MIN_FREE_DISK_GB = float(os.environ.get("OMNI_DL_MIN_FREE_GB", "10.0"))
MAX_SINGLE_FILE_MB = int(os.environ.get("OMNI_DL_MAX_FILE_MB", "2048"))
MAX_HTML_BYTES = 10 * 1024 * 1024  # 10 MB 网页读取上限

# 本地 YouTube PO Token provider（仅监听回环）
POT_PROVIDER_URL = os.environ.get("OMNI_DL_POT_URL", "http://127.0.0.1:4416")

# 工具路径（优先隔离目录，rclone 自动探测 PATH 兼容 /usr/bin 与 /usr/local/bin）
YTDLP_BIN = str(VENV_BIN / "yt-dlp")
GALLERY_DL_BIN = str(VENV_BIN / "gallery-dl")
WXFETCH_BIN = str(VENV_BIN / "wxfetch")
FFMPEG_BIN = str(BIN_DIR / "ffmpeg")
FFPROBE_BIN = str(BIN_DIR / "ffprobe")
DENO_BIN = str(BIN_DIR / "deno")
RCLONE_BIN = os.environ.get("OMNI_DL_RCLONE_BIN") or shutil.which("rclone") or "/usr/bin/rclone"

# 平台专用 Cookie 文件名映射（存放在 SECRETS_DIR 下，0600 权限）
# 注意：generic 默认不回退挂载全局 Cookie，防止向未知站点泄露登录态。
COOKIE_FILE_MAP: dict[str, tuple[str, ...]] = {
    "youtube": ("youtube.txt", "cookies.txt", "all.txt"),
    "bilibili": ("bilibili.txt", "cookies.txt", "all.txt"),
    "xiaohongshu": ("xiaohongshu.txt", "xhs.txt", "cookies.txt", "all.txt"),
    "douyin": ("douyin.txt", "cookies.txt", "all.txt"),
    "tiktok": ("tiktok.txt", "cookies.txt", "all.txt"),
    "twitter": ("twitter.txt", "x.txt", "cookies.txt", "all.txt"),
    "instagram": ("instagram.txt", "ig.txt", "cookies.txt", "all.txt"),
    "weibo": ("weibo.txt", "cookies.txt", "all.txt"),
    "kuaishou": ("kuaishou.txt", "cookies.txt", "all.txt"),
    "reddit": ("reddit.txt", "cookies.txt", "all.txt"),
    "pixiv": ("pixiv.txt", "cookies.txt", "all.txt"),
    "zhihu": ("zhihu.txt", "cookies.txt", "all.txt"),
    "generic": (),
}

# 平台缩写标签（用于平铺文件名前缀，简短直观）
PLATFORM_SHORT_TAG: dict[str, str] = {
    "youtube": "yt",
    "bilibili": "bili",
    "douyin": "dy",
    "xiaohongshu": "xhs",
    "tiktok": "tt",
    "twitter": "x",
    "instagram": "ig",
    "kuaishou": "ks",
    "weibo": "wb",
    "reddit": "reddit",
    "pixiv": "pixiv",
    "pinterest": "pin",
    "tumblr": "tumblr",
    "twitch": "twitch",
    "vimeo": "vimeo",
    "facebook": "fb",
    "soundcloud": "sc",
    "xiaoyuzhou": "xyz",
    "spotify": "spotify",
    "wechat_article": "wxart",
    "wechat_channels": "wxsph",
    "zhihu": "zhihu",
    "direct": "file",
    "generic": "web",
}


def find_cookie_file(platform: str) -> Path | None:
    """按平台优先查找可用的 Netscape Cookie 文件，未找到返回 None。"""
    candidates = COOKIE_FILE_MAP.get(platform, ())
    for name in candidates:
        p = SECRETS_DIR / name
        if p.exists() and p.is_file() and not p.is_symlink() and p.stat().st_size > 0:
            return p
    return None
