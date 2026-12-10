"""平铺命名规范器：所有文件（含多图、实况图、视频、字幕、文案）加统一前缀散开平铺。"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from .config import PLATFORM_SHORT_TAG

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".avif", ".heic"}
VIDEO_EXTS = {".mp4", ".mkv", ".mov", ".webm", ".avi", ".flv", ".m4v", ".ts"}
AUDIO_EXTS = {".mp3", ".m4a", ".wav", ".flac", ".ogg", ".opus", ".aac"}
SUB_EXTS = {".srt", ".vtt", ".ass", ".lrc"}


def _current_tz():
    tz_name = os.environ.get("OMNI_DL_TZ", "").strip()
    if tz_name:
        try:
            return ZoneInfo(tz_name)
        except Exception:
            pass
    return datetime.now().astimezone().tzinfo or timezone(timedelta(hours=8))


def sanitize_ext(ext: str, fallback: str = ".bin") -> str:
    """白名单清洗扩展名，防止异常后缀带入路径分隔符或控制字符。"""
    cleaned = (ext or "").strip().lower()
    if re.fullmatch(r"\.[a-z0-9]{1,10}", cleaned):
        return cleaned
    return fallback


def sanitize_stem(text: str, fallback: str = "item", max_len: int = 38) -> str:
    """将标题清洗为跨平台安全文件名，保留中英文与数字，限制长度避免超长路径。"""
    if not text:
        return fallback
    cleaned = re.sub(r'[\\/:*?"<>|\r\n\t\x00-\x1f]+', " ", text)
    cleaned = re.sub(r"\s+", "_", cleaned.strip())
    cleaned = re.sub(r"_+", "_", cleaned).strip("._- ")
    if not cleaned:
        return fallback
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip("._- ")
    return cleaned or fallback


def short_item_id(raw_id: str | None, url: str) -> str:
    """生成 6~11 位安全短 ID，确保同一标题不同作品永不重名。"""
    if raw_id:
        safe = re.sub(r"[^A-Za-z0-9_-]", "", str(raw_id))
        if safe:
            return safe[-11:] if len(safe) > 11 else safe
    return hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()[:8]


def build_flat_prefix(platform: str, title: str, item_id: str | None, url: str, ts: datetime | None = None) -> str:
    """构建统一平铺前缀：YYYYMMDD_HHMMSS_<平台>_<清洗标题>_<短ID>。"""
    now = ts or datetime.now(_current_tz())
    ts_str = now.strftime("%Y%m%d_%H%M%S")
    tag = PLATFORM_SHORT_TAG.get(platform, "web")
    safe_title = sanitize_stem(title, fallback=tag)
    sid = short_item_id(item_id, url)
    return f"{ts_str}_{tag}_{safe_title}_{sid}"


def _extract_sub_lang(path: Path) -> str:
    """从类似 video.zh-Hans.vtt 的字幕文件名中提取安全语言标签。"""
    parts = path.stem.rsplit(".", 1)
    if len(parts) == 2 and re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*", parts[1]):
        return parts[1]
    return ""


def plan_flat_filenames(
    files: list[Path],
    prefix: str,
    *,
    role_hints: dict[Path, str] | None = None,
) -> list[tuple[Path, str]]:
    """为单文件或多文件产物生成完全不打包、同前缀散开平铺的目标文件名列表。"""
    hints = role_hints or {}
    valid = [p for p in files if p.exists() and p.is_file() and not p.is_symlink() and p.stat().st_size > 0]
    if not valid:
        return []

    if len(valid) == 1:
        p = valid[0]
        ext = sanitize_ext(p.suffix)
        return [(p, f"{prefix}{ext}")]

    img_idx = 0
    vid_idx = 0
    live_idx = 0
    aud_idx = 0
    sub_idx = 0
    art_idx = 0
    cap_idx = 0
    att_idx = 0

    used_names: set[str] = set()
    planned: list[tuple[Path, str]] = []

    def _is_live(path: Path) -> bool:
        sl = path.stem.lower()
        return hints.get(path) == "live" or sl.startswith("live_") or "_live_" in sl

    normal_videos = [p for p in valid if sanitize_ext(p.suffix) in VIDEO_EXTS and not _is_live(p)]

    for p in valid:
        ext = sanitize_ext(p.suffix)
        role = hints.get(p, "")

        if role == "article" or (ext == ".md" and role != "image"):
            art_idx += 1
            name = f"{prefix}_正文{ext}" if art_idx == 1 else f"{prefix}_正文_{art_idx:02d}{ext}"
        elif role == "caption" or ext == ".txt":
            cap_idx += 1
            name = f"{prefix}_文案{ext}" if cap_idx == 1 else f"{prefix}_文案_{cap_idx:02d}{ext}"
        elif ext in VIDEO_EXTS and _is_live(p):
            live_idx += 1
            name = f"{prefix}_live_{live_idx:02d}{ext}"
        elif ext in VIDEO_EXTS:
            vid_idx += 1
            name = f"{prefix}{ext}" if len(normal_videos) == 1 else f"{prefix}_vid_{vid_idx:02d}{ext}"
        elif ext in IMAGE_EXTS:
            img_idx += 1
            name = f"{prefix}_{img_idx:02d}{ext}"
        elif ext in AUDIO_EXTS:
            aud_idx += 1
            name = f"{prefix}_audio{ext}" if aud_idx == 1 else f"{prefix}_audio_{aud_idx:02d}{ext}"
        elif ext in SUB_EXTS:
            sub_idx += 1
            lang = _extract_sub_lang(p)
            name = f"{prefix}_sub_{lang}{ext}" if lang else f"{prefix}_sub_{sub_idx:02d}{ext}"
        else:
            att_idx += 1
            name = f"{prefix}_att_{att_idx:02d}{ext}"

        if name in used_names:
            base, sfx = name.rsplit(".", 1) if "." in name else (name, "")
            n = 2
            while True:
                cand = f"{base}_{n}.{sfx}" if sfx else f"{base}_{n}"
                if cand not in used_names:
                    name = cand
                    break
                n += 1
        used_names.add(name)
        planned.append((p, name))

    return planned
