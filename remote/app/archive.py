"""Google Drive 原子平铺上传、双因子远端校验、断点续传与远端 VPS 本地零留存清理。"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from .config import DEFAULT_GDRIVE_DIR, DEFAULT_RCLONE_REMOTE, MIN_FREE_DISK_GB, RCLONE_BIN, TMP_ROOT


def validate_rclone_remote(remote: str) -> str:
    """白名单校验 rclone remote 名，严禁连接串注入（如 :local:）或以 `-` 开头。"""
    clean = (remote or "").strip().rstrip(":")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", clean):
        raise ValueError(f"非法的 rclone remote 名称（禁止冒号/逗号/短横线前缀）: {remote}")
    return clean


def validate_remote_folder(folder: str) -> str:
    """白名单校验目标文件夹路径，禁止空目录、路径穿越 `..`、冒号及 `-` 开头分段。"""
    clean = (folder or "").strip().strip("/")
    if not clean:
        raise ValueError("Google Drive 目标文件夹名称不能为空")
    if any(ch in clean for ch in ("\\", ":", "\x00", "\r", "\n")):
        raise ValueError(f"目标文件夹包含非法字符: {folder}")
    segments = clean.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."} or seg.startswith("-"):
            raise ValueError(f"目标文件夹包含非法路径段: {folder}")
    return "/".join(segments)


def validate_remote_filename(name: str) -> str:
    """校验单个远端平铺文件名不包含路径分隔符、穿越符或选项前缀。"""
    clean = (name or "").strip()
    if not clean or clean in {".", ".."} or clean.startswith("-"):
        raise ValueError(f"非法的远端文件名: {name}")
    if any(ch in clean for ch in ("/", "\\", ":", "\x00", "\r", "\n")):
        raise ValueError(f"远端文件名包含非法路径字符: {name}")
    return clean


def check_disk_headroom(path: Path = TMP_ROOT, min_free_gb: float = MIN_FREE_DISK_GB) -> dict[str, Any]:
    """检查远端 VPS 临时区剩余空间，低于水位线直接拦截防爆盘。"""
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    usage = shutil.disk_usage(path)
    free_gb = round(usage.free / (1024 ** 3), 2)
    total_gb = round(usage.total / (1024 ** 3), 2)
    return {
        "ok": free_gb >= min_free_gb,
        "free_gb": free_gb,
        "total_gb": total_gb,
        "min_required_gb": min_free_gb,
    }


def _run_rclone(subcmd: str, flags: list[str], positional: list[str], timeout: int = 600) -> subprocess.CompletedProcess[str]:
    cmd = [RCLONE_BIN, subcmd, *flags, "--", *positional]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def ensure_gdrive_folder(
    remote: str = DEFAULT_RCLONE_REMOTE,
    folder: str = DEFAULT_GDRIVE_DIR,
) -> dict[str, Any]:
    """确保目标 Google Drive 文件夹存在，并返回文件夹 ID 与网页直链。"""
    remote_clean = validate_rclone_remote(remote)
    folder_clean = validate_remote_folder(folder)
    target = f"{remote_clean}:{folder_clean}"

    mk = _run_rclone("mkdir", [], [target], timeout=60)
    if mk.returncode != 0:
        raise RuntimeError(f"创建/检查 Google Drive 目录失败 ({target}): {mk.stderr.strip()}")

    folder_id: str | None = None
    if "/" in folder_clean:
        parent, leaf = folder_clean.rsplit("/", 1)
        ls_target = f"{remote_clean}:{parent}"
    else:
        leaf = folder_clean
        ls_target = f"{remote_clean}:"

    ls = _run_rclone("lsjson", ["--dirs-only"], [ls_target], timeout=60)
    if ls.returncode == 0 and ls.stdout.strip():
        try:
            for item in json.loads(ls.stdout):
                if item.get("Name") == leaf and item.get("IsDir"):
                    folder_id = item.get("ID")
                    break
        except Exception:
            pass

    return {
        "remote_path": target,
        "folder_name": folder_clean,
        "folder_id": folder_id,
        "folder_url": f"https://drive.google.com/drive/folders/{folder_id}" if folder_id else None,
    }


def _remote_file_info(remote_file: str) -> dict[str, Any] | None:
    res = _run_rclone("lsjson", ["--files-only"], [remote_file], timeout=60)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        items = json.loads(res.stdout)
        if isinstance(items, list) and items:
            return items[0]
    except Exception:
        pass
    return None


def _pick_non_colliding_name(remote_dir: str, desired_name: str, max_attempts: int = 8) -> str:
    """循环检测同名防覆盖，绝不误覆盖用户 Google Drive 既有文件。"""
    safe_name = validate_remote_filename(desired_name)
    if not _remote_file_info(f"{remote_dir}/{safe_name}"):
        return safe_name

    stem, ext = safe_name.rsplit(".", 1) if "." in safe_name else (safe_name, "")
    for _ in range(max_attempts):
        suffix = secrets.token_hex(3)
        cand = f"{stem}_{suffix}.{ext}" if ext else f"{stem}_{suffix}"
        if not _remote_file_info(f"{remote_dir}/{cand}"):
            return cand
    raise RuntimeError(f"目标目录重名冲突过多，放弃写入: {safe_name}")


def upload_and_verify_flat(
    planned_files: list[tuple[Path, str]],
    *,
    remote: str = DEFAULT_RCLONE_REMOTE,
    folder: str = DEFAULT_GDRIVE_DIR,
    expected_root: Path | None = None,
    already_uploaded: list[dict[str, Any]] | None = None,
    on_file_uploaded: Callable[[dict[str, Any], Path], None] | None = None,
) -> dict[str, Any]:
    """逐文件平铺上传至 Google Drive 并双因子校验（File ID 非空 + 字节数严格一致），支持断点续传。"""
    folder_info = ensure_gdrive_folder(remote=remote, folder=folder)
    remote_dir = folder_info["remote_path"]
    root_resolved = expected_root.resolve() if expected_root else None

    uploaded: list[dict[str, Any]] = list(already_uploaded or [])

    for local_path, desired_name in planned_files:
        if local_path.is_symlink() or not local_path.exists() or not local_path.is_file():
            raise RuntimeError(f"待上传本地文件无效或为符号链接: {local_path}")
        if root_resolved is not None and root_resolved not in local_path.resolve().parents:
            raise ValueError(f"拒绝上传沙箱外路径: {local_path}")

        local_size = local_path.stat().st_size
        if local_size <= 0:
            raise RuntimeError(f"待上传本地文件为空 (0 bytes): {local_path.name}")

        final_name = _pick_non_colliding_name(remote_dir, desired_name)
        remote_file = f"{remote_dir}/{final_name}"

        up = _run_rclone(
            "copyto",
            ["--retries", "3", "--low-level-retries", "5", "--stats", "0"],
            [str(local_path), remote_file],
            timeout=1800,
        )
        if up.returncode != 0:
            raise RuntimeError(f"rclone 上传失败 ({final_name}): {up.stderr.strip() or up.stdout.strip()}")

        info = _remote_file_info(remote_file)
        if not info:
            raise RuntimeError(f"上传后校验失败：Google Drive 未查到文件 {final_name}")

        remote_id = info.get("ID")
        remote_size = int(info.get("Size", -1))
        if not remote_id:
            raise RuntimeError(f"上传后校验失败：未能获取 Google Drive File ID ({final_name})")
        if remote_size != local_size:
            raise RuntimeError(
                f"上传后校验失败：文件体积不一致 ({final_name}: local={local_size}, remote={remote_size})"
            )

        entry = {
            "name": final_name,
            "size_bytes": local_size,
            "mime_type": info.get("MimeType"),
            "gdrive_id": remote_id,
            "gdrive_url": f"https://drive.google.com/file/d/{remote_id}/view",
            "verified": True,
        }
        uploaded.append(entry)
        if on_file_uploaded is not None:
            on_file_uploaded(entry, local_path)

    return {
        "folder": folder_info,
        "files": uploaded,
        "file_count": len(uploaded),
        "total_bytes": sum(int(f["size_bytes"]) for f in uploaded),
    }


def cleanup_temp_dir(tmp_dir: Path) -> bool:
    """彻底清理远端 VPS 本次任务的沙箱临时目录（拒绝符号链接与任何沙箱外路径）。"""
    if tmp_dir.is_symlink():
        raise ValueError(f"拒绝清理符号链接目录: {tmp_dir}")
    if not tmp_dir.exists():
        return True
    resolved = tmp_dir.resolve()
    root_resolved = TMP_ROOT.resolve()
    if resolved.parent != root_resolved or not resolved.name.startswith("job_"):
        raise ValueError(f"拒绝删除非任务沙箱目录: {resolved}")
    shutil.rmtree(resolved, ignore_errors=False)
    return not resolved.exists()
