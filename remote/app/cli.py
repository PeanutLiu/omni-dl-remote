"""Omni-DL 远端 VPS CLI（健康体检 / 同步归档 / 异步派单 / 状态查询 / 断点补传 / 安全导 Cookie / 零留存清扫）。"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from . import __version__
from .adapters import LocalRequiredError, dispatch_download
from .archive import (
    check_disk_headroom,
    cleanup_temp_dir,
    ensure_gdrive_folder,
    upload_and_verify_flat,
    validate_rclone_remote,
    validate_remote_filename,
    validate_remote_folder,
)
from .config import (
    DEFAULT_GDRIVE_DIR,
    DEFAULT_RCLONE_REMOTE,
    DENO_BIN,
    FFMPEG_BIN,
    FFPROBE_BIN,
    GALLERY_DL_BIN,
    JOBS_DIR,
    POT_PROVIDER_URL,
    RCLONE_BIN,
    SECRETS_DIR,
    STATE_DIR,
    TMP_ROOT,
    WXFETCH_BIN,
    YTDLP_BIN,
)
from .naming import build_flat_prefix, plan_flat_filenames
from .url_router import UnsafeUrlError, detect_platform, extract_url_from_text, normalize_input_url, validate_public_url

JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
VALID_COOKIE_PLATFORMS = frozenset(
    {
        "all", "cookies", "youtube", "bilibili", "xiaohongshu", "douyin",
        "tiktok", "twitter", "instagram", "weibo", "kuaishou", "reddit",
        "pixiv", "zhihu",
    }
)


def _current_tz():
    tz_name = os.environ.get("OMNI_DL_TZ", "").strip()
    if tz_name:
        try:
            return ZoneInfo(tz_name)
        except Exception:
            pass
    return datetime.now().astimezone().tzinfo or timezone(timedelta(hours=8))


def _now_iso() -> str:
    return datetime.now(_current_tz()).isoformat(timespec="seconds")


def _new_job_id() -> str:
    return f"{datetime.now(_current_tz()).strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(3)}"


def validate_job_id(job_id: str) -> str:
    """严格白名单校验 job_id，杜绝路径遍历与目录逃逸。"""
    clean = (job_id or "").strip()
    if not JOB_ID_RE.fullmatch(clean):
        raise ValueError(f"非法的 job_id 格式: {job_id}")
    return clean


def redact_secrets(text: str) -> str:
    """对写入日志和报错回执的文本脱敏，屏蔽代理或 URL 中内嵌的 user:pass 凭据。"""
    return re.sub(r"(://)([^/\s:@]+):([^/\s@]+)@", r"\1***:***@", text)


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _job_file(job_id: str) -> Path:
    safe_id = validate_job_id(job_id)
    _ensure_private_dir(STATE_DIR)
    _ensure_private_dir(JOBS_DIR)
    target = (JOBS_DIR / f"{safe_id}.json").resolve()
    if target.parent != JOBS_DIR.resolve():
        raise ValueError(f"非法的任务文件路径: {target}")
    return target


def _save_job(job_id: str, data: dict[str, Any]) -> None:
    p = _job_file(job_id)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=False, indent=2))
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    tmp.replace(p)


def _load_job(job_id: str) -> dict[str, Any] | None:
    p = _job_file(job_id)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def _tool_version(cmd: list[str]) -> str | None:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if res.returncode == 0:
            txt = (res.stdout or res.stderr).strip()
            return txt.splitlines()[0] if txt else "ok"
    except Exception:
        pass
    return None


def _pot_ping() -> dict[str, Any]:
    import urllib.request

    try:
        with urllib.request.urlopen(f"{POT_PROVIDER_URL}/ping", timeout=3) as resp:
            body = json.loads(resp.read().decode("utf-8", errors="replace"))
            return {"ok": True, "url": POT_PROVIDER_URL, **body}
    except Exception as exc:
        return {"ok": False, "url": POT_PROVIDER_URL, "error": str(exc)}


def cmd_health(args: argparse.Namespace) -> int:
    disk = check_disk_headroom()
    folder_info: dict[str, Any] = {}
    gdrive_ok = False
    try:
        folder_info = ensure_gdrive_folder(remote=args.remote, folder=args.gdrive_dir)
        gdrive_ok = True
    except Exception as exc:
        folder_info = {"error": redact_secrets(str(exc))}

    cookies_present = (
        sorted(p.name for p in SECRETS_DIR.glob("*.txt") if p.is_file() and not p.is_symlink() and p.stat().st_size > 0)
        if SECRETS_DIR.exists()
        else []
    )
    orphan_dirs = [p.name for p in TMP_ROOT.iterdir() if p.is_dir() and not p.is_symlink()] if TMP_ROOT.exists() else []

    report = {
        "ok": bool(disk["ok"] and gdrive_ok and Path(YTDLP_BIN).exists() and Path(FFMPEG_BIN).exists()),
        "version": __version__,
        "checked_at": _now_iso(),
        "disk": disk,
        "gdrive": {"ok": gdrive_ok, **folder_info},
        "tools": {
            "python": sys.version.split()[0],
            "yt_dlp": _tool_version([YTDLP_BIN, "--version"]),
            "gallery_dl": _tool_version([GALLERY_DL_BIN, "--version"]),
            "wxfetch": "installed" if Path(WXFETCH_BIN).exists() else None,
            "ffmpeg": _tool_version([FFMPEG_BIN, "-version"]),
            "ffprobe": _tool_version([FFPROBE_BIN, "-version"]),
            "deno": _tool_version([DENO_BIN, "--version"]),
            "rclone": _tool_version([RCLONE_BIN, "version"]),
        },
        "youtube_pot_provider": _pot_ping(),
        "cookies_loaded": cookies_present,
        "tmp_residual_dirs": orphan_dirs,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 1


def rewrite_wechat_md_image_links(planned: list[tuple[Path, str]]) -> None:
    """用单次正则回调将 Markdown 图片与 HTML <img> 引用一次性重写为平铺后的文件名。

    彻底避免 `1.jpg`/`11.jpg` 子串破坏、二次嵌套替换、相对/绝对路径残留以及误改正文普通文字。
    """
    md_items = [(p, name) for p, name in planned if p.suffix.lower() == ".md"]
    if not md_items:
        return
    img_map = {p.name: new_name for p, new_name in planned if p.suffix.lower() != ".md"}
    if not img_map:
        return

    md_img_re = re.compile(r'(!\[[^\]]*\]\()([^)\s]+)([^)]*\))')
    html_img_re = re.compile(r'(<img\b[^>]*?\bsrc=)(["\'])([^"\']+)(\2)', re.IGNORECASE)

    def _map_path(raw_target: str) -> str:
        clean = raw_target.strip().strip("<>")
        if clean.startswith(("http://", "https://", "data:")):
            return raw_target
        base = clean.replace("\\", "/").rsplit("/", 1)[-1]
        return img_map.get(base, raw_target)

    def _md_sub(m: re.Match[str]) -> str:
        return f"{m.group(1)}{_map_path(m.group(2))}{m.group(3)}"

    def _html_sub(m: re.Match[str]) -> str:
        return f"{m.group(1)}{m.group(2)}{_map_path(m.group(3))}{m.group(4)}"

    for md_path, _ in md_items:
        try:
            text = md_path.read_text(encoding="utf-8", errors="replace")
            text = md_img_re.sub(_md_sub, text)
            text = html_img_re.sub(_html_sub, text)
            md_path.write_text(text, encoding="utf-8")
        except Exception:
            pass


def _execute_job(
    job_id: str,
    raw_input: str,
    *,
    gdrive_dir: str,
    remote: str,
    quality: int | None,
    audio: str | None,
    subs: bool,
    playlist: bool,
    items: str | None,
    proxy: str | None,
) -> dict[str, Any]:
    """执行完整流水线：提取 URL -> 公网/磁盘校验 -> 下载 -> 同前缀平铺 -> 上传双因子校验 -> 删源零留存。"""
    safe_job_id = validate_job_id(job_id)
    remote = validate_rclone_remote(remote)
    gdrive_dir = validate_remote_folder(gdrive_dir)
    _ensure_private_dir(TMP_ROOT)
    tmp_dir = (TMP_ROOT / f"job_{safe_job_id}").resolve()
    if tmp_dir.parent != TMP_ROOT.resolve():
        raise ValueError(f"非法沙箱路径: {tmp_dir}")

    record: dict[str, Any] = {
        "job_id": safe_job_id,
        "status": "running",
        "created_at": _now_iso(),
        "updated_at": _now_iso(),
        "input_preview": redact_secrets(raw_input[:160]),
        "gdrive_remote": remote,
        "gdrive_dir": gdrive_dir,
        "gdrive_target": f"{remote}:{gdrive_dir}",
        "vps_cleaned": False,
    }
    _save_job(safe_job_id, record)

    extracted = extract_url_from_text(raw_input)
    if not extracted:
        record.update({
            "status": "failed",
            "error_code": "NO_URL_FOUND",
            "error": "未从输入文本中提取到有效 http(s) 链接",
            "updated_at": _now_iso(),
            "vps_cleaned": True,
        })
        _save_job(safe_job_id, record)
        return record

    url = normalize_input_url(extracted)
    platform = detect_platform(url)
    record.update({"url": redact_secrets(url), "platform": platform, "updated_at": _now_iso()})
    _save_job(safe_job_id, record)

    try:
        validate_public_url(url)
    except UnsafeUrlError as exc:
        record.update({
            "status": "failed",
            "error_code": "UNSAFE_URL",
            "error": str(exc),
            "updated_at": _now_iso(),
            "vps_cleaned": True,
        })
        _save_job(safe_job_id, record)
        return record

    disk = check_disk_headroom()
    if not disk["ok"]:
        record.update({
            "status": "failed",
            "error_code": "LOW_DISK_SPACE",
            "error": f"远端 VPS 磁盘剩余空间不足（当前 {disk['free_gb']} GB < 警戒线 {disk['min_required_gb']} GB），已拒绝接单防爆盘。",
            "updated_at": _now_iso(),
            "vps_cleaned": True,
        })
        _save_job(safe_job_id, record)
        return record

    try:
        _ensure_private_dir(tmp_dir)
        dl = dispatch_download(
            url,
            platform,
            tmp_dir,
            quality=quality,
            audio=audio,
            subs=subs,
            playlist=playlist,
            items=items,
            proxy=proxy,
        )
    except LocalRequiredError as exc:
        cleanup_temp_dir(tmp_dir)
        record.update({
            "status": "local_required",
            "error_code": exc.code,
            "error": str(exc),
            "vps_cleaned": True,
            "updated_at": _now_iso(),
        })
        _save_job(safe_job_id, record)
        return record
    except Exception as exc:
        cleanup_temp_dir(tmp_dir)
        record.update({
            "status": "failed",
            "error_code": "DOWNLOAD_FAILED",
            "error": redact_secrets(str(exc)),
            "vps_cleaned": True,
            "updated_at": _now_iso(),
        })
        _save_job(safe_job_id, record)
        return record

    prefix = build_flat_prefix(dl["platform"], dl["title"], dl.get("item_id"), url)
    planned = plan_flat_filenames(dl["files"], prefix, role_hints=dl.get("role_hints"))
    if not planned:
        cleanup_temp_dir(tmp_dir)
        record.update({
            "status": "failed",
            "error_code": "EMPTY_OUTPUT",
            "error": "下载器未产出任何非空文件",
            "vps_cleaned": True,
            "updated_at": _now_iso(),
        })
        _save_job(safe_job_id, record)
        return record

    if dl["platform"] == "wechat_article":
        rewrite_wechat_md_image_links(planned)

    pending_map = [{"rel_path": str(p.resolve().relative_to(tmp_dir)), "remote_name": n} for p, n in planned]
    uploaded_so_far: list[dict[str, Any]] = []

    record.update({
        "status": "uploading",
        "title": dl["title"],
        "author": dl.get("author", ""),
        "content_type": dl.get("content_type", ""),
        "strategy": dl.get("strategy", ""),
        "prefix": prefix,
        "warnings": dl.get("warnings", []),
        "pending_uploads": pending_map,
        "uploaded_files": uploaded_so_far,
        "updated_at": _now_iso(),
    })
    _save_job(safe_job_id, record)

    def _on_uploaded(entry: dict[str, Any], local_path: Path) -> None:
        rel = str(local_path.resolve().relative_to(tmp_dir))
        uploaded_so_far.append(entry)
        record["pending_uploads"] = [x for x in record.get("pending_uploads", []) if x["rel_path"] != rel]
        record["uploaded_files"] = list(uploaded_so_far)
        record["updated_at"] = _now_iso()
        _save_job(safe_job_id, record)

    try:
        arc = upload_and_verify_flat(
            planned,
            remote=remote,
            folder=gdrive_dir,
            expected_root=tmp_dir,
            on_file_uploaded=_on_uploaded,
        )
    except Exception as exc:
        record.update({
            "status": "upload_failed",
            "error_code": "UPLOAD_FAILED",
            "error": redact_secrets(str(exc)),
            "vps_cleaned": False,
            "updated_at": _now_iso(),
        })
        _save_job(safe_job_id, record)
        return record

    cleaned = cleanup_temp_dir(tmp_dir)
    record.pop("pending_uploads", None)
    record.pop("uploaded_files", None)
    record.update({
        "status": "done",
        "gdrive_folder_url": arc["folder"].get("folder_url"),
        "gdrive_folder_id": arc["folder"].get("folder_id"),
        "gdrive_folder_path": arc["folder"].get("remote_path"),
        "file_count": arc["file_count"],
        "total_bytes": arc["total_bytes"],
        "files": arc["files"],
        "vps_cleaned": cleaned,
        "finished_at": _now_iso(),
        "updated_at": _now_iso(),
    })
    _save_job(safe_job_id, record)
    return record


def cmd_grab(args: argparse.Namespace) -> int:
    try:
        job_id = validate_job_id(args.job_id) if args.job_id else _new_job_id()
        validate_rclone_remote(args.remote)
        validate_remote_folder(args.gdrive_dir)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "INVALID_ARGUMENT", "error": str(exc)}, ensure_ascii=False))
        return 2
    runtime_proxy = args.proxy or os.environ.get("OMNI_DL_RUNTIME_PROXY") or None
    res = _execute_job(
        job_id,
        args.input_text,
        gdrive_dir=args.gdrive_dir,
        remote=args.remote,
        quality=args.quality,
        audio=args.audio,
        subs=args.subs,
        playlist=args.playlist,
        items=args.items,
        proxy=runtime_proxy,
    )
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res["status"] == "done" else (3 if res["status"] == "local_required" else 1)


def cmd_submit(args: argparse.Namespace) -> int:
    """异步提交任务：秒回 job_id，远端 VPS 后台独立进程执行。"""
    try:
        remote = validate_rclone_remote(args.remote)
        gdrive_dir = validate_remote_folder(args.gdrive_dir)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "INVALID_TARGET", "error": str(exc)}, ensure_ascii=False))
        return 2

    extracted = extract_url_from_text(args.input_text)
    if not extracted:
        print(json.dumps({"status": "failed", "error_code": "NO_URL_FOUND", "error": "未识别到有效链接"}, ensure_ascii=False))
        return 1

    url = normalize_input_url(extracted)
    try:
        validate_public_url(url)
    except UnsafeUrlError as exc:
        print(json.dumps({"status": "failed", "error_code": "UNSAFE_URL", "error": str(exc)}, ensure_ascii=False))
        return 1

    platform = detect_platform(url)
    if platform == "wechat_channels":
        print(json.dumps({
            "status": "local_required",
            "platform": platform,
            "url": url,
            "error_code": "WECHAT_CHANNELS_LOCAL_REQUIRED",
            "error": "微信视频号采用加密流，无法在远端无头 Linux 解密，请改用本机流程处理。",
        }, ensure_ascii=False))
        return 3

    job_id = _new_job_id()
    safe_url_for_log = redact_secrets(url)
    _save_job(job_id, {
        "job_id": job_id,
        "status": "queued",
        "created_at": _now_iso(),
        "updated_at": _now_iso(),
        "url": safe_url_for_log,
        "platform": platform,
        "gdrive_remote": remote,
        "gdrive_dir": gdrive_dir,
        "gdrive_target": f"{remote}:{gdrive_dir}",
        "vps_cleaned": False,
    })

    worker_cmd = [
        sys.executable, "-m", "app.cli", "grab",
        "--job-id", job_id,
        "--gdrive-dir", gdrive_dir,
        "--remote", remote,
    ]
    if args.quality:
        worker_cmd.extend(["--quality", str(args.quality)])
    if args.audio:
        worker_cmd.extend(["--audio", args.audio])
    if args.subs:
        worker_cmd.append("--subs")
    if args.playlist:
        worker_cmd.append("--playlist")
    if args.items:
        worker_cmd.extend(["--items", args.items])
    worker_cmd.extend(["--", args.input_text])

    worker_env = os.environ.copy()
    if args.proxy:
        # 经子进程环境变量传递代理，避免在进程命令行中暴露代理认证凭据
        worker_env["OMNI_DL_RUNTIME_PROXY"] = args.proxy

    log_dir = JOBS_DIR / "logs"
    _ensure_private_dir(log_dir)
    log_path = log_dir / f"{job_id}.log"
    fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as lf:
        subprocess.Popen(
            worker_cmd,
            stdout=lf,
            stderr=lf,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            cwd=str(Path(__file__).resolve().parent.parent),
            env=worker_env,
        )

    print(json.dumps({
        "status": "queued",
        "job_id": job_id,
        "platform": platform,
        "url": safe_url_for_log,
        "gdrive_target": f"{remote}:{gdrive_dir}",
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    try:
        data = _load_job(args.job_id)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "INVALID_JOB_ID", "error": str(exc)}, ensure_ascii=False))
        return 2
    if not data:
        print(json.dumps({"status": "not_found", "job_id": args.job_id}, ensure_ascii=False))
        return 1
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_wait(args: argparse.Namespace) -> int:
    try:
        safe_id = validate_job_id(args.job_id)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "INVALID_JOB_ID", "error": str(exc)}, ensure_ascii=False))
        return 2
    deadline = time.time() + max(1, args.timeout)
    while True:
        data = _load_job(safe_id)
        if not data:
            print(json.dumps({"status": "not_found", "job_id": safe_id}, ensure_ascii=False))
            return 1
        if data.get("status") in {"done", "failed", "upload_failed", "local_required"}:
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0 if data["status"] == "done" else (3 if data["status"] == "local_required" else 1)
        if time.time() >= deadline:
            data["wait_timed_out"] = True
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 2
        time.sleep(2)


def cmd_retry_upload(args: argparse.Namespace) -> int:
    """增量断点补传：仅上传尚未成功的沙箱内文件，绝不信任 JSON 中任意路径，绝不制造重复副本。"""
    try:
        safe_id = validate_job_id(args.job_id)
        data = _load_job(safe_id)
    except ValueError as exc:
        print(json.dumps({"status": "failed", "error_code": "INVALID_JOB_ID", "error": str(exc)}, ensure_ascii=False))
        return 2
    if not data:
        print(json.dumps({"status": "not_found", "job_id": safe_id}, ensure_ascii=False))
        return 1

    pending = data.get("pending_uploads") or []
    if not pending:
        print(json.dumps({"status": "failed", "error": "该任务无待补传的本地暂存文件（可能已清理或已完成）"}, ensure_ascii=False))
        return 1

    expected_tmp_dir = (TMP_ROOT / f"job_{safe_id}").resolve()
    if expected_tmp_dir.parent != TMP_ROOT.resolve() or not expected_tmp_dir.exists():
        print(json.dumps({"status": "failed", "error": "该任务沙箱临时目录不存在或已清理"}, ensure_ascii=False))
        return 1

    planned: list[tuple[Path, str]] = []
    for item in pending:
        rel_path = str(item.get("rel_path") or "").strip()
        try:
            remote_name = validate_remote_filename(str(item.get("remote_name") or ""))
        except ValueError as exc:
            print(json.dumps({"status": "failed", "error_code": "INVALID_FILENAME", "error": str(exc)}, ensure_ascii=False))
            return 1
        raw_candidate = expected_tmp_dir / rel_path
        if raw_candidate.is_symlink():
            print(json.dumps({"status": "failed", "error": f"检测到符号链接，已拒绝补传: {rel_path}"}, ensure_ascii=False))
            return 1
        candidate = raw_candidate.resolve()
        if candidate.is_symlink() or expected_tmp_dir not in candidate.parents:
            print(json.dumps({"status": "failed", "error": f"检测到越界路径，已拒绝补传: {rel_path}"}, ensure_ascii=False))
            return 1
        planned.append((candidate, remote_name))

    remote = data.get("gdrive_remote") or DEFAULT_RCLONE_REMOTE
    folder = data.get("gdrive_dir") or DEFAULT_GDRIVE_DIR
    uploaded_so_far: list[dict[str, Any]] = list(data.get("uploaded_files") or [])

    def _on_uploaded(entry: dict[str, Any], local_path: Path) -> None:
        rel = str(local_path.resolve().relative_to(expected_tmp_dir))
        uploaded_so_far.append(entry)
        data["pending_uploads"] = [x for x in data.get("pending_uploads", []) if x["rel_path"] != rel]
        data["uploaded_files"] = list(uploaded_so_far)
        data["updated_at"] = _now_iso()
        _save_job(safe_id, data)

    try:
        arc = upload_and_verify_flat(
            planned,
            remote=remote,
            folder=folder,
            expected_root=expected_tmp_dir,
            already_uploaded=uploaded_so_far,
            on_file_uploaded=_on_uploaded,
        )
    except Exception as exc:
        data.update({"status": "upload_failed", "error": redact_secrets(str(exc)), "updated_at": _now_iso()})
        _save_job(safe_id, data)
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 1

    cleaned = cleanup_temp_dir(expected_tmp_dir)
    data.pop("pending_uploads", None)
    data.pop("uploaded_files", None)
    data.update({
        "status": "done",
        "gdrive_folder_url": arc["folder"].get("folder_url"),
        "gdrive_folder_id": arc["folder"].get("folder_id"),
        "gdrive_folder_path": arc["folder"].get("remote_path"),
        "file_count": arc["file_count"],
        "total_bytes": arc["total_bytes"],
        "files": arc["files"],
        "vps_cleaned": cleaned,
        "finished_at": _now_iso(),
        "updated_at": _now_iso(),
    })
    _save_job(safe_id, data)
    print(json.dumps(data, ensure_ascii=False, indent=2))
    return 0


def cmd_list_jobs(args: argparse.Namespace) -> int:
    if args.limit < 1:
        print(json.dumps({"status": "failed", "error": "--limit 必须 >= 1"}, ensure_ascii=False))
        return 2
    _ensure_private_dir(JOBS_DIR)
    files = sorted(JOBS_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[: args.limit]
    rows = []
    for p in files:
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
            rows.append({
                "job_id": d.get("job_id"),
                "status": d.get("status"),
                "platform": d.get("platform"),
                "title": d.get("title"),
                "file_count": d.get("file_count"),
                "vps_cleaned": d.get("vps_cleaned"),
                "updated_at": d.get("updated_at"),
            })
        except Exception:
            continue
    print(json.dumps({"jobs": rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_cookies_status(_args: argparse.Namespace) -> int:
    _ensure_private_dir(SECRETS_DIR)
    tz = _current_tz()
    items = []
    for p in sorted(SECRETS_DIR.glob("*.txt")):
        if p.is_symlink():
            continue
        st = p.stat()
        items.append({
            "name": p.name,
            "size_bytes": st.st_size,
            "updated_at": datetime.fromtimestamp(st.st_mtime, tz).isoformat(timespec="seconds"),
        })
    print(json.dumps({"secrets_dir": str(SECRETS_DIR), "cookies": items}, ensure_ascii=False, indent=2))
    return 0


def cmd_import_cookie(args: argparse.Namespace) -> int:
    """从标准输入安全原子写入平台 Cookie 文件至 SECRETS_DIR（0600 权限，零权限竞争窗口）。"""
    plat = (args.platform or "").strip().lower()
    if plat not in VALID_COOKIE_PLATFORMS:
        print(json.dumps({"status": "failed", "error": f"不支持的平台名: {plat}"}, ensure_ascii=False))
        return 2
    payload = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
    if not payload.strip():
        print(json.dumps({"status": "failed", "error": "标准输入 Cookie 内容为空"}, ensure_ascii=False))
        return 2
    if len(payload) > 2 * 1024 * 1024:
        print(json.dumps({"status": "failed", "error": "Cookie 文件超过 2MB 上限"}, ensure_ascii=False))
        return 2

    _ensure_private_dir(SECRETS_DIR)
    target = (SECRETS_DIR / f"{plat}.txt").resolve()
    if target.parent != SECRETS_DIR.resolve():
        print(json.dumps({"status": "failed", "error": "非法 Cookie 目标路径"}, ensure_ascii=False))
        return 2
    tmp = SECRETS_DIR / f".{plat}.{os.getpid()}.{secrets.token_hex(3)}.tmp"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        tmp.replace(target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise

    print(json.dumps({
        "status": "ok",
        "platform": plat,
        "remote_path": str(target),
        "size_bytes": len(payload),
        "permissions": "0600",
    }, ensure_ascii=False, indent=2))
    return 0


def cmd_gc(args: argparse.Namespace) -> int:
    """清扫超期临时目录与老旧日志（拒绝负数参数、跳过符号链接、跳过正在运行的活跃任务）。"""
    if args.max_age_hours < 0:
        print(json.dumps({"status": "failed", "error": "--max-age-hours 不能为负数"}, ensure_ascii=False))
        return 2

    cutoff = time.time() - args.max_age_hours * 3600
    removed: list[str] = []
    skipped_active: list[str] = []
    _ensure_private_dir(TMP_ROOT)

    for d in TMP_ROOT.iterdir():
        if d.is_symlink() or not d.is_dir() or not d.name.startswith("job_"):
            continue
        if d.stat().st_mtime >= cutoff:
            continue
        jid = d.name[4:]
        try:
            job = _load_job(jid)
            if job and job.get("status") in {"queued", "running", "uploading"}:
                skipped_active.append(d.name)
                continue
        except Exception:
            pass
        try:
            shutil.rmtree(d)
            removed.append(d.name)
        except Exception:
            continue

    old_cutoff = time.time() - 30 * 86400
    removed_jobs = 0
    if JOBS_DIR.exists():
        for jf in JOBS_DIR.glob("*.json"):
            if not jf.is_symlink() and jf.stat().st_mtime < old_cutoff:
                jf.unlink(missing_ok=True)
                removed_jobs += 1
        log_dir = JOBS_DIR / "logs"
        if log_dir.exists():
            for lf in log_dir.glob("*.log"):
                if not lf.is_symlink() and lf.stat().st_mtime < old_cutoff:
                    lf.unlink(missing_ok=True)

    print(json.dumps({
        "ok": True,
        "removed_tmp_dirs": removed,
        "skipped_active_dirs": skipped_active,
        "removed_old_job_records": removed_jobs,
        "disk": check_disk_headroom(),
    }, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="omnidl", description="Omni-DL 远端 VPS 全平台下载与 Google Drive 零留存归档引擎")
    sub = p.add_subparsers(dest="command", required=True)

    sp_h = sub.add_parser("health", help="远端 VPS 全链路体检")
    sp_h.add_argument("--remote", default=DEFAULT_RCLONE_REMOTE)
    sp_h.add_argument("--gdrive-dir", default=DEFAULT_GDRIVE_DIR)
    sp_h.set_defaults(func=cmd_health)

    def _add_dl_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("input_text", help="分享链接或整段 App 分享口令")
        sp.add_argument("--remote", default=DEFAULT_RCLONE_REMOTE)
        sp.add_argument("--gdrive-dir", default=DEFAULT_GDRIVE_DIR)
        sp.add_argument("-q", "--quality", type=int, help="最高视频高度（如 1080、720）")
        sp.add_argument("--audio", choices=["mp3", "m4a", "wav", "flac"], help="仅提取音频")
        sp.add_argument("--subs", action="store_true", help="同时下载字幕")
        sp.add_argument("--playlist", action="store_true", help="允许下载整套播放列表/合集")
        sp.add_argument("--items", help="播放列表分集范围，如 1:5")
        sp.add_argument("--proxy", help="可选运行时代理")

    sp_g = sub.add_parser("grab", help="同步执行下载 -> 上传 GDrive -> 校验后删源")
    _add_dl_opts(sp_g)
    sp_g.add_argument("--job-id", help=argparse.SUPPRESS)
    sp_g.set_defaults(func=cmd_grab)

    sp_s = sub.add_parser("submit", help="异步提交下载任务，立即返回 job_id")
    _add_dl_opts(sp_s)
    sp_s.set_defaults(func=cmd_submit)

    sp_st = sub.add_parser("status", help="查询任务状态")
    sp_st.add_argument("--job-id", required=True)
    sp_st.set_defaults(func=cmd_status)

    sp_w = sub.add_parser("wait", help="等待异步任务结束并返回结果")
    sp_w.add_argument("--job-id", required=True)
    sp_w.add_argument("--timeout", type=int, default=600)
    sp_w.set_defaults(func=cmd_wait)

    sp_r = sub.add_parser("retry-upload", help="对上传失败的暂存任务断点补传至 GDrive 并删源")
    sp_r.add_argument("--job-id", required=True)
    sp_r.set_defaults(func=cmd_retry_upload)

    sp_l = sub.add_parser("list-jobs", help="查看近期任务记录")
    sp_l.add_argument("--limit", type=int, default=20)
    sp_l.set_defaults(func=cmd_list_jobs)

    sp_c = sub.add_parser("cookies-status", help="查看已同步到远端 VPS 的平台 Cookie 状态（不输出内容）")
    sp_c.set_defaults(func=cmd_cookies_status)

    sp_ic = sub.add_parser("import-cookie", help="从 stdin 原子写入平台 Cookie 文件（0600 权限）")
    sp_ic.add_argument("--platform", required=True)
    sp_ic.set_defaults(func=cmd_import_cookie)

    sp_gc = sub.add_parser("gc", help="清理超期临时残留目录与历史日志")
    sp_gc.add_argument("--max-age-hours", type=float, default=6.0)
    sp_gc.set_defaults(func=cmd_gc)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
