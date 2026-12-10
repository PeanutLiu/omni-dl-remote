#!/usr/bin/env python3
"""Omni-DL 本地薄调度器（经免密 SSH 驱动远端 Linux VPS 全平台下载并零留存归档至 Google Drive）。

零硬编码与安全设计：
- VPS SSH 别名、Google Drive 目标文件夹与 rclone remote 均通过命令行参数、环境变量或 `.env` 注入。
- 严格校验 SSH 主机名（禁 `-` 开头防选项注入）、`job_id`、浏览器名，所有 `ssh` 与远端输入均带 `--` 选项终止符。
- 原始分享文案经 Base64 单行传递，彻底杜绝跨端 Shell 转义与命令注入。
- `sync-cookies --from-browser` 导出后按目标平台官方域名后缀严格过滤，绝不上传全浏览器无关站点 Cookie。
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent

VALID_COOKIE_PLATFORMS = (
    "all",
    "cookies",
    "youtube",
    "bilibili",
    "xiaohongshu",
    "douyin",
    "tiktok",
    "twitter",
    "instagram",
    "weibo",
    "kuaishou",
    "reddit",
    "pixiv",
    "zhihu",
)

# 各平台官方 Cookie 域名后缀白名单（供 --from-browser 最小权限过滤）
PLATFORM_COOKIE_DOMAINS: dict[str, tuple[str, ...]] = {
    "youtube": ("youtube.com", "youtu.be"),
    "bilibili": ("bilibili.com", "bilivideo.com", "biliapi.net"),
    "xiaohongshu": ("xiaohongshu.com", "xiaohongshu.cn"),
    "douyin": ("douyin.com", "iesdouyin.com", "bytedance.com"),
    "tiktok": ("tiktok.com",),
    "twitter": ("x.com", "twitter.com"),
    "instagram": ("instagram.com",),
    "weibo": ("weibo.com", "weibo.cn", "sina.com.cn"),
    "kuaishou": ("kuaishou.com",),
    "reddit": ("reddit.com",),
    "pixiv": ("pixiv.net",),
    "zhihu": ("zhihu.com",),
}

# 精确域名白名单（绝不顺带匹配其他敏感子域，例如不放行 mail.google.com / drive.google.com）
PLATFORM_COOKIE_EXACT_DOMAINS: dict[str, tuple[str, ...]] = {
    "youtube": ("google.com", "accounts.google.com"),
}

BROWSER_SPEC_RE = re.compile(r"^(chrome|chromium|edge|firefox|brave|opera|vivaldi|safari)(:[A-Za-z0-9._ -]{1,64})?$")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")


def _load_dotenv(env_path: Path | None = None) -> None:
    """轻量读取项目根目录 `.env`（支持 export 与行内注释，不覆盖已显式设置的环境变量）。"""
    path = env_path or (PROJECT_ROOT / ".env")
    if not path.exists() or not path.is_file():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            key = k.strip()
            val = v.strip()
            if val and val[0] in {"'", '"'}:
                q = val[0]
                end = val.find(q, 1)
                val = val[1:end] if end != -1 else val[1:]
            else:
                # 剥离未加引号值的行内注释
                val = re.split(r"\s+#", val, maxsplit=1)[0].strip()
            if key and key not in os.environ:
                os.environ[key] = val
    except Exception:
        pass


def _configure_stdio_utf8() -> None:
    """确保 Windows GBK 终端下输出 UTF-8 中文不乱码。"""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _resolve_vps_host(cli_host: str | None) -> str:
    host = (cli_host or os.environ.get("OMNI_VPS_HOST", "")).strip()
    if not host:
        raise SystemExit(
            "Error: 未配置远端 VPS SSH 别名。请设置环境变量 OMNI_VPS_HOST（或在项目根目录创建 .env），或通过 --host <ssh_alias> 传入。"
        )
    # 严禁以 `-` 开头，彻底杜绝 OpenSSH `-F` / `-o` 选项注入
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._@-]*", host):
        raise SystemExit(f"Error: 非法的 SSH 主机别名: {host}")
    return host


def _resolve_vps_ctl(cli_ctl: str | None) -> str:
    ctl = (cli_ctl or os.environ.get("OMNI_VPS_CTL", "/opt/omni-dl/bin/omnidl")).strip()
    if not ctl.startswith("/") or not re.fullmatch(r"[A-Za-z0-9/_.-]+", ctl) or ".." in ctl.split("/"):
        raise SystemExit(f"Error: 非法的远端控制器路径: {ctl}")
    return ctl


def _validate_job_id(job_id: str) -> str:
    clean = (job_id or "").strip()
    if not JOB_ID_RE.fullmatch(clean):
        raise SystemExit(f"Error: 非法的 job_id 格式: {job_id}")
    return clean


def _ssh_exec(
    vps_host: str,
    remote_cmd: str,
    *,
    timeout: int = 960,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess:
    cmd = [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=15",
        "-o", "ServerAliveInterval=20",
        "-o", "ServerAliveCountMax=6",
        "--",
        vps_host,
        remote_cmd,
    ]
    if stdin_bytes is not None:
        return subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=timeout)
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def _build_remote_cmd(vps_ctl: str, sub_args: list[str], b64_input: str | None = None) -> str:
    """构造安全的远端 Shell 命令（分享文案经 Base64 解码后置于 `--` 之后，彻底防选项/命令注入）。"""
    quoted = " ".join(shlex.quote(a) for a in sub_args)
    if b64_input is not None:
        if not re.fullmatch(r"[A-Za-z0-9+/=]+", b64_input):
            raise ValueError("非法的 Base64 载荷")
        return (
            f'OMNI_INPUT="$(printf %s {shlex.quote(b64_input)} | base64 -d)"; '
            f'{shlex.quote(vps_ctl)} {quoted} -- "$OMNI_INPUT"'
        )
    return f"{shlex.quote(vps_ctl)} {quoted}"


def _extract_last_json_object(raw: str) -> dict[str, Any] | None:
    """从可能混有 SSH MOTD / 杂音文本的 stdout 中稳健提取最末完整 JSON 对象。"""
    if not raw:
        return None
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass

    decoder = json.JSONDecoder()
    positions = [m.start() for m in re.finditer(r"\{", raw)]
    for pos in reversed(positions):
        try:
            obj, end_idx = decoder.raw_decode(raw, pos)
            if isinstance(obj, dict) and not raw[end_idx:].strip():
                return obj
        except json.JSONDecodeError:
            continue
    return None


def _run_remote_omnidl(
    vps_host: str,
    vps_ctl: str,
    sub_args: list[str],
    *,
    b64_input: str | None = None,
    timeout: int = 960,
    stdin_bytes: bytes | None = None,
) -> tuple[int, dict[str, Any] | None, str]:
    remote_cmd = _build_remote_cmd(vps_ctl, sub_args, b64_input=b64_input)
    try:
        res = _ssh_exec(vps_host, remote_cmd, timeout=timeout, stdin_bytes=stdin_bytes)
    except FileNotFoundError:
        return 127, {"status": "failed", "error_code": "SSH_NOT_FOUND", "error": "本机未找到 OpenSSH 客户端 (`ssh`)，请先安装并确保其在 PATH 中。"}, "ssh not found"
    except subprocess.TimeoutExpired:
        return 124, {"status": "failed", "error_code": "SSH_TIMEOUT", "error": f"SSH 执行超时（>{timeout}s），大视频/合集建议改用 submit 异步提交。"}, "ssh timeout"

    if stdin_bytes is not None:
        raw = (res.stdout or b"").decode("utf-8", errors="replace").strip()
        err = (res.stderr or b"").decode("utf-8", errors="replace").strip()
    else:
        raw = (res.stdout or "").strip()
        err = (res.stderr or "").strip()

    parsed = _extract_last_json_object(raw)
    return res.returncode, parsed, err or raw


def filter_netscape_cookies_for_platform(raw_bytes: bytes, platform: str) -> bytes:
    """按目标平台官方域名后缀过滤 Netscape Cookie 文件，仅保留该平台相关条目。"""
    allowed = PLATFORM_COOKIE_DOMAINS.get(platform)
    if not allowed:
        raise ValueError(f"平台 {platform} 无专用域名白名单，禁止从浏览器全量导出")

    exact_allowed = PLATFORM_COOKIE_EXACT_DOMAINS.get(platform, ())
    kept_lines: list[str] = ["# Netscape HTTP Cookie File"]
    matched_count = 0
    for line in raw_bytes.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        is_httponly = stripped.startswith("#HttpOnly_")
        if not stripped or (stripped.startswith("#") and not is_httponly):
            continue
        effective = stripped[len("#HttpOnly_") :] if is_httponly else line
        parts = effective.split("\t")
        if len(parts) < 7:
            continue
        domain = parts[0].strip().lower().lstrip(".")
        if domain in exact_allowed or any(domain == suffix or domain.endswith(f".{suffix}") for suffix in allowed):
            kept_lines.append(line)
            matched_count += 1

    if matched_count == 0:
        return b""
    return ("\n".join(kept_lines) + "\n").encode("utf-8")


def _human_size(num_bytes: int | None) -> str:
    if not num_bytes:
        return "0 B"
    val = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.2f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{num_bytes} B"


def _print_result(data: dict[str, Any] | None, raw_err: str, as_json: bool) -> None:
    if as_json:
        if data is not None:
            print(json.dumps(data, ensure_ascii=False, indent=2))
        else:
            print(json.dumps({"status": "error", "error": raw_err}, ensure_ascii=False, indent=2))
        return

    if data is None:
        print(f"❌ 远端执行异常: {raw_err}", file=sys.stderr)
        return

    status = data.get("status")
    if status == "done":
        print(f"✅ 已归档至 Google Drive ({data.get('gdrive_folder_path')})")
        print(f"   平台/策略 : {data.get('platform')} / {data.get('strategy')}")
        print(f"   标题      : {data.get('title')}")
        print(f"   文件数/大小: {data.get('file_count')} 个 / {_human_size(data.get('total_bytes'))}")
        print(f"   VPS 清理  : {'已彻底清理 (0 残留)' if data.get('vps_cleaned') else '未清理'}")
        if data.get("gdrive_folder_url"):
            print(f"   文件夹直链: {data['gdrive_folder_url']}")
        for f in data.get("files", []):
            print(f"   - {f['name']} ({_human_size(f.get('size_bytes'))}) -> {f.get('gdrive_url')}")
        for w in data.get("warnings") or []:
            print(f"   ⚠️  {w}")
    elif status == "queued":
        print(f"⏳ 已提交 VPS 后台队列: job_id={data.get('job_id')} | 平台={data.get('platform')}")
        print(f"   查询状态: python \"{Path(__file__).resolve()}\" status --job-id {data.get('job_id')}")
    elif status == "local_required":
        print(f"⚠️  需要本机处理 ({data.get('error_code')}): {data.get('error')}")
    elif status in {"failed", "upload_failed"}:
        print(f"❌ 任务失败 ({data.get('error_code') or status}): {data.get('error')}")
        if status == "upload_failed" and data.get("job_id"):
            print(f"   可补传: python \"{Path(__file__).resolve()}\" retry-upload --job-id {data['job_id']}")
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))


def cmd_health(args: argparse.Namespace) -> int:
    host = _resolve_vps_host(getattr(args, "host", None))
    ctl = _resolve_vps_ctl(getattr(args, "vps_ctl", None))
    rc, data, err = _run_remote_omnidl(
        host,
        ctl,
        ["health", "--remote", args.remote, "--gdrive-dir", args.gdrive_dir],
        timeout=60,
    )
    if args.json or data is None or data.get("status") == "failed":
        _print_result(data, err, as_json=bool(args.json))
        return rc

    print("=== Omni-DL 远端 VPS 健康体检 ===")
    print(f"整体状态  : {'✅ 正常' if data.get('ok') else '❌ 异常'}")
    disk = data.get("disk") or {}
    print(f"VPS 磁盘  : 剩余 {disk.get('free_gb')} GB / {disk.get('total_gb')} GB (警戒线 {disk.get('min_required_gb')} GB)")
    gd = data.get("gdrive") or {}
    if gd.get("ok"):
        print(f"GDrive 目录: {gd.get('remote_path')} -> {gd.get('folder_url')}")
    else:
        print(f"GDrive 目录: ❌ 异常 ({gd.get('error') or '未知错误'})")
    tools = data.get("tools") or {}
    print(
        f"下载引擎  : yt-dlp={tools.get('yt_dlp')} | gallery-dl={tools.get('gallery_dl')} "
        f"| wxfetch={tools.get('wxfetch')} | deno={tools.get('deno')}"
    )
    print(
        f"基础工具  : ffmpeg={'OK' if tools.get('ffmpeg') else 'MISSING'} "
        f"| ffprobe={'OK' if tools.get('ffprobe') else 'MISSING'} "
        f"| rclone={tools.get('rclone') or 'MISSING'}"
    )
    pot = data.get("youtube_pot_provider") or {}
    if pot.get("ok"):
        print(f"YT PO Token: ✅ 运行中 v{pot.get('version')}")
    else:
        print(f"YT PO Token: ❌ 未运行 ({pot.get('error') or '不可达'})")
    print(f"已加载Cookie: {', '.join(data.get('cookies_loaded') or []) or '无（纯匿名模式）'}")
    residuals = data.get("tmp_residual_dirs") or []
    print(f"临时目录残留: {'0 (干净)' if not residuals else ', '.join(residuals)}")
    return 0 if data.get("ok") else 1


def _build_dl_flags(args: argparse.Namespace) -> list[str]:
    flags = ["--remote", args.remote, "--gdrive-dir", args.gdrive_dir]
    if args.quality:
        flags.extend(["--quality", str(args.quality)])
    if args.audio:
        flags.extend(["--audio", args.audio])
    if args.subs:
        flags.append("--subs")
    if args.playlist:
        flags.append("--playlist")
    if args.items:
        flags.extend(["--items", args.items])
    if args.proxy:
        flags.extend(["--proxy", args.proxy])
    return flags


def cmd_grab(args: argparse.Namespace) -> int:
    host = _resolve_vps_host(getattr(args, "host", None))
    ctl = _resolve_vps_ctl(getattr(args, "vps_ctl", None))
    text = args.input_text
    if args.stdin:
        text = sys.stdin.read()
    elif args.input_file:
        text = Path(args.input_file).read_text(encoding="utf-8")
    if not text or not text.strip():
        print("Error: 请提供分享链接或分享口令（支持位置参数、--input-file 或 --stdin）。", file=sys.stderr)
        return 2

    b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    is_async = bool(getattr(args, "async_mode", False))
    sub_cmd = "submit" if is_async else "grab"
    timeout = 120 if is_async else getattr(args, "timeout", 960)
    flags = [sub_cmd, *_build_dl_flags(args)]
    rc, data, err = _run_remote_omnidl(host, ctl, flags, b64_input=b64, timeout=timeout)
    _print_result(data, err, as_json=args.json)
    return rc


def cmd_status(args: argparse.Namespace) -> int:
    jid = _validate_job_id(args.job_id)
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["status", "--job-id", jid],
        timeout=60,
    )
    _print_result(data, err, as_json=args.json)
    return rc


def cmd_wait(args: argparse.Namespace) -> int:
    jid = _validate_job_id(args.job_id)
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["wait", "--job-id", jid, "--timeout", str(args.timeout)],
        timeout=max(30, args.timeout) + 30,
    )
    _print_result(data, err, as_json=args.json)
    return rc


def cmd_retry_upload(args: argparse.Namespace) -> int:
    jid = _validate_job_id(args.job_id)
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["retry-upload", "--job-id", jid],
        timeout=960,
    )
    _print_result(data, err, as_json=args.json)
    return rc


def cmd_list_jobs(args: argparse.Namespace) -> int:
    if args.limit < 1:
        print("Error: --limit 必须 >= 1。", file=sys.stderr)
        return 2
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["list-jobs", "--limit", str(args.limit)],
        timeout=60,
    )
    if args.json or not data or data.get("status") == "failed":
        _print_result(data, err, as_json=args.json)
        return rc
    jobs = data.get("jobs") or []
    if not jobs:
        print("暂无历史任务记录。")
        return 0
    for j in jobs:
        st = str(j.get("status") or "")
        pl = str(j.get("platform") or "")
        print(f"- {j.get('job_id')} | {st:<13} | {pl:<12} | files={j.get('file_count')} | clean={j.get('vps_cleaned')} | {j.get('title') or ''}")
    return 0


def cmd_cookies_status(args: argparse.Namespace) -> int:
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["cookies-status"],
        timeout=60,
    )
    if args.json or not data or data.get("status") == "failed":
        _print_result(data, err, as_json=bool(args.json))
        return rc
    items = data.get("cookies") or []
    print(f"远端 Cookie 目录: {data.get('secrets_dir')}")
    if not items:
        print("暂无已同步的平台 Cookie（当前纯匿名模式）。")
    else:
        for it in items:
            print(f"- {it.get('name')} ({it.get('size_bytes')} bytes, updated={it.get('updated_at')})")
    return rc


def cmd_gc(args: argparse.Namespace) -> int:
    if args.max_age_hours < 0:
        print("Error: --max-age-hours 不能为负数。", file=sys.stderr)
        return 2
    rc, data, err = _run_remote_omnidl(
        _resolve_vps_host(getattr(args, "host", None)),
        _resolve_vps_ctl(getattr(args, "vps_ctl", None)),
        ["gc", "--max-age-hours", str(args.max_age_hours)],
        timeout=60,
    )
    if args.json or not data or data.get("status") == "failed":
        _print_result(data, err, as_json=bool(args.json))
        return rc
    print(f"✅ GC 完成：清理临时目录 {len(data.get('removed_tmp_dirs') or [])} 个，跳过活跃任务 {len(data.get('skipped_active_dirs') or [])} 个。")
    return rc


def cmd_sync_cookies(args: argparse.Namespace) -> int:
    """将指定平台的 Netscape Cookie 通过 SSH stdin 安全原子推送到远端 VPS（0600 权限）。"""
    host = _resolve_vps_host(getattr(args, "host", None))
    ctl = _resolve_vps_ctl(getattr(args, "vps_ctl", None))
    plat = args.platform.lower().strip()
    if plat not in VALID_COOKIE_PLATFORMS:
        print(f"Error: 不支持的平台名 {plat}，可选: {', '.join(VALID_COOKIE_PLATFORMS)}", file=sys.stderr)
        return 2

    temp_dir: Path | None = None
    try:
        if args.file:
            cookie_path = Path(args.file)
            if not cookie_path.exists() or not cookie_path.is_file():
                print(f"Error: 找不到 Cookie 文件: {cookie_path}", file=sys.stderr)
                return 2
            content = cookie_path.read_bytes()
        elif args.from_browser:
            if plat in {"all", "cookies"}:
                print(
                    "Error: 出于最小权限原则，--from-browser 禁止搭配 --platform all/cookies（避免上传全浏览器无关站点凭据）；请指定具体平台或手工裁剪后传 --file。",
                    file=sys.stderr,
                )
                return 2
            browser_spec = args.from_browser.strip()
            if not BROWSER_SPEC_RE.fullmatch(browser_spec):
                print(f"Error: 非法的 --from-browser 参数: {browser_spec}", file=sys.stderr)
                return 2
            ytdlp = shutil.which("yt-dlp")
            if not ytdlp:
                print("Error: 从本机浏览器导出 Cookie 需要本机安装 yt-dlp，或改用 --file 传入 Netscape cookies.txt。", file=sys.stderr)
                return 2
            temp_dir = Path(tempfile.mkdtemp(prefix="omni_ck_"))
            cookie_path = temp_dir / f"{plat}.raw.txt"
            probe_url = {
                "youtube": "https://www.youtube.com/",
                "bilibili": "https://www.bilibili.com/",
                "xiaohongshu": "https://www.xiaohongshu.com/",
                "douyin": "https://www.douyin.com/",
                "tiktok": "https://www.tiktok.com/",
                "twitter": "https://x.com/",
                "instagram": "https://www.instagram.com/",
                "weibo": "https://weibo.com/",
                "kuaishou": "https://www.kuaishou.com/",
                "reddit": "https://www.reddit.com/",
                "pixiv": "https://www.pixiv.net/",
                "zhihu": "https://www.zhihu.com/",
            }.get(plat, "https://www.youtube.com/")
            res = subprocess.run(
                [ytdlp, "--cookies-from-browser", browser_spec, "--cookies", str(cookie_path), "--skip-download", "--no-warnings", "--", probe_url],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if not cookie_path.exists() or cookie_path.stat().st_size == 0:
                print(
                    f"Error: 从浏览器 {browser_spec} 导出 Cookie 失败（Chrome/Edge 开启 App-Bound 加密时请用浏览器扩展导出目标站点 cookies.txt 再传 --file）: {res.stderr.strip()}",
                    file=sys.stderr,
                )
                return 1
            content = filter_netscape_cookies_for_platform(cookie_path.read_bytes(), plat)
            if not content:
                print(f"Error: 浏览器中未找到属于 {plat} 官方域名的有效 Cookie，已取消上传。", file=sys.stderr)
                return 1
        else:
            print("Error: 请指定 --file <cookies.txt> 或 --from-browser <firefox|edge|chrome>。", file=sys.stderr)
            return 2

        if not content.strip():
            print("Error: Cookie 文件为空，已取消同步。", file=sys.stderr)
            return 2

        rc, data, err = _run_remote_omnidl(
            host,
            ctl,
            ["import-cookie", "--platform", plat],
            timeout=60,
            stdin_bytes=content,
        )
        if args.json:
            _print_result(data, err, as_json=True)
            return rc
        if rc != 0 or not data or data.get("status") != "ok":
            print(f"❌ 同步 Cookie 失败: {(data or {}).get('error') or err}", file=sys.stderr)
            return 1
        print(f"✅ 已加密原子同步 {plat} Cookie 至远端 {data.get('remote_path')}（{data.get('size_bytes')} bytes，权限 0600）")
        return 0
    finally:
        if temp_dir and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)


def build_parser() -> argparse.ArgumentParser:
    _load_dotenv()
    default_remote = os.environ.get("OMNI_RCLONE_REMOTE", "gdrive")
    default_gdrive_dir = os.environ.get("OMNI_GDRIVE_DIR", "MyDownloads")

    # 公共父解析器：确保 --host / --vps-ctl 放在子命令前或子命令后都能正常解析
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--host", default=argparse.SUPPRESS, help="SSH 主机别名（默认读取环境变量 OMNI_VPS_HOST）")
    common.add_argument("--vps-ctl", default=argparse.SUPPRESS, help="远端控制器路径（默认 /opt/omni-dl/bin/omnidl）")

    p = argparse.ArgumentParser(description="Omni-DL 本机调度器（远端 VPS 全平台下载 -> GDrive 平铺归档 -> VPS 零留存）")
    p.add_argument("--host", default=None, help="SSH 主机别名（默认读取环境变量 OMNI_VPS_HOST）")
    p.add_argument("--vps-ctl", default=None, help="远端控制器路径（默认 /opt/omni-dl/bin/omnidl）")
    sub = p.add_subparsers(dest="command", required=True)

    sp_h = sub.add_parser("health", parents=[common], help="远端 VPS 全链路体检")
    sp_h.add_argument("--remote", default=default_remote)
    sp_h.add_argument("--gdrive-dir", default=default_gdrive_dir)
    sp_h.add_argument("--json", action="store_true")
    sp_h.set_defaults(func=cmd_health)

    def _add_dl_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("input_text", nargs="?", default="", help="分享链接或整段 App 分享口令")
        sp.add_argument("--input-file", help="从文件读取超长分享文本（可选）")
        sp.add_argument("--stdin", action="store_true", help="从标准输入读取分享文本（推荐用于含特殊符号的口令）")
        sp.add_argument("--remote", default=default_remote)
        sp.add_argument("--gdrive-dir", default=default_gdrive_dir)
        sp.add_argument("-q", "--quality", type=int, help="最高分辨率高度，如 1080 / 720")
        sp.add_argument("--audio", choices=["mp3", "m4a", "wav", "flac"], help="仅提取音频")
        sp.add_argument("--subs", action="store_true", help="同时下载字幕（中/英）")
        sp.add_argument("--playlist", action="store_true", help="允许下载播放列表/多P合集")
        sp.add_argument("--items", help="分集范围，如 1:5")
        sp.add_argument("--proxy", help="可选远端运行时代理")
        sp.add_argument("--json", action="store_true", help="输出结构化 JSON")

    sp_g = sub.add_parser("grab", parents=[common], help="同步下载 -> 上传 GDrive -> 校验后删远端源")
    _add_dl_common(sp_g)
    sp_g.add_argument("--async", dest="async_mode", action="store_true", default=False, help="异步提交秒回 job_id")
    sp_g.add_argument("--timeout", type=int, default=960, help="同步等待超时秒数（默认 960）")
    sp_g.set_defaults(func=cmd_grab)

    sp_sub = sub.add_parser("submit", parents=[common], help="异步提交到 VPS 后台队列，秒回 job_id")
    _add_dl_common(sp_sub)
    sp_sub.set_defaults(func=cmd_grab, async_mode=True)

    sp_st = sub.add_parser("status", parents=[common], help="查询异步任务状态")
    sp_st.add_argument("--job-id", required=True)
    sp_st.add_argument("--json", action="store_true")
    sp_st.set_defaults(func=cmd_status)

    sp_w = sub.add_parser("wait", parents=[common], help="等待异步任务完成")
    sp_w.add_argument("--job-id", required=True)
    sp_w.add_argument("--timeout", type=int, default=600)
    sp_w.add_argument("--json", action="store_true")
    sp_w.set_defaults(func=cmd_wait)

    sp_r = sub.add_parser("retry-upload", parents=[common], help="对上传失败的任务断点补传至 GDrive 并清理远端暂存")
    sp_r.add_argument("--job-id", required=True)
    sp_r.add_argument("--json", action="store_true")
    sp_r.set_defaults(func=cmd_retry_upload)

    sp_l = sub.add_parser("list-jobs", parents=[common], help="查看近期任务列表")
    sp_l.add_argument("--limit", type=int, default=15)
    sp_l.add_argument("--json", action="store_true")
    sp_l.set_defaults(func=cmd_list_jobs)

    sp_cs = sub.add_parser("cookies-status", parents=[common], help="查看远端已同步的 Cookie 列表（不含敏感内容）")
    sp_cs.add_argument("--json", action="store_true")
    sp_cs.set_defaults(func=cmd_cookies_status)

    sp_sc = sub.add_parser("sync-cookies", parents=[common], help="将指定平台 Netscape cookies.txt 加密原子同步到远端 VPS")
    sp_sc.add_argument("--platform", required=True, choices=VALID_COOKIE_PLATFORMS)
    sp_sc.add_argument("--file", help="本机 Netscape cookies.txt 文件路径")
    sp_sc.add_argument("--from-browser", help="从本机浏览器按目标平台域名过滤后导出（firefox/edge/chrome）")
    sp_sc.add_argument("--json", action="store_true")
    sp_sc.set_defaults(func=cmd_sync_cookies)

    sp_gc = sub.add_parser("gc", parents=[common], help="立即清理远端超期临时目录")
    sp_gc.add_argument("--max-age-hours", type=float, default=6.0)
    sp_gc.add_argument("--json", action="store_true")
    sp_gc.set_defaults(func=cmd_gc)

    return p


def main(argv: list[str] | None = None) -> int:
    _configure_stdio_utf8()
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
