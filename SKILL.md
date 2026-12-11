---
name: omni-dl-remote
description: >
  全平台分享链接云端一键下载并平铺归档至 Google Drive（远端 Linux VPS 执行、上传校验后彻底删源零留存）。
  支持 YouTube、B站、抖音、小红书（视频/图文/实况图+文案）、TikTok、X/Twitter（视频+多图）、Instagram、
  微博、快手、Reddit、Pixiv、Pinterest、Twitch、Vimeo、SoundCloud、小宇宙、Spotify 单曲、微信公众号文章（Markdown+原图）、
  知乎、静态直链及通用网页等。
when-to-use: >
  当用户发来任意平台的分享链接或整段 App 分享口令，要求“下载”“保存”“存进 Google Drive / GDrive”
  “用 VPS 下这个链接”，或询问远端下载服务状态/同步 Cookie 时触发。
metadata:
  short-description: "远端 VPS 全平台下载 -> 平铺进 Google Drive -> VPS 零留存"
---

# Omni-DL Remote Skill

本地主机**不落地重型下载**。所有链接通过免密 SSH（主机别名由环境变量 `OMNI_VPS_HOST` 或本技能根目录 `.env` 提供）派发至远端 Linux VPS（默认 `/opt/omni-dl`）执行：

1. 自动从整段 App 分享口令中提取真实 URL 并做公网防 SSRF 校验；
2. 自动调度对应官方直连引擎下载（视频/音频/图文/实况图/文章与原图）：
   - **小红书（含国际版 `rednote.com`）**：内置原生解析器，桌面 UA 命中登录跳转页时自动回退手机 UA 解析笔记数据，严格隔离登录态 Cookie 仅发送至 `xiaohongshu.com`/`.cn` 且媒体请求固定使用官方主站 Referer；
   - **B 站（防 412 原生回退）**：`yt-dlp`/`gallery-dl` 失败时，单条视频（含指定分 P）自动经 B 站官方接口获取匿名设备标识（`buvid3`/`buvid4`，非登录 Cookie）并走 `html5 playurl` 官方 CDN 回退下载；
3. **完全不打包**：所有文件加统一前缀 `YYYYMMDD_HHMMSS_<平台>_<标题>_<短ID>` 直接散开平铺上传至 Google Drive 指定文件夹（默认 `MyDownloads`）；
4. `rclone` 双因子校验（远端文件存在 + File ID 非空 + 字节数严格一致）通过后，立即彻底删除 VPS 临时目录（`vps_cleaned: true`）。

## 目录与配置约定（重要）

下文 `<SKILL_DIR>` 指**本 `SKILL.md` 所在的技能根目录**（包含 `SKILL.md`、`.env`、`local/omni_remote.py`）。无论当前工作目录在哪，都必须基于 `<SKILL_DIR>` 调用脚本。

首次使用前在 `<SKILL_DIR>` 中复制 `.env.example` 为 `.env`（或设置系统环境变量）：

```env
OMNI_VPS_HOST=my-vps
OMNI_RCLONE_REMOTE=gdrive
OMNI_GDRIVE_DIR=MyDownloads
```

## 标准工作流（发链接直接执行）

### 1. 收到任意链接或分享口令 → 同步抓取归档

```bash
python "<SKILL_DIR>/local/omni_remote.py" grab --json "<原始分享链接或整段口令>"
```

- 常用可选参数（仅在用户明确要求时附加）：
  - 仅提取音频：`--audio mp3`
  - 限制最高画质：`-q 1080`
  - 同时下字幕（中/英）：`--subs`
  - 下载整套合集/播放列表：`--playlist`（可选 `--items "1:5"`）
  - 临时指定其他 Google Drive 文件夹：`--gdrive-dir "<FolderName>"`
  - 临时指定 SSH 主机别名：`--host "<ssh_alias>"`（放在子命令前后均可）
  - 口令包含复杂引号/换行时可通过标准输入传入：`--stdin`
- **超长 4K 视频或整套合集（避免长连接超时）**：改用异步派单：
  ```bash
  python "<SKILL_DIR>/local/omni_remote.py" submit --json "<链接>"
  python "<SKILL_DIR>/local/omni_remote.py" status --job-id <job_id> --json
  python "<SKILL_DIR>/local/omni_remote.py" wait --job-id <job_id> --json
  ```

### 2. 结果汇报规范（严格以 JSON 真实返回字段为准）

- **`status == "done"`**：向用户简洁汇报标题、平台、引擎（`strategy`）、文件数量与总大小、Google Drive 文件夹直链（`gdrive_folder_url`）、各文件直链（`files[].name` 与 `files[].gdrive_url`），并确认 `vps_cleaned: true`。
- **`status == "local_required"`（如微信视频号 `WECHAT_CHANNELS_LOCAL_REQUIRED`）**：明确告知微信视频号采用加密流，无法在无头 Linux 仅凭链接解密，需改用支持本机微信客户端解密的本地工具处理。
- **`status == "upload_failed"`**：提示远端已保留未上传完成的暂存文件，直接执行断点补传（不会重复上传已成功文件）：
  `python "<SKILL_DIR>/local/omni_remote.py" retry-upload --job-id <job_id> --json`
- **`status == "failed"`**：如实报告 `error` 原因；如遇登录墙/高画质限制，引导用户用 `sync-cookies` 同步对应平台的 Netscape `cookies.txt`。

### 3. 运维与 Cookie 同步

```bash
# 全链路健康体检（磁盘、GDrive 目录、引擎版本、YouTube PO Token、零残留）
python "<SKILL_DIR>/local/omni_remote.py" health

# 查看已同步的平台 Cookie 列表（仅文件名与更新时间，不输出内容）
python "<SKILL_DIR>/local/omni_remote.py" cookies-status

# 通过 SSH stdin 加密原子同步平台 Netscape cookies.txt 至远端（权限 0600）
python "<SKILL_DIR>/local/omni_remote.py" sync-cookies --platform xiaohongshu --file /path/to/cookies.txt

# 查看近期任务
python "<SKILL_DIR>/local/omni_remote.py" list-jobs
```

## 安全与隐私红线

- 除 Spotify 单曲模式外，所有请求直连目标平台官方域，绝不经过第三方解析中转站（Spotify 单曲模式仅读取 Spotify 公开页面元数据并检索公开 YouTube 音轨，不解密 Spotify 音频流）；
- 严禁读取、打印、记录或提交任何 Cookie、Token、SSH 私钥、真实 Folder/File ID 或个人路径；
- 默认单条下载，未经用户明确要求不下载整套播放列表或账号主页；
- 仅下载用户有权访问的内容，绝不绕过 DRM 或付费墙。
