# Omni-DL Remote

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

全平台分享链接云端下载与 **Google Drive 平铺归档** Agent Skill（远端 Linux VPS 执行、**上传校验后彻底删源零留存**、零公网端口暴露、原生兼容 Grok Bot / Grok CLI / Claude Code / Codex / Cursor / Antigravity）。

## 核心特性

- **发分享链接或整段 App 口令即下载**：自动清洗分享文案提取真实 URL（保留小红书 `xsec_token` 等参数），所有请求内置防 SSRF 公网校验，**不经过任何第三方解析中转站**。
- **全平台统一路由与多层降级**：
  - **视频 / 音频**：YouTube（内置独立 Deno + 本地回环沙箱版 `bgutil-ytdlp-pot-provider` 解决 VPS 数据中心 IP 机器人校验）、B站（`yt-dlp` 优先，遇数据中心 412 风控时单条/分 P 自动切换官方匿名 `buvid` + `html5 playurl` 原生回退，无需登录 Cookie）、抖音、TikTok、快手、Twitch、Vimeo、Facebook、SoundCloud、小宇宙等 1700+ 站点。
  - **Spotify 单曲**：仅读取 Spotify 公开页面的标题与艺人元数据，通过 `yt-dlp` 匹配公开 YouTube 音轨转 MP3 并写入 ID3 标签（不登录、不解密 Spotify 音频流）。
  - **多图 / 图集 / 实况图**：小红书（原生无水印视频 + 图文原图 + 实况图短视频 + 文案；支持 `rednote.com` 官方域与桌面/手机 UA 自动回退，Cookie 严格隔离不外泄至 `rednote.com` 及 CDN）、X/Twitter（多图 + 视频 + 文案）、Instagram、Pixiv、Pinterest、Reddit、微博、Tumblr（`gallery-dl` + `yt-dlp` 双引擎兜底）。
  - **长文章 / 通用网页**：微信公众号文章（`wxfetch` 导出 Markdown + 正文全部原图并同步重写图片引用）、知乎与任意文章网页（`trafilatura` 正文提取为 Markdown）、静态媒体直链下载。
  - **显式例外边界**：微信视频号采用加密流机制，远端无头服务器秒返 `WECHAT_CHANNELS_LOCAL_REQUIRED`，避免死循环撞风控。
- **完全不打包、同前缀散开平铺**：所有单文件与多图文件均统一按 `YYYYMMDD_HHMMSS_<平台>_<清洗标题>_<短ID>[_序号].<ext>` 平铺进同一个 Google Drive 目标文件夹（默认 `MyDownloads`），既支持云盘直接预览每张原图，又让同一条分享链接的产物紧邻排序、永不重名覆盖。
- **严格 VPS 零留存与断点补传保护**：
  - 单任务独立 `${OMNI_DL_HOME}/tmp/job_<id>/`（`0700`）沙箱 + 磁盘剩余空间水位熔断（默认 `< 10 GB` 拒单）+ 单文件体积上限保护；
  - `rclone copyto` 上传后，经 `rclone lsjson` **双因子校验**（Google Drive File ID 非空 + 远端与本地字节数严格一致）才执行 `rm -rf` 清空临时目录；
  - 配套 `systemd` `omni-dl-gc.timer` 每小时自动清扫超过 6 小时的非活跃残留目录；
  - 若多图上传因网络抖动中途失败，已成功文件会记录进度，执行 `retry-upload --job-id <id>` 仅断点续传剩余文件，不产生重复副本。
- **最小权限与安全加固**：
  - 复用本地免密 SSH 别名，无需在 VPS 暴露公网 HTTP 端口；
  - 分享文案经 Base64 单行 + `--` 选项终止符传递，杜绝跨端命令与选项注入；
  - `sync-cookies --from-browser` 会按目标平台官方域名后缀严格过滤 Cookie，绝不上传全浏览器无关站点凭据，并通过远端 `import-cookie` 以 `0600` 原子落盘；
  - 远端任务日志与状态目录强制 `0700`/`0600` 权限，自动脱敏代理认证凭据。

## 架构概览

```text
[本地 Agent / Grok Bot]
        │  发送分享链接或整段 App 口令
        ▼
  local/omni_remote.py  (Base64 载荷 + 免密 SSH，零公网端口暴露)
        │
        ▼
  远端 Linux VPS (${OMNI_DL_HOME:-/opt/omni-dl}/bin/omnidl)
    ├── 隔离 Python 3.12 venv + 静态 ffmpeg/ffprobe + 独立 Deno
    ├── 本地回环沙箱 YouTube PO Token 服务 (127.0.0.1:4416)
    ├── 全平台路由器 (xhs_native / yt-dlp / gallery-dl / wxfetch / spotify / trafilatura)
    ├── 同前缀散开平铺命名器 (完全不打包，不建子目录)
    ├── rclone 上传 -> 双因子校验 (File ID + 字节数一致) -> 彻底清空 job_<id>
    └── 每小时 systemd GC 定时器兜底清扫超期残留
        │
        ▼
  Google Drive (<rclone_remote>:<target_dir>/)
```

## 快速部署

### 1. 前置准备

1. **本地主机**：已安装 Python 3.10+ 与 OpenSSH 客户端（`ssh`），并在 `~/.ssh/config` 配好免密 SSH 别名（例如 `my-vps`）。
2. **远端 VPS**：Linux x86_64 系统（需有 `curl`、`git`、`tar`、`xz`），已安装 `rclone` 且为**SSH 登录账号**配置好可用的 Google Drive remote（可用 `rclone listremotes` 确认，例如 `gdrive:`）。

### 2. 在 VPS 上一键安装隔离环境

将本仓库复制到 VPS（或直接在 VPS 上 `git clone`）后执行：

```bash
# root 用户直接安装（默认安装到 /opt/omni-dl）
sudo bash scripts/install_vps.sh

# 若你的 SSH 免密登录是非 root 账号（例如 ubuntu），请传入 OMNI_DL_USER 保证目录权限与 rclone 配置一致：
sudo OMNI_DL_USER=ubuntu bash scripts/install_vps.sh
```

脚本会在 `${OMNI_DL_HOME:-/opt/omni-dl}` 隔离部署全部依赖（不污染系统 Python 与系统包管理器），并注册沙箱化 `omni-dl-pot.service` 与 `omni-dl-gc.timer`。

### 3. 本地配置环境变量（零硬编码）

在本地仓库根目录复制 `.env.example` 为 `.env`：

```bash
cp .env.example .env
```

编辑 `.env`，填入你的 SSH 别名与目标 Google Drive 文件夹名：

```env
OMNI_VPS_HOST=my-vps
OMNI_RCLONE_REMOTE=gdrive
OMNI_GDRIVE_DIR=MyDownloads
```

### 4. 健康检查与使用

```bash
# 1. 远端全链路健康体检
python local/omni_remote.py health

# 2. 同步下载并平铺归档至 Google Drive（支持整段分享口令）
python local/omni_remote.py grab "分享口令或链接 https://..."

# 3. 常用选项（--host 放在子命令前后均可）
python local/omni_remote.py grab --audio mp3 "https://..."
python local/omni_remote.py grab -q 1080 --subs "https://..."
python local/omni_remote.py submit --playlist "https://..."   # 超大合集走异步后台队列
python local/omni_remote.py status --job-id <job_id>
python local/omni_remote.py wait --job-id <job_id>

# 4. 可选：为需登录态的平台同步 Netscape cookies.txt（0600 原子落盘）
python local/omni_remote.py sync-cookies --platform xiaohongshu --file /path/to/cookies.txt
```

Windows 用户也可直接调用 `local\omnidl.bat`（例如 `local\omnidl.bat health`、`local\omnidl.bat grab "https://..."`；若口令含复杂引号或 `&`，推荐使用 `python local\omni_remote.py grab --stdin`）。

### 5. 接入 Grok CLI / 桌面版 Grok Bot / 其他 Agent

- **Grok CLI / Claude Code / Codex / Antigravity**：将**整个仓库目录**（至少包含 `SKILL.md`、`.env`、`local/`）安装到 `~/.grok/skills/omni-dl-remote/` 或 `~/.agents/skills/omni-dl-remote/`，即可自动识别触发。
- **桌面版 Grok Bot**：参考 [references/grok_bot_sop.md](references/grok_bot_sop.md) 替换占位符后发送给目标 Bot 完成认领。

## 本地测试

```bash
python -m unittest discover -s tests -v
```

## 合规与安全声明

- 仅用于个人备份与下载用户有权访问的公开或已授权内容，不绕过 DRM 或付费墙；用户须自行遵守各内容平台服务条款（ToS）与当地版权法律法规。
- Spotify 单曲模式仅抓取公开网页标题/艺人信息以检索公开 YouTube 音轨，不读取客户端缓存，不解密受保护音频。
- 仓库内不包含任何真实凭据、Cookie、SSH 主机信息、Google Drive ID 或个人路径。
- 本项目采用 [MIT License](LICENSE)。
