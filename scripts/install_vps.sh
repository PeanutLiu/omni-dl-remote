#!/usr/bin/env bash
# Omni-DL 远端 Linux x86_64 VPS 一键隔离安装脚本
# 在 ${OMNI_DL_HOME:-/opt/omni-dl} 下独立部署 Python 3.12、yt-dlp、gallery-dl、wxfetch、trafilatura、
# 静态 ffmpeg/ffprobe、Deno、本地回环 YouTube PO Token 沙箱服务与每小时零留存 GC 定时器。
# 可选环境变量：
#   OMNI_DL_HOME : 安装目录（默认 /opt/omni-dl）
#   OMNI_DL_USER : 非 root SSH 运行用户名（如 ubuntu；若设置，将自动配置目录属主与 systemd User）

set -euo pipefail

OMNI_HOME="${OMNI_DL_HOME:-/opt/omni-dl}"
RUN_USER="${OMNI_DL_USER:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

WXFETCH_COMMIT="b398e965217c1e5d5f287b72a3a2ad25a71f55c3"
BGUTIL_TAG="2.0.2"

TMP_DIRS=()
cleanup() {
  for d in "${TMP_DIRS[@]:-}"; do
    [ -n "$d" ] && rm -rf "$d" || true
  done
}
trap cleanup EXIT

echo "=== [0/6] 检查系统架构与前置命令 ==="
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "Error: 当前一键脚本仅提供 Linux x86_64 静态二进制，检测到架构: $ARCH" >&2
  exit 1
fi
for bin in curl git tar xz; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "Error: 缺少必要前置命令 '$bin'，请先通过 apt/dnf/yum 安装后重试。" >&2
    exit 1
  fi
done
if ! command -v rclone >/dev/null 2>&1; then
  echo "Warning: 未检测到 rclone，安装完成后请先安装并执行 'rclone config' 配置 Google Drive remote。" >&2
fi

echo "=== [1/6] 初始化隔离目录: $OMNI_HOME ==="
mkdir -p "$OMNI_HOME"/{app,bin,secrets,state/jobs,tmp,providers}
chmod 700 "$OMNI_HOME/secrets" "$OMNI_HOME/state" "$OMNI_HOME/state/jobs" "$OMNI_HOME/tmp"

echo "=== [2/6] 安装 uv 与独立 Python 3.12 虚拟环境 ==="
if [ ! -x "$OMNI_HOME/bin/uv" ]; then
  curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="$OMNI_HOME/bin" UV_NO_MODIFY_PATH=1 sh
fi
if [ ! -x "$OMNI_HOME/.venv/bin/python" ]; then
  "$OMNI_HOME/bin/uv" venv --python 3.12 "$OMNI_HOME/.venv"
fi
"$OMNI_HOME/bin/uv" pip install --python "$OMNI_HOME/.venv/bin/python" -U \
  "yt-dlp[default,curl-cffi]" \
  "bgutil-ytdlp-pot-provider==$BGUTIL_TAG" \
  gallery-dl \
  requests \
  beautifulsoup4 \
  lxml \
  mutagen \
  trafilatura \
  "git+https://github.com/mrlong0129/wechat-article-fetcher@$WXFETCH_COMMIT"

echo "=== [3/6] 安装静态 ffmpeg/ffprobe 与独立 Deno ==="
if [ ! -x "$OMNI_HOME/bin/ffmpeg" ] || [ ! -x "$OMNI_HOME/bin/ffprobe" ]; then
  TMP_FF="$(mktemp -d /tmp/omni-ffmpeg.XXXXXX)"
  TMP_DIRS+=("$TMP_FF")
  curl -LsSf "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-linux64-gpl.tar.xz" -o "$TMP_FF/ffmpeg.tar.xz"
  tar -xJf "$TMP_FF/ffmpeg.tar.xz" -C "$TMP_FF"
  cp "$TMP_FF"/ffmpeg-*/bin/ffmpeg "$OMNI_HOME/bin/ffmpeg"
  cp "$TMP_FF"/ffmpeg-*/bin/ffprobe "$OMNI_HOME/bin/ffprobe"
  chmod +x "$OMNI_HOME/bin/ffmpeg" "$OMNI_HOME/bin/ffprobe"
fi

if [ ! -x "$OMNI_HOME/bin/deno" ]; then
  TMP_DN="$(mktemp -d /tmp/omni-deno.XXXXXX)"
  TMP_DIRS+=("$TMP_DN")
  curl -LsSf "https://github.com/denoland/deno/releases/latest/download/deno-x86_64-unknown-linux-gnu.zip" -o "$TMP_DN/deno.zip"
  "$OMNI_HOME/.venv/bin/python" -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$TMP_DN/deno.zip" "$TMP_DN"
  mv "$TMP_DN/deno" "$OMNI_HOME/bin/deno"
  chmod +x "$OMNI_HOME/bin/deno"
fi

echo "=== [4/6] 部署本地回环 YouTube PO Token 服务 (127.0.0.1:4416, v$BGUTIL_TAG) ==="
POT_DIR="$OMNI_HOME/providers/bgutil-ytdlp-pot-provider"
if [ ! -d "$POT_DIR/.git" ]; then
  git clone --depth 1 --branch "$BGUTIL_TAG" https://github.com/Brainicism/bgutil-ytdlp-pot-provider.git "$POT_DIR"
fi
(
  cd "$POT_DIR/server"
  export DENO_DIR="$OMNI_HOME/providers/.deno-cache"
  export DENO_NO_PROMPT=1
  export DENO_NO_UPDATE_CHECK=1
  "$OMNI_HOME/bin/deno" install --allow-scripts || "$OMNI_HOME/bin/deno" install
)

echo "=== [5/6] 复制引擎代码（仅 .py）与自适应启动器 ==="
rm -rf "$OMNI_HOME/app/__pycache__"
find "$REPO_ROOT/remote/app" -maxdepth 1 -name "*.py" -exec cp {} "$OMNI_HOME/app/" \;
cp "$REPO_ROOT/remote/bin/omnidl" "$OMNI_HOME/bin/omnidl"
find "$OMNI_HOME/app" -name "*.py" -exec sed -i 's/\r$//' {} +
sed -i 's/\r$//' "$OMNI_HOME/bin/omnidl"
chmod +x "$OMNI_HOME/bin/omnidl"

if [ -n "$RUN_USER" ]; then
  if ! id "$RUN_USER" >/dev/null 2>&1; then
    echo "Error: 指定的 OMNI_DL_USER='$RUN_USER' 不存在。" >&2
    exit 1
  fi
  chown -R "$RUN_USER:" "$OMNI_HOME"
fi

echo "=== [6/6] 注册 systemd 沙箱守护服务与每小时零留存 GC 定时器 ==="
if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  POT_USER="$RUN_USER"
  if [ -z "$POT_USER" ]; then
    if ! id omnidl-pot >/dev/null 2>&1; then
      useradd --system --no-create-home --shell /usr/sbin/nologin omnidl-pot 2>/dev/null || true
    fi
    if id omnidl-pot >/dev/null 2>&1; then
      POT_USER="omnidl-pot"
      chown -R omnidl-pot: "$OMNI_HOME/providers" || true
    fi
  fi

  USER_LINE=""
  [ -n "$POT_USER" ] && USER_LINE="User=$POT_USER"
  GC_USER_LINE=""
  [ -n "$RUN_USER" ] && GC_USER_LINE="User=$RUN_USER"

  cat > /etc/systemd/system/omni-dl-pot.service <<EOF
[Unit]
Description=Omni-DL YouTube PO Token Provider (bgutil via Deno, localhost only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
$USER_LINE
WorkingDirectory=$POT_DIR/server
Environment=DENO_DIR=$OMNI_HOME/providers/.deno-cache
Environment=DENO_NO_PROMPT=1
Environment=DENO_NO_UPDATE_CHECK=1
ExecStart=$OMNI_HOME/bin/deno run --allow-env --allow-net --allow-ffi=$POT_DIR/server/node_modules,$OMNI_HOME/providers/.deno-cache --allow-read=$POT_DIR,$OMNI_HOME/providers/.deno-cache,/etc/ssl,/usr/share/fonts,/etc/fonts --allow-write=$OMNI_HOME/providers $POT_DIR/server/src/main.ts --host 127.0.0.1 --port 4416
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$OMNI_HOME/providers
PrivateTmp=true
InaccessiblePaths=$OMNI_HOME/secrets
Restart=always
RestartSec=5
MemoryMax=512M

[Install]
WantedBy=multi-user.target
EOF

  cat > /etc/systemd/system/omni-dl-gc.service <<EOF
[Unit]
Description=Omni-DL Cleanup Orphan Temporary Directories (>6h)

[Service]
Type=oneshot
$GC_USER_LINE
ExecStart=$OMNI_HOME/bin/omnidl gc --max-age-hours 6
EOF

  cat > /etc/systemd/system/omni-dl-gc.timer <<EOF
[Unit]
Description=Run Omni-DL Temp Cleanup Hourly

[Timer]
OnBootSec=15m
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

  systemctl daemon-reload
  systemctl enable --now omni-dl-pot.service omni-dl-gc.timer
else
  echo "Notice: 当前非 root 或非 systemd 运行环境，已跳过 systemd 注册，可按需手动启动 PO Token 服务与定时 GC。"
fi

echo "=== 安装完成，执行健康体检 ==="
if [ -n "$RUN_USER" ] && [ "$(id -u)" -eq 0 ]; then
  su - "$RUN_USER" -s /bin/bash -c "$(printf '%q health' "$OMNI_HOME/bin/omnidl")" || true
else
  "$OMNI_HOME/bin/omnidl" health || true
fi
