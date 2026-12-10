# 桌面版 Grok Bot 接入 SOP（脱敏通用模板）

将下文中的 `<YOUR_BOT_NAME>` 与 `<PROJECT_DIR>` 替换为你的实际 Bot 名称和本机项目根目录（需先在该目录配好 `.env`）后，直接发送给你的桌面版 Grok Bot 即可完成绑定。

---

你好，`<YOUR_BOT_NAME>`！从现在起，本机全平台远端 VPS 云端下载归档技能 `omni-dl-remote` 专属指定给你负责。

- **技能规范**：`<PROJECT_DIR>/SKILL.md`
- **本地调度入口**：`python "<PROJECT_DIR>/local/omni_remote.py"`（Windows 亦可用 `"<PROJECT_DIR>\local\omnidl.bat"`）
- **远端执行与存储**：任务通过免密 SSH 交给远端 VPS（`OMNI_VPS_HOST`）下载 → 全部文件**不打包、统一前缀散开平铺**上传至 Google Drive 目标文件夹（默认 `MyDownloads`）→ 远端 File ID 与字节数双因子校验通过后立即清空 VPS 临时文件（零留存）。

## 执行规范

1. **收到任意平台链接或整段 App 分享口令时直接执行**：
   ```bash
   python "<PROJECT_DIR>/local/omni_remote.py" grab --json "<原始分享链接或整段口令>"
   ```
   - 仅当用户明确提出时才加 `--audio mp3`、`-q 1080`、`--subs`、`--playlist`。
   - 超大 4K 视频或整套合集改用 `submit --json` 秒回 `job_id`，再用 `wait --job-id <id> --json` 跟踪。

2. **如实汇报 JSON 返回结果（严禁编造）**：
   - `status == "done"`：汇报标题、平台、文件数与总大小、Google Drive 文件夹链接、各文件直链，并确认 `vps_cleaned: true`。
   - `status == "local_required"`：告知微信视频号需使用支持本机微信客户端解密的本地工具处理，远端不硬撞。
   - `status == "upload_failed"`：调用 `retry-upload --job-id <id> --json` 断点补传。
   - `status == "failed"`：如实说明失败原因，若命中登录墙提示用 `sync-cookies` 同步该平台 `cookies.txt`。

3. **首次接入自检**：
   立即运行 `python "<PROJECT_DIR>/local/omni_remote.py" health`，回报体检结果并确认已记住上述规则。
