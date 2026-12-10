"""Omni-DL 完整回归单元测试：URL 提取、SSRF 防护、参数注入拦截、路径穿越护栏、Markdown 图片重写与平铺命名。"""

from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "remote"))
sys.path.insert(0, str(ROOT / "local"))

from app import adapters, archive, cli, xhs_native  # noqa: E402
from app.naming import build_flat_prefix, plan_flat_filenames, sanitize_ext  # noqa: E402
from app.url_router import (  # noqa: E402
    UnsafeUrlError,
    detect_platform,
    extract_url_from_text,
    normalize_input_url,
    validate_public_url,
)
import omni_remote  # noqa: E402


class TestOmniCore(unittest.TestCase):
    def test_extract_url_from_share_texts(self) -> None:
        xhs = "秋日穿搭分享 http://xhslink.com/o/DemoShort01 复制本条信息，打开【小红书】App查看！"
        self.assertEqual(extract_url_from_text(xhs), "http://xhslink.com/o/DemoShort01")

        xhs_token = "好物推荐 https://www.xiaohongshu.com/explore/65a1b2c3000000001e012345?xsec_token=DEMO_TOKEN&xsec_source=pc_feed@小红书App"
        self.assertEqual(
            extract_url_from_text(xhs_token),
            "https://www.xiaohongshu.com/explore/65a1b2c3000000001e012345?xsec_token=DEMO_TOKEN&xsec_source=pc_feed",
        )

        dy = "4.89 复制打开抖音，看看【测试作品】 https://v.douyin.com/DemoCode/ 02/11"
        self.assertEqual(extract_url_from_text(dy), "https://v.douyin.com/DemoCode/")

        bili = "【4K画质】演示视频 https://b23.tv/DemoBili"
        self.assertEqual(extract_url_from_text(bili), "https://b23.tv/DemoBili")

    def test_detect_platforms_and_normalize(self) -> None:
        cases = {
            "https://youtu.be/dQw4w9WgXcQ": "youtube",
            "https://www.bilibili.com/video/BV1xx411c7mD": "bilibili",
            "https://v.douyin.com/abc123/": "douyin",
            "https://www.xiaohongshu.com/explore/65a1b2c3": "xiaohongshu",
            "https://x.com/user/status/123456": "twitter",
            "https://www.fixupx.com/user/status/123456": "twitter",
            "https://www.instagram.com/p/DemoPost/": "instagram",
            "https://www.tiktok.com/@demo/video/123": "tiktok",
            "https://mp.weixin.qq.com/s/DemoArticle": "wechat_article",
            "https://weixin.qq.com/sph/DemoChannel": "wechat_channels",
            "https://open.spotify.com/track/4cOdK2wGLETKBW3PvgPWqT": "spotify",
            "https://www.pixiv.net/artworks/123456": "pixiv",
            "https://www.reddit.com/r/python/comments/abc/title/": "reddit",
            "https://weibo.com/12345/DemoWeibo": "weibo",
            "https://zhuanlan.zhihu.com/p/123456": "zhihu",
            "https://example.com/files/sample.mp4": "direct",
            "https://example.com/blog/post-1": "generic",
        }
        for url, expected in cases.items():
            self.assertEqual(detect_platform(url), expected, msg=url)

        self.assertEqual(normalize_input_url("https://www.fixupx.com/foo/status/1"), "https://x.com/foo/status/1")

    def test_ssrf_guard(self) -> None:
        blocked = [
            "http://127.0.0.1:4416/ping",
            "http://localhost/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/secret",
            "http://100.64.0.1/internal",
            "http://100.100.100.200/latest/meta-data/",
            "http://2130706433/",
            "http://127.1/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://[::ffff:127.0.0.1]/",
            "http://192.168.1.1/",
            "http://[::1]/",
            "file:///etc/passwd",
        ]
        for u in blocked:
            with self.assertRaises(UnsafeUrlError, msg=u):
                validate_public_url(u, resolve_dns=False)
        validate_public_url("https://93.184.216.34/video.mp4", resolve_dns=False)

    def test_flat_naming_and_subtitles(self) -> None:
        cst = timezone(timedelta(hours=8))
        ts = datetime(2026, 12, 11, 3, 30, 0, tzinfo=cst)
        prefix = build_flat_prefix("xiaohongshu", "秋日/林荫道：拍照攻略！", "65a1b2c300001", "https://example.com/1", ts=ts)
        self.assertTrue(prefix.startswith("20261211_033000_xhs_秋日_林荫道：拍照攻略！_"))
        self.assertEqual(sanitize_ext(".mp4%2f.."), ".bin")

        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            single = d / "a.mp4"
            single.write_bytes(b"1234")
            self.assertEqual(plan_flat_filenames([single], prefix)[0][1], f"{prefix}.mp4")

            img1 = d / "i1.jpg"
            img2 = d / "i2.png"
            live1 = d / "live_01.mp4"
            art = d / "article.md"
            cap = d / "caption.txt"
            sub = d / "clip.zh-Hans.vtt"
            for f in (img1, img2, live1, art, cap, sub):
                f.write_bytes(b"data")
            planned = plan_flat_filenames(
                [img1, img2, live1, art, cap, sub],
                prefix,
                role_hints={img1: "image", img2: "image", live1: "live", art: "article", cap: "caption"},
            )
            names = [n for _, n in planned]
            self.assertEqual(
                names,
                [
                    f"{prefix}_01.jpg",
                    f"{prefix}_02.png",
                    f"{prefix}_live_01.mp4",
                    f"{prefix}_正文.md",
                    f"{prefix}_文案.txt",
                    f"{prefix}_sub_zh-Hans.vtt",
                ],
            )

    def test_wechat_md_image_rewrite_no_substring_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            md = d / "article.md"
            i1 = d / "1.jpg"
            i11 = d / "11.jpg"
            i01 = d / "01.jpg"
            for f in (i1, i11, i01):
                f.write_bytes(b"img")
            md.write_text(
                "正文提到 1.jpg 不应被改动。\n"
                "![a](./images/1.jpg)\n"
                "![b](/tmp/omni-dl/job_demo/wechat/images/11.jpg)\n"
                '<img src="images/01.jpg" />\n'
                "![ext](https://example.com/1.jpg)\n",
                encoding="utf-8",
            )
            planned = [
                (md, "20261211_wxart_demo_正文.md"),
                (i1, "20261211_wxart_demo_01.jpg"),
                (i11, "20261211_wxart_demo_02.jpg"),
                (i01, "20261211_wxart_demo_03.jpg"),
            ]
            cli.rewrite_wechat_md_image_links(planned)
            out = md.read_text(encoding="utf-8")
            self.assertIn("正文提到 1.jpg 不应被改动。", out)
            self.assertIn("![a](20261211_wxart_demo_01.jpg)", out)
            self.assertIn("![b](20261211_wxart_demo_02.jpg)", out)
            self.assertIn('<img src="20261211_wxart_demo_03.jpg" />', out)
            self.assertIn("![ext](https://example.com/1.jpg)", out)

    def test_security_validations_and_cli_parsing(self) -> None:
        # 1. --host 放在子命令前与后均能解析
        parser = omni_remote.build_parser()
        a1 = parser.parse_args(["--host", "demo-vps", "grab", "https://example.com"])
        a2 = parser.parse_args(["grab", "--host", "demo-vps", "https://example.com"])
        self.assertEqual(a1.host, "demo-vps")
        self.assertEqual(a2.host, "demo-vps")

        # 2. SSH 选项注入（`-` 开头）与远端 `--` 选项终止符
        with self.assertRaises(SystemExit):
            omni_remote._resolve_vps_host("-Fevil.conf")
        with self.assertRaises(SystemExit):
            omni_remote._resolve_vps_ctl("relative/path")
        b64 = base64.b64encode(b"-h --proxy=http://evil https://example.com").decode("ascii")
        rcmd = omni_remote._build_remote_cmd("/opt/omni-dl/bin/omnidl", ["grab"], b64_input=b64)
        self.assertIn(' -- "$OMNI_INPUT"', rcmd)

        # 3. rclone remote 与 folder 注入拦截
        with self.assertRaises(ValueError):
            archive.validate_rclone_remote(":local")
        with self.assertRaises(ValueError):
            archive.validate_rclone_remote("--config=/tmp/x")
        with self.assertRaises(ValueError):
            archive.validate_remote_folder("../etc")
        with self.assertRaises(ValueError):
            archive.validate_remote_folder("")
        self.assertEqual(archive.validate_rclone_remote("gdrive:"), "gdrive")
        self.assertEqual(archive.validate_remote_folder("MyDownloads"), "MyDownloads")

        # 4. job_id 路径穿越拦截
        for bad_id in ("../secret", "a/b", "job.json", ""):
            with self.assertRaises(ValueError):
                cli.validate_job_id(bad_id)

        # 5. 浏览器 Cookie 按平台域名白名单过滤（必须保留 #HttpOnly_ 登录核心 Cookie，同时剔除无关站点 #HttpOnly_）
        raw_ck = (
            "# Netscape HTTP Cookie File\n"
            ".bank.example.com\tTRUE\t/\tTRUE\t0\tsess\tSECRET\n"
            "#HttpOnly_.bank.example.com\tTRUE\t/\tTRUE\t0\tbank_auth\tTOPSECRET\n"
            ".xiaohongshu.com\tTRUE\t/\tTRUE\t0\ta1\tPUBLIC123\n"
            "#HttpOnly_.xiaohongshu.com\tTRUE\t/\tTRUE\t0\tweb_session\tOK123\n"
        ).encode("utf-8")
        filtered = omni_remote.filter_netscape_cookies_for_platform(raw_ck, "xiaohongshu").decode("utf-8")
        self.assertIn("xiaohongshu.com", filtered)
        self.assertIn("#HttpOnly_.xiaohongshu.com", filtered)
        self.assertIn("web_session", filtered)
        self.assertNotIn("bank.example.com", filtered)
        self.assertNotIn("TOPSECRET", filtered)

        # YouTube Cookie 仅允许 youtube.com / youtu.be 及精确 google.com / accounts.google.com，绝不误传 mail/drive 子域
        raw_yt = (
            "# Netscape HTTP Cookie File\n"
            "#HttpOnly_.youtube.com\tTRUE\t/\tTRUE\t0\tHSID\tYT_OK\n"
            "#HttpOnly_accounts.google.com\tFALSE\t/\tTRUE\t0\tLSID\tACC_OK\n"
            "#HttpOnly_mail.google.com\tFALSE\t/\tTRUE\t0\tGMAIL\tNO_LEAK\n"
            ".drive.google.com\tTRUE\t/\tTRUE\t0\tGDRIVE\tNO_LEAK2\n"
        ).encode("utf-8")
        yt_filtered = omni_remote.filter_netscape_cookies_for_platform(raw_yt, "youtube").decode("utf-8")
        self.assertIn("YT_OK", yt_filtered)
        self.assertIn("ACC_OK", yt_filtered)
        self.assertNotIn("NO_LEAK", yt_filtered)

        # 6. 代理凭据脱敏、小红书 Cookie 仅限 HTTPS 官方主站、微信视频号显式异常
        self.assertEqual(cli.redact_secrets("err http://alice:pwd123@proxy:8080"), "err http://***:***@proxy:8080")
        self.assertFalse(xhs_native.is_cookie_eligible_xhs_url("http://xhslink.com/o/abc"))
        self.assertFalse(xhs_native.is_cookie_eligible_xhs_url("https://sns-video-bd.xhscdn.com/a.mp4"))
        self.assertTrue(xhs_native.is_cookie_eligible_xhs_url("https://www.xiaohongshu.com/explore/123"))

        with tempfile.TemporaryDirectory() as td:
            outside = Path(td) / "outside_dir"
            outside.mkdir()
            with self.assertRaises(ValueError):
                archive.cleanup_temp_dir(outside)
            with self.assertRaises(adapters.LocalRequiredError):
                adapters.dispatch_download("https://weixin.qq.com/sph/Demo", "wechat_channels", Path(td))

        # 7. 提取最末 JSON（容忍 MOTD 含 `{` 杂音）
        noisy = 'Welcome {motd}\n{"status": "done", "ok": true}\n'
        self.assertEqual(omni_remote._extract_last_json_object(noisy), {"status": "done", "ok": True})


if __name__ == "__main__":
    unittest.main()
