"""Omni-DL 完整回归单元测试：URL 提取、SSRF 防护、参数注入拦截、路径穿越护栏、Markdown 图片重写与平铺命名。"""

from __future__ import annotations

import base64
import io
import json
import sys
import tempfile
import unittest
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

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

    def test_xhs_mobile_fallback_and_rednote_cookie_isolation(self) -> None:
        # 1. rednote.com 属于官方页面域，但严禁携带登录 Cookie
        rednote_url = "https://www.rednote.com/discovery/item/65a1b2c3000000001e099999"
        self.assertTrue(xhs_native.is_official_xhs_page_url(rednote_url))
        self.assertFalse(xhs_native.is_cookie_eligible_xhs_url(rednote_url))

        handler = xhs_native._OfficialOnlyRedirectHandler(xhs_native.is_official_xhs_page_url, "页面")
        orig_req = urllib.request.Request(
            "https://www.xiaohongshu.com/explore/65a1b2c3000000001e099999",
            headers={"Cookie": "web_session=SECRET"},
        )
        next_req = handler.redirect_request(orig_req, None, 302, "Found", {}, rednote_url)
        self.assertIsNotNone(next_req)
        self.assertIsNone(next_req.get_header("Cookie"))

        # 2. 桌面 UA 命中 rednote 登录页（含 __INITIAL_STATE__ 但无笔记数据）时自动回退手机 UA 并用主站 Referer 下媒体
        login_html = (
            "<html><title>登录 - rednote</title>"
            "<script>window.__INITIAL_STATE__={\"global\":{\"lang\":\"zh\"}}</script></html>"
        ).encode("utf-8")
        note_state = {
            "noteData": {
                "data": {
                    "noteData": {
                        "noteId": "65a1b2c3000000001e099999",
                        "title": "测试视频笔记",
                        "desc": "测试正文",
                        "type": "video",
                        "user": {"nickname": "测试作者"},
                        "video": {
                            "consumer": {
                                "originVideoKey": "spectrum/demo_key_123"
                            }
                        },
                    }
                }
            }
        }
        mobile_html = (
            "<html><title>测试视频笔记 - rednote</title>"
            f"<script>window.__INITIAL_STATE__={json.dumps(note_state, ensure_ascii=False)}</script></html>"
        ).encode("utf-8")

        class _FakeResp:
            def __init__(self, final_url: str, data: bytes, content_type: str = "text/html") -> None:
                self._url = final_url
                self._bio = io.BytesIO(data)
                self.headers = {"Content-Type": content_type}

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                return self._bio.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        seen_page_uas: list[str] = []
        seen_media_referers: list[str] = []

        class _FakeOpener:
            def __init__(self, kind: str) -> None:
                self.kind = kind

            def open(self, req: urllib.request.Request, timeout: int = 20):
                ua = req.get_header("User-agent") or ""
                if self.kind == "短链":
                    return _FakeResp(rednote_url + "?xsec_token=DEMO", b"")
                if self.kind == "页面":
                    seen_page_uas.append(ua)
                    if ua == xhs_native.DESKTOP_UA:
                        return _FakeResp("https://www.rednote.com/login?redirectPath=foo", login_html)
                    return _FakeResp(rednote_url + "?xsec_token=DEMO", mobile_html)
                if self.kind == "媒体":
                    seen_media_referers.append(req.get_header("Referer") or "")
                    return _FakeResp(req.full_url, b"FAKE_MOV_BYTES", content_type="video/quicktime")
                raise AssertionError(f"unexpected kind: {self.kind}")

        def _fake_build_opener(*, proxy=None, validator=None, kind="页面", cookiejar=None):
            return _FakeOpener(kind)

        with tempfile.TemporaryDirectory() as td, mock.patch.object(xhs_native, "_build_opener", side_effect=_fake_build_opener):
            res = xhs_native.download_xiaohongshu("https://xhslink.com/o/DemoShort", Path(td))
            self.assertEqual(res["item_id"], "65a1b2c3000000001e099999")
            self.assertEqual(res["title"], "测试视频笔记")
            self.assertEqual(res["content_type"], "video")
            self.assertEqual(seen_page_uas, [xhs_native.DESKTOP_UA, xhs_native.MOBILE_UA])
            self.assertEqual(seen_media_referers, ["https://www.xiaohongshu.com/"])
            self.assertEqual(len(res["files"]), 1)
            self.assertEqual(res["files"][0].suffix, ".mov")

    def test_bilibili_html5_native_fallback_and_domain_guards(self) -> None:
        # 1. 官方域名与重定向安全护栏校验
        self.assertTrue(adapters._is_official_bilibili_page_url("https://b23.tv/DemoBili02"))
        self.assertTrue(adapters._is_official_bilibili_page_url("https://www.bilibili.com/video/BV1DemoTest99"))
        self.assertFalse(adapters._is_official_bilibili_page_url("https://evil-bilibili.com/video/BV1DemoTest99"))
        self.assertTrue(adapters._is_official_bilibili_media_url("https://upos-sz-mirrorcosov.bilivideo.com/upgcxcode/demo.mp4"))
        self.assertFalse(adapters._is_official_bilibili_media_url("https://cdn.evil.example/demo.mp4"))

        redir_handler = adapters._DomainRestrictedRedirectHandler(
            adapters._is_official_bilibili_media_url,
            "媒体",
            cookie_validator=None,
        )
        orig_req = urllib.request.Request(
            "https://upos-sz-mirrorcosov.bilivideo.com/a.mp4",
            headers={"Cookie": "buvid3=SHOULD_STRIP"},
        )
        with mock.patch.object(adapters, "validate_public_url"):
            next_req = redir_handler.redirect_request(
                orig_req, None, 302, "Found", {}, "https://upos-sz-mirrorali.bilivideo.com/b.mp4"
            )
            self.assertIsNotNone(next_req)
            self.assertIsNone(next_req.get_header("Cookie"))
            with self.assertRaises(xhs_native.OfficialDomainError):
                redir_handler.redirect_request(
                    orig_req, None, 302, "Found", {}, "https://evil.example/hijack.mp4"
                )

        # 2. 目标解析（含分 P）
        self.assertEqual(
            adapters._parse_bilibili_target("https://www.bilibili.com/video/BV1DemoTest99?p=2&vd_source=abc"),
            ("BV1DemoTest99", None, 2),
        )
        self.assertEqual(
            adapters._parse_bilibili_target("https://www.bilibili.com/video/BV1DemoTest99"),
            ("BV1DemoTest99", None, 1),
        )

        class _FakeResp:
            def __init__(
                self,
                data: bytes = b"",
                *,
                status: int = 200,
                headers: dict[str, str] | None = None,
                final_url: str = "",
            ) -> None:
                self._bio = io.BytesIO(data)
                self.status = status
                self.headers = headers or {}
                self._url = final_url

            def geturl(self) -> str:
                return self._url

            def read(self, n: int = -1) -> bytes:
                return self._bio.read(n)

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        # 3. 短链跳转到非官方域必须被拦截
        class _EvilShortOpener:
            def open(self, req: urllib.request.Request, timeout: int = 15):
                return _FakeResp(
                    status=302,
                    headers={"Location": "https://evil.example/video/BV1DemoTest99"},
                )

        with (
            mock.patch.object(adapters, "validate_public_url"),
            mock.patch.object(adapters, "_build_bilibili_opener", return_value=_EvilShortOpener()),
        ):
            with self.assertRaises(xhs_native.OfficialDomainError):
                adapters._resolve_bilibili_url("https://b23.tv/BadShort")

        # 4. 完整匿名回退链路：b23.tv 302 -> spi -> view(?p=2) -> html5 playurl(backup_url 切换) -> 流式 mp4
        seen_api_cookies: list[str | None] = []
        seen_media_reqs: list[tuple[str, str | None, str | None]] = []
        seen_playurl_cids: list[str] = []
        fake_mp4 = b"\x00\x00\x00\x18ftypmp42" + b"A" * 2048

        class _FakeBiliOpener:
            def __init__(self, kind: str) -> None:
                self.kind = kind

            def open(self, req: urllib.request.Request, timeout: int = 20):
                u = req.full_url
                if self.kind == "短链":
                    return _FakeResp(
                        status=302,
                        headers={"Location": "https://www.bilibili.com/video/BV1DemoTest99?p=2&share_source=copy"},
                    )
                if self.kind == "API":
                    if "finger/spi" in u:
                        payload = {"code": 0, "data": {"b_3": "B3_DEMO_INFOC", "b_4": "B4_DEMO_VAL"}}
                        return _FakeResp(json.dumps(payload).encode("utf-8"))
                    seen_api_cookies.append(req.get_header("Cookie"))
                    if "web-interface/view" in u:
                        payload = {
                            "code": 0,
                            "data": {
                                "bvid": "BV1DemoTest99",
                                "title": "测试主标题",
                                "owner": {"name": "测试UP主"},
                                "cid": 111,
                                "pages": [
                                    {"page": 1, "cid": 111, "part": "第一集"},
                                    {"page": 2, "cid": 222, "part": "第二集"},
                                ],
                            },
                        }
                        return _FakeResp(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
                    if "player/playurl" in u:
                        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(u).query)
                        seen_playurl_cids.extend(qs.get("cid", []))
                        payload = {
                            "code": 0,
                            "data": {
                                "quality": 64,
                                "format": "mp4720",
                                "durl": [
                                    {
                                        "url": "https://upos-sz-mirrorcosov.bilivideo.com/primary.mp4",
                                        "backup_url": [
                                            "https://upos-sz-mirrorali.bilivideo.com/backup.mp4",
                                        ],
                                    }
                                ],
                            },
                        }
                        return _FakeResp(json.dumps(payload).encode("utf-8"))
                if self.kind == "媒体":
                    seen_media_reqs.append((u, req.get_header("Referer"), req.get_header("Cookie")))
                    if "primary.mp4" in u:
                        raise RuntimeError("模拟主节点超时")
                    return _FakeResp(
                        fake_mp4,
                        headers={"Content-Type": "video/mp4", "Content-Length": str(len(fake_mp4))},
                        final_url=u,
                    )
                raise AssertionError(f"unexpected request: kind={self.kind}, url={u}")

        def _fake_build_bili_opener(*, proxy=None, validator=None, kind="页面", follow_redirects=True, cookie_validator=None):
            return _FakeBiliOpener(kind)

        with (
            tempfile.TemporaryDirectory() as td,
            mock.patch.object(adapters, "validate_public_url"),
            mock.patch.object(adapters, "_build_bilibili_opener", side_effect=_fake_build_bili_opener),
            mock.patch.object(adapters, "_run_ytdlp", side_effect=RuntimeError("HTTP Error 412")),
            mock.patch.object(adapters, "_run_gallery_dl", side_effect=RuntimeError("Unsupported URL")),
        ):
            res = adapters.dispatch_download("https://b23.tv/DemoBili02", "bilibili", Path(td))
            self.assertEqual(res["platform"], "bilibili")
            self.assertEqual(res["item_id"], "BV1DemoTest99")
            self.assertEqual(res["author"], "测试UP主")
            self.assertEqual(res["title"], "测试主标题_P2_第二集")
            self.assertEqual(res["strategy"], "bilibili_html5_native")
            self.assertEqual(res["content_type"], "video")
            self.assertEqual(seen_playurl_cids, ["222"])
            self.assertEqual(seen_api_cookies, ["buvid3=B3_DEMO_INFOC; buvid4=B4_DEMO_VAL"] * 2)
            self.assertEqual(len(seen_media_reqs), 2)
            self.assertEqual(seen_media_reqs[1][1], "https://www.bilibili.com/")
            self.assertIsNone(seen_media_reqs[1][2])
            self.assertEqual(len(res["files"]), 1)
            self.assertEqual(res["files"][0].read_bytes(), fake_mp4)


if __name__ == "__main__":
    unittest.main()
