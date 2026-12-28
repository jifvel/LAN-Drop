# -*- coding: utf-8 -*-
"""LAN Drop v1.2 自动化测试：python -m unittest discover -s tests -v"""
from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import lan_drop  # noqa: E402


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


class TempHomeMixin:
    def make_home(self) -> Path:
        tmp = Path(tempfile.mkdtemp(prefix="landrop-test-", dir=str(ROOT)))
        old = os.environ.get("LANDROP_HOME")
        os.environ["LANDROP_HOME"] = str(tmp / "home")
        self.addCleanup(self._restore_home, tmp, old)
        return tmp

    @staticmethod
    def _restore_home(tmp: Path, old: str | None) -> None:
        if old is None:
            os.environ.pop("LANDROP_HOME", None)
        else:
            os.environ["LANDROP_HOME"] = old
        shutil.rmtree(tmp, ignore_errors=True)


class HttpTestBase(TempHomeMixin, unittest.TestCase):
    token = "0123456789abcdef01234567"
    node = "a" * 32

    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.files = {
            "hello": self.tmp / "hello.txt",
            "chinese": self.tmp / "中文 文件名 & 空格.bin",
            "empty": self.tmp / "empty.dat",
            "unshared": self.tmp / "unshared-secret.txt",
        }
        self.files["hello"].write_bytes(b"Hello, LAN! 0123456789")
        self.files["chinese"].write_bytes(bytes(range(256)) * 4)
        self.files["empty"].write_bytes(b"")
        self.files["unshared"].write_bytes(b"TOP-SECRET-UNSHARED")
        self.state = lan_drop.ShareState(self.node, self.token, "temp", "测试主机", [
            str(self.files["hello"]), str(self.files["chinese"]), str(self.files["empty"]),
        ], slot_id="slot000001")
        self.server = lan_drop.ShareServer(self.state, port_candidates=[0], discovery_port_override=0).start()
        self.port = self.server.port

    def tearDown(self) -> None:
        self.server.stop()

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        body = response.read()
        result = (response.status, {k.lower(): v for k, v in response.getheaders()}, body)
        conn.close()
        return result

    def api_list(self) -> dict:
        status, _headers, body = self.request("GET", f"/api/v1/list?token={self.token}")
        self.assertEqual(status, 200)
        return json.loads(body.decode("utf-8"))


class ShareServerTests(HttpTestBase):
    def test_landing_and_api_require_token(self) -> None:
        for path in ("/", f"/s/{'0' * 24}/", "/api/v1/list", f"/api/v1/list?token={'0' * 24}"):
            status, _headers, _body = self.request("GET", path)
            self.assertEqual(status, 404, path)

    def test_api_lists_only_this_shares_files_without_paths(self) -> None:
        data = self.api_list()
        self.assertEqual(data["app"], "landrop")
        self.assertEqual(data["node"], self.node)
        self.assertEqual(data["mode"], "temp")
        self.assertEqual(data["share_name"], "测试主机")
        self.assertEqual(data["share_id"], "slot000001")
        self.assertEqual(len(data["files"]), 3)
        names = {item["name"] for item in data["files"]}
        self.assertEqual(names, {"hello.txt", "中文 文件名 & 空格.bin", "empty.dat"})
        for item in data["files"]:
            self.assertRegex(item["id"], r"^[0-9a-f]{16}$")
            self.assertEqual(item["mode"], "temp")
            self.assertNotIn("path", item)
        raw = json.dumps(data, ensure_ascii=False)
        self.assertNotIn(str(self.tmp), raw)
        self.assertNotIn("unshared-secret", raw)

    def test_landing_escaped_and_read_only(self) -> None:
        status, headers, body = self.request("GET", f"/s/{self.token}/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", headers["content-type"])
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        text = body.decode("utf-8")
        self.assertIn("测试主机 的共享文件", text)
        self.assertIn("中文 文件名 &amp; 空格.bin", text)
        self.assertIn(f'href="/s/{self.token}/download/', text)
        self.assertNotIn("<form", text.lower())
        self.assertNotIn("<script", text.lower())
        self.assertNotIn("unshared-secret", text)

    def test_full_head_and_range_download(self) -> None:
        item = next(x for x in self.state.public_files() if x["name"] == "hello.txt")
        path = f"/s/{self.token}/download/{item['id']}"
        status, headers, body = self.request("GET", path)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"Hello, LAN! 0123456789")
        self.assertEqual(headers["content-type"], "application/octet-stream")
        self.assertIn("attachment;", headers["content-disposition"])
        self.assertEqual(headers["accept-ranges"], "bytes")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        status, head_headers, head_body = self.request("HEAD", path)
        self.assertEqual((status, head_body), (200, b""))
        self.assertEqual(int(head_headers["content-length"]), 22)
        status, headers, body = self.request("GET", path, {"Range": "bytes=7-10"})
        self.assertEqual((status, body), (206, b"LAN!"))
        self.assertEqual(headers["content-range"], "bytes 7-10/22")
        self.assertEqual(int(headers["content-length"]), 4)
        status, headers, body = self.request("GET", path, {"Range": "bytes=-4"})
        self.assertEqual((status, body), (206, b"6789"))
        status, headers, body = self.request("GET", path, {"Range": "bytes=19-"})
        self.assertEqual((status, body), (206, b"789"))
        for invalid in ("bytes=99-", "bytes=5-2", "bytes=0-1,3-4", "items=0-1", "bytes=-0"):
            status, headers, body = self.request("GET", path, {"Range": invalid})
            self.assertEqual(status, 416, invalid)
            self.assertEqual(headers["content-range"], "bytes */22")
            self.assertEqual(body, b"")

    def test_chinese_filename_header_and_content(self) -> None:
        item = next(x for x in self.state.public_files() if x["name"].startswith("中文"))
        status, headers, body = self.request("GET", f"/s/{self.token}/download/{item['id']}")
        self.assertEqual(status, 200)
        self.assertEqual(body, bytes(range(256)) * 4)
        disposition = headers["content-disposition"]
        self.assertTrue(disposition.isascii())
        self.assertIn("filename*=UTF-8''%E4%B8%AD%E6%96%87", disposition)
        self.assertIn("attachment", disposition)

    def test_empty_file_and_methods(self) -> None:
        item = next(x for x in self.state.public_files() if x["name"] == "empty.dat")
        path = f"/s/{self.token}/download/{item['id']}"
        status, headers, body = self.request("GET", path)
        self.assertEqual((status, body), (200, b""))
        self.assertEqual(headers["content-length"], "0")
        status, _headers, _body = self.request("GET", path, {"Range": "bytes=0-0"})
        self.assertEqual(status, 416)
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            status, headers, _body = self.request(method, path)
            self.assertEqual(status, 405, method)
            self.assertEqual(headers["allow"], "GET, HEAD")
        status, _h, _b = self.request("POST", path)
        self.assertEqual(status, 405)

    def test_guesses_and_traversal_are_rejected(self) -> None:
        secret_id = "f" * 16
        candidates = [
            f"/s/{self.token}/download/{secret_id}",
            f"/s/{self.token}/download/../../unshared-secret.txt",
            f"/s/{self.token}/download/..%2F..%2Funshared-secret.txt",
            f"/s/{self.token}/../../unshared-secret.txt",
            f"/s/{self.token}/download/{secret_id}%00",
            f"/s/{self.token}/download/{secret_id}/extra",
            f"/s/{self.token}/download/{secret_id}?path={urllib.parse.quote(str(self.files['unshared']))}",
        ]
        for path in candidates:
            status, _headers, body = self.request("GET", path)
            self.assertEqual(status, 404, path)
            self.assertNotIn(b"TOP-SECRET", body)

    def test_health_and_live_update(self) -> None:
        status, _headers, body = self.request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertEqual(health["node"], self.node)
        self.assertEqual(health["mode"], "daemon")
        self.assertEqual(health["slots"][0]["id"], "slot000001")
        extra = self.tmp / "新增加.txt"
        extra.write_text("fresh", encoding="utf-8")
        new_state = lan_drop.ShareState(self.node, self.token, "temp", "测试主机", [
            str(self.files["hello"]), str(extra),
        ], slot_id="slot000001")
        self.server.update_state(new_state)
        names = {item["name"] for item in self.api_list()["files"]}
        self.assertEqual(names, {"hello.txt", "新增加.txt"})
        extra.unlink()
        names = {item["name"] for item in self.api_list()["files"]}
        self.assertEqual(names, {"hello.txt"})

    def test_parse_range_unit(self) -> None:
        self.assertEqual(lan_drop._parse_range("bytes=0-0", 10), (0, 0))
        self.assertEqual(lan_drop._parse_range("bytes=2-", 10), (2, 9))
        self.assertEqual(lan_drop._parse_range("bytes=-3", 10), (7, 9))
        self.assertEqual(lan_drop._parse_range("bytes=-30", 10), (0, 9))
        self.assertEqual(lan_drop._parse_range("bytes=5-999", 10), (5, 9))
        for bad in ("bytes=10-", "bytes=8-2", "bytes=a-b", "bytes=", "bytes=--1", "bytes=1-2,4-5"):
            self.assertIsNone(lan_drop._parse_range(bad, 10), bad)


class MultiSlotServerTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.a = self.tmp / "给小王.txt"
        self.b = self.tmp / "给小李.txt"
        self.c = self.tmp / "保密.txt"
        self.a.write_text("for wang", encoding="utf-8")
        self.b.write_text("for li", encoding="utf-8")
        self.c.write_text("secret", encoding="utf-8")
        self.ta, self.tb, self.tc = "1" * 24, "2" * 24, "3" * 24
        self.sa = lan_drop.ShareState("a" * 32, self.ta, "permanent", "给小王", [str(self.a)], slot_id="aaaa000001")
        self.sb = lan_drop.ShareState("a" * 32, self.tb, "temp", "给小李", [str(self.b)], slot_id="bbbb000002")
        self.sc = lan_drop.ShareState("a" * 32, self.tc, "permanent", "保密", [str(self.c)], slot_id="cccc000003",
                                      password_record=lan_drop.make_password_record("open-sesame"))
        self.server = lan_drop.ShareServer([self.sa, self.sb, self.sc], port_candidates=[0], discovery_port_override=0).start()

    def tearDown(self) -> None:
        self.server.stop()

    def get(self, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=4)
        conn.request("GET", path)
        r = conn.getresponse(); body = r.read(); status = r.status; conn.close()
        return status, body

    def test_each_slot_has_independent_link_and_file_list(self) -> None:
        for token, own, foreign in ((self.ta, "给小王.txt", "给小李.txt"), (self.tb, "给小李.txt", "给小王.txt")):
            status, body = self.get(f"/s/{token}/")
            self.assertEqual(status, 200)
            text = body.decode("utf-8")
            self.assertIn(own, text)
            self.assertNotIn(foreign, text)
            status, raw = self.get(f"/api/v1/list?token={token}")
            data = json.loads(raw)
            self.assertEqual([f["name"] for f in data["files"]], [own])
        self.assertEqual(self.get(f"/s/{self.tc}/")[0], 200)  # 密码栏返回解锁页而非文件列表
        self.assertNotIn(b"secret", self.get(f"/api/v1/list?token={self.tc}")[1])

    def test_removing_one_slot_does_not_break_others(self) -> None:
        self.server.update_states([self.sa, self.sc])
        self.assertEqual(self.get(f"/s/{self.tb}/")[0], 404)
        self.assertEqual(self.get(f"/s/{self.ta}/")[0], 200)
        self.assertEqual(self.get(f"/s/{self.tc}/")[0], 200)

    def test_only_public_http_slots_are_discoverable(self) -> None:
        public = self.server.public_discoverable_states()
        self.assertEqual([s.token for s in public], [self.ta, self.tb])


class PasswordProtectionTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.files = [self.tmp / "one.txt", self.tmp / "two.txt"]
        self.files[0].write_text("secret one", encoding="utf-8")
        self.files[1].write_text("secret two", encoding="utf-8")
        self.password = "Correct-Horse-42!"
        self.record = lan_drop.make_password_record(self.password)
        self.token = "abcdefabcdefabcdefabcdef"
        self.state = lan_drop.ShareState("b" * 32, self.token, "permanent", "只给小王", [str(p) for p in self.files],
                                         slot_id="lock000001", password_record=self.record)
        self.server = lan_drop.ShareServer(self.state, port_candidates=[0], discovery_port_override=0).start()
        self.port = self.server.port
        self.item = self.state.public_files()[0]

    def tearDown(self) -> None:
        self.server.stop()

    def req(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse(); raw = r.read(); status = r.status
        hs = {k.lower(): v for k, v in r.getheaders()}; conn.close()
        return status, hs, raw

    def login(self, password: str):
        return self.req("POST", f"/s/{self.token}/unlock", urllib.parse.urlencode({"password": password}).encode())

    def test_password_hash_does_not_store_plaintext(self) -> None:
        self.assertEqual(self.record["algorithm"], "pbkdf2_sha256")
        self.assertGreaterEqual(self.record["iterations"], 200_000)
        self.assertNotIn(self.password, json.dumps(self.record))
        self.assertNotIn(self.password.encode(), bytes.fromhex(self.record["salt"]))
        self.assertTrue(lan_drop.verify_password_record(self.record, self.password))
        self.assertFalse(lan_drop.verify_password_record(self.record, self.password + "x"))

    def test_without_login_no_listing_no_api_no_download(self) -> None:
        status, headers, body = self.req("GET", f"/s/{self.token}/")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("需要访问密码", text)
        self.assertIn(f'action="/s/{self.token}/unlock"', text)
        self.assertNotIn("one.txt", text)
        self.assertNotIn("two.txt", text)
        self.assertIn("form-action 'self'", headers["content-security-policy"])
        self.assertEqual(self.req("GET", f"/api/v1/list?token={self.token}")[0], 404)
        self.assertEqual(self.req("GET", f"/s/{self.token}/download/{self.item['id']}")[0], 404)
        self.assertEqual(self.req("HEAD", f"/s/{self.token}/download/{self.item['id']}")[0], 404)
        self.assertEqual(self.req("GET", f"/s/{self.token}/download/{self.item['id']}", headers={"Cookie": "landrop_auth_x=wrong"})[0], 404)

    def test_correct_password_sets_cookie_and_unlocks_everything(self) -> None:
        status, headers, body = self.login(self.password)
        self.assertEqual(status, 303)
        self.assertEqual(headers["location"], f"/s/{self.token}/")
        cookie_header = headers["set-cookie"]
        self.assertIn("HttpOnly", cookie_header)
        self.assertIn("SameSite=Strict", cookie_header)
        self.assertNotIn("Secure", cookie_header)  # 当前是 HTTP 测试服务
        cookie = cookie_header.split(";", 1)[0]
        status, _h, body = self.req("GET", f"/s/{self.token}/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        text = body.decode("utf-8"); self.assertIn("one.txt", text); self.assertIn("two.txt", text)
        status, _h, raw = self.req("GET", f"/api/v1/list?token={self.token}", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertTrue(json.loads(raw)["protected"])
        status, headers, body = self.req("GET", f"/s/{self.token}/download/{self.item['id']}", headers={"Cookie": cookie})
        self.assertEqual((status, body), (200, b"secret one"))
        self.assertIn("attachment", headers["content-disposition"])

    def test_wrong_password_and_lockout(self) -> None:
        for index in range(5):
            status, headers, body = self.login("wrong-password")
            self.assertEqual(status, 401, index)
            self.assertNotIn("set-cookie", headers)
            self.assertIn("密码不正确", body.decode("utf-8"))
        status, _h, body = self.login(self.password)
        self.assertEqual(status, 429)
        self.assertIn("尝试次数过多", body.decode("utf-8"))


class HttpsEncryptionTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.http_file = self.tmp / "普通.txt"; self.http_file.write_text("plain lane", encoding="utf-8")
        self.tls_file = self.tmp / "加密.txt"; self.tls_file.write_text("tls lane secret", encoding="utf-8")
        self.token_http, self.token_tls = "a" * 24, "b" * 24
        self.password = "tls-pass-888"
        self.http_state = lan_drop.ShareState("c" * 32, self.token_http, "permanent", "普通栏", [str(self.http_file)], slot_id="http000001")
        self.tls_state = lan_drop.ShareState("c" * 32, self.token_tls, "permanent", "加密栏", [str(self.tls_file)],
                                             slot_id="tls0000002", secure=True,
                                             password_record=lan_drop.make_password_record(self.password))
        self.server = lan_drop.ShareServer([self.http_state, self.tls_state], port_candidates=[0],
                                           https_port_candidates=[0], discovery_port_override=0).start()
        self.tls_context = ssl._create_unverified_context()

    def tearDown(self) -> None:
        self.server.stop()

    def req(self, secure: bool, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
        port = self.server.https_port if secure else self.server.port
        conn = (http.client.HTTPSConnection("127.0.0.1", port, timeout=5, context=self.tls_context)
                if secure else http.client.HTTPConnection("127.0.0.1", port, timeout=5))
        h = dict(headers or {})
        if body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=h)
        r = conn.getresponse(); raw = r.read(); status = r.status
        hs = {k.lower(): v for k, v in r.getheaders()}; conn.close()
        return status, hs, raw

    def test_tls_certificate_generated_and_reused(self) -> None:
        self.assertGreater(self.server.https_port, 0)
        self.assertNotEqual(self.server.port, self.server.https_port)
        cert, key = Path(os.environ["LANDROP_HOME"]) / "tls" / "cert.pem", Path(os.environ["LANDROP_HOME"]) / "tls" / "key.pem"
        self.assertTrue(cert.is_file()); self.assertTrue(key.is_file())
        first = cert.read_bytes()
        self.assertIn(b"BEGIN CERTIFICATE", first); self.assertIn(b"BEGIN PRIVATE KEY", key.read_bytes())
        lan_drop.ensure_tls_context()
        self.assertEqual(cert.read_bytes(), first)

    def test_transport_isolation_and_https_content(self) -> None:
        self.assertEqual(self.req(False, "GET", f"/s/{self.token_tls}/")[0], 404)  # 加密栏拒绝降级到 HTTP
        self.assertEqual(self.req(True, "GET", f"/s/{self.token_http}/")[0], 404)  # 普通栏不在 HTTPS 暴露
        self.assertEqual(self.req(False, "GET", f"/api/v1/list?token={self.token_tls}")[0], 404)
        status, _h, body = self.req(True, "GET", f"/s/{self.token_tls}/")
        self.assertEqual(status, 200); self.assertIn("访问密码", body.decode("utf-8"))
        form = urllib.parse.urlencode({"password": self.password}).encode()
        status, headers, _b = self.req(True, "POST", f"/s/{self.token_tls}/unlock", form)
        self.assertEqual(status, 303)
        self.assertIn("Secure", headers["set-cookie"])
        cookie = headers["set-cookie"].split(";", 1)[0]
        status, _h, body = self.req(True, "GET", f"/s/{self.token_tls}/", headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("加密.txt", text); self.assertIn("HTTPS 加密传输", text); self.assertIn("密码保护", text)
        status, _h, raw = self.req(True, "GET", f"/api/v1/list?token={self.token_tls}", headers={"Cookie": cookie})
        data = json.loads(raw); self.assertEqual(status, 200); self.assertTrue(data["secure"]); self.assertEqual(len(data["files"]), 1)
        item = data["files"][0]
        status, headers, body = self.req(True, "GET", f"/s/{self.token_tls}/download/{item['id']}", headers={"Cookie": cookie})
        self.assertEqual((status, body), (200, b"tls lane secret"))
        status, _h, body = self.req(False, "HEAD", f"/s/{self.token_http}/")
        self.assertEqual(status, 200)

    def test_http_health_on_mixed_server(self) -> None:
        status, _h, raw = self.req(False, "GET", "/api/v1/health")
        health = json.loads(raw); self.assertEqual(status, 200)
        self.assertEqual({s["id"] for s in health["slots"]}, {"http000001", "tls0000002"})
        secure_slot = next(s for s in health["slots"] if s["id"] == "tls0000002")
        self.assertTrue(secure_slot["secure"]); self.assertTrue(secure_slot["protected"])
        self.assertEqual(self.req(False, "GET", "/api/v1/list?token=" + "9" * 24)[0], 404)


class DiscoveryTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.file = self.tmp / "发现测试.txt"
        self.file.write_text("discover me", encoding="utf-8")
        self.dport = free_udp_port()
        self.node = "c" * 32
        self.token = "abcdef0123456789abcdef01"
        self.state = lan_drop.ShareState(self.node, self.token, "permanent", "发现主机", [str(self.file)], slot_id="disc000001")
        self.server = lan_drop.ShareServer(self.state, port_candidates=[0],
                                           discovery_port_override=self.dport).start()

    def tearDown(self) -> None:
        self.server.stop()

    def test_udp_announce_and_http_list(self) -> None:
        announces = lan_drop.scan_for_peers(timeout=0.7, dport=self.dport)
        mine = [item for item in announces if item["node"] == self.node]
        self.assertEqual(len(mine), 1, announces)
        self.assertEqual(mine[0]["port"], self.server.port)
        self.assertEqual(mine[0]["tokens"], [self.token])
        self.assertEqual(mine[0]["mode"], "permanent")
        peers = lan_drop.discover_and_fetch(self_node="0" * 32, timeout=0.7, dport=self.dport)
        self.assertEqual(len(peers), 1, peers)
        peer = peers[0]
        self.assertIsNone(peer["error"])
        self.assertEqual(peer["name"], socket.gethostname())  # 局域网设备名来自来源主机，不再用分享栏名称冒充主机
        self.assertEqual(peer["files"][0]["name"], "发现测试.txt")
        self.assertEqual(peer["files"][0]["mode"], "permanent")
        self.assertEqual(peer["files"][0]["url"],
                         f"http://{mine[0]['ip']}:{self.server.port}/s/{self.token}/download/{peer['files'][0]['id']}")
        self.assertEqual(lan_drop.discover_and_fetch(self_node=self.node, timeout=0.7, dport=self.dport), [])

    def test_malformed_udp_queries_are_ignored(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.25)
        try:
            for payload in (b"garbage", b"{}", b'{"app":"landrop","v":1,"type":"query","reply_port":99999,"nonce":"x"}',
                            b'{"app":"landrop","v":1,"type":"query","reply_port":1234,"nonce":"bad nonce!"}'):
                sock.sendto(payload, ("127.0.0.1", self.dport))
            time.sleep(0.1)
            with self.assertRaises(socket.timeout):
                sock.recvfrom(4096)
        finally:
            sock.close()


class MixedDiscoveryVisibilityTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home(); self.dport = free_udp_port()
        files = []
        for name in ("public.txt", "protected.txt", "tls.txt"):
            p = self.tmp / name; p.write_text(name, encoding="utf-8"); files.append(str(p))
        self.node = "e" * 32
        self.public_token = "111111111111111111111111"
        states = [
            lan_drop.ShareState(self.node, self.public_token, "temp", "公开临时栏", [files[0]], slot_id="pub0000001"),
            lan_drop.ShareState(self.node, "2" * 24, "permanent", "密码栏", [files[1]], slot_id="prot000002",
                                password_record=lan_drop.make_password_record("pass1234")),
            lan_drop.ShareState(self.node, "3" * 24, "permanent", "加密栏", [files[2]], slot_id="tls0000003", secure=True),
        ]
        self.server = lan_drop.ShareServer(states, port_candidates=[0], https_port_candidates=[0],
                                           discovery_port_override=self.dport).start()

    def tearDown(self) -> None:
        self.server.stop()

    def test_only_unprotected_http_share_is_announced_and_listed(self) -> None:
        announces = [x for x in lan_drop.scan_for_peers(timeout=0.7, dport=self.dport) if x["node"] == self.node]
        self.assertEqual(len(announces), 1)
        self.assertEqual(announces[0]["tokens"], [self.public_token])
        self.assertEqual(announces[0]["hidden_count"], 2)
        peers = lan_drop.discover_and_fetch(self_node="0" * 32, timeout=0.7, dport=self.dport)
        peer = next(p for p in peers if p["node"] == self.node)
        self.assertEqual([f["name"] for f in peer["files"]], ["public.txt"])
        self.assertEqual(peer["files"][0]["mode"], "temp")
        self.assertEqual(peer["hidden_count"], 2)
        self.assertNotIn("protected.txt", json.dumps(peer, ensure_ascii=False))
        self.assertNotIn("tls.txt", json.dumps(peer, ensure_ascii=False))


class ConfigTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.home = Path(os.environ["LANDROP_HOME"])

    def test_new_config_has_one_draft_temporary_slot(self) -> None:
        cfg = lan_drop.load_config(reset_temporary=True)
        self.assertEqual(cfg["version"], 2)
        self.assertEqual(len(cfg["slots"]), 1)
        self.assertEqual(cfg["slots"][0]["mode"], "temp")
        self.assertFalse(cfg["slots"][0]["enabled"])
        self.assertEqual(cfg["slots"][0]["token"], "")

    def test_explicit_empty_slots_stays_empty_after_deleting_last(self) -> None:
        write_json(self.home / "config.json", {
            "version": 2, "node_id": "d" * 32, "port": 8765, "https_port": 8443,
            "slots": [], "active_slot_id": "", "gui": {"pid": 0, "heartbeat": 0.0},
        })
        cfg = lan_drop.load_config(reset_temporary=True)
        self.assertEqual(cfg["slots"], [])
        self.assertEqual(cfg["active_slot_id"], "")

    def test_migrate_v1_permanent_and_last_files(self) -> None:
        a, b = self.tmp / "old-perm.txt", self.tmp / "old-last.txt"
        a.write_text("a", encoding="utf-8"); b.write_text("b", encoding="utf-8")
        write_json(self.home / "config.json", {
            "version": 1, "node_id": "d" * 32, "token": "1234567890abcdef12345678", "port": 8765,
            "permanent": {"enabled": True, "files": [str(a)]}, "last_files": [str(b)],
        })
        cfg = lan_drop.load_config()
        self.assertEqual(cfg["version"], 2)
        self.assertEqual(len(cfg["slots"]), 2)
        perm, temp = cfg["slots"]
        self.assertEqual((perm["mode"], perm["enabled"], perm["token"], perm["files"]), ("permanent", True, "1234567890abcdef12345678", [str(a)]))
        self.assertEqual((temp["mode"], temp["enabled"], temp["token"], temp["files"]), ("temp", False, "", [str(b)]))
        self.assertEqual(cfg["active_slot_id"], perm["id"])

    def test_reset_temporary_clears_only_temp_runtime_state(self) -> None:
        write_json(self.home / "config.json", {
            "version": 2, "node_id": "d" * 32, "port": 8765, "https_port": 8443,
            "slots": [
                {"id": "aaaa000001", "name": "永久", "mode": "permanent", "files": [], "enabled": True,
                 "token": "a" * 24, "secure": False, "password": None},
                {"id": "bbbb000002", "name": "临时", "mode": "temp", "files": [], "enabled": True,
                 "token": "b" * 24, "secure": False, "password": None},
            ],
            "active_slot_id": "bbbb000002", "gui": {"pid": 1234, "heartbeat": time.time()},
        })
        raw = lan_drop.load_config()
        self.assertTrue(raw["slots"][1]["enabled"]); self.assertEqual(raw["slots"][1]["token"], "b" * 24)
        reset = lan_drop.load_config(reset_temporary=True)
        self.assertTrue(reset["slots"][0]["enabled"]); self.assertEqual(reset["slots"][0]["token"], "a" * 24)
        self.assertFalse(reset["slots"][1]["enabled"]); self.assertEqual(reset["slots"][1]["token"], "")
        self.assertEqual(reset["gui"], {"pid": 0, "heartbeat": 0.0})

    def test_daemon_wanted_slots_uses_heartbeat_for_temp_only(self) -> None:
        cfg = {"gui": {"heartbeat": 1000.0}, "slots": [
            {"id": "p", "mode": "permanent", "enabled": True, "token": "a" * 24},
            {"id": "t", "mode": "temp", "enabled": True, "token": "b" * 24},
        ]}
        self.assertEqual(len(lan_drop.wanted_daemon_slots(cfg, now=1010.0)), 2)
        self.assertEqual([s["id"] for s in lan_drop.wanted_daemon_slots(cfg, now=1000.0 + lan_drop.TEMP_HEARTBEAT_TTL + 1)], ["p"])
        self.assertTrue(lan_drop.daemon_should_run(cfg, now=1000.0 + lan_drop.TEMP_HEARTBEAT_TTL + 1))
        cfg["slots"][0]["enabled"] = False
        self.assertFalse(lan_drop.daemon_should_run(cfg, now=1000.0 + lan_drop.TEMP_HEARTBEAT_TTL + 1))


class DragDropBridgeTests(unittest.TestCase):
    def test_module_no_longer_installs_python_window_proc(self) -> None:
        self.assertFalse(hasattr(lan_drop, "WindowsDropTarget"))
        self.assertFalse(hasattr(lan_drop, "_run_event_loop"))

    @unittest.skipUnless(lan_drop.tk is not None, "需要 tkinter")
    def test_decode_tkdnd_file_list_with_spaces_and_chinese(self) -> None:
        dummy = object.__new__(lan_drop.LanDropApp)
        dummy.root = SimpleNamespace(tk=lan_drop.tk.Tcl())
        raw = "{C:/资料/合同 扫描件.txt} {C:/资料/季度报表.csv}"
        self.assertEqual(lan_drop.LanDropApp._decode_drop_data(dummy, raw),
                         ["C:/资料/合同 扫描件.txt", "C:/资料/季度报表.csv"])
        self.assertEqual(lan_drop.LanDropApp._decode_drop_data(dummy, "{C:/A B/项目 照片.txt}"),
                         ["C:/A B/项目 照片.txt"])
        already_split = ("C:/一.txt", "C:/二 三.txt")
        self.assertEqual(lan_drop.LanDropApp._decode_drop_data(dummy, already_split), list(already_split))

    @unittest.skipUnless(os.name == "nt" and lan_drop.TkinterDnD is not None, "需要 Windows 与 tkinterdnd2")
    def test_native_tkdnd_extension_loads_and_registers_target(self) -> None:
        root = lan_drop.TkinterDnD.Tk()
        try:
            root.withdraw()
            self.assertTrue(root.TkdndVersion)
            root.drop_target_register(lan_drop.DND_FILES)
            root.drop_target_unregister()
        finally:
            root.destroy()


class EmptyShareBarGuiTests(TempHomeMixin, unittest.TestCase):
    @unittest.skipUnless(os.name == "nt" and lan_drop.TkinterDnD is not None,
                         "需要 Windows + tkinterdnd2")
    def test_delete_last_slot_keeps_new_buttons_enabled_and_can_recreate(self) -> None:
        tmp = self.make_home()
        env = {"LANDROP_DISABLE_AUTOSTART": "1", "LANDROP_DISCOVERY_PORT": str(free_udp_port())}
        with mock.patch.dict(os.environ, env):
            root = lan_drop.TkinterDnD.Tk()
            root.withdraw()
            app = lan_drop.LanDropApp(root)
            try:
                app._bootstrap()
                root.update_idletasks()
                self.assertEqual(len(app.slots), 1)
                # 新建一个永久栏
                with mock.patch.object(lan_drop.simpledialog, "askstring", return_value="要删除的永久栏"):
                    app.create_permanent_slot()
                self.assertEqual(len(app.slots), 2)
                self.assertEqual(app.current_slot()["name"], "要删除的永久栏")
                # 删除该栏，再删除最后一个默认栏
                with mock.patch.object(lan_drop.messagebox, "askyesno", return_value=True):
                    app.delete_selected_slot()
                    self.assertEqual(len(app.slots), 1)
                    app.delete_selected_slot()
                root.update_idletasks()
                self.assertEqual(app.slots, [])
                self.assertIsNone(app.current_slot())
                self.assertEqual(app.config["slots"], [])
                self.assertEqual(app.slot_total_label.cget("text"), "0 个分享栏")
                self.assertEqual(app.editor_title.cget("text"), "还没有分享栏")
                # 删光后必须仍能点击「＋ 临时栏 / ＋ 永久栏」重新开始
                self.assertEqual(str(app.btn_new_temp.cget("state")), "normal")
                self.assertEqual(str(app.btn_new_perm.cget("state")), "normal")
                self.assertEqual(str(app.btn_toggle.cget("state")), "disabled")
                self.assertEqual(lan_drop.load_config(reset_temporary=True)["slots"], [])
                with mock.patch.object(lan_drop.simpledialog, "askstring", return_value="重新开始的临时栏"):
                    app.create_temporary_slot()
                root.update_idletasks()
                self.assertEqual(len(app.slots), 1)
                self.assertEqual(app.current_slot()["name"], "重新开始的临时栏")
                self.assertEqual(str(app.btn_new_temp.cget("state")), "normal")
                self.assertEqual(str(app.btn_new_perm.cget("state")), "normal")
                # 重新创建后配置恢复为 1 个临时栏
                saved = lan_drop.load_config(reset_temporary=True)
                self.assertEqual(len(saved["slots"]), 1)
            finally:
                app._on_close()
                shutil.rmtree(tmp, ignore_errors=True)


class FrozenPackagingTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows 专用启动参数")
    def test_frozen_autostart_and_spawn_use_executable_itself(self) -> None:
        exe = str(Path(tempfile.gettempdir()) / "LanDropPortable" / "LAN-Drop.exe")
        with mock.patch.object(lan_drop.sys, "frozen", True, create=True), \
                mock.patch.object(lan_drop.sys, "executable", exe), \
                mock.patch.object(lan_drop.subprocess, "Popen") as popen:
            self.assertTrue(lan_drop.is_frozen())
            self.assertEqual(lan_drop._autostart_command(), f'"{exe}" --daemon')
            lan_drop.spawn_daemon()
            args, kwargs = popen.call_args
            self.assertEqual(args[0], [exe, "--daemon"])
            self.assertEqual(kwargs["cwd"], str(Path(exe).parent))
            self.assertTrue(kwargs["close_fds"])
            self.assertTrue(kwargs["creationflags"] & getattr(subprocess, "DETACHED_PROCESS", 0))


class DaemonIntegrationTests(TempHomeMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.make_home()
        self.home = Path(os.environ["LANDROP_HOME"])
        self.data_dir = self.tmp / "data"; self.data_dir.mkdir()
        self.first, self.second, self.third = self.data_dir / "守护一.txt", self.data_dir / "界面二.txt", self.data_dir / "热加载三.txt"
        self.first.write_text("first", encoding="utf-8"); self.second.write_text("second", encoding="utf-8"); self.third.write_text("third", encoding="utf-8")
        self.port = free_tcp_port()
        self.https_port = free_tcp_port()
        while self.https_port == self.port:
            self.https_port = free_tcp_port()
        self.discovery = free_udp_port()
        self.env = os.environ.copy()
        self.env["LANDROP_HOME"] = str(self.home)
        self.env["LANDROP_DISCOVERY_PORT"] = str(self.discovery)
        self.env["LANDROP_DISABLE_AUTOSTART"] = "1"
        self.perm_token, self.temp_token = "a" * 24, "b" * 24
        self.cfg = {
            "version": 2, "node_id": "d" * 32, "port": self.port, "https_port": self.https_port,
            "slots": [
                {"id": "aaa0000001", "name": "永久资料", "mode": "permanent", "files": [str(self.first)],
                 "enabled": True, "token": self.perm_token, "secure": False, "password": None},
                {"id": "bbb0000002", "name": "临时给小王", "mode": "temp", "files": [str(self.second)],
                 "enabled": True, "token": self.temp_token, "secure": False, "password": None},
            ],
            "active_slot_id": "aaa0000001", "gui": {"pid": 1234, "heartbeat": time.time()},
        }
        write_json(self.home / "config.json", self.cfg)
        self.proc: subprocess.Popen | None = None

    def tearDown(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate(); self.proc.wait(timeout=3)
            except Exception:
                try: self.proc.kill()
                except Exception: pass

    def save_cfg(self) -> None:
        write_json(self.home / "config.json", self.cfg)

    def get_list(self, token: str) -> dict | None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1)
        try:
            conn.request("GET", f"/api/v1/list?token={token}")
            r = conn.getresponse()
            return json.loads(r.read().decode("utf-8")) if r.status == 200 else None
        except OSError:
            return None
        finally:
            conn.close()

    def poll(self, predicate, timeout: float = 7.0):
        deadline = time.monotonic() + timeout
        last = None
        while time.monotonic() < deadline:
            last = predicate()
            if last:
                return last
            time.sleep(0.1)
        return last

    def test_multi_slots_heartbeat_hot_reload_and_clean_shutdown(self) -> None:
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "lan_drop.py"), "--daemon"], env=self.env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        perm = self.poll(lambda: self.get_list(self.perm_token))
        self.assertIsNotNone(perm, "守护进程未提供永久栏")
        self.assertEqual(perm["mode"], "permanent")
        self.assertEqual([f["name"] for f in perm["files"]], ["守护一.txt"])
        temp = self.poll(lambda: self.get_list(self.temp_token))
        self.assertIsNotNone(temp, "守护进程未提供界面临时栏")
        self.assertEqual(temp["mode"], "temp")
        self.assertEqual([f["name"] for f in temp["files"]], ["界面二.txt"])
        self.assertFalse(temp["protected"])
        runtime = json.loads((self.home / "runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(runtime["pid"], self.proc.pid)
        self.assertEqual(runtime["mode"], "daemon")
        self.assertEqual(runtime["port"], self.port)
        self.assertGreater(runtime["https_port"], 0)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=2); conn.request("GET", "/api/v1/health")
        health = json.loads(conn.getresponse().read()); conn.close()
        self.assertEqual({s["id"] for s in health["slots"]}, {"aaa0000001", "bbb0000002"})

        # 永久栏热添加文件，不影响临时栏
        self.cfg["slots"][0]["files"].append(str(self.third)); self.save_cfg()
        changed = self.poll(lambda: (d := self.get_list(self.perm_token)) and len(d["files"]) == 2 and d)
        self.assertEqual({f["name"] for f in (changed or {}).get("files", [])}, {"守护一.txt", "热加载三.txt"})
        self.assertIsNotNone(self.get_list(self.temp_token))

        # 模拟界面崩溃：心跳过期后临时栏自动消失，但永久栏继续服务
        self.cfg["gui"]["heartbeat"] = time.time() - 999
        self.save_cfg()
        gone = self.poll(lambda: self.get_list(self.temp_token) is None, timeout=3.0)
        self.assertTrue(gone, "临时栏应在心跳过期后自动下线")
        self.assertIsNotNone(self.get_list(self.perm_token), "临时栏下线不应影响永久栏")

        # 界面恢复心跳后，同一临时栏重新上线
        self.cfg["gui"]["heartbeat"] = time.time(); self.save_cfg()
        self.assertIsNotNone(self.poll(lambda: self.get_list(self.temp_token), timeout=3.0))

        # 停止所有栏后守护自行退出并清理 runtime
        self.cfg["slots"][0]["enabled"] = False
        self.cfg["slots"][1]["enabled"] = False
        self.save_cfg()
        self.proc.wait(timeout=4)
        self.assertEqual(self.proc.returncode, 0)
        self.assertFalse((self.home / "runtime.json").exists())
        self.assertIsNone(self.get_list(self.perm_token))


if __name__ == "__main__":
    unittest.main(verbosity=2)
