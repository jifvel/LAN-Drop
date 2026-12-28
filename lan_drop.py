#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""LAN Drop · 局域网闪传

纯标准库实现：
  * 临时共享：当前界面进程内置 HTTP 文件服务，停止或关闭窗口即失效。
  * 永久共享：独立后台守护进程提供 HTTP 服务，保存文件列表并注册 Windows 登录自启。
  * 局域网发现：UDP 广播查询 -> 在线节点单播应答 -> HTTP 拉取该节点的只读文件列表。

运行：python lan_drop.py
后台：python lan_drop.py --daemon
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import html
import ipaddress
import json
import os
import queue
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    import tkinter as tk
    from tkinter import filedialog, font as tkfont, messagebox, simpledialog, ttk
except ImportError:  # 后台守护只依赖标准库，不依赖 Tk
    tk = None  # type: ignore[assignment]
    filedialog = messagebox = simpledialog = ttk = tkfont = None  # type: ignore[assignment]

try:
    # TkDND 在 Tcl/Tk 的 C 扩展层处理 OLE 拖放，不把 ctypes WNDPROC 回调
    # 注入 Tk 主循环（真实拖放时该路径会在 Python 3.15 触发 GIL 致命错误）。
    from tkinterdnd2 import COPY as DND_COPY, DND_FILES, TkinterDnD
except ImportError:  # 缺少 tkinterdnd2 时仍可用“选择文件”和临时/永久共享
    TkinterDnD = None  # type: ignore[assignment]
    DND_COPY = "copy"
    DND_FILES = "DND_Files"

APP_ID = "landrop"
APP_VERSION = "1.2.2"
APP_TITLE = "LAN Drop · 局域网闪传"
PROTOCOL_VERSION = 1
DEFAULT_PORT = 8765
DEFAULT_HTTPS_PORT = 8443
PORT_ATTEMPTS = 31
DEFAULT_DISCOVERY_PORT = 38941
PEER_TTL = 12.0
SCAN_INTERVAL = 4.0
TEMP_HEARTBEAT_TTL = 30.0
PASSWORD_ITERATIONS = 210_000
RUNTIME_NAME = "runtime.json"
MAX_RESPONSE_BYTES = 2_000_000
HEX_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")
HEX_SLOT_RE = re.compile(r"^[0-9a-f]{8,32}$")
HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")
HEX_FILE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")

_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


# ---------------------------------------------------------------------------
# 路径、配置与通用工具
# ---------------------------------------------------------------------------

def app_home() -> Path:
    override = os.environ.get("LANDROP_HOME")
    if override:
        home = Path(override).expanduser()
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        home = Path(base) / "LanDrop"
    else:
        base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
        home = Path(base) / "landrop"
    home.mkdir(parents=True, exist_ok=True)
    return home


def config_path() -> Path:
    return app_home() / "config.json"


def runtime_path() -> Path:
    return app_home() / RUNTIME_NAME


def discovery_port() -> int:
    raw = os.environ.get("LANDROP_DISCOVERY_PORT", str(DEFAULT_DISCOVERY_PORT))
    try:
        port = int(raw)
        if 1 <= port <= 65535:
            return port
    except ValueError:
        pass
    return DEFAULT_DISCOVERY_PORT


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    payload = json.dumps(data, ensure_ascii=False, indent=2)
    try:
        tmp.write_text(payload, encoding="utf-8")
        for attempt in range(12):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 11:
                    raise
                time.sleep(0.025)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def new_slot(mode: str = "temp", name: str = "", files: list[str] | None = None) -> dict[str, Any]:
    is_permanent = mode == "permanent"
    return {
        "id": uuid.uuid4().hex[:10],
        "name": clean_label(name, 28) or ("永久分享" if is_permanent else "临时分享"),
        "mode": "permanent" if is_permanent else "temp",
        "files": list(files or []),
        "enabled": False,
        # 永久栏在创建时就固定令牌；临时栏每次开启重新生成，停止或关闭后清空。
        "token": secrets.token_hex(12) if is_permanent else "",
        "secure": False,
        "password": None,
        "created_at": int(time.time()),
    }


def _normalize_password_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    salt = raw.get("salt")
    digest = raw.get("hash")
    iterations = raw.get("iterations")
    if raw.get("algorithm") != "pbkdf2_sha256":
        return None
    if not isinstance(salt, str) or not re.fullmatch(r"[0-9a-f]{32,128}", salt):
        return None
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    if not isinstance(iterations, int) or isinstance(iterations, bool) or not 10_000 <= iterations <= 2_000_000:
        return None
    return {"algorithm": "pbkdf2_sha256", "iterations": iterations, "salt": salt, "hash": digest}


def make_password_record(password: str) -> dict[str, Any]:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS)
    return {
        "algorithm": "pbkdf2_sha256", "iterations": PASSWORD_ITERATIONS,
        "salt": salt.hex(), "hash": digest.hex(),
    }


def verify_password_record(record: dict[str, Any] | None, password: str) -> bool:
    if not record:
        return False
    try:
        salt = bytes.fromhex(record["salt"])
        expected = bytes.fromhex(record["hash"])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(record["iterations"]))
        return hmac.compare_digest(actual, expected)
    except (KeyError, ValueError, TypeError):
        return False


def _new_config() -> dict[str, Any]:
    first = new_slot("temp", "临时分享")
    return {
        "version": 2,
        "node_id": uuid.uuid4().hex,
        "port": DEFAULT_PORT,
        "https_port": DEFAULT_HTTPS_PORT,
        "slots": [first],
        "active_slot_id": first["id"],
        "gui": {"pid": 0, "heartbeat": 0.0},
    }


def _normalize_slots(raw_slots: list[Any], reset_temporary: bool) -> list[dict[str, Any]]:
    slots: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    used_tokens: set[str] = set()
    for index, raw in enumerate(raw_slots[:80]):
        if not isinstance(raw, dict):
            continue
        mode = "permanent" if raw.get("mode") == "permanent" else "temp"
        slot = new_slot(mode, clean_label(raw.get("name"), 28) or
                        (f"永久分享 {index + 1}" if mode == "permanent" else f"临时分享 {index + 1}"))
        sid = raw.get("id")
        if isinstance(sid, str) and HEX_SLOT_RE.match(sid) and sid not in used_ids:
            slot["id"] = sid
        while slot["id"] in used_ids:
            slot["id"] = uuid.uuid4().hex[:10]
        used_ids.add(slot["id"])
        files = raw.get("files")
        if isinstance(files, list):
            slot["files"] = [p for p in files if isinstance(p, str)]
        slot["secure"] = bool(raw.get("secure", False))
        slot["password"] = _normalize_password_record(raw.get("password"))
        slot["enabled"] = bool(raw.get("enabled", False)) if mode == "permanent" else (
            False if reset_temporary else bool(raw.get("enabled", False)))
        token = raw.get("token")
        token = token.lower() if isinstance(token, str) and HEX_TOKEN_RE.match(token) else ""
        if mode == "permanent":
            if not token or token in used_tokens:
                token = secrets.token_hex(12)
            slot["token"] = token
            used_tokens.add(token)
        else:
            if reset_temporary or not slot["enabled"]:
                slot["enabled"] = False
                slot["token"] = ""
            else:
                if not token or token in used_tokens:
                    token = secrets.token_hex(12)
                slot["token"] = token
                used_tokens.add(token)
        if isinstance(raw.get("created_at"), (int, float)):
            slot["created_at"] = int(raw["created_at"])
        slots.append(slot)
    return slots


def load_config(reset_temporary: bool = False) -> dict[str, Any]:
    """读取并校验 v2 配置；自动迁移 v1。损坏时回退为新配置，不修改磁盘。

    reset_temporary=True 仅供界面启动时调用：上次异常退出遗留的临时分享
    必须失效并换新令牌。后台守护使用默认值，以便读取界面刚启用的临时栏。
    """
    raw = _read_json(config_path())
    if not isinstance(raw, dict):
        raw = {}
    cfg = _new_config()
    node = raw.get("node_id")
    if isinstance(node, str) and HEX_ID_RE.match(node):
        cfg["node_id"] = node
    port = raw.get("port")
    if isinstance(port, int) and not isinstance(port, bool) and 1024 <= port <= 65000:
        cfg["port"] = port
    https_port = raw.get("https_port")
    if isinstance(https_port, int) and not isinstance(https_port, bool) and 1024 <= https_port <= 65000:
        cfg["https_port"] = https_port

    raw_slots = raw.get("slots")
    if isinstance(raw_slots, list):
        slots = _normalize_slots(raw_slots, reset_temporary)
    else:
        # ---- v1 → v2：旧永久清单迁为独立永久栏，旧最近列表迁为草稿临时栏 ----
        slots = []
        perm = raw.get("permanent") if isinstance(raw.get("permanent"), dict) else {}
        perm_files = [p for p in (perm.get("files") or []) if isinstance(p, str)] if isinstance(perm.get("files"), list) else []
        last_files = [p for p in (raw.get("last_files") or []) if isinstance(p, str)] if isinstance(raw.get("last_files"), list) else []
        legacy_token = raw.get("token") if isinstance(raw.get("token"), str) and HEX_TOKEN_RE.match(raw.get("token", "")) else ""
        if perm.get("enabled") and perm_files:
            slot = new_slot("permanent", "永久分享", perm_files)
            slot["enabled"] = True
            if legacy_token:
                slot["token"] = legacy_token.lower()
            slots.append(slot)
            if last_files and [os.path.normcase(p) for p in last_files] != [os.path.normcase(p) for p in perm_files]:
                slots.append(new_slot("temp", "临时分享", last_files))
        elif last_files:
            slots.append(new_slot("temp", "临时分享", last_files))
        if not slots:
            first = new_slot("temp", "临时分享")
            slots.append(first)
        slots = _normalize_slots(slots, reset_temporary)
        cfg["slots"] = slots or [new_slot("temp", "临时分享")]
        cfg["active_slot_id"] = cfg["slots"][0]["id"]

    if isinstance(raw_slots, list):
        # 明确保存的空列表代表用户删光了所有栏，必须保持为空；只有全新安装才给默认草稿栏。
        cfg["slots"] = slots
        active = raw.get("active_slot_id")
        if isinstance(active, str) and any(s["id"] == active for s in cfg["slots"]):
            cfg["active_slot_id"] = active
        else:
            cfg["active_slot_id"] = cfg["slots"][0]["id"] if cfg["slots"] else ""
    gui = raw.get("gui") if isinstance(raw.get("gui"), dict) else {}
    heartbeat = gui.get("heartbeat", 0.0)
    cfg["gui"] = {
        "pid": int(gui.get("pid", 0)) if isinstance(gui.get("pid"), int) else 0,
        "heartbeat": float(heartbeat) if isinstance(heartbeat, (int, float)) else 0.0,
    }
    if reset_temporary:
        cfg["gui"] = {"pid": 0, "heartbeat": 0.0}
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    _atomic_write_json(config_path(), cfg)


def normalize_files(paths: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for raw in paths:
        try:
            path = os.path.abspath(os.fspath(raw))
        except (TypeError, ValueError, OSError):
            continue
        if not os.path.isfile(path):
            continue
        key = os.path.normcase(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(path)
    return out


def clean_label(value: Any, limit: int = 120) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join((" " if ord(ch) < 32 or ord(ch) == 127 else ch) for ch in value)
    return cleaned.strip()[:limit]


def human_size(num: int | float) -> str:
    size = float(max(0, num))
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def get_lan_ips() -> list[str]:
    """返回本机可用于局域网访问的 IPv4，默认路由出口地址排第一。"""
    ordered: list[str] = []
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            ordered.append(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ordered.append(str(info[4][0]))
    except OSError:
        pass
    out: list[str] = []
    for ip in ordered:
        try:
            addr = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
            continue
        if ip not in out:
            out.append(ip)
    return out


# ---------------------------------------------------------------------------
# 共享状态与页面
# ---------------------------------------------------------------------------

class ShareState:
    def __init__(self, node_id: str, token: str, mode: str, display_name: str,
                 paths: list[str], pid: int | None = None, *, slot_id: str = "",
                 secure: bool = False, password_record: dict[str, Any] | None = None,
                 host_name: str | None = None) -> None:
        self.node_id = node_id
        self.token = token
        self.mode = mode
        self.display_name = clean_label(display_name, 80) or "LAN Drop 设备"
        self.slot_id = clean_label(slot_id, 40)
        self.secure = bool(secure)
        self.password_record = _normalize_password_record(password_record)
        self.host_name = clean_label(host_name or socket.gethostname(), 80)
        self.pid = os.getpid() if pid is None else pid
        self._auth_lock = threading.Lock()
        self._auth_events: dict[str, list[float]] = {}
        self._auth_locked_until: dict[str, float] = {}
        self.files: list[dict[str, str]] = []
        self.by_id: dict[str, dict[str, str]] = {}
        seen: set[str] = set()
        for raw in paths:
            try:
                path = os.path.abspath(os.fspath(raw))
            except (TypeError, ValueError, OSError):
                continue
            key = os.path.normcase(path)
            if key in seen:
                continue
            seen.add(key)
            digest = hashlib.sha256((node_id + "\0" + key).encode("utf-8", "surrogatepass")).hexdigest()[:16]
            name = clean_label(os.path.basename(path.rstrip("\\/")), 240) or "download.bin"
            item = {"id": digest, "path": path, "name": name}
            if digest in self.by_id:
                # 极端哈希前缀碰撞：用完整摘要重新派生，绝不覆盖映射。
                digest = hashlib.sha256((node_id + "\1" + key).encode("utf-8", "surrogatepass")).hexdigest()[:16]
                item["id"] = digest
            self.files.append(item)
            self.by_id[digest] = item

    @property
    def is_protected(self) -> bool:
        return bool(self.password_record)

    @property
    def share_name(self) -> str:
        return self.display_name

    def check_password(self, password: str) -> bool:
        return verify_password_record(self.password_record, password)

    def auth_cookie_name(self) -> str:
        return "landrop_auth_" + re.sub(r"[^0-9a-f]", "", self.token.lower())[:12]

    def auth_cookie_value(self) -> str:
        if not self.password_record:
            return ""
        key = bytes.fromhex(self.password_record["hash"])
        message = (self.token + "|" + self.display_name + "|" + self.password_record["hash"]).encode("utf-8")
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def is_authorized(self, cookie_header: str | None) -> bool:
        if not self.is_protected:
            return True
        if not cookie_header:
            return False
        from http.cookies import SimpleCookie
        try:
            jar = SimpleCookie()
            jar.load(cookie_header)
            morsel = jar.get(self.auth_cookie_name())
            return bool(morsel and hmac.compare_digest(morsel.value, self.auth_cookie_value()))
        except Exception:
            return False

    def login_locked(self, client_ip: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        with self._auth_lock:
            return self._auth_locked_until.get(client_ip, 0.0) > now

    def record_login_failure(self, client_ip: str, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        with self._auth_lock:
            events = [t for t in self._auth_events.get(client_ip, []) if now - t < 60.0]
            events.append(now)
            if len(events) >= 5:
                self._auth_locked_until[client_ip] = now + 30.0
                events = []
            self._auth_events[client_ip] = events

    def clear_login_failures(self, client_ip: str) -> None:
        with self._auth_lock:
            self._auth_events.pop(client_ip, None)
            self._auth_locked_until.pop(client_ip, None)

    def public_files(self) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        for item in self.files:
            try:
                info = os.stat(item["path"])
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            result.append({
                "id": item["id"],
                "name": item["name"],
                "size": int(info.st_size),
                "modified": int(info.st_mtime),
            })
        return result


_LANDING_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>%%TITLE%% · LAN Drop</title>
<style>
:root{color-scheme:dark;--bg:#07101e;--card:#0f1c30;--line:#223754;--text:#eef5fb;--muted:#8da3bf;--teal:#2dd4bf;--amber:#fbbf24}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;padding:38px 18px 30px;color:var(--text);font-family:"Segoe UI","Microsoft YaHei UI","PingFang SC",system-ui,sans-serif;background:radial-gradient(900px 480px at 12% -10%,rgba(45,212,191,.17),transparent 62%),radial-gradient(760px 420px at 100% 10%,rgba(96,165,250,.12),transparent 60%),var(--bg)}
.wrap{max-width:820px;margin:0 auto}
.brand{display:flex;align-items:center;gap:11px;margin-bottom:28px;font-weight:700;letter-spacing:.3px}
.mark{width:36px;height:36px;border-radius:11px;display:grid;place-items:center;background:linear-gradient(135deg,#5eead4,#14b8a6);color:#042f2e;font-size:21px;box-shadow:0 8px 26px rgba(45,212,191,.22)}
.brand small{font-weight:500;color:var(--muted);margin-left:2px}
.hero{margin-bottom:22px}
.eyebrow{font-size:12px;letter-spacing:1.8px;color:#5eead4;font-weight:700;margin-bottom:9px}
h1{font-size:clamp(25px,4.4vw,38px);line-height:1.25;margin:0 0 12px;font-weight:700;word-break:break-word}
.sub{display:flex;flex-wrap:wrap;align-items:center;gap:10px;color:var(--muted);font-size:14px}
.badge{padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:.3px}
.badge.temp{color:#99f6e4;background:rgba(45,212,191,.12);border:1px solid rgba(45,212,191,.28)}
.badge.perm{color:#fde68a;background:rgba(251,191,36,.1);border:1px solid rgba(251,191,36,.26)}
.badge.secure{color:#bfdbfe;background:rgba(96,165,250,.12);border:1px solid rgba(96,165,250,.28)}
.badge.lock{color:#fbcfe8;background:rgba(244,114,182,.1);border:1px solid rgba(244,114,182,.26)}
.panel{background:linear-gradient(180deg,rgba(19,36,59,.95),rgba(13,27,46,.96));border:1px solid var(--line);border-radius:20px;overflow:hidden;box-shadow:0 24px 70px rgba(0,0,0,.34)}
.panel-head{display:flex;justify-content:space-between;align-items:center;padding:17px 22px;border-bottom:1px solid var(--line);color:var(--muted);font-size:13px}
.panel-head strong{color:var(--text);font-size:14px}
.file{display:flex;align-items:center;gap:14px;padding:15px 22px;border-bottom:1px solid rgba(34,55,84,.65);transition:background .15s}
.file:last-child{border-bottom:0}
.file:hover{background:rgba(45,212,191,.045)}
.ext{flex:0 0 auto;width:47px;height:47px;border-radius:13px;display:grid;place-items:center;background:#132b43;border:1px solid #214361;color:#7dd3fc;font-size:10px;font-weight:800;letter-spacing:.4px}
.meta{min-width:0;flex:1}
.name{font-size:15px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-bottom:5px}
.detail{font-size:12px;color:var(--muted)}
.dl{flex:0 0 auto;text-decoration:none;color:#042f2e;font-weight:700;font-size:13px;background:linear-gradient(135deg,#5eead4,#2dd4bf);padding:10px 18px;border-radius:11px;box-shadow:0 6px 18px rgba(45,212,191,.16)}
.dl:hover{filter:brightness(1.08)}
.empty{padding:58px 20px;text-align:center;color:var(--muted)}
.empty b{display:block;color:var(--text);font-size:17px;margin-bottom:8px}
footer{display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;padding:17px 4px 0;color:#68809d;font-size:12px;line-height:1.7}
code{font-family:Consolas,"SFMono-Regular",monospace;color:#8da3bf}
@media(max-width:560px){body{padding:24px 12px}.file{padding:13px 15px;gap:11px}.panel-head{padding:14px 16px}.ext{width:40px;height:40px;border-radius:11px}.dl{padding:9px 13px}.detail .when{display:none}}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand"><span class="mark">⇄</span><span>LAN Drop</span><small>局域网闪传</small></div>
  <div class="hero">
    <div class="eyebrow">LAN FILE DROP</div>
    <h1>%%HOST%% 的共享文件</h1>
    <div class="sub"><span class="badge %%MODE_CLASS%%">%%MODE_LABEL%%</span>%%EXTRA_BADGES%%<span>%%COUNT_LABEL%%</span><span>只读分享 · 点击右侧按钮下载</span></div>
  </div>
  <main class="panel">
    <div class="panel-head"><strong>可下载的文件</strong><span>%%TOTAL_SIZE%%</span></div>
    %%ROWS%%
  </main>
  <footer><span>由 LAN Drop 提供 · 仅在当前局域网内有效</span><span>请勿把此链接转发给不受信任的人</span></footer>
</div>
</body>
</html>
"""


def render_landing(state: ShareState) -> bytes:
    files = state.public_files()
    total = sum(int(item["size"]) for item in files)
    rows: list[str] = []
    for item in files:
        name = html.escape(item["name"], quote=True)
        ext = os.path.splitext(item["name"])[1].lstrip(".").upper()[:4] or "FILE"
        ext = html.escape(clean_label(ext, 4) or "FILE", quote=True)
        href = html.escape(f"/s/{state.token}/download/{item['id']}", quote=True)
        when = datetime.fromtimestamp(item["modified"]).strftime("%Y-%m-%d %H:%M")
        rows.append(
            '<div class="file">'
            f'<div class="ext">{ext}</div>'
            f'<div class="meta"><div class="name" title="{name}">{name}</div>'
            f'<div class="detail">{html.escape(human_size(item["size"]))} <span class="when">· {when}</span></div></div>'
            f'<a class="dl" href="{href}" download>下载 ↓</a>'
            '</div>'
        )
    if not rows:
        rows.append('<div class="empty"><b>当前没有可下载的文件</b>文件可能已被移动或移除，请让分享者重新添加。</div>')
    is_perm = state.mode == "permanent"
    page = _LANDING_TEMPLATE
    page = page.replace("%%TITLE%%", html.escape(f"{state.display_name} 的共享文件", quote=False))
    page = page.replace("%%HOST%%", html.escape(state.display_name, quote=False))
    page = page.replace("%%MODE_CLASS%%", "perm" if is_perm else "temp")
    page = page.replace("%%MODE_LABEL%%", "永久共享" if is_perm else "临时共享")
    extras = ""
    if state.secure:
        extras += '<span class="badge secure">HTTPS 加密传输</span>'
    if state.is_protected:
        extras += '<span class="badge lock">密码保护</span>'
    page = page.replace("%%EXTRA_BADGES%%", extras)
    page = page.replace("%%COUNT_LABEL%%", f"{len(files)} 个文件")
    page = page.replace("%%TOTAL_SIZE%%", f"共 {html.escape(human_size(total))}")
    page = page.replace("%%ROWS%%", "".join(rows))
    return page.encode("utf-8")


_UNLOCK_TEMPLATE = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>需要访问密码 · LAN Drop</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(760px 460px at 20% 0%,rgba(45,212,191,.16),transparent 62%),#07101e;color:#eef5fb;font-family:"Segoe UI","Microsoft YaHei UI",system-ui,sans-serif}
.card{width:min(440px,100%);padding:34px;border-radius:22px;background:linear-gradient(180deg,#13243b,#0d1b2e);border:1px solid #223754;box-shadow:0 24px 70px rgba(0,0,0,.36)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;margin-bottom:24px}.mark{width:36px;height:36px;border-radius:11px;display:grid;place-items:center;background:linear-gradient(135deg,#5eead4,#14b8a6);color:#042f2e;font-size:21px}
h1{font-size:25px;margin:0 0 10px}p{color:#8da3bf;line-height:1.7;font-size:14px;margin:0 0 20px}
input[type=password]{width:100%;padding:13px 14px;border-radius:11px;border:1px solid #2a4967;background:#081827;color:#eef5fb;font-size:16px;outline:none}
input[type=password]:focus{border-color:#2dd4bf;box-shadow:0 0 0 3px rgba(45,212,191,.12)}
button{width:100%;margin-top:13px;padding:13px;border:0;border-radius:11px;background:linear-gradient(135deg,#5eead4,#2dd4bf);color:#042f2e;font-weight:800;font-size:15px;cursor:pointer}
.err{color:#fca5a5;background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.25);padding:10px 12px;border-radius:10px;margin-bottom:14px;font-size:13px}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;margin-right:6px;background:rgba(45,212,191,.12);color:#99f6e4}.badge.https{background:rgba(96,165,250,.12);color:#bfdbfe}
</style></head><body><main class="card">
<div class="brand"><span class="mark">⇄</span><span>LAN Drop</span></div>
<h1>%%SHARE%%</h1>
<p>这个分享栏设置了访问密码。请输入分享者告诉你的密码后继续下载。<br><span style="color:#68809d">%%BADGES%%</span></p>
%%ERROR%%
<form method="post" action="/s/%%TOKEN%%/unlock" autocomplete="off">
<input type="password" name="password" placeholder="输入访问密码" autocomplete="current-password" autofocus required>
<button type="submit">解锁并查看文件</button>
</form></main></body></html>
"""


def render_unlock(state: ShareState, error: str = "") -> bytes:
    badges = '<span class="badge">密码保护</span>' + ('<span class="badge https">HTTPS 加密传输</span>' if state.secure else "")
    error_html = f'<div class="err">{html.escape(error)}</div>' if error else ""
    page = (_UNLOCK_TEMPLATE.replace("%%SHARE%%", html.escape(state.share_name, quote=False))
            .replace("%%TOKEN%%", html.escape(state.token, quote=True))
            .replace("%%BADGES%%", badges).replace("%%ERROR%%", error_html))
    return page.encode("utf-8")


# ---------------------------------------------------------------------------
# HTTPS（自签名）与 HTTP 只读文件服务
# ---------------------------------------------------------------------------

def ensure_tls_context() -> ssl.SSLContext:
    """生成/复用自签名证书并返回仅允许 TLS 1.2+ 的服务端上下文。"""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError as exc:
        raise RuntimeError("缺少 cryptography，无法启用 HTTPS 加密传输") from exc
    tls_dir = app_home() / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    cert_path, key_path, meta_path = tls_dir / "cert.pem", tls_dir / "key.pem", tls_dir / "meta.json"
    ips = ["127.0.0.1"] + [ip for ip in get_lan_ips() if ip != "127.0.0.1"]
    now = datetime.now(timezone.utc)
    meta = _read_json(meta_path) or {}
    reuse = False
    try:
        expires = float(meta.get("expires", 0))
        old_ips = set(meta.get("ips", []))
        reuse = (cert_path.is_file() and key_path.is_file() and expires > now.timestamp() + 7 * 86400
                 and old_ips.issuperset(set(ips)))
    except (TypeError, ValueError):
        reuse = False
    if not reuse:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "LAN Drop Local"),
            x509.NameAttribute(NameOID.COMMON_NAME, "LAN Drop Self-Signed"),
        ])
        san_entries: list[Any] = [x509.DNSName("localhost")]
        for ip in ips:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(ip)))
            except ValueError:
                pass
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(private_key.public_key()), critical=False)
        )
        certificate = builder.sign(private_key, hashes.SHA256())
        cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
        key_pem = private_key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(key_pem)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        _atomic_write_json(meta_path, {"ips": ips, "expires": (now + timedelta(days=365)).timestamp()})
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return context


def _parse_range(value: str, size: int) -> tuple[int, int] | None:
    if not value.startswith("bytes=") or "," in value:
        return None
    spec = value[6:].strip()
    if "-" not in spec:
        return None
    left, right = spec.split("-", 1)
    left, right = left.strip(), right.strip()
    try:
        if left == "":
            if not right.isdigit():
                return None
            suffix = int(right)
            if suffix <= 0 or size <= 0:
                return None
            return max(0, size - suffix), size - 1
        if not left.isdigit():
            return None
        start = int(left)
        if start >= size:
            return None
        if right == "":
            return start, size - 1
        if not right.isdigit():
            return None
        end = int(right)
        if end < start:
            return None
        return start, min(end, size - 1)
    except ValueError:
        return None


class ShareHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LanDrop/1.2"
    sys_version = ""
    timeout = 30

    def log_message(self, fmt: str, *args: Any) -> None:  # 不记录含令牌的访问地址
        return

    def _find_state(self, token: str) -> ShareState | None:
        wanted = token.lower()
        for state in self.server.states:
            if hmac.compare_digest(wanted, state.token.lower()):
                return state
        return None

    def _base_headers(self, content_type: str, length: int, extra: dict[str, str] | None = None) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(max(0, length)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra:
            for key, value in extra.items():
                self.send_header(key, value)

    def _send_bytes(self, status: int, body: bytes, content_type: str, head: bool = False,
                    extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self._base_headers(content_type, len(body), extra)
        self.end_headers()
        if not head and body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass

    def _not_found(self, head: bool = False) -> None:
        self._send_bytes(404, b"404 Not Found\n", "text/plain; charset=utf-8", head)

    def _method_not_allowed(self) -> None:
        self._send_bytes(405, b"Method Not Allowed\n", "text/plain; charset=utf-8", False, {"Allow": "GET, HEAD"})

    do_PUT = _method_not_allowed
    do_DELETE = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_OPTIONS = _method_not_allowed

    @staticmethod
    def _page_headers(login: bool = False) -> dict[str, str]:
        form = "; form-action 'self'" if login else "; form-action 'none'"
        return {
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'" + form + "; base-uri 'none'",
            "X-Frame-Options": "DENY",
        }

    def do_GET(self) -> None:
        self._safely_dispatch(False)

    def do_HEAD(self) -> None:
        self._safely_dispatch(True)

    def do_POST(self) -> None:
        try:
            self._dispatch_post()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True
        except Exception:
            self.server.log_exception(traceback.format_exc())
            try:
                self._send_bytes(500, b"500 Internal Server Error\n", "text/plain; charset=utf-8")
            except OSError:
                pass

    def _dispatch_post(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        unlock = re.fullmatch(r"/s/([0-9a-fA-F]{16,128})/unlock/?", parsed.path)
        if not unlock:
            self._method_not_allowed()
            return
        state = self._find_state(unlock.group(1))
        if not state or not state.is_protected:
            self._not_found()
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > 8192:
            self._send_bytes(413, b"413 Payload Too Large\n", "text/plain; charset=utf-8")
            return
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        password = form.get("password", [""])[0]
        client_ip = str(self.client_address[0])
        if state.login_locked(client_ip):
            self._send_bytes(429, render_unlock(state, "尝试次数过多，请 30 秒后再试"),
                             "text/html; charset=utf-8", False, self._page_headers(True))
            return
        if state.check_password(password):
            state.clear_login_failures(client_ip)
            cookie = (f"{state.auth_cookie_name()}={state.auth_cookie_value()}; "
                      f"Path=/s/{state.token}/; Max-Age=43200; HttpOnly; SameSite=Strict")
            if self.server.transport_secure:
                cookie += "; Secure"
            self._send_bytes(303, b"", "text/plain; charset=utf-8", False,
                             {"Location": f"/s/{state.token}/", "Set-Cookie": cookie})
            return
        state.record_login_failure(client_ip)
        self._send_bytes(401, render_unlock(state, "密码不正确，请重试"), "text/html; charset=utf-8",
                         False, self._page_headers(True))

    def _safely_dispatch(self, head: bool) -> None:
        try:
            self._dispatch(head)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError):
            self.close_connection = True
        except Exception:
            self.server.log_exception(traceback.format_exc())
            try:
                self._send_bytes(500, b"500 Internal Server Error\n", "text/plain; charset=utf-8", head)
            except OSError:
                pass

    def _dispatch(self, head: bool) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/api/v1/health":
            # 管理/健康检查必须看到全部活动栏（含只在 HTTPS 端口服务的加密栏）。
            states: list[ShareState] = list(getattr(self.server, "all_states", self.server.states))
            payload = json.dumps({
                "app": APP_ID, "v": PROTOCOL_VERSION, "mode": "daemon",
                "node": getattr(self.server, "node_id", "") or (states[0].node_id if states else ""),
                "pid": os.getpid(), "transport": "https" if self.server.transport_secure else "http",
                "slots": [{
                    "id": s.slot_id, "name": s.share_name, "mode": s.mode, "secure": s.secure,
                    "protected": s.is_protected, "file_count": len(s.public_files()), "token": s.token,
                } for s in states],
            }, ensure_ascii=False).encode("utf-8")
            self._send_bytes(200, payload, "application/json; charset=utf-8", head)
            return

        if path == "/api/v1/list":
            token = urllib.parse.parse_qs(parsed.query).get("token", [""])[0]
            state = self._find_state(token) if token else None
            if not state:
                self._not_found(head)
                return
            if not state.is_authorized(self.headers.get("Cookie")):
                self._not_found(head)
                return
            files = []
            for entry in state.public_files():
                item = dict(entry)
                item.update({"mode": state.mode, "secure": state.secure, "protected": state.is_protected})
                files.append(item)
            payload = json.dumps({
                "app": APP_ID, "v": PROTOCOL_VERSION, "node": state.node_id,
                "name": state.host_name, "share_name": state.share_name,
                "share_id": state.slot_id, "mode": state.mode, "secure": state.secure,
                "protected": state.is_protected, "files": files,
            }, ensure_ascii=False).encode("utf-8")
            self._send_bytes(200, payload, "application/json; charset=utf-8", head)
            return

        landing = re.fullmatch(r"/s/([0-9a-fA-F]{16,128})/?", path)
        if landing:
            state = self._find_state(landing.group(1))
            if not state:
                self._not_found(head)
                return
            if state.is_protected and not state.is_authorized(self.headers.get("Cookie")):
                self._send_bytes(200, render_unlock(state), "text/html; charset=utf-8", head,
                                 self._page_headers(True))
                return
            body = render_landing(state)
            self._send_bytes(200, body, "text/html; charset=utf-8", head, self._page_headers(False))
            return

        download = re.fullmatch(r"/s/([0-9a-fA-F]{16,128})/download/([0-9a-f]{16})/?", path)
        if download:
            token, file_id = download.groups()
            state = self._find_state(token)
            if not state:
                self._not_found(head)
                return
            if state.is_protected and not state.is_authorized(self.headers.get("Cookie")):
                self._not_found(head)
                return
            self._serve_download(state, file_id, head)
            return

        self._not_found(head)

    def _serve_download(self, state: ShareState, file_id: str, head: bool) -> None:
        item = state.by_id.get(file_id)
        if not item:
            self._not_found(head)
            return
        try:
            info = os.stat(item["path"])
            if not stat.S_ISREG(info.st_mode):
                raise FileNotFoundError(item["path"])
        except OSError:
            self._not_found(head)
            return
        size = int(info.st_size)
        start, end = 0, size - 1
        partial = False
        range_header = self.headers.get("Range")
        if range_header:
            parsed_range = _parse_range(range_header.strip(), size)
            if parsed_range is None:
                self.send_response(416)
                self._base_headers("text/plain; charset=utf-8", 0, {"Content-Range": f"bytes */{size}"})
                self.end_headers()
                return
            start, end = parsed_range
            partial = True
        length = max(0, end - start + 1)
        ascii_name = item["name"].encode("ascii", "replace").decode("ascii").replace("\\", "_").replace('"', "'")
        disposition = "attachment; filename=\"{}\"; filename*=UTF-8''{}".format(
            ascii_name, urllib.parse.quote(item["name"], safe="")
        )
        self.send_response(206 if partial else 200)
        extra = {
            "Content-Disposition": disposition,
            "Accept-Ranges": "bytes",
            "Content-Security-Policy": "default-src 'none'; sandbox",
        }
        if partial:
            extra["Content-Range"] = f"bytes {start}-{end}/{size}"
        self._base_headers("application/octet-stream", length, extra)
        self.end_headers()
        if head or length == 0:
            return
        remaining = length
        try:
            with open(item["path"], "rb") as handle:
                handle.seek(start)
                while remaining > 0:
                    chunk = handle.read(min(64 * 1024, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, ssl.SSLError):
            self.close_connection = True


class LanHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = os.name != "nt"  # Windows 上避免 SO_REUSEADDR 造成重复占用
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], states: list[ShareState], *,
                 transport_secure: bool = False, node_id: str = "") -> None:
        self.states = list(states)
        self.all_states = list(states)
        self.transport_secure = bool(transport_secure)
        self.node_id = node_id
        self._log_lock = threading.Lock()
        super().__init__(address, ShareHandler)

    def log_exception(self, text: str) -> None:
        try:
            with self._log_lock:
                log_file = app_home() / "error.log"
                if log_file.exists() and log_file.stat().st_size > 512_000:
                    log_file.write_text("", encoding="utf-8")
                with log_file.open("a", encoding="utf-8") as handle:
                    handle.write(f"[{datetime.now().isoformat(timespec='seconds')}] HTTP handler error\n{text}\n")
        except OSError:
            pass

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError, OSError)):
            return
        super().handle_error(request, client_address)


# ---------------------------------------------------------------------------
# UDP 局域网发现与 HTTP 拉取
# ---------------------------------------------------------------------------

def _make_announce_reply(data: bytes, server: "ShareServer", source_port: int) -> bytes | None:
    try:
        msg = json.loads(data.decode("utf-8"))
        if not isinstance(msg, dict) or msg.get("app") != APP_ID or msg.get("v") != PROTOCOL_VERSION:
            return None
        if msg.get("type") != "query":
            return None
        reply_port = msg.get("reply_port")
        if not isinstance(reply_port, int) or isinstance(reply_port, bool) or not 1 <= reply_port <= 65535:
            return None
        nonce = msg.get("nonce")
        if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
            return None
        # 只通告未加密且未设访问密码的 HTTP 分享栏；HTTPS/密码栏绝不会被局域网列表自动发现。
        states = server.public_discoverable_states()
        tokens = [s.token for s in states]
        modes = {s.mode for s in states}
        mode = next(iter(modes)) if len(modes) == 1 else "mixed"
        first = states[0] if states else None
        reply = {
            "app": APP_ID, "v": PROTOCOL_VERSION, "type": "announce", "nonce": nonce,
            "node": server.node_id, "name": socket.gethostname(), "http_port": server.port,
            "tokens": tokens, "token": first.token if first else "", "mode": mode,
            "file_count": sum(len(s.public_files()) for s in states),
            "hidden_count": len(server.states) - len(states), "pid": os.getpid(),
        }
        return json.dumps(reply, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, UnicodeError):
        return None


class DiscoveryResponder:
    """监听 UDP 广播查询并单播应答；不主动暴露文件，只通告如何拉取列表。"""

    def __init__(self, server: "ShareServer", port: int) -> None:
        self.server = server
        self.port = port
        self.sock: socket.socket | None = None
        self.thread: threading.Thread | None = None
        self.stop_event = threading.Event()

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", self.port))
            sock.settimeout(0.25)
        except OSError:
            sock.close()
            raise
        self.sock = sock
        self.thread = threading.Thread(target=self._run, name="landrop-discovery", daemon=True)
        self.thread.start()

    def _run(self) -> None:
        assert self.sock is not None
        while not self.stop_event.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            reply = _make_announce_reply(data, self.server, addr[1])
            if reply:
                try:
                    self.sock.sendto(reply, (addr[0], addr[1]))
                except OSError:
                    pass

    def stop(self) -> None:
        self.stop_event.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.thread:
            self.thread.join(timeout=1.0)


class ShareServer:
    """统一只读服务：同一端口组同时承载多个分享栏，HTTP 与 HTTPS 端口相互隔离。"""

    def __init__(self, state_or_states: ShareState | list[ShareState],
                 port_candidates: list[int] | None = None, discovery_port_override: int | None = None,
                 bind_host: str = "0.0.0.0", https_port_candidates: list[int] | None = None,
                 always_https: bool = False) -> None:
        self.states: list[ShareState] = list(state_or_states) if isinstance(state_or_states, (list, tuple)) else [state_or_states]
        self.port_candidates = port_candidates or [DEFAULT_PORT + i for i in range(PORT_ATTEMPTS)]
        self.discovery_port_override = discovery_port_override
        self.bind_host = bind_host
        self.always_https = bool(always_https)
        if https_port_candidates is not None:
            self.https_candidates: list[int] | None = list(https_port_candidates)
        elif always_https or any(s.secure for s in self.states):
            self.https_candidates = [DEFAULT_HTTPS_PORT + i for i in range(PORT_ATTEMPTS)]
        else:
            self.https_candidates = None
        self.httpd: LanHTTPServer | None = None
        self.httpsd: LanHTTPServer | None = None
        self.responder: DiscoveryResponder | None = None
        self.threads: list[threading.Thread] = []
        self.port: int = 0
        self.https_port: int = 0
        self._tls_context: ssl.SSLContext | None = None
        self.node_id = self.states[0].node_id if self.states else ""

    def _bind(self, candidates: list[int], states: list[ShareState], secure: bool) -> LanHTTPServer | None:
        last_error: OSError | None = None
        for port in candidates:
            try:
                server = LanHTTPServer((self.bind_host, port), states, transport_secure=secure, node_id=self.node_id)
                if secure:
                    if self._tls_context is None:
                        self._tls_context = ensure_tls_context()
                    server.socket = self._tls_context.wrap_socket(server.socket, server_side=True)
                return server
            except OSError as exc:
                last_error = exc
        if last_error is not None and candidates:
            scheme = "HTTPS" if secure else "HTTP"
            raise OSError(f"{scheme} 端口 {candidates[0]}–{candidates[-1]} 均不可用：{last_error}") from last_error
        return None

    @staticmethod
    def _start_thread(server: LanHTTPServer, name: str) -> threading.Thread:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.15}, name=name, daemon=True)
        thread.start()
        return thread

    def start(self) -> "ShareServer":
        http_states = [s for s in self.states if not s.secure]
        self.httpd = self._bind(self.port_candidates, http_states, False)
        if self.httpd is None:
            raise OSError("没有可用的 HTTP 监听端口")
        self.port = int(self.httpd.server_address[1])
        self.httpd.all_states = list(self.states)
        try:
            if self.https_candidates is not None:
                https_states = [s for s in self.states if s.secure]
                self.httpsd = self._bind(self.https_candidates, https_states, True)
                if self.httpsd is None:
                    raise OSError("没有可用的 HTTPS 监听端口")
                self.https_port = int(self.httpsd.server_address[1])
                self.httpsd.all_states = list(self.states)
        except Exception:
            try:
                self.httpd.server_close()
            except Exception:
                pass
            self.httpd = None
            raise
        self.threads = [self._start_thread(self.httpd, "landrop-http")]
        if self.httpsd is not None:
            self.threads.append(self._start_thread(self.httpsd, "landrop-https"))
        dport = discovery_port() if self.discovery_port_override is None else self.discovery_port_override
        if dport:
            self.responder = DiscoveryResponder(self, dport)
            try:
                self.responder.start()
            except OSError as exc:
                self.stop()
                raise OSError(f"局域网发现端口 UDP {dport} 不可用：{exc}") from exc
        return self

    def public_discoverable_states(self) -> list[ShareState]:
        return [s for s in self.states if s.token and not s.secure and not s.is_protected]

    def update_states(self, states: list[ShareState]) -> None:
        self.states = list(states)
        if self.states:
            self.node_id = self.states[0].node_id
            if self.httpd:
                self.httpd.node_id = self.node_id
        if self.httpd:
            self.httpd.states = [s for s in states if not s.secure]
            self.httpd.all_states = list(states)
        if self.httpsd:
            self.httpsd.states = [s for s in states if s.secure]
            self.httpsd.all_states = list(states)
        elif any(s.secure for s in states):
            if self.https_candidates is None:
                self.https_candidates = [DEFAULT_HTTPS_PORT + i for i in range(PORT_ATTEMPTS)]
            self.httpsd = self._bind(self.https_candidates, [s for s in states if s.secure], True)
            if self.httpsd is not None:
                self.httpsd.all_states = list(states)
                self.https_port = int(self.httpsd.server_address[1])
                self.threads.append(self._start_thread(self.httpsd, "landrop-https"))

    def update_state(self, state: ShareState) -> None:
        """兼容旧调用：用单个分享栏替换当前集合。"""
        self.update_states([state])

    def stop(self) -> None:
        if self.responder:
            self.responder.stop()
            self.responder = None
        for attr in ("httpd", "httpsd"):
            server = getattr(self, attr)
            if server:
                try:
                    server.shutdown()
                except Exception:
                    pass
                try:
                    server.server_close()
                except Exception:
                    pass
                setattr(self, attr, None)
        for thread in self.threads:
            thread.join(timeout=2.0)
        self.threads = []


def broadcast_targets(local_ips: list[str]) -> list[str]:
    targets = {"255.255.255.255", "127.0.0.1"}
    for ip in local_ips:
        parts = ip.split(".")
        if len(parts) == 4 and parts[0] not in ("127", "169"):
            targets.add(".".join(parts[:3] + ["255"]))
    return list(targets)


def scan_for_peers(timeout: float = 0.8, dport: int | None = None,
                   local_ips: list[str] | None = None) -> list[dict[str, Any]]:
    """广播一次发现查询，收集在线节点；自己只收单播应答，不占用固定端口。"""
    dport = discovery_port() if dport is None else dport
    local_ips = get_lan_ips() if local_ips is None else local_ips
    nonce = secrets.token_hex(8)
    found: dict[str, dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", 0))
        query = json.dumps({
            "app": APP_ID, "v": PROTOCOL_VERSION, "type": "query",
            "nonce": nonce, "reply_port": sock.getsockname()[1],
        }, separators=(",", ":")).encode("utf-8")
        for target in broadcast_targets(local_ips):
            for _ in range(2):
                try:
                    sock.sendto(query, (target, dport))
                except OSError:
                    break
            time.sleep(0.015)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(0.03, min(0.15, deadline - time.monotonic())))
            try:
                data, addr = sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                msg = json.loads(data.decode("utf-8"))
            except (ValueError, UnicodeError):
                continue
            if not isinstance(msg, dict) or msg.get("app") != APP_ID or msg.get("v") != PROTOCOL_VERSION:
                continue
            if msg.get("type") != "announce" or msg.get("nonce") != nonce:
                continue
            node = msg.get("node")
            port = msg.get("http_port")
            mode = msg.get("mode")
            if not isinstance(node, str) or not HEX_ID_RE.match(node):
                continue
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                continue
            if mode not in ("temp", "permanent", "mixed"):
                continue
            tokens: list[str] = []
            raw_tokens = msg.get("tokens")
            if isinstance(raw_tokens, list):
                for item in raw_tokens[:80]:
                    if isinstance(item, str) and HEX_TOKEN_RE.match(item):
                        normalized = item.lower()
                        if normalized not in tokens:
                            tokens.append(normalized)
            elif isinstance(msg.get("token"), str) and HEX_TOKEN_RE.match(msg["token"]):
                tokens.append(msg["token"].lower())  # v1.1 兼容
            hidden_count = msg.get("hidden_count")
            hidden_count = hidden_count if isinstance(hidden_count, int) and not isinstance(hidden_count, bool) and hidden_count >= 0 else 0
            if not tokens and hidden_count == 0:
                continue
            found[node] = {
                "node": node, "ip": addr[0], "port": port, "tokens": tokens,
                "token": tokens[0] if tokens else "", "hidden_count": hidden_count,
                "name": clean_label(msg.get("name"), 64) or "LAN Drop 设备",
                "mode": mode if mode in ("temp", "permanent") else "mixed",
            }
    finally:
        sock.close()
    return list(found.values())


def fetch_peer_list(announce: dict[str, Any], timeout: float = 1.4) -> dict[str, Any]:
    """根据通告向对方拉取所有公开分享栏的只读清单；加密/密码栏不会出现在通告里。"""
    node = announce["node"]
    ip = announce["ip"]
    port = int(announce["port"])
    tokens = list(announce.get("tokens") or ([announce["token"]] if announce.get("token") else []))
    base = f"http://{ip}:{port}"
    result: dict[str, Any] = {
        "node": node, "ip": ip, "port": port, "tokens": tokens, "name": announce.get("name", "LAN Drop 设备"),
        "mode": announce.get("mode", "temp"), "hidden_count": int(announce.get("hidden_count", 0)),
        "files": [], "error": None,
    }
    all_files: list[dict[str, Any]] = []
    errors: list[str] = []
    modes: set[str] = set()
    for token in tokens:
        url = f"{base}/api/v1/list?token={urllib.parse.quote(token, safe='')}"
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "LanDrop/1.2"})
            with _DIRECT_OPENER.open(request, timeout=timeout) as response:
                if response.status != 200:
                    raise ValueError(f"HTTP {response.status}")
                raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError("清单过大")
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict) or data.get("app") != APP_ID or data.get("v") != PROTOCOL_VERSION:
                raise ValueError("不是 LAN Drop 节点")
            if data.get("node") != node:
                raise ValueError("节点身份不匹配")
            result["name"] = clean_label(data.get("name"), 64) or result["name"]
            fallback_mode = data.get("mode") if data.get("mode") in ("temp", "permanent") else announce.get("mode", "temp")
            raw_files = data.get("files")
            if not isinstance(raw_files, list):
                continue
            for entry in raw_files[:5000]:
                if not isinstance(entry, dict) or len(all_files) >= 5000:
                    continue
                fid = entry.get("id")
                name = clean_label(entry.get("name"), 240)
                size = entry.get("size")
                modified = entry.get("modified")
                if not isinstance(fid, str) or not HEX_FILE_ID_RE.match(fid) or not name:
                    continue
                if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= 2**63 - 1:
                    continue
                if not isinstance(modified, int) or isinstance(modified, bool):
                    modified = 0
                file_mode = entry.get("mode") if entry.get("mode") in ("temp", "permanent") else fallback_mode
                if file_mode not in ("temp", "permanent"):
                    file_mode = "temp"
                modes.add(file_mode)
                all_files.append({
                    "id": fid, "name": name, "size": size, "modified": modified, "mode": file_mode,
                    "url": f"{base}/s/{token}/download/{fid}", "landing": f"{base}/s/{token}/",
                })
        except (OSError, ValueError, urllib.error.URLError, urllib.error.HTTPError, UnicodeError) as exc:
            errors.append(str(exc) or exc.__class__.__name__)
    result["files"] = all_files
    if modes:
        result["mode"] = next(iter(modes)) if len(modes) == 1 else "mixed"
    if tokens and len(errors) == len(tokens) and not all_files:
        result["error"] = errors[-1]
    return result


def discover_and_fetch(self_node: str | None = None, timeout: float = 0.8,
                       dport: int | None = None) -> list[dict[str, Any]]:
    announces = scan_for_peers(timeout=timeout, dport=dport)
    announces = [item for item in announces if item["node"] != self_node][:32]
    if not announces:
        return []
    results: list[dict[str, Any] | None] = [None] * len(announces)

    def worker(index: int, announce: dict[str, Any]) -> None:
        results[index] = fetch_peer_list(announce)

    threads = [threading.Thread(target=worker, args=(i, a), daemon=True) for i, a in enumerate(announces)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=2.2)
    return [item for item in results if item is not None]


def probe_health(port: int, timeout: float = 0.5) -> dict[str, Any] | None:
    try:
        with _DIRECT_OPENER.open(f"http://127.0.0.1:{port}/api/v1/health", timeout=timeout) as response:
            raw = response.read(65536)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("app") != APP_ID or data.get("v") != PROTOCOL_VERSION:
            return None
        return data
    except (OSError, ValueError, urllib.error.URLError, UnicodeError):
        return None


# ---------------------------------------------------------------------------
# 永久守护进程、启动注册
# ---------------------------------------------------------------------------

def daemon_log(message: str) -> None:
    try:
        path = app_home() / "daemon.log"
        if path.exists() and path.stat().st_size > 256_000:
            path.write_text("", encoding="utf-8")
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"[{datetime.now().isoformat(timespec='seconds')}] {message}\n")
    except OSError:
        pass


def read_runtime() -> dict[str, Any] | None:
    raw = _read_json(runtime_path())
    return raw if isinstance(raw, dict) else None


def get_daemon_health() -> dict[str, Any] | None:
    runtime = read_runtime()
    if not runtime:
        return None
    port = runtime.get("port")
    pid = runtime.get("pid")
    node = runtime.get("node_id")
    if not isinstance(port, int) or not isinstance(pid, int) or not isinstance(node, str):
        return None
    health = probe_health(port)
    if not health:
        return None
    if health.get("mode") not in ("daemon", "permanent") or health.get("node") != node or health.get("pid") != pid:
        return None
    runtime = dict(runtime)
    runtime["mode"] = "daemon"
    runtime["slots"] = health.get("slots", [])
    return runtime


def is_frozen() -> bool:
    """PyInstaller 等打包运行时为 True：sys.executable 本身就是完整程序。"""
    return bool(getattr(sys, "frozen", False))


def _autostart_command() -> str:
    if is_frozen():
        return f'"{sys.executable}" --daemon'
    script = str(Path(__file__).resolve())
    executable = Path(sys.executable)
    pythonw = executable.with_name("pythonw.exe")
    exe = str(pythonw if pythonw.exists() else executable)
    return f'"{exe}" "{script}" --daemon'


def register_autostart() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "当前系统不支持 Windows 登录自启"
    if os.environ.get("LANDROP_DISABLE_AUTOSTART") == "1":
        return False, "测试模式已禁用开机自启"
    try:
        import winreg
        key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                                 0, winreg.KEY_SET_VALUE)
        try:
            winreg.SetValueEx(key, "LanDrop", 0, winreg.REG_SZ, _autostart_command())
        finally:
            winreg.CloseKey(key)
        return True, ""
    except OSError as exc:
        return False, str(exc)


def unregister_autostart() -> None:
    if os.name != "nt":
        return
    if os.environ.get("LANDROP_DISABLE_AUTOSTART") == "1":
        return
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                             0, winreg.KEY_SET_VALUE)
        try:
            winreg.DeleteValue(key, "LanDrop")
        except FileNotFoundError:
            pass
        finally:
            winreg.CloseKey(key)
    except OSError:
        pass


def spawn_daemon() -> None:
    if is_frozen():
        # 单文件 exe：直接以自身 --daemon 启动新的独立进程，不再拼接 .py 路径。
        command = [sys.executable, "--daemon"]
        cwd = str(Path(sys.executable).resolve().parent)
    else:
        script = str(Path(__file__).resolve())
        executable = Path(sys.executable)
        pythonw = executable.with_name("pythonw.exe")
        exe = str(pythonw if pythonw.exists() else executable)
        command = [exe, script, "--daemon"]
        cwd = str(Path(script).parent)
    env = os.environ.copy()
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
        "close_fds": True, "cwd": cwd, "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = (
            getattr(subprocess, "CREATE_NO_WINDOW", 0)
            | getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(command, **kwargs)


def ensure_daemon(cfg: dict[str, Any], wait: float | None = None) -> dict[str, Any]:
    health = get_daemon_health()
    if health and health.get("node_id") == cfg["node_id"]:
        return health
    spawn_daemon()
    if wait is None:
        # 单文件 exe 首次启动需要先解包到临时目录，冷启动可能明显慢于脚本模式。
        wait = 15.0 if is_frozen() else 5.0
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        time.sleep(0.12)
        health = get_daemon_health()
        if health and health.get("node_id") == cfg["node_id"]:
            return health
    tail = ""
    try:
        lines = (app_home() / "daemon.log").read_text(encoding="utf-8", errors="replace").splitlines()
        tail = "；".join(lines[-2:])
    except OSError:
        pass
    raise RuntimeError("分享后台服务未能启动" + (f"（{tail}）" if tail else ""))


def stop_daemon(timeout: float = 3.0) -> bool:
    """停止已确认属于本工具的守护进程；先等配置热退出，再兜底结束 PID。"""
    health = get_daemon_health()
    if not health:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.1)
        if not get_daemon_health():
            return True
    pid = int(health["pid"])
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=4, check=False)
        else:
            os.kill(pid, signal.SIGTERM)
    except (OSError, subprocess.SubprocessError):
        pass
    wait_until = time.monotonic() + 1.5
    while time.monotonic() < wait_until:
        time.sleep(0.1)
        if not get_daemon_health():
            return True
    return False


def heartbeat_fresh(cfg: dict[str, Any], now: float | None = None) -> bool:
    now = time.time() if now is None else now
    gui = cfg.get("gui") if isinstance(cfg.get("gui"), dict) else {}
    try:
        heartbeat = float(gui.get("heartbeat", 0.0))
    except (TypeError, ValueError):
        heartbeat = 0.0
    return heartbeat > 0 and 0 <= now - heartbeat <= TEMP_HEARTBEAT_TTL


def wanted_daemon_slots(cfg: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
    """后台此刻应当对外服务的分享栏：永久栏 + 界面存活且心跳新鲜的临时栏。"""
    fresh = heartbeat_fresh(cfg, now)
    active: list[dict[str, Any]] = []
    for slot in cfg.get("slots", []):
        if not isinstance(slot, dict) or not slot.get("enabled"):
            continue
        token = slot.get("token", "")
        if not isinstance(token, str) or not HEX_TOKEN_RE.match(token):
            continue
        if slot.get("mode") == "temp" and not fresh:
            continue
        active.append(slot)
    return active


def daemon_should_run(cfg: dict[str, Any], now: float | None = None) -> bool:
    for slot in cfg.get("slots", []):
        if not isinstance(slot, dict) or not slot.get("enabled"):
            continue
        if slot.get("mode") == "permanent":
            return True
        if slot.get("mode") == "temp" and heartbeat_fresh(cfg, now):
            return True
    return False


def build_share_state(node_id: str, slot: dict[str, Any], host_name: str) -> ShareState:
    return ShareState(
        node_id, str(slot["token"]), "permanent" if slot.get("mode") == "permanent" else "temp",
        clean_label(slot.get("name"), 28) or "分享栏", normalize_files(list(slot.get("files") or [])),
        pid=os.getpid(), slot_id=str(slot.get("id", "")), secure=bool(slot.get("secure", False)),
        password_record=slot.get("password"), host_name=host_name,
    )


def wait_daemon_applied(cfg: dict[str, Any], timeout: float = 4.0) -> dict[str, Any] | None:
    """等待守护进程热加载到界面期望的启用栏集合（令牌/模式/加密/密码状态）。"""
    expected: set[tuple[Any, ...]] = set()
    for slot in wanted_daemon_slots(cfg):
        expected.add((slot.get("id"), str(slot.get("token", "")).lower(), slot.get("mode"),
                      bool(slot.get("secure")), bool(slot.get("password"))))
    deadline = time.monotonic() + timeout
    health: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        health = get_daemon_health()
        if health:
            actual = {
                (item.get("id"), str(item.get("token", "")).lower(), item.get("mode"),
                 bool(item.get("secure")), bool(item.get("protected")))
                for item in health.get("slots", []) if isinstance(item, dict)
            }
            if actual == expected:
                return health
        time.sleep(0.08)
    return health


def run_daemon() -> int:
    cfg = load_config()
    if not daemon_should_run(cfg):
        return 0
    host_name = socket.gethostname()
    states = [build_share_state(cfg["node_id"], slot, host_name) for slot in wanted_daemon_slots(cfg)]
    candidates = list(range(cfg["port"], cfg["port"] + PORT_ATTEMPTS))
    https_candidates = list(range(cfg.get("https_port", DEFAULT_HTTPS_PORT),
                                    cfg.get("https_port", DEFAULT_HTTPS_PORT) + PORT_ATTEMPTS))
    server = ShareServer(states, candidates, https_port_candidates=https_candidates, always_https=True)
    try:
        server.start()
    except Exception as exc:
        daemon_log(f"start failed: {exc}")
        return 1
    runtime = {
        "pid": os.getpid(), "port": server.port, "https_port": server.https_port,
        "node_id": cfg["node_id"], "started_at": int(time.time()), "mode": "daemon",
    }
    try:
        _atomic_write_json(runtime_path(), runtime)
    except OSError as exc:
        daemon_log(f"runtime write failed: {exc}")
        server.stop()
        return 1
    daemon_log(f"started pid={os.getpid()} http={server.port} https={server.https_port} slots={len(states)}")

    stop_event = threading.Event()

    def on_signal(signum: int, _frame: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, on_signal)
            except (OSError, ValueError):
                pass

    def watch_signature(latest: dict[str, Any]) -> tuple[Any, ...]:
        return tuple(
            (s.get("id"), s.get("token"), s.get("mode"), s.get("name"), bool(s.get("secure")),
             json.dumps(s.get("password"), sort_keys=True, ensure_ascii=False),
             tuple(normalize_files(list(s.get("files") or []))))
            for s in wanted_daemon_slots(latest)
        )

    signature = watch_signature(cfg)
    try:
        while not stop_event.wait(0.30):
            latest = load_config()
            if not daemon_should_run(latest):
                break
            new_signature = watch_signature(latest)
            if new_signature != signature:
                new_states = [build_share_state(latest["node_id"], slot, host_name)
                              for slot in wanted_daemon_slots(latest)]
                server.update_states(new_states)
                signature = new_signature
                daemon_log(f"reloaded slots={len(new_states)}")
    except Exception:
        daemon_log("watcher error:\n" + traceback.format_exc())
    finally:
        server.stop()
        rt = read_runtime()
        if rt and rt.get("pid") == os.getpid():
            try:
                runtime_path().unlink()
            except OSError:
                pass
        daemon_log(f"stopped pid={os.getpid()}")
    return 0


# ---------------------------------------------------------------------------
# Tkinter 界面（真实拖放由 tkinterdnd2 / TkDND 的 Tcl 扩展处理）
# ---------------------------------------------------------------------------

C_BG = "#07101e"
C_PANEL = "#0e1a2c"
C_PANEL_2 = "#122139"
C_PANEL_3 = "#182a45"
C_BORDER = "#203451"
C_TEXT = "#eef5fb"
C_MUTED = "#8fa3bf"
C_FAINT = "#5f7896"
C_TEAL = "#2dd4bf"
C_TEAL_HOVER = "#5eead4"
C_TEAL_DARK = "#0f3d3a"
C_TEAL_TEXT = "#042f2e"
C_AMBER = "#fbbf24"
C_AMBER_HOVER = "#fcd34d"
C_AMBER_DARK = "#4a3608"
C_AMBER_TEXT = "#2b1b00"
C_RED = "#fca5a5"
C_RED_BG = "#321a28"
C_GHOST = "#172840"
C_GHOST_HOVER = "#223957"


class LanDropApp:
    def __init__(self, root: Any) -> None:
        if tk is None:
            raise RuntimeError("当前 Python 未安装 tkinter，无法打开图形界面")
        self.root = root
        self.root.title(APP_TITLE)
        bundle_root = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
        try:
            self.root.iconbitmap(default=str(bundle_root / "assets" / "land_drop.ico"))
        except Exception:
            pass
        self.root.configure(bg=C_BG)
        self.root.minsize(1140, 820)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._center_window(1300, 980)

        self.ui_queue: "queue.Queue[tuple[Any, ...]]" = queue.Queue()
        # 启动时清空上次异常退出遗留的临时栏令牌；永久栏保持启用并交给守护恢复。
        self.config = load_config(reset_temporary=True)
        self.slots: list[dict[str, Any]] = self.config["slots"]
        self.current_slot_id = self.config.get("active_slot_id") or (self.slots[0]["id"] if self.slots else "")
        if self.slots and not any(slot["id"] == self.current_slot_id for slot in self.slots):
            self.current_slot_id = self.slots[0]["id"]
        self.runtime: dict[str, Any] | None = None
        self.busy = False
        self.closing = False
        self.autostart_ok: bool | None = None
        self.autostart_reason = ""
        self.urls: list[str] = []
        self.peers: dict[str, dict[str, Any]] = {}
        self.peer_rows: dict[str, str] = {}
        self.scanning = False
        self.last_scan_done = 0.0
        self.refresh_again = False
        self.manual_scan = False
        self._toast_job: str | None = None
        self._poll_job: str | None = None
        self._tick_job: str | None = None
        self._heartbeat_job: str | None = None
        self._heartbeat_ticks = 0
        self._drop_hover = False
        self._fonts = self._load_fonts()
        self._setup_style()
        self._build_ui()
        self.dnd_enabled = False
        self._setup_dnd()
        self.root.after(80, self._bootstrap)
        self.root.after(100, self._poll_events)
        self.root.after(500, self._scan_tick)
        self._update_ui()
        self._refresh_files_ui()
        self._render_slots()
        self._render_peers()

    # ---------- 窗口与样式 ----------
    def _center_window(self, width: int, height: int) -> None:
        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        # 高 DPI/小屏上给标题栏与任务栏留余量，同时尽量保留足够高度显示文件列表和安全区。
        width = min(width, max(1140, sw - 80))
        height = min(height, max(820, sh - 110))
        x = max(0, (sw - width) // 2)
        y = max(0, (sh - height) // 2 - 8)
        self.root.geometry(f"{width}x{height}+{x}+{y}")

    @staticmethod
    def _load_fonts() -> dict[str, tuple[Any, ...]]:
        family = "Microsoft YaHei UI"
        available: set[str] = set()
        try:
            available = set(tkfont.families())
        except Exception:
            pass
        if available and family not in available:
            family = "Segoe UI"
        mono = "Consolas" if (not available or "Consolas" in available) else "Courier New"
        return {
            "title": ("Segoe UI", 21, "bold"),
            "subtitle": (family, 9),
            "section": (family, 11, "bold"),
            "body": (family, 10),
            "body_bold": (family, 10, "bold"),
            "small": (family, 9),
            "tiny": (family, 8),
            "button": (family, 10, "bold"),
            "url": (mono, 10),
            "url_small": (mono, 7),
            "pill": (family, 9, "bold"),
            "count": (family, 9, "bold"),
        }

    def _setup_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        f = self._fonts
        style.configure("Files.Treeview", background=C_PANEL_2, fieldbackground=C_PANEL_2,
                        foreground=C_TEXT, borderwidth=0, relief="flat", rowheight=36, font=f["body"])
        style.map("Files.Treeview", background=[("selected", "#1c4a57")], foreground=[("selected", "#ffffff")])
        style.configure("Files.Treeview.Heading", background=C_PANEL, foreground=C_MUTED,
                        relief="flat", borderwidth=0, font=f["small"], padding=(10, 8))
        style.map("Files.Treeview.Heading", background=[("active", C_PANEL_2)], foreground=[("active", C_TEXT)])
        style.layout("Files.Treeview", [("Files.Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Lan.Treeview", background=C_PANEL_2, fieldbackground=C_PANEL_2,
                        foreground=C_TEXT, borderwidth=0, relief="flat", rowheight=35, font=f["small"])
        style.map("Lan.Treeview", background=[("selected", "#1c4a57")], foreground=[("selected", "#ffffff")])
        style.configure("Lan.Treeview.Heading", background=C_PANEL, foreground=C_MUTED,
                        relief="flat", borderwidth=0, font=f["small"], padding=(8, 8))
        style.map("Lan.Treeview.Heading", background=[("active", C_PANEL_2)], foreground=[("active", C_TEXT)])
        style.layout("Lan.Treeview", [("Lan.Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Slots.Treeview", background=C_PANEL_2, fieldbackground=C_PANEL_2,
                        foreground=C_TEXT, borderwidth=0, relief="flat", rowheight=30, font=f["small"])
        style.map("Slots.Treeview", background=[("selected", "#1c4a57")], foreground=[("selected", "#ffffff")])
        style.configure("Slots.Treeview.Heading", background=C_PANEL_2, foreground=C_FAINT,
                        relief="flat", borderwidth=0, font=f["tiny"], padding=(7, 5))
        style.map("Slots.Treeview.Heading", background=[("active", C_PANEL_3)], foreground=[("active", C_TEXT)])
        style.layout("Slots.Treeview", [("Slots.Treeview.treearea", {"sticky": "nswe"})])
        style.configure("Vertical.TScrollbar", background="#263d5a", troughcolor=C_PANEL_2, bordercolor=C_PANEL_2,
                        darkcolor="#263d5a", lightcolor="#263d5a", arrowcolor=C_MUTED, gripcount=0, relief="flat")
        style.map("Vertical.TScrollbar", background=[("active", "#36567b"), ("pressed", "#36567b")])
        style.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {
            "sticky": "ns", "children": [("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})],
        })])

    def _button(self, parent: Any, text: str, command: Any, *, bg: str, fg: str,
                hover: str | None = None, font_key: str = "button", padx: int = 12, pady: int = 9) -> Any:
        button = tk.Button(parent, text=text, command=command, bg=bg, fg=fg, activebackground=hover or bg,
                           activeforeground=fg, disabledforeground=C_FAINT, relief="flat", bd=0,
                           highlightthickness=0, cursor="hand2", font=self._fonts[font_key],
                           padx=padx, pady=pady, takefocus=True)
        return button

    def _build_ui(self) -> None:
        self.root.grid_rowconfigure(1, weight=1)
        self.root.grid_columnconfigure(0, weight=1)
        # ----- 顶栏 -----
        header = tk.Frame(self.root, bg=C_BG)
        header.grid(row=0, column=0, sticky="ew", padx=30, pady=(21, 15))
        logo = tk.Canvas(header, width=46, height=46, bg=C_BG, highlightthickness=0)
        logo.pack(side="left")
        self._round_rect(logo, 0, 0, 46, 46, 14, fill=C_TEAL, outline="")
        logo.create_text(23, 22, text="⇄", fill=C_TEAL_TEXT, font=("Segoe UI Symbol", 22, "bold"))
        title_box = tk.Frame(header, bg=C_BG)
        title_box.pack(side="left", padx=(13, 0))
        tk.Label(title_box, text="LAN Drop", bg=C_BG, fg=C_TEXT, font=self._fonts["title"]).pack(anchor="w")
        tk.Label(title_box, text="局域网文件闪传 · 拖一下，就能传", bg=C_BG, fg=C_MUTED,
                 font=self._fonts["subtitle"]).pack(anchor="w", pady=(1, 0))
        self.status_pill = tk.Label(header, text="●  未共享", bg="#16243a", fg=C_MUTED,
                                    font=self._fonts["pill"], padx=15, pady=7)
        self.status_pill.pack(side="right", pady=8)

        # ----- 主体两列 -----
        body = tk.Frame(self.root, bg=C_BG)
        body.grid(row=1, column=0, sticky="nsew", padx=24, pady=(0, 6))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=13, uniform="body")
        body.grid_columnconfigure(1, weight=11, uniform="body")

        left = tk.Frame(body, bg=C_PANEL, highlightbackground=C_BORDER, highlightthickness=1)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        left.grid_rowconfigure(3, weight=1)
        left.grid_columnconfigure(0, weight=1)
        self._build_left(left)

        right = tk.Frame(body, bg=C_BG)
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        right.grid_columnconfigure(0, weight=1)
        right.grid_rowconfigure(1, weight=1)
        self._build_address_card(right)
        self._build_lan_card(right)

        # ----- 底部状态条 -----
        footer = tk.Frame(self.root, bg=C_BG)
        footer.grid(row=2, column=0, sticky="ew", padx=31, pady=(6, 12))
        self.toast_label = tk.Label(footer, text="准备就绪", bg=C_BG, fg=C_MUTED, font=self._fonts["small"],
                                    anchor="w")
        self.toast_label.pack(side="left", fill="x", expand=True)
        self.local_label = tk.Label(footer, text="", bg=C_BG, fg=C_FAINT, font=self._fonts["tiny"], anchor="e")
        self.local_label.pack(side="right")

    @staticmethod
    def _round_rect(canvas: Any, x1: float, y1: float, x2: float, y2: float, radius: float, **kwargs: Any) -> int:
        points = [
            x1 + radius, y1, x2 - radius, y1, x2, y1, x2, y1 + radius,
            x2, y2 - radius, x2, y2, x2 - radius, y2, x1 + radius, y2,
            x1, y2, x1, y2 - radius, x1, y1 + radius, x1, y1,
        ]
        return canvas.create_polygon(points, smooth=True, splinesteps=24, **kwargs)

    def _build_left(self, parent: Any) -> None:
        f = self._fonts
        padding = tk.Frame(parent, bg=C_PANEL)
        padding.pack(fill="both", expand=True, padx=20, pady=16)
        padding.grid_rowconfigure(7, weight=1)
        padding.grid_columnconfigure(0, weight=1)

        # ----- 分享栏列表 -----
        head = tk.Frame(padding, bg=C_PANEL)
        head.grid(row=0, column=0, sticky="ew")
        tk.Label(head, text="分享栏", bg=C_PANEL, fg=C_TEXT, font=f["section"]).pack(side="left")
        self.btn_new_perm = self._button(head, "＋ 永久栏", self.create_permanent_slot, bg="#4a3608", fg="#fde68a",
                                         hover="#61470a", font_key="tiny", padx=10, pady=5)
        self.btn_new_perm.pack(side="right")
        self.btn_new_temp = self._button(head, "＋ 临时栏", self.create_temporary_slot, bg="#134e4a", fg="#99f6e4",
                                         hover="#1b6861", font_key="tiny", padx=10, pady=5)
        self.btn_new_temp.pack(side="right", padx=(0, 6))

        slots_frame = tk.Frame(padding, bg=C_PANEL_2, highlightbackground=C_BORDER, highlightthickness=1)
        slots_frame.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        slots_frame.grid_columnconfigure(0, weight=1)
        self.slots_tree = ttk.Treeview(slots_frame, columns=("name", "mode", "state", "count"), show="headings",
                                       selectmode="browse", style="Slots.Treeview", height=3)
        for key, label, width, anchor, stretch in (
            ("name", "分享栏（给谁）", 190, "w", True), ("mode", "类型", 58, "center", False),
            ("state", "状态", 82, "center", False), ("count", "文件", 48, "center", False),
        ):
            self.slots_tree.heading(key, text=label, anchor=anchor)
            self.slots_tree.column(key, width=width, minwidth=width, stretch=stretch, anchor=anchor)
        self.slots_tree.grid(row=0, column=0, sticky="ew", padx=(1, 0), pady=1)
        slot_sb = ttk.Scrollbar(slots_frame, orient="vertical", command=self.slots_tree.yview, style="Vertical.TScrollbar")
        slot_sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.slots_tree.configure(yscrollcommand=slot_sb.set)
        self.slots_tree.bind("<<TreeviewSelect>>", self._on_slot_select)
        self.slots_tree.bind("<Double-1>", lambda _e: self.rename_selected_slot())

        slot_tools = tk.Frame(padding, bg=C_PANEL)
        slot_tools.grid(row=2, column=0, sticky="ew", pady=(6, 0))
        self.btn_rename = self._button(slot_tools, "重命名", self.rename_selected_slot, bg=C_GHOST, fg=C_MUTED,
                                       hover=C_GHOST_HOVER, font_key="tiny", padx=9, pady=4)
        self.btn_rename.pack(side="left")
        self.btn_delete = self._button(slot_tools, "删除此栏", self.delete_selected_slot, bg=C_GHOST, fg="#fca5a5",
                                       hover="#3a2230", font_key="tiny", padx=9, pady=4)
        self.btn_delete.pack(side="left", padx=(6, 0))
        self.slot_total_label = tk.Label(slot_tools, text="1 个分享栏", bg=C_PANEL, fg=C_FAINT, font=f["tiny"])
        self.slot_total_label.pack(side="right")

        tk.Frame(padding, bg=C_BORDER, height=1).grid(row=3, column=0, sticky="ew", pady=(10, 10))

        # ----- 当前分享栏的文件 -----
        row = tk.Frame(padding, bg=C_PANEL)
        row.grid(row=4, column=0, sticky="ew")
        self.editor_title = tk.Label(row, text="「临时分享」里的文件", bg=C_PANEL, fg=C_TEXT, font=f["section"])
        self.editor_title.pack(side="left")
        self.count_label = tk.Label(row, text="0 个文件", bg="#16324a", fg="#93c5fd", font=f["count"], padx=9, pady=3)
        self.count_label.pack(side="right")

        self.drop = tk.Canvas(padding, height=104, bg=C_PANEL_2, highlightthickness=0, cursor="hand2")
        self.drop.grid(row=5, column=0, sticky="ew", pady=(9, 9))
        self.drop.bind("<Configure>", lambda _e: self._draw_drop())
        self.drop.bind("<Button-1>", lambda _e: self.choose_files())
        self.drop.bind("<Enter>", lambda _e: self._set_drop_hover(True))
        self.drop.bind("<Leave>", lambda _e: self._set_drop_hover(False))

        actions = tk.Frame(padding, bg=C_PANEL)
        actions.grid(row=6, column=0, sticky="ew", pady=(0, 9))
        self.btn_choose = self._button(actions, "＋  选择文件", self.choose_files, bg="#174554", fg="#b8fff2",
                                       hover="#1e5b6e", padx=15, pady=7)
        self.btn_choose.pack(side="left")
        self.btn_remove = self._button(actions, "移除选中", self.remove_selected, bg=C_GHOST, fg=C_MUTED,
                                       hover=C_GHOST_HOVER, padx=11, pady=7)
        self.btn_remove.pack(side="left", padx=(4, 0))
        self.btn_clear = self._button(actions, "清空", self.clear_files, bg=C_GHOST, fg=C_MUTED,
                                      hover=C_GHOST_HOVER, padx=11, pady=7)
        self.btn_clear.pack(side="left", padx=(8, 0))

        self.tree_frame = tk.Frame(padding, bg=C_PANEL_2, highlightbackground=C_BORDER, highlightthickness=1)
        self.tree_frame.grid(row=7, column=0, sticky="nsew")
        self.tree_frame.grid_rowconfigure(0, weight=1)
        self.tree_frame.grid_columnconfigure(0, weight=1)
        self.tree = ttk.Treeview(self.tree_frame, columns=("name", "size"), show="headings",
                                 selectmode="browse", style="Files.Treeview", height=5)
        self.tree.heading("name", text="文件名", anchor="w")
        self.tree.heading("size", text="大小", anchor="e")
        self.tree.column("name", width=320, minwidth=180, stretch=True, anchor="w")
        self.tree.column("size", width=92, minwidth=78, stretch=False, anchor="e")
        self.tree.tag_configure("odd", background="#122139")
        self.tree.tag_configure("even", background="#0f1c30")
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        scrollbar = ttk.Scrollbar(self.tree_frame, orient="vertical", command=self.tree.yview, style="Vertical.TScrollbar")
        scrollbar.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.tree.configure(yscrollcommand=scrollbar.set)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._on_tree_select())
        self.tree.bind("<Delete>", lambda _e: self.remove_selected())
        self.empty_label = tk.Label(self.tree_frame, text="这个分享栏还没有文件\n把文件拖进来，或点击这里选择", bg=C_PANEL_2,
                                    fg=C_MUTED, font=f["small"], justify="center", cursor="hand2", pady=18)
        self.empty_label.bind("<Button-1>", lambda _e: self.choose_files())

        self.hint_label = tk.Label(padding, text="每个分享栏有独立链接 · 选中文件后按 Delete 可移除",
                                   bg=C_PANEL, fg=C_FAINT, font=f["tiny"], anchor="w")
        self.hint_label.grid(row=8, column=0, sticky="ew", pady=(6, 8))

        # ----- 此分享栏的安全设置 -----
        sec_outer = tk.Frame(padding, bg=C_PANEL_2, highlightbackground=C_BORDER, highlightthickness=1)
        sec_outer.grid(row=9, column=0, sticky="ew", pady=(0, 9))
        sec = tk.Frame(sec_outer, bg=C_PANEL_2)
        sec.pack(fill="x", padx=11, pady=7)
        sec.grid_columnconfigure(0, weight=1)
        self.secure_var = tk.BooleanVar(value=False)
        self.chk_https = tk.Checkbutton(
            sec, text="HTTPS 加密传输（自签名证书）", variable=self.secure_var, command=self.toggle_secure,
            bg=C_PANEL_2, fg="#bfdbfe", activebackground=C_PANEL_2, activeforeground="#dbeafe",
            selectcolor="#123b43", font=f["tiny"], bd=0, highlightthickness=0, cursor="hand2", anchor="w")
        self.chk_https.grid(row=0, column=0, sticky="w")
        self.pwd_status = tk.Label(sec, text="访问密码：未设置", bg=C_PANEL_2, fg=C_MUTED, font=f["tiny"], anchor="w")
        self.pwd_status.grid(row=1, column=0, sticky="w", pady=(3, 0))
        pwd_btns = tk.Frame(sec, bg=C_PANEL_2)
        pwd_btns.grid(row=0, column=1, rowspan=2, sticky="e", padx=(8, 0))
        self.btn_pwd = self._button(pwd_btns, "设置密码", self.set_access_password, bg=C_GHOST, fg="#d7e6f5",
                                    hover=C_GHOST_HOVER, font_key="tiny", padx=8, pady=4)
        self.btn_pwd.pack(side="left")
        self.btn_pwd_clear = self._button(pwd_btns, "清除", self.clear_access_password, bg=C_GHOST, fg="#fca5a5",
                                          hover="#3a2230", font_key="tiny", padx=7, pady=4)
        self.btn_pwd_clear.pack(side="left", padx=(5, 0))

        # ----- 当前分享栏的启停 -----
        self.btn_toggle = self._button(padding, "开启临时分享", self.toggle_current_slot, bg=C_TEAL, fg=C_TEAL_TEXT,
                                       hover=C_TEAL_HOVER, padx=10, pady=10)
        self.btn_toggle.grid(row=10, column=0, sticky="ew")
        self.action_hint = tk.Label(padding, text="", bg=C_PANEL, fg=C_MUTED, font=f["tiny"])
        self.action_hint.grid(row=11, column=0, pady=(5, 0))

    def _draw_drop(self) -> None:
        canvas = self.drop
        canvas.delete("all")
        width = canvas.winfo_width()
        height = canvas.winfo_height()
        if width < 80 or height < 40:
            return
        border = "#3c8d8a" if self._drop_hover else "#2a4967"
        fill = "#132b42" if self._drop_hover else C_PANEL_2
        canvas.configure(bg=fill)
        self._round_rect(canvas, 2, 2, width - 2, height - 2, 16, fill=fill, outline=border, width=1, dash=(6, 4))
        cx = width / 2
        top = 10
        canvas.create_oval(cx - 18, top, cx + 18, top + 36, fill="#123b43", outline="#1d6066")
        canvas.create_line(cx, top + 27, cx, top + 10, fill=C_TEAL_HOVER, width=2, arrow=tk.LAST)
        canvas.create_line(cx - 8, top + 23, cx - 8, top + 30, cx + 8, top + 30, cx + 8, top + 23,
                           fill=C_TEAL_HOVER, width=2)
        canvas.create_text(cx, top + 56, text="把文件拖到这个分享栏", fill=C_TEXT, font=self._fonts["body_bold"])
        canvas.create_text(cx, top + 78, text="文件会加入上方选中的分享栏，可多次拖入", fill=C_MUTED,
                           font=self._fonts["small"])

    def _set_drop_hover(self, hover: bool) -> None:
        if self._drop_hover != hover:
            self._drop_hover = hover
            self._draw_drop()

    # ---------- 真实 OLE 拖放（TkDND 原生扩展）----------
    def _setup_dnd(self) -> None:
        if TkinterDnD is None:
            return
        try:
            # 注册顶层窗口即可覆盖全部子控件；Drop 事件由 Tcl 扩展直接派发，
            # 不走 ctypes 回调，因此在 Tk 主循环中不存在 GIL 线程状态问题。
            self.root.drop_target_register(DND_FILES)
            self.root.dnd_bind("<<DropEnter>>", self._on_dnd_enter)
            self.root.dnd_bind("<<DropLeave>>", self._on_dnd_leave)
            self.root.dnd_bind("<<DropPosition>>", self._on_dnd_position)
            self.root.dnd_bind("<<Drop>>", self._on_dnd_drop)
            self.dnd_enabled = True
        except Exception:
            self.dnd_enabled = False

    def _on_dnd_enter(self, _event: Any) -> str:
        self._set_drop_hover(True)
        return DND_COPY

    def _on_dnd_leave(self, _event: Any) -> str:
        self._set_drop_hover(False)
        return DND_COPY

    def _on_dnd_position(self, _event: Any) -> str:
        return DND_COPY

    def _decode_drop_data(self, data: Any) -> list[str]:
        """TkDND 的 %D 是 Tcl 列表：带空格、花括号、中文的路径由 splitlist 正确还原。"""
        if isinstance(data, (tuple, list)):
            return [str(item) for item in data if str(item)]
        try:
            parsed = self.root.tk.splitlist(str(data))
            return [str(item) for item in parsed if str(item)]
        except Exception:
            text = str(data).strip()
            if len(text) >= 2 and text[0] == "{" and text[-1] == "}":
                text = text[1:-1]
            return [text] if text else []

    def _on_dnd_drop(self, event: Any) -> str:
        self._set_drop_hover(False)
        paths = self._decode_drop_data(getattr(event, "data", ""))
        if paths:
            # 在 Tk 绑定回调（主线程、GIL 正常）内执行，真正的文件添加逻辑。
            self._on_drop_paths(paths)
        return DND_COPY

    def _build_address_card(self, parent: Any) -> None:
        f = self._fonts
        pad = tk.Frame(parent, bg=C_PANEL, highlightbackground=C_BORDER, highlightthickness=1)
        pad.grid(row=0, column=0, sticky="ew", pady=(0, 7))
        inner = tk.Frame(pad, bg=C_PANEL)
        inner.pack(fill="x", padx=21, pady=17)
        head = tk.Frame(inner, bg=C_PANEL)
        head.pack(fill="x")
        self.addr_title = tk.Label(head, text="当前分享栏地址", bg=C_PANEL, fg=C_TEXT, font=f["section"])
        self.addr_title.pack(side="left")
        self.addr_badge = tk.Label(head, text="未开启", bg="#172840", fg=C_MUTED, font=f["tiny"], padx=9, pady=3)
        self.addr_badge.pack(side="right")

        self.addr_inactive = tk.Frame(inner, bg=C_PANEL)
        self.addr_inactive.pack(fill="x", pady=(13, 1))
        self.addr_inactive_title = tk.Label(self.addr_inactive, text="这个分享栏尚未开启", bg=C_PANEL, fg="#b9c9dc",
                                            font=f["body_bold"], anchor="w")
        self.addr_inactive_title.pack(fill="x")
        self.addr_inactive_desc = tk.Label(self.addr_inactive, text="开启后，这里会出现只属于它的独立链接；每个分享栏互不影响。",
                                           bg=C_PANEL, fg=C_MUTED, font=f["small"], anchor="w", justify="left",
                                           wraplength=470)
        self.addr_inactive_desc.pack(fill="x", pady=(6, 0))

        self.addr_active = tk.Frame(inner, bg=C_PANEL)
        self.addr_desc = tk.Label(self.addr_active, text="", bg=C_PANEL, fg=C_MUTED, font=f["small"],
                                  anchor="w", justify="left")
        self.addr_desc.pack(fill="x", pady=(10, 9))
        self.url_box = tk.Frame(self.addr_active, bg="#081827", highlightbackground="#1f6f6a", highlightthickness=1)
        self.url_box.pack(fill="x")
        self.url_box.bind("<Configure>", lambda event: self._wrap_url_labels(event.width))
        self.url_primary = tk.Label(self.url_box, text="", bg="#081827", fg=C_TEAL_HOVER, font=f["url"],
                                    anchor="w", justify="left", wraplength=420, padx=12, pady=10)
        self.url_primary.pack(fill="x")
        btns = tk.Frame(self.addr_active, bg=C_PANEL)
        btns.pack(fill="x", pady=(10, 0))
        self.btn_copy = self._button(btns, "复制链接", self.copy_primary_url, bg=C_TEAL, fg=C_TEAL_TEXT,
                                     hover=C_TEAL_HOVER, padx=16, pady=7)
        self.btn_copy.pack(side="left")
        self.btn_open = self._button(btns, "浏览器打开", self.open_primary_url, bg=C_GHOST, fg="#d7e6f5",
                                     hover=C_GHOST_HOVER, padx=14, pady=7)
        self.btn_open.pack(side="left", padx=(8, 0))
        self.btn_copy_all = self._button(btns, "复制全部地址", self.copy_all_urls, bg=C_PANEL, fg=C_MUTED,
                                         hover=C_GHOST, padx=10, pady=7, font_key="small")
        self.btn_copy_all.pack(side="right")
        self.other_title = tk.Label(self.addr_active, text="其他网卡地址（同一局域网也可访问）", bg=C_PANEL, fg=C_FAINT,
                                    font=f["tiny"], anchor="w")
        self.other_urls = tk.Label(self.addr_active, text="", bg=C_PANEL, fg=C_MUTED, font=f["url_small"],
                                   anchor="w", justify="left")
        self.addr_active.pack_forget()

    def _wrap_url_labels(self, box_width: int) -> None:
        """窄窗口或高缩放下自动换行，保证完整地址始终可见、可抄写。"""
        wrap = max(160, int(box_width) - 26)
        if hasattr(self, "url_primary"):
            self.url_primary.configure(wraplength=wrap)
        # 次要地址使用更小字号单行展示；主地址才需要换行，避免出现只剩几个字符的孤行。

    def _build_lan_card(self, parent: Any) -> None:
        f = self._fonts
        card = tk.Frame(parent, bg=C_PANEL, highlightbackground=C_BORDER, highlightthickness=1)
        card.grid(row=1, column=0, sticky="nsew")
        card.grid_rowconfigure(2, weight=1)
        card.grid_columnconfigure(0, weight=1)
        inner = tk.Frame(card, bg=C_PANEL)
        inner.grid(row=0, column=0, sticky="nsew", padx=21, pady=17)
        inner.grid_rowconfigure(2, weight=1)
        inner.grid_columnconfigure(0, weight=1)

        head = tk.Frame(inner, bg=C_PANEL)
        head.grid(row=0, column=0, sticky="ew")
        tk.Label(head, text="局域网里的共享", bg=C_PANEL, fg=C_TEXT, font=f["section"]).pack(side="left")
        self.refresh_btn = self._button(head, "↻  刷新", self.manual_refresh, bg=C_GHOST, fg="#cfe1f4",
                                        hover=C_GHOST_HOVER, font_key="small", padx=11, pady=5)
        self.refresh_btn.pack(side="right")
        self.lan_summary = tk.Label(inner, text="正在发现局域网设备…", bg=C_PANEL, fg=C_MUTED,
                                    font=f["small"], anchor="w")
        self.lan_summary.grid(row=1, column=0, sticky="ew", pady=(7, 10))

        tree_frame = tk.Frame(inner, bg=C_PANEL_2, highlightbackground=C_BORDER, highlightthickness=1)
        tree_frame.grid(row=2, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        self.lan_tree = ttk.Treeview(tree_frame, columns=("device", "file", "size", "mode"), show="headings",
                                     selectmode="browse", style="Lan.Treeview", height=6)
        self.lan_tree.heading("device", text="设备", anchor="w")
        self.lan_tree.heading("file", text="共享文件", anchor="w")
        self.lan_tree.heading("size", text="大小", anchor="e")
        self.lan_tree.heading("mode", text="类型", anchor="center")
        self.lan_tree.column("device", width=112, minwidth=85, stretch=True, anchor="w")
        self.lan_tree.column("file", width=190, minwidth=120, stretch=True, anchor="w")
        self.lan_tree.column("size", width=70, minwidth=60, stretch=False, anchor="e")
        self.lan_tree.column("mode", width=50, minwidth=44, stretch=False, anchor="center")
        self.lan_tree.tag_configure("odd", background="#122139")
        self.lan_tree.tag_configure("even", background="#0f1c30")
        self.lan_tree.grid(row=0, column=0, sticky="nsew", padx=(1, 0), pady=1)
        sb = ttk.Scrollbar(tree_frame, orient="vertical", command=self.lan_tree.yview, style="Vertical.TScrollbar")
        sb.grid(row=0, column=1, sticky="ns", pady=1, padx=(0, 1))
        self.lan_tree.configure(yscrollcommand=sb.set)
        self.lan_tree.bind("<<TreeviewSelect>>", lambda _e: self._on_lan_select())
        self.lan_tree.bind("<Double-1>", self._on_lan_double_click)
        self.lan_empty = tk.Label(tree_frame, text="◎\n暂未发现在线的其他共享\n同一局域网运行 LAN Drop 并开启共享后会自动出现",
                                  bg=C_PANEL_2, fg=C_MUTED, font=f["small"], justify="center", pady=18)

        bottom = tk.Frame(inner, bg=C_PANEL)
        bottom.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        tk.Label(bottom, text="双击文件直接用浏览器下载", bg=C_PANEL, fg=C_FAINT, font=f["tiny"]).pack(side="left")
        self.btn_download = self._button(bottom, "下载选中", self.download_selected, bg="#174554", fg="#b8fff2",
                                         hover="#1e5b6e", font_key="small", padx=11, pady=5)
        self.btn_download.pack(side="right")

    # ---------- 启动、轮询与扫描 ----------
    # ---------- 分享栏模型与配置 ----------
    def current_slot(self) -> dict[str, Any] | None:
        for slot in self.slots:
            if slot.get("id") == self.current_slot_id:
                return slot
        if self.slots:
            self.current_slot_id = self.slots[0]["id"]
            return self.slots[0]
        return None

    def _slot_by_id(self, slot_id: str) -> dict[str, Any] | None:
        for slot in self.slots:
            if slot.get("id") == slot_id:
                return slot
        return None

    @property
    def files(self) -> list[str]:
        slot = self.current_slot()
        return slot["files"] if slot else []

    @files.setter
    def files(self, value: list[str]) -> None:
        slot = self.current_slot()
        if slot is not None:
            slot["files"] = list(value)

    def _slot_active(self, slot: dict[str, Any] | None) -> bool:
        return bool(slot and slot.get("enabled") and self.runtime is not None)

    def _save_config(self) -> None:
        self.config["version"] = 2
        self.config["active_slot_id"] = self.current_slot_id
        if any(s.get("enabled") and s.get("mode") == "temp" for s in self.slots):
            self.config["gui"] = {"pid": os.getpid(), "heartbeat": time.time()}
        else:
            self.config["gui"] = {"pid": 0, "heartbeat": 0.0}
        save_config(self.config)

    # ---------- 分享栏管理 ----------
    def _render_slots(self) -> None:
        if not hasattr(self, "slots_tree"):
            return
        self.slots_tree.delete(*self.slots_tree.get_children())
        self.slots_tree.tag_configure("active_temp", foreground="#99f6e4")
        self.slots_tree.tag_configure("active_perm", foreground="#fde68a")
        self.slots_tree.tag_configure("idle", foreground="#9fb4cd")
        for slot in self.slots:
            active = self._slot_active(slot)
            kind = "永久" if slot["mode"] == "permanent" else "临时"
            status = "● 在线" if active else "○ 未开启"
            tag = ("active_perm" if slot["mode"] == "permanent" else "active_temp") if active else "idle"
            self.slots_tree.insert("", "end", iid=slot["id"], values=(
                slot["name"], kind, status, f"{len(slot.get('files', []))} 个",
            ), tags=(tag,))
        if self.current_slot() is not None:
            try:
                self.slots_tree.selection_set(self.current_slot_id)
                self.slots_tree.see(self.current_slot_id)
            except tk.TclError:
                pass
        self.slot_total_label.configure(text=f"{len(self.slots)} 个分享栏")

    def _on_slot_select(self, _event: Any = None) -> None:
        if self.busy or not hasattr(self, "slots_tree"):
            if hasattr(self, "slots_tree"):
                try:
                    self.slots_tree.selection_set(self.current_slot_id)
                except tk.TclError:
                    pass
            return
        selection = self.slots_tree.selection()
        if not selection:
            return
        slot_id = selection[0]
        if slot_id == self.current_slot_id or self._slot_by_id(slot_id) is None:
            return
        self.current_slot_id = slot_id
        self._save_config()
        self._refresh_files_ui()
        self._update_ui()

    def _new_slot_name(self, mode: str) -> str:
        base = "永久分享" if mode == "permanent" else "临时分享"
        names = {s["name"] for s in self.slots}
        if base not in names:
            return base
        index = 2
        while f"{base} {index}" in names:
            index += 1
        return f"{base} {index}"

    def _create_slot(self, mode: str) -> None:
        if self.busy:
            return
        kind = "永久" if mode == "permanent" else "临时"
        default = self._new_slot_name(mode)
        name = simpledialog.askstring(
            f"新建{kind}分享栏", "给这个分享栏起个名字，方便区分给谁：\n（例如：给小王、会议资料、家庭照片）",
            initialvalue=default, parent=self.root)
        if name is None:
            return
        name = clean_label(name, 28)
        if not name:
            self._toast("分享栏名称不能为空", error=True)
            return
        if any(s["name"] == name for s in self.slots):
            self._toast("已经有同名分享栏，请换一个名称", error=True)
            return
        slot = new_slot(mode, name)
        self.slots.append(slot)
        self.current_slot_id = slot["id"]
        self._save_config()
        self._render_slots()
        self._refresh_files_ui()
        self._update_ui()
        self._toast(f"已新建{kind}分享栏「{name}」· 拖入文件后点击下方按钮开启")

    def create_temporary_slot(self) -> None:
        self._create_slot("temp")

    def create_permanent_slot(self) -> None:
        self._create_slot("permanent")

    def rename_selected_slot(self) -> None:
        if self.busy:
            return
        slot = self.current_slot()
        if not slot:
            return
        kind = "永久" if slot["mode"] == "permanent" else "临时"
        name = simpledialog.askstring(f"重命名{kind}分享栏", "新的名称：", initialvalue=slot["name"], parent=self.root)
        if name is None:
            return
        name = clean_label(name, 28)
        if not name:
            self._toast("分享栏名称不能为空", error=True)
            return
        if any(s["id"] != slot["id"] and s["name"] == name for s in self.slots):
            self._toast("已经有同名分享栏，请换一个名称", error=True)
            return
        if name == slot["name"]:
            return
        slot["name"] = name
        self._save_config()
        self._refresh_files_ui()
        self._render_slots()
        self._update_ui()
        self._toast(f"已重命名为「{name}」")

    def delete_selected_slot(self) -> None:
        if self.busy:
            return
        slot = self.current_slot()
        if not slot:
            return
        active = self._slot_active(slot)
        message = f"确定删除分享栏「{slot['name']}」吗？\n\n原文件不会被删除，但这个分享栏的链接会立即作废。"
        if not messagebox.askyesno("删除分享栏", message, parent=self.root):
            return
        self._set_busy(True)
        try:
            if active:
                self._deactivate_slot(slot, quiet=True)
            index = self.slots.index(slot)
            self.slots.remove(slot)
            # 允许删到 0 个栏：不再偷偷补一个同名的新栏，否则用户会以为“删不掉”。
            self.current_slot_id = self.slots[min(index, len(self.slots) - 1)]["id"] if self.slots else ""
            self._save_config()
            if self.runtime is not None and daemon_should_run(self.config):
                applied = wait_daemon_applied(self.config, timeout=3.0)
                if applied:
                    self.runtime = applied
            self._restart_heartbeat()
            self._refresh_files_ui()
            self._update_ui()
            self._toast(f"已删除分享栏「{slot['name']}」")
        except Exception as exc:
            messagebox.showerror("LAN Drop", "删除分享栏时遇到问题：\n" + str(exc), parent=self.root)
            self._toast("删除失败：" + str(exc), error=True)
        finally:
            self._set_busy(False)

    # ---------- 安全设置：HTTPS 与访问密码 ----------
    def _apply_security_change(self, slot: dict[str, Any]) -> None:
        self._save_config()
        if self._slot_active(slot):
            applied = wait_daemon_applied(self.config, timeout=5.0)
            if applied:
                self.runtime = applied
            active_ids = {item.get("id") for item in (applied or {}).get("slots", []) if isinstance(item, dict)}
            if not applied or slot["id"] not in active_ids:
                raise RuntimeError("后台服务未能应用新的安全设置，请稍后重试")

    def toggle_secure(self) -> None:
        slot = self.current_slot()
        if not slot or self.busy:
            if slot:
                self.secure_var.set(bool(slot.get("secure")))
            return
        wanted = bool(self.secure_var.get())
        if wanted == bool(slot.get("secure")):
            return
        if wanted:
            try:
                import cryptography  # noqa: F401
            except ImportError:
                self.secure_var.set(False)
                self._toast("缺少 cryptography，无法启用 HTTPS 加密传输", error=True)
                return
        old = bool(slot.get("secure"))
        slot["secure"] = wanted
        try:
            self._apply_security_change(slot)
            if self._slot_active(slot):
                self._toast("已启用 HTTPS 加密传输，请复制新的 https:// 链接" if wanted else "已切回普通 HTTP 链接")
            else:
                self._toast("已启用 HTTPS 加密传输（开启后生效）" if wanted else "已关闭 HTTPS 加密传输")
        except Exception as exc:
            slot["secure"] = old
            try:
                self._save_config()
                if self._slot_active(slot):
                    wait_daemon_applied(self.config, timeout=2.0)
            except Exception:
                pass
            messagebox.showerror("LAN Drop", "修改加密传输设置失败：\n" + str(exc), parent=self.root)
            self._toast("修改加密设置失败", error=True)
        finally:
            self._update_ui()

    def set_access_password(self) -> None:
        slot = self.current_slot()
        if not slot or self.busy:
            return
        action = "修改" if slot.get("password") else "设置"
        first = simpledialog.askstring("访问密码", f"为「{slot['name']}」{action}访问密码（至少 4 位）：",
                                       show="*", parent=self.root)
        if first is None:
            return
        if not 4 <= len(first) <= 128:
            messagebox.showwarning("访问密码", "访问密码长度需为 4–128 个字符。", parent=self.root)
            return
        again = simpledialog.askstring("访问密码", "再次输入密码确认：", show="*", parent=self.root)
        if again is None:
            return
        if first != again:
            messagebox.showwarning("访问密码", "两次输入的密码不一致，请重新设置。", parent=self.root)
            return
        old = slot.get("password")
        slot["password"] = make_password_record(first)
        try:
            self._apply_security_change(slot)
            self._toast(f"已为「{slot['name']}」设置访问密码；其他设备打开链接需先输入密码")
        except Exception as exc:
            slot["password"] = old
            try:
                self._apply_security_change(slot)
            except Exception:
                pass
            messagebox.showerror("LAN Drop", "设置访问密码失败：\n" + str(exc), parent=self.root)
            self._toast("设置访问密码失败", error=True)
        finally:
            self._update_ui()

    def clear_access_password(self) -> None:
        slot = self.current_slot()
        if not slot or self.busy or not slot.get("password"):
            return
        old = slot.get("password")
        slot["password"] = None
        try:
            self._apply_security_change(slot)
            self._toast(f"已清除「{slot['name']}」的访问密码")
        except Exception as exc:
            slot["password"] = old
            try:
                self._apply_security_change(slot)
            except Exception:
                pass
            messagebox.showerror("LAN Drop", "清除访问密码失败：\n" + str(exc), parent=self.root)
            self._toast("清除访问密码失败", error=True)
        finally:
            self._update_ui()

    # ---------- 启动恢复与心跳 ----------
    def _bootstrap(self) -> None:
        if self.closing:
            return
        for slot in self.slots:
            slot["files"] = normalize_files(list(slot.get("files", [])))
        self.config["gui"] = {"pid": 0, "heartbeat": 0.0}
        enabled_permanent = [s for s in self.slots if s.get("mode") == "permanent" and s.get("enabled")]
        try:
            self._save_config()
        except OSError:
            pass
        if enabled_permanent:
            if os.environ.get("LANDROP_DISABLE_AUTOSTART") == "1":
                ok, reason = True, ""
            else:
                ok, reason = register_autostart()
            self.autostart_ok, self.autostart_reason = ok, reason
            try:
                runtime = ensure_daemon(self.config)
                applied = wait_daemon_applied(self.config, timeout=6.0)
                self.runtime = applied or runtime
                self._toast(f"已恢复 {len(enabled_permanent)} 个永久分享栏")
            except Exception as exc:
                for item in enabled_permanent:
                    item["enabled"] = False
                self.runtime = None
                self.autostart_ok = None
                unregister_autostart()
                try:
                    self._save_config()
                except OSError:
                    pass
                self._toast("无法恢复永久分享栏：" + str(exc), error=True)
        else:
            self.runtime = None
            self._toast("准备就绪")
        self._refresh_files_ui()
        self._render_slots()
        self._update_ui()
        self._restart_heartbeat()
        self.root.after(250, lambda: self._start_scan(manual=False))

    def _restart_heartbeat(self) -> None:
        if self._heartbeat_job:
            try:
                self.root.after_cancel(self._heartbeat_job)
            except Exception:
                pass
            self._heartbeat_job = None
        if not self.closing and any(s.get("enabled") and s.get("mode") == "temp" for s in self.slots):
            self._heartbeat_job = self.root.after(1500, self._heartbeat_tick)

    def _heartbeat_tick(self) -> None:
        self._heartbeat_job = None
        if self.closing:
            return
        if not any(s.get("enabled") and s.get("mode") == "temp" for s in self.slots):
            return
        try:
            self._save_config()
        except OSError as exc:
            self._toast("刷新临时分享心跳失败：" + str(exc), error=True)
        self._heartbeat_ticks += 1
        if self._heartbeat_ticks % 4 == 0:
            health = get_daemon_health()
            if not health:
                try:
                    self.runtime = ensure_daemon(self.config)
                    applied = wait_daemon_applied(self.config, timeout=4.0)
                    if applied:
                        self.runtime = applied
                    self._update_ui()
                except Exception as exc:
                    self._toast("分享后台服务恢复失败：" + str(exc), error=True)
            else:
                self.runtime = health
        self._heartbeat_job = self.root.after(1500, self._heartbeat_tick)

    # ---------- 后台发现/轮询 ----------
    def _poll_events(self) -> None:
        if self.closing:
            return
        try:
            while True:
                event = self.ui_queue.get_nowait()
                if event[0] == "scan":
                    self._handle_scan(event[1], event[2], event[3])
        except queue.Empty:
            pass
        self._poll_job = self.root.after(100, self._poll_events)

    def _scan_tick(self) -> None:
        if self.closing:
            return
        now = time.monotonic()
        if not self.scanning and not self.refresh_again and now - self.last_scan_done >= SCAN_INTERVAL:
            self._start_scan(manual=False)
        elif not self.scanning and self.refresh_again:
            self.refresh_again = False
            self._start_scan(manual=True)
        self._tick_job = self.root.after(500, self._scan_tick)

    def _start_scan(self, manual: bool = False) -> None:
        if self.scanning or self.closing:
            if manual:
                self.refresh_again = True
            return
        self.scanning = True
        self.manual_scan = manual
        self_node = self.config["node_id"]
        if manual or not self.peers:
            self.lan_summary.configure(text="正在发现局域网设备…")

        def work() -> None:
            try:
                peers = discover_and_fetch(self_node=self_node, timeout=0.8)
                self.ui_queue.put(("scan", peers, None, manual))
            except Exception as exc:
                self.ui_queue.put(("scan", [], str(exc), manual))

        threading.Thread(target=work, name="landrop-scan", daemon=True).start()

    def manual_refresh(self) -> None:
        if self.scanning:
            self.refresh_again = True
            return
        self._start_scan(manual=True)

    def _handle_scan(self, results: list[dict[str, Any]], error: str | None, manual: bool) -> None:
        if self.closing:
            return
        self.scanning = False
        self.last_scan_done = time.monotonic()
        now = self.last_scan_done
        if error:
            self._render_peers()
            if manual:
                self._toast("局域网发现失败：" + error, error=True)
            return
        returned = set()
        for item in results:
            item["seen"] = now
            self.peers[item["node"]] = item
            returned.add(item["node"])
        for node, item in list(self.peers.items()):
            if (manual and node not in returned) or now - float(item.get("seen", 0.0)) > PEER_TTL:
                del self.peers[node]
        self._render_peers()
        if self.refresh_again:
            self.refresh_again = False
            self.root.after(50, lambda: self._start_scan(manual=True))

    def _render_peers(self) -> None:
        if self.closing or not hasattr(self, "lan_tree"):
            return
        self.lan_tree.delete(*self.lan_tree.get_children())
        self.peer_rows.clear()
        rows: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        for peer in self.peers.values():
            for entry in peer.get("files", []):
                rows.append((str(peer.get("name", "")).lower(), peer, entry))
        rows.sort(key=lambda row: (row[0], str(row[2].get("name", "")).lower()))
        for index, (_sort, peer, entry) in enumerate(rows):
            iid = f"peer{index}"
            entry_mode = entry.get("mode", peer.get("mode"))
            mode_label = "永久" if entry_mode == "permanent" else "临时"
            self.lan_tree.insert("", "end", iid=iid, values=(
                peer.get("name", "LAN Drop 设备"), entry.get("name", ""), human_size(entry.get("size", 0)), mode_label,
            ), tags=("odd" if index % 2 == 0 else "even",))
            self.peer_rows[iid] = str(entry.get("url", ""))
        devices = len(self.peers)
        total_files = len(rows)
        hidden = sum(int(p.get("hidden_count", 0) or 0) for p in self.peers.values())
        if devices == 0:
            summary = "暂未发现在线的其他共享 · 每 4 秒自动发现"
            self.lan_empty.configure(text="◎\n暂未发现在线的其他共享\n同一局域网运行 LAN Drop 并开启共享后会自动出现")
            self.lan_empty.place(relx=0.5, rely=0.5, anchor="center")
        elif total_files == 0:
            if hidden:
                summary = f"发现 {devices} 台设备 · 仅有加密/密码保护的分享，不公开列出"
                self.lan_empty.configure(text="🔐\n对方只开启了加密或密码保护的分享栏\n这类分享不会出现在局域网列表，请用对方给的链接访问")
            else:
                summary = f"发现 {devices} 台设备 · 暂时无法读取文件列表"
                self.lan_empty.configure(text="◌\n发现了设备，但清单读取失败\n请确认对方共享仍开启，然后点击刷新")
            self.lan_empty.place(relx=0.5, rely=0.5, anchor="center")
        else:
            summary = f"已发现 {devices} 台设备 · {total_files} 个公开共享文件"
            if hidden:
                summary += f"（另有 {hidden} 个加密/密码栏未列出）"
            self.lan_empty.place_forget()
        self.lan_summary.configure(text=summary)
        self._on_lan_select()

    # ---------- 文件列表与编辑 ----------
    def _refresh_files_ui(self) -> None:
        self.tree.delete(*self.tree.get_children())
        slot = self.current_slot()
        if hasattr(self, "editor_title"):
            self.editor_title.configure(text=f"「{slot['name']}」里的文件" if slot else "还没有分享栏")
        if slot is None:
            self.empty_label.configure(text="当前没有分享栏\n点击左上角「＋ 临时栏」或「＋ 永久栏」新建一个")
        else:
            self.empty_label.configure(text="这个分享栏还没有文件\n把文件拖进来，或点击这里选择")
        files = self.files
        for index, path in enumerate(files):
            try:
                size_text = human_size(os.stat(path).st_size)
            except OSError:
                size_text = "不可用"
            self.tree.insert("", "end", iid=str(index), values=(os.path.basename(path), size_text),
                             tags=("odd" if index % 2 == 0 else "even",))
        self.count_label.configure(text=f"{len(files)} 个文件")
        if files:
            self.empty_label.place_forget()
        else:
            self.empty_label.place(relx=0.5, rely=0.5, anchor="center")
        self._on_tree_select()

    def _on_tree_select(self) -> None:
        if not hasattr(self, "btn_remove"):
            return
        has_selection = bool(self.tree.selection())
        has_slot = self.current_slot() is not None
        self.btn_remove.configure(state="normal" if has_selection and has_slot and not self.busy else "disabled")

    def choose_files(self) -> None:
        if self.busy or self.current_slot() is None:
            return
        paths = filedialog.askopenfilenames(parent=self.root, title=f"为「{self.current_slot()['name']}」选择文件",
                                            initialdir=self._initial_dir())
        if paths:
            self._add_paths(list(paths))

    def _initial_dir(self) -> str:
        if self.files:
            try:
                return os.path.dirname(self.files[0])
            except Exception:
                pass
        return str(Path.home())

    def _on_drop_paths(self, paths: list[str]) -> None:
        if not self.closing:
            self._add_paths(paths)

    def _add_paths(self, paths: list[str]) -> None:
        if self.busy:
            return
        slot = self.current_slot()
        if slot is None:
            self._toast("请先点击左上角「＋ 临时栏」或「＋ 永久栏」新建分享栏，再拖入文件", error=True)
            return
        existing = {os.path.normcase(os.path.abspath(p)) for p in self.files}
        added: list[str] = []
        skipped_dirs = 0
        skipped_missing = 0
        for raw in paths:
            if not isinstance(raw, str) or not raw:
                continue
            try:
                path = os.path.abspath(raw)
            except (OSError, ValueError):
                skipped_missing += 1
                continue
            if os.path.isdir(path):
                skipped_dirs += 1
                continue
            if not os.path.isfile(path):
                skipped_missing += 1
                continue
            key = os.path.normcase(path)
            if key in existing:
                continue
            existing.add(key)
            added.append(path)
        if not added:
            if skipped_dirs:
                self._toast("暂不支持直接共享文件夹，请打开文件夹后选择其中的文件", error=True)
            elif skipped_missing:
                self._toast("没有找到可共享的本地文件", error=True)
            else:
                self._toast(f"这些文件已经在「{slot['name']}」里了")
            return
        self.files.extend(added)
        self._refresh_files_ui()
        self._sync_after_edit()
        extra: list[str] = []
        if skipped_dirs:
            extra.append(f"跳过 {skipped_dirs} 个文件夹")
        if skipped_missing:
            extra.append(f"跳过 {skipped_missing} 个无效路径")
        message = f"已向「{slot['name']}」添加 {len(added)} 个文件"
        if extra:
            message += "（" + "，".join(extra) + "）"
        self._toast(message)

    def remove_selected(self) -> None:
        if self.busy:
            return
        selection = self.tree.selection()
        slot = self.current_slot()
        if not selection or slot is None:
            return
        try:
            index = int(selection[0])
            if 0 <= index < len(self.files):
                removed = self.files.pop(index)
            else:
                return
        except (ValueError, IndexError):
            return
        was_active = self._slot_active(slot)
        self._refresh_files_ui()
        self._sync_after_edit()
        if was_active and not self.files:
            self._toast(f"已移除 {os.path.basename(removed)}；列表已空，「{slot['name']}」已停止分享")
        else:
            self._toast(f"已从「{slot['name']}」移除 {os.path.basename(removed)}")

    def clear_files(self) -> None:
        slot = self.current_slot()
        if self.busy or slot is None or not self.files:
            return
        count = len(self.files)
        was_active = self._slot_active(slot)
        self.files = []
        self._refresh_files_ui()
        self._sync_after_edit()
        if was_active:
            self._toast(f"已清空 {count} 个文件，「{slot['name']}」已停止分享")
        else:
            self._toast(f"已清空「{slot['name']}」的 {count} 个文件")

    def _sync_after_edit(self) -> None:
        slot = self.current_slot()
        if slot is None:
            return
        if self._slot_active(slot) and not self.files:
            try:
                self._deactivate_slot(slot, quiet=True)
            except Exception as exc:
                self._toast("停止空分享栏失败：" + str(exc), error=True)
            self._update_ui()
            return
        try:
            self._save_config()
        except OSError as exc:
            self._toast("保存文件列表失败：" + str(exc), error=True)
        self._update_ui()

    # ---------- 开启 / 停止单个分享栏 ----------
    def _set_busy(self, busy: bool) -> None:
        self.busy = busy
        self._update_ui()
        self._on_tree_select()

    def _used_tokens(self, exclude_id: str = "") -> set[str]:
        return {str(s.get("token", "")).lower() for s in self.slots if s["id"] != exclude_id and s.get("token")}

    def _unique_temp_token(self, slot: dict[str, Any]) -> str:
        used = self._used_tokens(slot["id"])
        while True:
            token = secrets.token_hex(12)
            if token not in used:
                return token

    def _start_slot(self, slot: dict[str, Any]) -> None:
        valid = normalize_files(list(slot.get("files", [])))
        if not valid:
            self.root.bell()
            self._toast(f"请先为「{slot['name']}」添加至少一个可用文件", error=True)
            return
        slot["files"] = valid
        was_enabled = bool(slot.get("enabled"))
        old_token = str(slot.get("token", ""))
        self._set_busy(True)
        self._toast(f"正在开启「{slot['name']}」…")
        self.root.update_idletasks()
        try:
            if slot["mode"] == "temp":
                slot["token"] = self._unique_temp_token(slot)
            elif not slot.get("token"):
                slot["token"] = secrets.token_hex(12)
            slot["enabled"] = True
            self._save_config()
            if slot["mode"] == "permanent":
                if os.environ.get("LANDROP_DISABLE_AUTOSTART") == "1":
                    ok, reason = True, ""
                else:
                    ok, reason = register_autostart()
                self.autostart_ok, self.autostart_reason = ok, reason
            try:
                runtime = ensure_daemon(self.config)
                applied = wait_daemon_applied(self.config, timeout=6.0)
                active_items = (applied or runtime or {}).get("slots", [])
                matched = any(isinstance(item, dict) and item.get("id") == slot["id"]
                              and str(item.get("token", "")).lower() == slot["token"].lower()
                              for item in active_items)
                if not matched:
                    raise RuntimeError("后台服务未能加载这个分享栏（请检查端口占用或证书生成权限）")
                self.runtime = applied or runtime
            except Exception:
                slot["enabled"] = was_enabled and slot["mode"] == "permanent"
                if slot["mode"] == "temp":
                    slot["enabled"] = False
                    slot["token"] = ""
                else:
                    slot["token"] = old_token
                try:
                    self._save_config()
                except OSError:
                    pass
                if not any(s.get("enabled") and s.get("mode") == "permanent" for s in self.slots):
                    unregister_autostart()
                if not daemon_should_run(self.config):
                    stop_daemon()
                    self.runtime = None
                raise
            self._restart_heartbeat()
            if slot["mode"] == "temp":
                self._toast(f"临时分享栏「{slot['name']}」已开启 · 关闭窗口即失效")
            elif self.autostart_ok is False:
                self._toast(f"永久分享栏「{slot['name']}」已开启；开机自启未注册：{self.autostart_reason or '未知原因'}",
                            error=True)
            else:
                self._toast(f"永久分享栏「{slot['name']}」已开启 · 关闭窗口不中断，登录后自动续传")
        except Exception as exc:
            messagebox.showerror("LAN Drop", "无法开启这个分享栏：\n" + str(exc), parent=self.root)
            self._toast(f"无法开启「{slot['name']}」", error=True)
        finally:
            self._set_busy(False)

    def _deactivate_slot(self, slot: dict[str, Any], quiet: bool = False) -> None:
        slot["enabled"] = False
        if slot["mode"] == "temp":
            slot["token"] = ""
        self._save_config()
        if not any(s.get("enabled") and s.get("mode") == "permanent" for s in self.slots):
            unregister_autostart()
        if daemon_should_run(self.config):
            applied = wait_daemon_applied(self.config, timeout=4.0)
            if applied is not None:
                self.runtime = applied
        else:
            if not stop_daemon():
                raise RuntimeError("后台服务没有响应停止请求，请稍后重试")
            self.runtime = None
        self._restart_heartbeat()
        if not quiet:
            self._toast(f"已停止分享栏「{slot['name']}」，它的链接已失效")

    def toggle_current_slot(self) -> None:
        if self.busy:
            return
        slot = self.current_slot()
        if slot is None:
            return
        if slot.get("enabled"):
            self._set_busy(True)
            self._toast(f"正在停止「{slot['name']}」…")
            self.root.update_idletasks()
            try:
                self._deactivate_slot(slot)
            except Exception as exc:
                messagebox.showerror("LAN Drop", "停止分享栏时遇到问题：\n" + str(exc), parent=self.root)
                self._toast("停止失败：" + str(exc), error=True)
            finally:
                self._set_busy(False)
        else:
            self._start_slot(slot)

    def _slot_urls(self, slot: dict[str, Any] | None) -> list[str]:
        if not slot or not self._slot_active(slot) or not self.runtime:
            return []
        secure = bool(slot.get("secure"))
        port = int(self.runtime.get("https_port" if secure else "port") or 0)
        token = str(slot.get("token", ""))
        if not port or not token:
            return []
        scheme = "https" if secure else "http"
        ips = get_lan_ips()
        usernames = [f"{scheme}://{ip}:{port}/s/{token}/" for ip in ips]
        if not usernames:
            usernames = [f"{scheme}://127.0.0.1:{port}/s/{token}/"]
        return usernames

    # ---------- 整体界面刷新 ----------
    def _update_ui(self) -> None:
        if not hasattr(self, "status_pill"):
            return
        f = self._fonts
        slot = self.current_slot()
        self._render_slots()
        active_slots = [s for s in self.slots if self._slot_active(s)]
        n_temp = sum(1 for s in active_slots if s["mode"] == "temp")
        n_perm = sum(1 for s in active_slots if s["mode"] == "permanent")
        total_active = len(active_slots)
        if total_active == 0:
            self.status_pill.configure(text="○  0 个分享在线", bg="#16243a", fg=C_MUTED)
        elif n_perm and not n_temp:
            self.status_pill.configure(text=f"●  {total_active} 个永久分享在线", bg="#3b2d0a", fg="#fde68a")
        elif n_temp and not n_perm:
            self.status_pill.configure(text=f"●  {total_active} 个临时分享在线", bg=C_TEAL_DARK, fg="#99f6e4")
        else:
            self.status_pill.configure(text=f"●  {total_active} 个分享在线（临时 {n_temp} / 永久 {n_perm}）",
                                       bg="#123b43", fg="#b8fff2")

        # 新建按钮不依赖“当前选中栏”：即使删到 0 个栏也必须可用，否则用户无法重新开始。
        self.btn_new_temp.configure(state="disabled" if self.busy else "normal",
                                    cursor="arrow" if self.busy else "hand2")
        self.btn_new_perm.configure(state="disabled" if self.busy else "normal",
                                    cursor="arrow" if self.busy else "hand2")
        # 其余编辑/安全按钮需要存在一个选中的分享栏
        for btn in (self.btn_rename, self.btn_delete, self.btn_choose, self.btn_clear,
                    self.chk_https, self.btn_pwd, self.btn_pwd_clear):
            btn.configure(state="disabled" if self.busy or slot is None else "normal")
        self._on_tree_select()

        if slot is not None:
            # 安全设置区
            self.secure_var.set(bool(slot.get("secure")))
            protected = bool(slot.get("password"))
            if protected:
                self.pwd_status.configure(text="访问密码：已设置（仅保护此分享栏）", fg="#f9a8d4")
                self.btn_pwd.configure(text="修改密码")
                if self.btn_pwd_clear.winfo_manager() != "pack":
                    self.btn_pwd_clear.pack(side="left", padx=(5, 0))
            else:
                self.pwd_status.configure(text="访问密码：未设置", fg=C_MUTED)
                self.btn_pwd.configure(text="设置密码")
                if self.btn_pwd_clear.winfo_manager() == "pack":
                    self.btn_pwd_clear.pack_forget()
            # 当前栏启停
            active = self._slot_active(slot)
            if self.busy:
                self.btn_toggle.configure(text="正在处理…", state="disabled", bg=C_GHOST, fg=C_MUTED, cursor="arrow")
                self.action_hint.configure(text="请稍候，正在同步后台分享服务")
            elif slot["mode"] == "temp":
                if active:
                    self.btn_toggle.configure(text="■  停止这个临时分享", state="normal", bg=C_RED_BG, fg=C_RED,
                                              activebackground="#472436", activeforeground=C_RED, cursor="hand2")
                    self.action_hint.configure(text="临时在线 · 关闭窗口即失效；重新开启会换新链接", fg=C_TEAL_HOVER)
                else:
                    self.btn_toggle.configure(text="▶  开启临时分享", state="normal", bg=C_TEAL, fg=C_TEAL_TEXT,
                                              activebackground=C_TEAL_HOVER, activeforeground=C_TEAL_TEXT, cursor="hand2")
                    self.action_hint.configure(text="关闭窗口自动失效并换新链接 · 适合临时发给某个人", fg=C_MUTED)
            else:
                if active:
                    self.btn_toggle.configure(text="■  停止这个永久分享", state="normal", bg=C_RED_BG, fg=C_RED,
                                              activebackground="#472436", activeforeground=C_RED, cursor="hand2")
                    if self.autostart_ok is False:
                        self.action_hint.configure(text="后台常驻中 · 开机自启未注册：" + (self.autostart_reason or "未知原因"),
                                                   fg="#fcd34d")
                    else:
                        self.action_hint.configure(text="后台常驻 · 关闭窗口不中断，登录 Windows 后自动续传同一链接", fg="#fcd34d")
                else:
                    self.btn_toggle.configure(text="▶  开启永久分享", state="normal", bg=C_AMBER, fg=C_AMBER_TEXT,
                                              activebackground=C_AMBER_HOVER, activeforeground=C_AMBER_TEXT, cursor="hand2")
                    self.action_hint.configure(text="后台常驻、登录后自动续传、链接固定 · 适合长期发给固定的人", fg=C_MUTED)
        else:
            self.secure_var.set(False)
            self.pwd_status.configure(text="访问密码：未设置", fg=C_MUTED)
            self.btn_pwd.configure(text="设置密码")
            if self.btn_pwd_clear.winfo_manager() == "pack":
                self.btn_pwd_clear.pack_forget()
            self.btn_toggle.configure(text="请先新建分享栏", state="disabled", bg=C_GHOST, fg=C_MUTED, cursor="arrow")
            self.action_hint.configure(text="当前没有分享栏，点击左上角按钮新建", fg=C_MUTED)

        # 当前分享栏地址
        lan_ips = get_lan_ips()
        if slot is not None and self._slot_active(slot):
            addresses = self._slot_urls(slot)
            self.urls = addresses
            self.addr_title.configure(text=f"「{slot['name']}」的访问地址")
            self.addr_inactive.pack_forget()
            self.addr_active.pack(fill="x", pady=(0, 0))
            secure = bool(slot.get("secure"))
            protected = bool(slot.get("password"))
            if slot["mode"] == "permanent":
                accent, accent_text, accent_border = C_AMBER, "#fde68a", "#7a5b12"
                badge_bg, badge_fg = "#3b2d0a", "#fde68a"
                mode_desc = "永久在线 · 后台常驻，关闭本窗口不中断"
                if self.autostart_ok is False:
                    mode_desc = "永久在线 · 开机自启未注册：" + (self.autostart_reason or "未知原因")
            else:
                accent, accent_text, accent_border = C_TEAL, C_TEAL_HOVER, "#1f6f6a"
                badge_bg, badge_fg = C_TEAL_DARK, "#99f6e4"
                mode_desc = "临时在线 · 关闭窗口或停止此栏后立即失效"
            if secure:
                accent_border = "#3b82f6"
            badge = "永久" if slot["mode"] == "permanent" else "临时"
            if secure:
                badge += " · HTTPS"
            if protected:
                badge += " · 密码"
            self.addr_badge.configure(text=badge, bg=badge_bg, fg=badge_fg)
            self.url_box.configure(highlightbackground=accent_border)
            self.url_primary.configure(text=addresses[0] if addresses else "", fg=accent_text)
            self.btn_copy.configure(bg=accent, fg=C_TEAL_TEXT if slot["mode"] == "temp" else C_AMBER_TEXT,
                                    activebackground=C_TEAL_HOVER if slot["mode"] == "temp" else C_AMBER_HOVER,
                                    activeforeground=C_TEAL_TEXT if slot["mode"] == "temp" else C_AMBER_TEXT)
            extra = []
            if secure:
                extra.append("HTTPS 使用本机自签名证书，其他设备首次打开需在浏览器确认继续")
            if protected:
                extra.append("打开链接后需先输入此栏的访问密码")
            desc = "只列出「" + slot["name"] + "」里的 " + str(len(slot.get("files", []))) + " 个文件 · " + mode_desc
            if extra:
                desc += "\n" + "；".join(extra)
            self.addr_desc.configure(text=desc, justify="left", fg="#fcd34d" if slot["mode"] == "permanent" and self.autostart_ok is False else C_MUTED,
                                     wraplength=470)
            if len(addresses) > 1:
                self.other_title.pack(fill="x", pady=(11, 3))
                self.other_urls.configure(text="\n".join(addresses[1:]))
                self.other_urls.pack(fill="x")
                self.btn_copy_all.pack(side="right")
            else:
                self.other_title.pack_forget()
                self.other_urls.pack_forget()
                self.btn_copy_all.pack_forget()
        else:
            self.urls = []
            self.addr_active.pack_forget()
            self.addr_inactive.pack(fill="x", pady=(13, 1))
            self.addr_title.configure(text="当前分享栏地址")
            self.addr_badge.configure(text="未开启", bg="#172840", fg=C_MUTED)
            if slot is not None:
                kind = "永久" if slot["mode"] == "permanent" else "临时"
                self.addr_inactive_title.configure(text=f"「{slot['name']}」尚未开启")
                desc = f"点击左下方的「开启{kind}分享」后，这里会出现只属于这个分享栏的独立链接。"
                if slot.get("secure"):
                    desc += "\n已选择 HTTPS 加密传输（自签名证书），首次访问浏览器会提示证书不受信任。"
                if slot.get("password"):
                    desc += "\n已设置访问密码，对方打开链接后需要先输入密码。"
                self.addr_inactive_desc.configure(text=desc, wraplength=470)
            else:
                self.addr_inactive_title.configure(text="还没有分享栏")
                self.addr_inactive_desc.configure(text="点击左上角「＋ 临时栏」或「＋ 永久栏」新建。")

        dnd_note = "" if getattr(self, "dnd_enabled", False) else " · 拖放组件未加载，请用「选择文件」"
        if lan_ips:
            self.local_label.configure(text="本机 " + " / ".join(lan_ips[:2]) + " · 只读 HTTP/HTTPS" + dnd_note)
        else:
            self.local_label.configure(text="未检测到局域网地址 · 仅本机可用" + dnd_note)

    def _toast(self, message: str, error: bool = False) -> None:
        if self.closing:
            return
        self.toast_label.configure(text=message, fg="#fca5a5" if error else "#9fb4cd")
        if self._toast_job:
            try:
                self.root.after_cancel(self._toast_job)
            except Exception:
                pass
        self._toast_job = self.root.after(5200, self._clear_toast)

    def _clear_toast(self) -> None:
        self._toast_job = None
        if not self.closing and not any(self._slot_active(s) for s in self.slots):
            self.toast_label.configure(text="准备就绪")

    def _copy_text(self, text: str, label: str = "已复制到剪贴板") -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update_idletasks()
            self._toast(label)
        except tk.TclError as exc:
            self._toast("复制失败：" + str(exc), error=True)

    def copy_primary_url(self) -> None:
        if self.urls:
            self._copy_text(self.urls[0], "访问链接已复制，发给同一局域网的朋友吧")
            if hasattr(self, "btn_copy"):
                original = self.btn_copy.cget("text")
                self.btn_copy.configure(text="已复制 ✓")
                self.root.after(1400, lambda: self._restore_copy_button(original) if not self.closing else None)

    def _restore_copy_button(self, original: str) -> None:
        try:
            self.btn_copy.configure(text=original)
        except tk.TclError:
            pass

    def copy_all_urls(self) -> None:
        if self.urls:
            self._copy_text("\n".join(self.urls), f"已复制全部 {len(self.urls)} 个地址")

    def open_primary_url(self) -> None:
        if self.urls:
            try:
                webbrowser.open(self.urls[0], new=2)
                self._toast("已在默认浏览器打开共享页面")
            except Exception as exc:
                self._toast("无法打开浏览器：" + str(exc), error=True)

    def _on_lan_select(self) -> None:
        if not hasattr(self, "btn_download"):
            return
        url = self._selected_peer_url()
        self.btn_download.configure(state="normal" if url else "disabled", cursor="hand2" if url else "arrow")

    def _selected_peer_url(self) -> str:
        selection = self.lan_tree.selection()
        if not selection:
            return ""
        return self.peer_rows.get(selection[0], "")

    def _on_lan_double_click(self, event: Any) -> None:
        if self.lan_tree.identify("region", event.x, event.y) != "cell":
            return
        iid = self.lan_tree.identify_row(event.y)
        if iid:
            self.lan_tree.selection_set(iid)
            self.download_selected()

    def download_selected(self) -> None:
        url = self._selected_peer_url()
        if not url:
            self._toast("请先在列表中选择一个共享文件")
            return
        try:
            webbrowser.open(url, new=2)
            self._toast("已交给浏览器下载")
        except Exception as exc:
            self._toast("无法打开浏览器：" + str(exc), error=True)

    def _on_close(self) -> None:
        if self.closing:
            return
        self.closing = True
        for job in (self._toast_job, self._poll_job, self._tick_job, self._heartbeat_job):
            if job:
                try:
                    self.root.after_cancel(job)
                except Exception:
                    pass
        # 关闭界面：所有临时栏立即失效并清空令牌；永久栏保持启用，交给后台常驻。
        for slot in self.slots:
            if slot.get("mode") == "temp":
                slot["enabled"] = False
                slot["token"] = ""
        self.config["gui"] = {"pid": 0, "heartbeat": 0.0}
        self.config["active_slot_id"] = self.current_slot_id
        try:
            save_config(self.config)
        except OSError:
            pass
        has_enabled_permanent = any(s.get("enabled") and s.get("mode") == "permanent" for s in self.slots)
        if not has_enabled_permanent:
            unregister_autostart()
            try:
                stop_daemon()
            except Exception:
                pass
        self.runtime = None
        if self.dnd_enabled:
            try:
                self.root.drop_target_unregister()
            except Exception:
                pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass


# ---------------------------------------------------------------------------
# 程序入口
# ---------------------------------------------------------------------------

def _enable_dpi_awareness() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _set_windows_app_id() -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("LanDrop.Desktop.1")
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LAN Drop · 局域网文件闪传")
    parser.add_argument("--daemon", action="store_true", help="运行永久共享后台守护（由界面自动拉起）")
    parser.add_argument("--version", action="store_true", help="显示版本")
    args = parser.parse_args(argv)
    if args.version:
        print(f"LAN Drop {APP_VERSION}")
        return 0
    if args.daemon:
        return run_daemon()
    if tk is None:
        print("当前 Python 缺少 tkinter，无法打开图形界面。", file=sys.stderr)
        return 2
    if os.name == "nt":
        _set_windows_app_id()
        _enable_dpi_awareness()
    root = None
    if TkinterDnD is not None:
        try:
            # 真正加载 TkDND 原生扩展，OLE 拖放由 C 层处理，Tk 主循环无需改动。
            root = TkinterDnD.Tk()
        except Exception:
            root = None
    if root is None:
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            print(f"无法创建窗口：{exc}", file=sys.stderr)
            return 2
    try:
        LanDropApp(root)
    except Exception:
        try:
            root.destroy()
        except Exception:
            pass
        messagebox.showerror("LAN Drop", "启动失败：\n" + traceback.format_exc(limit=4))
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
