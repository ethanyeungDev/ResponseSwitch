"""Local control panel for the mitmproxy response addon (stdlib only)."""

import json
import os
import http.client
import ssl
import socket
import base64
import hashlib
import struct
import subprocess
import urllib.request
# Mobile mode disabled: import shutil
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent
RULES_FILE = ROOT / "rules.json"
CAPTURE_FILE = ROOT / "captures.jsonl"
CAPTURE_CONFIG = ROOT / "capture.json"
PROXY_CONFIG = ROOT / "proxy.json"
UI_FILE = ROOT / "index.html"
STAGE_COMMANDS_FILE = ROOT / "stage_commands.jsonl"
STAGE_STATUS_FILE = ROOT / "stage_status.json"
UI_VERSION = "9-live-spoof-replay"
HOST = "127.0.0.1"
PORT = 8765
PROXY_PORT = 8080
LOCK = threading.Lock()
PROCESS = None
ACTIVE_MODE = None
# Mobile mode disabled: MOBILE_DEVICE = None
# MOBILE_PREVIOUS_PROXY = None

BROWSERS = {"chrome": "chrome", "edge": "msedge", "firefox": "firefox"}
TAB_DEBUG_PORTS = {"chrome": 9222, "edge": 9223}


def browser_tabs(browser):
    """Return controllable Chromium tabs when remote debugging is enabled."""
    if browser not in TAB_DEBUG_PORTS:
        return []
    port = TAB_DEBUG_PORTS[browser]
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/list", timeout=0.7) as response:
            targets = json.loads(response.read())
    except (OSError, ValueError):
        return []
    return [{"id": item["id"], "title": item.get("title") or item.get("url") or "Untitled tab",
             "url": item.get("url", ""), "webSocketDebuggerUrl": item.get("webSocketDebuggerUrl", "")}
            for item in targets if item.get("type") == "page" and item.get("id")]


def cdp_send(ws_url, method, params=None, timeout=25):
    """Send one Chrome DevTools Protocol command over its local WebSocket."""
    parsed = urlsplit(ws_url)
    if parsed.scheme != "ws" or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Browser debugging endpoint must be local")
    port = parsed.port or 80
    with socket.create_connection((parsed.hostname, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        path = parsed.path + ("?" + parsed.query if parsed.query else "")
        sock.sendall((f"GET {path} HTTP/1.1\r\nHost: {parsed.hostname}:{port}\r\n"
                      f"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                      "Sec-WebSocket-Version: 13\r\n\r\n").encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response:
            chunk = sock.recv(4096)
            if not chunk:
                raise ValueError("Browser closed the debugging connection")
            response.extend(chunk)
        header, remainder = bytes(response).split(b"\r\n\r\n", 1)
        if b" 101 " not in header.split(b"\r\n", 1)[0]:
            raise ValueError("Could not connect to the browser debugging endpoint")
        expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if b"Sec-WebSocket-Accept: " + expected.lower() not in header.lower():
            raise ValueError("Browser debugging handshake failed")
        message_id = 1
        payload = json.dumps({"id": message_id, "method": method, "params": params or {}}).encode()
        mask = os.urandom(4)
        length = len(payload)
        frame = bytearray([0x81])
        if length < 126:
            frame.append(0x80 | length)
        elif length < 65536:
            frame.append(0x80 | 126); frame.extend(struct.pack("!H", length))
        else:
            frame.append(0x80 | 127); frame.extend(struct.pack("!Q", length))
        frame.extend(mask); frame.extend(byte ^ mask[i % 4] for i, byte in enumerate(payload))
        sock.sendall(frame)
        buffer = bytearray(remainder)
        while True:
            while len(buffer) < 2:
                buffer.extend(sock.recv(4096))
            first, second = buffer[0], buffer[1]
            size, offset = second & 0x7f, 2
            if size == 126:
                while len(buffer) < 4: buffer.extend(sock.recv(4096))
                size, offset = struct.unpack("!H", buffer[2:4])[0], 4
            elif size == 127:
                while len(buffer) < 10: buffer.extend(sock.recv(4096))
                size, offset = struct.unpack("!Q", buffer[2:10])[0], 10
            mask_key = buffer[offset:offset+4] if second & 0x80 else b""
            offset += 4 if mask_key else 0
            while len(buffer) < offset + size: buffer.extend(sock.recv(4096))
            data = bytes(buffer[offset:offset+size]); del buffer[:offset+size]
            if mask_key: data = bytes(byte ^ mask_key[i % 4] for i, byte in enumerate(data))
            if first & 0x0f == 8: raise ValueError("Browser closed the debugging connection")
            if first & 0x0f != 1: continue
            result = json.loads(data)
            if result.get("id") == message_id:
                if "error" in result: raise ValueError(result["error"].get("message", "Browser command failed"))
                return result.get("result", {})


def cdp_evaluate(ws_url, expression):
    result = cdp_send(ws_url, "Runtime.evaluate", {"expression": expression, "awaitPromise": True,
                                                     "returnByValue": True, "userGesture": True})
    if result.get("exceptionDetails"):
        raise ValueError(result["exceptionDetails"].get("text", "Browser evaluation failed"))
    remote = result.get("result", {})
    if remote.get("subtype") == "error":
        raise ValueError(remote.get("description", "Browser evaluation failed"))
    return remote.get("value")


def read_rules():
    try:
        data = json.loads(RULES_FILE.read_text(encoding="utf-8"))
        return data.get("rules", []) if isinstance(data.get("rules"), list) else []
    except (OSError, ValueError, TypeError):
        return []


def read_folders():
    try:
        data = json.loads(RULES_FILE.read_text(encoding="utf-8"))
        return data.get("folders", []) if isinstance(data.get("folders"), list) else []
    except (OSError, ValueError, TypeError):
        return []


def save_rules(rules, folders=None):
    temp = RULES_FILE.with_suffix(".tmp")
    temp.write_text(json.dumps({"rules": rules, "folders": folders or []}, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(temp, RULES_FILE)


def read_capture_config():
    try:
        config = json.loads(CAPTURE_CONFIG.read_text(encoding="utf-8"))
        return {"url_contains": config.get("url_contains", ""), "method": config.get("method", "ANY"),
                "request_type": config.get("request_type", "fetch_xhr")}
    except (OSError, ValueError):
        return {"url_contains": "", "method": "ANY", "request_type": "fetch_xhr"}


def save_capture_config(raw):
    if not isinstance(raw, dict):
        raise ValueError("Expected a capture filter")
    method = str(raw.get("method", "ANY")).upper()
    if method not in ("ANY", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        raise ValueError("Invalid HTTP method")
    url_contains = str(raw.get("url_contains", "")).strip()
    if len(url_contains) > 500:
        raise ValueError("URL filter is too long")
    request_type = raw.get("request_type", "fetch_xhr")
    if request_type not in ("fetch_xhr", "all"):
        raise ValueError("Invalid request type filter")
    config = {"url_contains": url_contains, "method": method, "request_type": request_type}
    temp = CAPTURE_CONFIG.with_suffix(".tmp")
    temp.write_text(json.dumps(config), encoding="utf-8")
    os.replace(temp, CAPTURE_CONFIG)
    return config


def read_proxy_config():
    try:
        config = json.loads(PROXY_CONFIG.read_text(encoding="utf-8"))
        return validate_proxy_config(config)
    except (OSError, ValueError, TypeError):
        return {"mode": "regular", "browser": "chrome"}


def validate_proxy_config(raw):
    if not isinstance(raw, dict):
        raise ValueError("Expected a capture mode")
    mode = raw.get("mode", "regular")
    browser = raw.get("browser", "chrome")
    # Mobile mode disabled: mode "mobile" was accepted here.
    if mode not in ("regular", "local") or browser not in (*BROWSERS, "all"):
        raise ValueError("Invalid capture mode or browser")
    return {"mode": mode, "browser": browser}


def save_proxy_config(config):
    temp = PROXY_CONFIG.with_suffix(".tmp")
    temp.write_text(json.dumps(config), encoding="utf-8")
    os.replace(temp, PROXY_CONFIG)


def validate_rule(raw):
    if not isinstance(raw, dict):
        raise ValueError("Rule must be an object")
    name = str(raw.get("name", "")).strip()[:100]
    url = str(raw.get("url", "")).strip()
    match = raw.get("match", "exact")
    method = str(raw.get("method", "ANY")).upper()
    if not name or not url:
        raise ValueError("Name and URL/path are required")
    if match not in ("exact", "prefix", "path"):
        raise ValueError("Invalid match type")
    if match == "path" and not url.startswith("/"):
        raise ValueError("Path match must start with /")
    if match != "path":
        try:
            parsed_url = urlsplit(url)
            valid_url = parsed_url.scheme in ("http", "https") and bool(parsed_url.hostname)
        except ValueError:
            valid_url = False
        if not valid_url:
            raise ValueError("URL must include an http:// or https:// host")
    if method not in ("ANY", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        raise ValueError("Invalid HTTP method")
    action = raw.get("action", "respond")
    if action not in ("respond", "passthrough", "block"):
        raise ValueError("Invalid rule action")
    timing_mode = raw.get("timing_mode", "timed")
    if timing_mode not in ("timed", "manual"):
        raise ValueError("Invalid timing mode")
    try:
        delay_ms = int(str(raw.get("delay_ms", 0)))
    except (TypeError, ValueError):
        raise ValueError("Delay must be a whole number of milliseconds")
    if not 0 <= delay_ms <= 300_000:
        raise ValueError("Delay must be between 0 and 300000 milliseconds")
    sequence_group = str(raw.get("sequence_group", "")).strip()[:100]
    try:
        sequence_order = int(str(raw.get("sequence_order", 0)))
    except (TypeError, ValueError):
        raise ValueError("Sequence position must be a whole number")
    if sequence_group and not 1 <= sequence_order <= 1000:
        raise ValueError("Sequence position must be between 1 and 1000")
    if not sequence_group and sequence_order:
        raise ValueError("Enter a sequence name for a sequence position")
    if action == "block" and (delay_ms or sequence_group or timing_mode == "manual"):
        raise ValueError("Block rules cannot delay or sequence a response")
    if timing_mode == "manual" and delay_ms:
        raise ValueError("Manual stages cannot also use a timed delay")
    try:
        status = int(raw.get("status", 200))
    except (TypeError, ValueError):
        raise ValueError("Status must be a number")
    if not 100 <= status <= 599:
        raise ValueError("Status must be between 100 and 599")
    headers = raw.get("headers", {})
    if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
        raise ValueError("Headers must be a JSON object with string values")
    if any("\r" in k + v or "\n" in k + v for k, v in headers.items()):
        raise ValueError("Headers cannot contain newlines")
    body = raw.get("body", "")
    if not isinstance(body, str):
        raise ValueError("Body must be text")
    return {
        "id": str(raw.get("id") or uuid.uuid4()),
        "name": name,
        "enabled": bool(raw.get("enabled", True)),
        "method": method,
        "match": match,
        "url": url,
        "action": action,
        "status": status,
        "headers": headers,
        "body": body,
        "folder_id": str(raw.get("folder_id") or ""),
        "delay_ms": delay_ms,
        "timing_mode": timing_mode,
        "sequence_group": sequence_group,
        "sequence_order": sequence_order,
    }


def rules_overlap(a, b):
    if not a["enabled"] or not b["enabled"]:
        return False
    if a["method"] != "ANY" and b["method"] != "ANY" and a["method"] != b["method"]:
        return False
    if a["match"] == "path" and b["match"] == "path":
        return a["url"] == b["url"]
    if a["match"] == "path" or b["match"] == "path":
        path_rule, url_rule = (a, b) if a["match"] == "path" else (b, a)
        url_path = urlsplit(url_rule["url"]).path or "/"
        return (path_rule["url"] == url_path if url_rule["match"] == "exact"
                else path_rule["url"].startswith(url_path))
    a_url, b_url = urlsplit(a["url"]), urlsplit(b["url"])
    if (a_url.scheme.lower(), a_url.netloc.lower()) != (b_url.scheme.lower(), b_url.netloc.lower()):
        return False
    if a["match"] == "exact" and b["match"] == "exact":
        return a["url"] == b["url"]
    if a["match"] == "prefix" and b["match"] == "prefix":
        return a["url"].startswith(b["url"]) or b["url"].startswith(a["url"])
    exact, prefix = (a, b) if a["match"] == "exact" else (b, a)
    return exact["url"].startswith(prefix["url"])


def mitmdump_path():
    # Prefer the project environment even if the control panel was launched
    # through another Python. In a Windows venv, both executables are in Scripts.
    scripts = ROOT / ".venv" / ("Scripts" if os.name == "nt" else "bin")
    name = "mitmdump.exe" if os.name == "nt" else "mitmdump"
    candidates = [scripts / name, Path(sys.executable).parent / name]
    return next((str(path) for path in candidates if path.is_file()), None)


def proxy_state():
    running = PROCESS is not None and PROCESS.poll() is None
    return {"running": running, "proxy_port": PROXY_PORT, "mitmdump_available": bool(mitmdump_path()),
            # Mobile mode disabled: "mobile_device": MOBILE_DEVICE,
            "active_mode": ACTIVE_MODE if running else None, "config": read_proxy_config()}


# Mobile ADB connection mode disabled. Original implementation retained below.
# def adb(*args, serial=None):
#     binary = shutil.which("adb")
#     if not binary:
#         raise ValueError("ADB platform tools are not installed or not on PATH")
#     command = [binary]
#     if serial:
#         command += ["-s", serial]
#     try:
#         result = subprocess.run(command + list(args), capture_output=True, text=True, timeout=12)
#     except (OSError, subprocess.TimeoutExpired) as exc:
#         raise ValueError(f"ADB command failed: {exc}") from exc
#     if result.returncode:
#         raise ValueError((result.stderr or result.stdout or "ADB command failed").strip())
#     return result.stdout.strip()
#
#
# def detect_mobile_device():
#     devices = [line.split()[0] for line in adb("devices").splitlines()[1:]
#                if len(line.split()) >= 2 and line.split()[1] == "device"]
#     if len(devices) != 1:
#         raise ValueError(f"Expected one authorized Android device; found {len(devices)}")
#     return devices[0]
#
#
# def connect_mobile():
#     global MOBILE_DEVICE, MOBILE_PREVIOUS_PROXY
#     serial = detect_mobile_device()
#     previous = adb("shell", "settings", "get", "global", "http_proxy", serial=serial)
#     adb("reverse", f"tcp:{PROXY_PORT}", f"tcp:{PROXY_PORT}", serial=serial)
#     try:
#         adb("shell", "settings", "put", "global", "http_proxy", f"127.0.0.1:{PROXY_PORT}", serial=serial)
#     except ValueError:
#         adb("reverse", "--remove", f"tcp:{PROXY_PORT}", serial=serial)
#         raise
#     MOBILE_DEVICE, MOBILE_PREVIOUS_PROXY = serial, previous
#
#
# def disconnect_mobile():
#     global MOBILE_DEVICE, MOBILE_PREVIOUS_PROXY
#     if MOBILE_DEVICE:
#         try:
#             if MOBILE_PREVIOUS_PROXY in ("", "null", ":0"):
#                 adb("shell", "settings", "put", "global", "http_proxy", ":0", serial=MOBILE_DEVICE)
#             else:
#                 adb("shell", "settings", "put", "global", "http_proxy", MOBILE_PREVIOUS_PROXY, serial=MOBILE_DEVICE)
#             adb("reverse", "--remove", f"tcp:{PROXY_PORT}", serial=MOBILE_DEVICE)
#         finally:
#             MOBILE_DEVICE = MOBILE_PREVIOUS_PROXY = None
#
#

def wait_for_proxy_start(process, config):
    """Wait for an early failure and, in regular mode, the listening socket."""
    deadline = time.monotonic() + 5
    started = time.monotonic()
    while time.monotonic() < deadline:
        exit_code = process.poll()
        if exit_code is not None:
            raise ValueError(f"mitmdump exited during startup (code {exit_code}); see proxy.log")
        # Mobile mode disabled: also included "mobile".
        if config["mode"] == "regular":
            try:
                with socket.create_connection((HOST, PROXY_PORT), timeout=0.1):
                    if time.monotonic() - started >= 0.5:
                        return
            except OSError:
                pass
        elif time.monotonic() - started >= 1:
            return
        time.sleep(0.1)
    raise ValueError("mitmdump did not become ready; see proxy.log")


def stop_proxy():
    global PROCESS, ACTIVE_MODE
    if PROCESS is not None and PROCESS.poll() is None:
        PROCESS.terminate()
        try:
            PROCESS.wait(timeout=5)
        except subprocess.TimeoutExpired:
            PROCESS.kill()
            PROCESS.wait()
    PROCESS = None
    ACTIVE_MODE = None
    # Mobile mode disabled: disconnect_mobile()
    STAGE_STATUS_FILE.write_text('{"groups": []}', encoding="utf-8")


def read_manual_stages():
    try:
        data = json.loads(STAGE_STATUS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) and isinstance(data.get("groups"), list) else {"groups": []}
    except (OSError, ValueError, TypeError):
        return {"groups": []}


def read_captures():
    try:
        with CAPTURE_FILE.open("r", encoding="utf-8", errors="replace") as source:
            lines = deque(source, maxlen=1000)
    except OSError:
        return []
    captures, seen = [], set()
    for line in reversed(lines):
        if not line.strip():
            continue
        try:
            capture = json.loads(line)
        except ValueError:
            continue
        if not isinstance(capture, dict) or not isinstance(capture.get("id"), str):
            continue
        if capture["id"] not in seen:
            captures.append(capture)
            seen.add(capture["id"])
    return captures


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def respond(self, status, value, content_type="application/json; charset=utf-8"):
        payload = json.dumps(value).encode("utf-8") if not isinstance(value, bytes) else value
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def safe_origin(self):
        origin = self.headers.get("Origin")
        return not origin or origin in (f"http://{HOST}:{PORT}", f"http://localhost:{PORT}")

    def get_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2_000_000:
            raise ValueError("Request too large")
        return json.loads(self.rfile.read(length))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.respond(200, UI_FILE.read_bytes(), "text/html; charset=utf-8")
        elif path == "/api/state":
            self.respond(200, {"rules": read_rules(), "folders": read_folders(), "instance_root": str(ROOT.resolve()), "proxy": proxy_state(), "capture_filter": read_capture_config(),
                               "ui_version": UI_VERSION})
        elif path == "/api/tabs":
            browser = self.headers.get("X-Browser", "chrome")
            self.respond(200, {"tabs": browser_tabs(browser), "supported": browser in TAB_DEBUG_PORTS})
        elif path == "/api/captures":
            self.respond(200, {"captures": read_captures()})
        elif path == "/api/stages":
            self.respond(200, read_manual_stages())
        elif path == "/api/stream":
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            previous, last_heartbeat = None, time.monotonic()
            try:
                self.wfile.write(b"retry: 1000\n\n")
                self.wfile.flush()
                while True:
                    try:
                        stat = CAPTURE_FILE.stat()
                        current = (stat.st_mtime_ns, stat.st_size)
                    except OSError:
                        current = (0, 0)
                    if current != previous:
                        self.wfile.write(b"event: captures\ndata: {}\n\n")
                        self.wfile.flush()
                        previous = current
                        last_heartbeat = time.monotonic()
                    elif time.monotonic() - last_heartbeat > 15:
                        self.wfile.write(b": keep-alive\n\n")
                        self.wfile.flush()
                        last_heartbeat = time.monotonic()
                    time.sleep(0.25)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
        else:
            self.respond(404, {"error": "Not found"})

    def do_POST(self):
        global PROCESS, ACTIVE_MODE
        if not self.safe_origin():
            self.respond(403, {"error": "Invalid origin"})
            return
        try:
            path = urlsplit(self.path).path
            if path == "/api/captures/resend":
                payload = self.get_json()
                if not isinstance(payload, dict):
                    raise ValueError("Expected a captured request")
                url = str(payload.get("url", ""))
                method = str(payload.get("method", "GET")).upper()
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise ValueError("Request URL must be HTTP or HTTPS")
                if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                    raise ValueError("Unsupported HTTP method")
                headers = payload.get("headers", {})
                body = payload.get("body", "")
                if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
                    raise ValueError("Headers must be a JSON object with string values")
                if not isinstance(body, str):
                    raise ValueError("Request body must be text")
                clean_headers = {k: v for k, v in headers.items()
                                 if k.lower() not in {"host", "content-length", "connection", "proxy-connection", "transfer-encoding", "accept-encoding", "cookie", "authorization", "proxy-authorization"}}
                connection_type = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
                connection = connection_type(parsed.hostname, parsed.port, timeout=20,
                                             **({"context": ssl.create_default_context()} if parsed.scheme == "https" else {}))
                target = parsed.path or "/"
                if parsed.query:
                    target += "?" + parsed.query
                resend_id = str(uuid.uuid4())
                request_capture = {"id": resend_id, "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                                   "method": method, "url": url, "type": "fetch_xhr", "source": "resend",
                                   "overridden_by": None, "request": {"headers": clean_headers,
                                   "body": {"text": body, "truncated": False, "binary": False}}}
                with CAPTURE_FILE.open("a", encoding="utf-8") as out:
                    out.write(json.dumps({**request_capture, "response": {"status": "Pending", "headers": {},
                                   "body": {"text": "", "truncated": False, "binary": False}}}, ensure_ascii=False) + "\n")
                try:
                    connection.request(method, target, body=body.encode("utf-8") if body else None, headers=clean_headers)
                    response = connection.getresponse()
                    response_body = response.read(65536).decode("utf-8", "replace")
                    result = {"status": response.status, "reason": response.reason,
                              "headers": dict(response.getheaders()), "body": response_body}
                    capture = {**request_capture,
                               "response": {"status": response.status, "headers": result["headers"],
                               "body": {"text": response_body, "truncated": False, "binary": False}}}
                    with CAPTURE_FILE.open("a", encoding="utf-8") as out:
                        out.write(json.dumps(capture, ensure_ascii=False) + "\n")
                except (OSError, http.client.HTTPException) as exc:
                    capture = {**request_capture, "response": {"status": "Error", "headers": {},
                               "body": {"text": str(exc)[:16_384], "truncated": False, "binary": False}}}
                    with CAPTURE_FILE.open("a", encoding="utf-8") as out:
                        out.write(json.dumps(capture, ensure_ascii=False) + "\n")
                    raise ValueError(f"Origin resend failed: {exc}") from exc
                finally:
                    connection.close()
                self.respond(200, {"result": result})
            elif path == "/api/captures/spoof":
                payload = self.get_json()
                request = payload.get("request", {})
                rule = payload.get("rule", {})
                browser = str(payload.get("browser", "chrome"))
                target_id = str(payload.get("target_id", ""))
                if browser not in TAB_DEBUG_PORTS or not target_id:
                    raise ValueError("Choose an active Chrome or Edge tab before spoofing its response")
                tab = next((item for item in browser_tabs(browser) if item["id"] == target_id), None)
                if not tab or not tab.get("webSocketDebuggerUrl"):
                    raise ValueError("The selected browser tab is no longer available")
                method = str(request.get("method", "GET")).upper()
                url = str(request.get("url", ""))
                parsed = urlsplit(url)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise ValueError("Request URL must be HTTP or HTTPS")
                if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                    raise ValueError("Unsupported HTTP method")
                if str(rule.get("url", "")) != url or str(rule.get("method", "")).upper() != method:
                    raise ValueError("Spoof rule must match the edited request method and URL exactly")
                existing = read_rules()
                spoof_rule = validate_rule(rule)
                if any(item.get("id") == spoof_rule["id"] for item in existing):
                    spoof_rule["id"] = str(uuid.uuid4())
                # Put the temporary rule first so an existing saved rule cannot mask this replay.
                with LOCK:
                    save_rules([spoof_rule] + existing, read_folders())
                try:
                    headers_json = json.dumps(request.get("headers", {}), ensure_ascii=True)
                    body_json = json.dumps(request.get("body", ""), ensure_ascii=True)
                    fetch_options = ("{method:" + json.dumps(method) + ",headers:" + headers_json +
                                    ",credentials:'include'" + (",body:" + body_json if method not in ("GET", "HEAD") else "") + "}")
                    expression = "(async()=>{try{const r=await fetch(" + json.dumps(url) + "," + fetch_options +");return {status:r.status,statusText:r.statusText,headers:Object.fromEntries(r.headers.entries()),body:await r.text()}}catch(e){return {error:String(e)}}})()"
                    result = cdp_evaluate(tab["webSocketDebuggerUrl"], expression)
                    if not isinstance(result, dict):
                        raise ValueError("Browser did not return the spoofed response")
                    if result.get("error"):
                        raise ValueError(result["error"])
                finally:
                    with LOCK:
                        save_rules([item for item in read_rules() if item.get("id") != spoof_rule["id"]], read_folders())
                if not any((item.get("overridden_by") or {}).get("id") == spoof_rule["id"] for item in read_captures()):
                    capture = {"id": str(uuid.uuid4()), "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()),
                               "method": method, "url": url, "type": "fetch_xhr", "source": "frontend_spoof",
                               "overridden_by": {"id": spoof_rule["id"], "name": spoof_rule.get("name", "")},
                               "request": {"headers": request.get("headers", {}), "body": {"text": request.get("body", ""), "truncated": False, "binary": False}},
                               "response": {"status": result.get("status", 0), "headers": result.get("headers", {}),
                               "body": {"text": result.get("body", ""), "truncated": False, "binary": False}}}
                    with CAPTURE_FILE.open("a", encoding="utf-8") as out:
                        out.write(json.dumps(capture, ensure_ascii=False) + "\n")
                self.respond(200, {"result": result})
            elif path == "/api/rules":
                payload = self.get_json()
                if not isinstance(payload, dict) or not isinstance(payload.get("rules"), list):
                    raise ValueError("Expected a rules list")
                rules = [validate_rule(item) for item in payload["rules"]]
                if len({item["id"] for item in rules}) != len(rules):
                    raise ValueError("Rule IDs must be unique")
                raw_folders = payload.get("folders", read_folders())
                if not isinstance(raw_folders, list):
                    raise ValueError("Folders must be a list")
                folders = []
                for item in raw_folders:
                    if not isinstance(item, dict) or not str(item.get("id", "")).strip() or not str(item.get("name", "")).strip():
                        raise ValueError("Each folder needs an ID and name")
                    folders.append({"id": str(item["id"]), "name": str(item["name"]).strip()[:100]})
                if len({item["id"] for item in folders}) != len(folders):
                    raise ValueError("Folder IDs must be unique")
                if any(rule["folder_id"] and rule["folder_id"] not in {folder["id"] for folder in folders} for rule in rules):
                    raise ValueError("A rule refers to a missing folder")
                for index, rule in enumerate(rules):
                    for other in rules[:index]:
                        if rules_overlap(rule, other):
                            raise ValueError(f'Conflicting enabled rules: "{other["name"]}" and "{rule["name"]}". Disable one or narrow its match.')
                        if (rule["enabled"] and other["enabled"] and rule["sequence_group"]
                                and rule["sequence_group"] == other["sequence_group"]):
                            if rule["timing_mode"] != other["timing_mode"]:
                                raise ValueError(f'Sequence "{rule["sequence_group"]}" mixes timed and manual rules.')
                            if rule["sequence_order"] == other["sequence_order"]:
                                raise ValueError(f'Duplicate position {rule["sequence_order"]} in sequence "{rule["sequence_group"]}".')
                with LOCK:
                    save_rules(rules, folders)
                self.respond(200, {"rules": rules, "folders": folders})
            elif path == "/api/capture-filter":
                payload = self.get_json()
                with LOCK:
                    config = save_capture_config(payload)
                self.respond(200, {"capture_filter": config})
            elif path == "/api/captures/clear":
                with LOCK:
                    CAPTURE_FILE.write_text("", encoding="utf-8")
                self.respond(200, {"captures": []})
            elif path == "/api/stages/release":
                payload = self.get_json()
                if not isinstance(payload, dict):
                    raise ValueError("Expected a stage")
                group = payload.get("group")
                position = payload.get("position")
                with LOCK:
                    if PROCESS is None or PROCESS.poll() is not None:
                        raise ValueError("Start capture before releasing a stage")
                    stage = next((item for item in read_manual_stages()["groups"]
                                  if item.get("group") == group), None)
                    if stage is None or stage.get("next_position") != position:
                        raise ValueError("Stage changed; refresh and try again")
                    with STAGE_COMMANDS_FILE.open("a", encoding="utf-8") as out:
                        out.write(json.dumps({"id": str(uuid.uuid4()), "group": group,
                                              "position": position}) + "\n")
                self.respond(200, {"released": True})
            elif path == "/api/proxy/start":
                payload = self.get_json()
                config = validate_proxy_config(payload)
                with LOCK:
                    save_proxy_config(config)
                    if PROCESS is not None and PROCESS.poll() is None and ACTIVE_MODE != config:
                        stop_proxy()
                    if PROCESS is None or PROCESS.poll() is not None:
                        binary = mitmdump_path()
                        if not binary:
                            raise ValueError("mitmdump not found. Install requirements.txt first.")
                        STAGE_COMMANDS_FILE.write_text("", encoding="utf-8")
                        STAGE_STATUS_FILE.write_text('{"groups": []}', encoding="utf-8")
                        command = [binary]
                        if config["mode"] == "local":
                            spec = "local" if config["browser"] == "all" else "local:" + BROWSERS[config["browser"]]
                            command += ["--mode", spec]
                        else:
                            command += ["--listen-host", HOST, "--listen-port", str(PROXY_PORT)]
                        command += ["-s", str(ROOT / "addon.py")]
                        log = (ROOT / "proxy.log").open("ab")
                        try:
                            PROCESS = subprocess.Popen(
                                command,
                                cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                            )
                            try:
                                wait_for_proxy_start(PROCESS, config)
                                # Mobile mode disabled: device connection and capture filter change.
                                # if config["mode"] == "mobile":
                                #     connect_mobile()
                                #     capture_config = read_capture_config()
                                #     save_capture_config({**capture_config, "request_type": "all"})
                            except ValueError:
                                stop_proxy()
                                raise
                            ACTIVE_MODE = config
                        finally:
                            log.close()
                self.respond(200, {"proxy": proxy_state()})
            elif path == "/api/proxy/stop":
                with LOCK:
                    stop_proxy()
                self.respond(200, {"proxy": proxy_state()})
            elif path == "/api/shutdown":
                with LOCK:
                    stop_proxy()
                self.respond(200, {"stopped": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
            else:
                self.respond(404, {"error": "Not found"})
        except (ValueError, TypeError, OSError) as exc:
            self.respond(400, {"error": str(exc)})


if __name__ == "__main__":
    print(f"Open http://{HOST}:{PORT}")
    try:
        server = ThreadingHTTPServer((HOST, PORT), Handler)
        server.daemon_threads = True
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop_proxy()
