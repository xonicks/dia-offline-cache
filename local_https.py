"""
Dia Local Offline HTTPS Cache Server (Windows)

Local caching HTTPS reverse-proxy for *.diabrowser.engineering running strictly
on the Python 3.11+ standard library. Caches authenticated HTTP 200 responses
from the user's own session locally into mock_cache.json and replays them
offline when upstream servers are unreachable.
"""

import base64
import ctypes
import ctypes.wintypes as wt
from datetime import datetime
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from urllib.parse import quote, urlsplit
import winreg
import zlib

try:
    import brotli  # type: ignore
except ImportError:
    brotli = None

try:
    import zstandard  # type: ignore
except ImportError:
    zstandard = None

# Guard stdout/stderr under pythonw.exe (where standard streams can be None)
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w", encoding="utf-8")

LISTEN_HOST = "127.0.0.2"
LISTEN_PORT = 443

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "local_cert.pem"
KEY_FILE = BASE_DIR / "local_key.pem"
CACHE_FILE = BASE_DIR / "mock_cache.json"
LOG_FILE = BASE_DIR / "local_https.log"

MAX_LOG_BYTES = 500 * 1024
TRIM_LOG_BYTES = 250 * 1024
TUNNEL_CACHE_TTL = 3.0
DOH_CACHE_TTL = 300.0
UPSTREAM_TIMEOUT = 4.0

TUN_KEYWORDS = (
    "wintun",
    "happ",
    "sing-tun",
    "singbox",
    "clash",
    "mihomo",
    "amnezia",
    "openvpn",
    "tap",
    "wireguard",
    "utun",
)

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

STRIP_RESPONSE_HEADERS = HOP_BY_HOP_HEADERS | {
    "content-encoding",
    "content-length",
}


# ---------------------------------------------------------------------------
# Logging with 500 KB auto-trim
# ---------------------------------------------------------------------------
_log_lock = threading.Lock()


def write_log(mode_tag: str, method: str, host_path: str, status: int | str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} [{mode_tag}] {method} {host_path} {status}\n".encode("utf-8", "replace")
    with _log_lock:
        try:
            BASE_DIR.mkdir(parents=True, exist_ok=True)
            if LOG_FILE.exists() and LOG_FILE.stat().st_size + len(line) > MAX_LOG_BYTES:
                data = LOG_FILE.read_bytes()
                tail = data[-TRIM_LOG_BYTES:]
                nl_idx = tail.find(b"\n")
                if nl_idx != -1:
                    tail = tail[nl_idx + 1:]
                LOG_FILE.write_bytes(tail + line)
            else:
                with open(LOG_FILE, "ab") as f:
                    f.write(line)
        except OSError:
            pass


def write_event_log(message: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} [INFO] {message}\n".encode("utf-8", "replace")
    with _log_lock:
        try:
            BASE_DIR.mkdir(parents=True, exist_ok=True)
            with open(LOG_FILE, "ab") as f:
                f.write(line)
        except OSError:
            pass


def ensure_cache_file(path: Path) -> None:
    """Create an empty '{}' JSON cache file if it does not exist yet."""
    if not path.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}", encoding="utf-8")
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Win32 TUN/VPN & System Proxy detection (3-second TTL cache)
# ---------------------------------------------------------------------------
AF_INET = 2
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008
IF_OPER_STATUS_UP = 1


class SOCKADDR(ctypes.Structure):
    _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_char * 14)]


class SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.POINTER(SOCKADDR)), ("iSockaddrLength", ctypes.c_int)]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wt.ULONG),
    ("Flags", wt.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS),
]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wt.ULONG),
    ("IfIndex", wt.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wt.LPWSTR),
    ("Description", wt.LPWSTR),
    ("FriendlyName", wt.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", wt.DWORD),
    ("Flags", wt.DWORD),
    ("Mtu", wt.DWORD),
    ("IfType", wt.DWORD),
    ("OperStatus", ctypes.c_int),
]

_iphlpapi = ctypes.WinDLL("iphlpapi")
_GetAdaptersAddresses = _iphlpapi.GetAdaptersAddresses
_GetAdaptersAddresses.argtypes = [
    wt.ULONG,
    wt.ULONG,
    ctypes.c_void_p,
    ctypes.POINTER(IP_ADAPTER_ADDRESSES),
    ctypes.POINTER(wt.ULONG),
]
_GetAdaptersAddresses.restype = wt.ULONG


def _parse_proxy_server(raw_proxy: str) -> tuple[str, int] | None:
    raw = raw_proxy.strip()
    if not raw:
        return None

    target = raw
    if ";" in raw or "=" in raw:
        parts: dict[str, str] = {}
        for item in raw.split(";"):
            item = item.strip()
            if "=" in item:
                k, v = item.split("=", 1)
                parts[k.strip().lower()] = v.strip()
            elif item and "default" not in parts:
                parts["default"] = item
        target = parts.get("https") or parts.get("http") or parts.get("default") or ""

    if not target:
        return None

    for prefix in ("http://", "https://"):
        if target.lower().startswith(prefix):
            target = target[len(prefix):]
    target = target.split("/", 1)[0].strip()

    if ":" in target:
        host_part, port_str = target.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return None
    else:
        host_part = target
        port = 8080

    host_part = host_part.strip()
    if not host_part or host_part == LISTEN_HOST:
        return None
    return host_part, port


def _read_proxy_from_root(root_key: int, subkey_path: str) -> tuple[str, int] | None:
    try:
        with winreg.OpenKey(root_key, subkey_path) as key:
            enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
            if int(enable) != 1:
                return None
            server_val, _ = winreg.QueryValueEx(key, "ProxyServer")
            if not isinstance(server_val, str):
                return None
            return _parse_proxy_server(server_val)
    except OSError:
        return None


def _get_system_proxy() -> tuple[str, int] | None:
    inet_subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    proxy = _read_proxy_from_root(winreg.HKEY_CURRENT_USER, inet_subkey)
    if proxy is not None:
        return proxy
    # When running as NT AUTHORITY\SYSTEM, HKCU maps to .DEFAULT; inspect logged-in user hives in HKU
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "") as hku:
            idx = 0
            while True:
                try:
                    sid = winreg.EnumKey(hku, idx)
                except OSError:
                    break
                idx += 1
                if sid.startswith("S-1-5-21-") and not sid.endswith("_Classes"):
                    proxy = _read_proxy_from_root(winreg.HKEY_USERS, rf"{sid}\{inet_subkey}")
                    if proxy is not None:
                        return proxy
    except OSError:
        pass
    return None


def _has_active_tun_adapter() -> bool:
    size = wt.ULONG(32768)
    buf = ctypes.create_string_buffer(size.value)
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
    ret = _GetAdaptersAddresses(
        AF_INET,
        flags,
        None,
        ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
        ctypes.byref(size),
    )
    if ret == 111:  # ERROR_BUFFER_OVERFLOW
        buf = ctypes.create_string_buffer(size.value)
        ret = _GetAdaptersAddresses(
            AF_INET,
            flags,
            None,
            ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
            ctypes.byref(size),
        )
    if ret != 0:
        return False

    curr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while curr:
        adapter = curr.contents
        if adapter.OperStatus == IF_OPER_STATUS_UP:
            name = adapter.FriendlyName or ""
            desc = adapter.Description or ""
            combined = f"{name} {desc}".lower()
            if any(kw in combined for kw in TUN_KEYWORDS):
                u = adapter.FirstUnicastAddress
                while u:
                    sa = u.contents.Address.lpSockaddr
                    if sa and sa.contents.sa_family == AF_INET:
                        sin = ctypes.cast(sa, ctypes.POINTER(SOCKADDR_IN)).contents
                        ip = ".".join(str(b) for b in sin.sin_addr)
                        if (
                            not ip.startswith("127.")
                            and not ip.startswith("169.254.")
                            and ip != "0.0.0.0"
                        ):
                            return True
                    u = u.contents.Next
        curr = adapter.Next
    return False


_tunnel_lock = threading.Lock()
_tunnel_state: tuple[float, str, tuple[str, int] | None] = (0.0, "NONE", None)


def get_tunnel_mode() -> tuple[str, tuple[str, int] | None]:
    """Returns ('PROXY', (host, port)), ('TUN', None), or ('NONE', None), cached for 3s."""
    global _tunnel_state
    now = time.monotonic()
    with _tunnel_lock:
        expires_at, mode, proxy_addr = _tunnel_state
        if now < expires_at:
            return mode, proxy_addr

    proxy = _get_system_proxy()
    if proxy is not None:
        new_mode, new_proxy = "PROXY", proxy
    elif _has_active_tun_adapter():
        new_mode, new_proxy = "TUN", None
    else:
        new_mode, new_proxy = "NONE", None

    with _tunnel_lock:
        _tunnel_state = (time.monotonic() + TUNNEL_CACHE_TTL, new_mode, new_proxy)
    return new_mode, new_proxy


# ---------------------------------------------------------------------------
# DNS-over-HTTPS (1.1.1.1) resolver with 5-minute TTL cache
# ---------------------------------------------------------------------------
_doh_lock = threading.Lock()
_doh_cache: dict[str, tuple[float, str]] = {}
_client_ssl_ctx = ssl.create_default_context()


def resolve_doh_ipv4(host: str) -> str:
    host_l = host.lower().rstrip(".")
    now = time.monotonic()
    with _doh_lock:
        cached = _doh_cache.get(host_l)
        if cached and now < cached[0]:
            return cached[1]

    conn = http.client.HTTPSConnection(
        "1.1.1.1",
        443,
        timeout=UPSTREAM_TIMEOUT,
        context=_client_ssl_ctx,
    )
    try:
        path = f"/dns-query?name={quote(host_l)}&type=A"
        conn.request(
            "GET",
            path,
            headers={
                "Host": "cloudflare-dns.com",
                "Accept": "application/dns-json",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status != 200:
            raise OSError(f"DoH HTTP {resp.status}")
        payload = json.loads(raw.decode("utf-8"))
    finally:
        conn.close()

    for ans in payload.get("Answer", []):
        if ans.get("type") == 1:
            ip = str(ans.get("data", "")).strip()
            if ip and not ip.startswith("127.") and ip != "0.0.0.0":
                with _doh_lock:
                    _doh_cache[host_l] = (time.monotonic() + DOH_CACHE_TTL, ip)
                return ip

    raise OSError(f"DoH returned no A record for {host_l}")


# ---------------------------------------------------------------------------
# Thread-safe Cache Manager (mock_cache.json)
# ---------------------------------------------------------------------------
def extract_host_path(url: str) -> str:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    return f"{host}{path}"


class MockCacheStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.RLock()
        self._mtime: float = -1.0
        self.raw_dict: dict[str, dict] = {}
        self.by_method_url: dict[str, dict] = {}
        self.by_url: dict[str, dict] = {}
        self.by_method_host_path: dict[str, dict] = {}
        self.by_host_path: dict[str, dict] = {}
        ensure_cache_file(self.path)
        self._reload_if_needed()

    def _rebuild_indices(self) -> None:
        self.by_method_url.clear()
        self.by_url.clear()
        self.by_method_host_path.clear()
        self.by_host_path.clear()

        for entry in self.raw_dict.values():
            if not isinstance(entry, dict) or "url" not in entry:
                continue
            url = str(entry["url"])
            method = str(entry.get("method", "GET")).upper()
            hp = extract_host_path(url)

            self.by_method_url[f"{method} {url}"] = entry
            if method == "GET" or url not in self.by_url:
                self.by_url[url] = entry

            self.by_method_host_path[f"{method} {hp}"] = entry
            if method == "GET" or hp not in self.by_host_path:
                self.by_host_path[hp] = entry

    def _reload_if_needed(self) -> None:
        with self.lock:
            if not self.path.exists():
                ensure_cache_file(self.path)
            try:
                mtime = self.path.stat().st_mtime if self.path.exists() else -1.0
            except OSError:
                mtime = -1.0
            if mtime == self._mtime:
                return
            self._mtime = mtime
            if not self.path.exists():
                self.raw_dict = {}
                self._rebuild_indices()
                return
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.raw_dict = loaded
                else:
                    self.raw_dict = {}
            except Exception:
                return
            self._rebuild_indices()

    def lookup(self, method: str, full_url: str, host_path: str) -> dict | None:
        self._reload_if_needed()
        method_u = method.upper()
        with self.lock:
            # 1. Exact URL match
            entry = self.by_method_url.get(f"{method_u} {full_url}")
            if entry is not None:
                return entry
            entry = self.by_url.get(full_url)
            if entry is not None:
                return entry

            # 2. Host + path match (ignoring query parameters)
            entry = self.by_method_host_path.get(f"{method_u} {host_path}")
            if entry is not None:
                return entry
            entry = self.by_host_path.get(host_path)
            if entry is not None:
                return entry
            return None

    def update_200(
        self,
        method: str,
        full_url: str,
        headers: list[tuple[str, str]],
        decoded_body: bytes,
    ) -> None:
        method_u = method.upper()
        if method_u in ("HEAD", "OPTIONS"):
            return

        try:
            body_str = decoded_body.decode("utf-8")
            is_base64 = False
        except UnicodeDecodeError:
            body_str = base64.b64encode(decoded_body).decode("ascii")
            is_base64 = True

        clean_headers: list[list[str]] = []
        for k, v in headers:
            if k.lower() not in STRIP_RESPONSE_HEADERS:
                clean_headers.append([k, v])
        clean_headers.append(["content-length", str(len(decoded_body))])

        key = f"{method_u} {full_url}"
        entry = {
            "url": full_url,
            "method": method_u,
            "status": 200,
            "headers": clean_headers,
            "body": body_str,
            "is_base64": is_base64,
        }

        with self.lock:
            self._reload_if_needed()
            self.raw_dict[key] = entry
            payload = json.dumps(self.raw_dict, ensure_ascii=False, indent=2)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self.path.with_suffix(".json.tmp")
            try:
                with open(tmp_path, "w", encoding="utf-8") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, self.path)
            except PermissionError:
                with open(self.path, "w", encoding="utf-8") as f:
                    f.write(payload)
                    f.flush()
                    os.fsync(f.fileno())
            try:
                self._mtime = self.path.stat().st_mtime
            except OSError:
                pass
            self._rebuild_indices()


CACHE_STORE = MockCacheStore(CACHE_FILE)


# ---------------------------------------------------------------------------
# Upstream HTTPS transport (via System Proxy CONNECT or Direct DoH IP + SNI)
# ---------------------------------------------------------------------------
class PreconnectedHTTPSConnection(http.client.HTTPConnection):
    def __init__(self, host: str, tls_sock: ssl.SSLSocket, timeout: float) -> None:
        super().__init__(host, 443, timeout=timeout)
        self.sock = tls_sock

    def connect(self) -> None:
        return


def _open_tls_via_proxy(proxy_host: str, proxy_port: int, target_host: str) -> ssl.SSLSocket:
    raw_sock = socket.create_connection((proxy_host, proxy_port), timeout=UPSTREAM_TIMEOUT)
    try:
        raw_sock.settimeout(UPSTREAM_TIMEOUT)
        connect_req = (
            f"CONNECT {target_host}:443 HTTP/1.1\r\n"
            f"Host: {target_host}:443\r\n"
            f"Proxy-Connection: Keep-Alive\r\n\r\n"
        ).encode("latin-1")
        raw_sock.sendall(connect_req)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = raw_sock.recv(4096)
            if not chunk:
                raise OSError("Proxy closed connection during CONNECT")
            buf.extend(chunk)
            if len(buf) > 65536:
                raise OSError("Proxy CONNECT header too large")

        status_line = bytes(buf.split(b"\r\n", 1)[0]).decode("latin-1", "replace")
        parts = status_line.split(" ", 2)
        if len(parts) < 2 or parts[1] != "200":
            raise OSError(f"Proxy CONNECT failed: {status_line}")

        tls_sock = _client_ssl_ctx.wrap_socket(raw_sock, server_hostname=target_host)
        tls_sock.settimeout(UPSTREAM_TIMEOUT)
        return tls_sock
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def _open_tls_via_tun_doh(target_host: str) -> ssl.SSLSocket:
    target_ip = resolve_doh_ipv4(target_host)
    raw_sock = socket.create_connection((target_ip, 443), timeout=UPSTREAM_TIMEOUT)
    try:
        raw_sock.settimeout(UPSTREAM_TIMEOUT)
        tls_sock = _client_ssl_ctx.wrap_socket(raw_sock, server_hostname=target_host)
        tls_sock.settimeout(UPSTREAM_TIMEOUT)
        return tls_sock
    except Exception:
        try:
            raw_sock.close()
        except Exception:
            pass
        raise


def _decompress_body(raw_body: bytes, content_encoding: str) -> tuple[bytes, bool]:
    enc = content_encoding.strip().lower()
    if not enc or enc == "identity":
        return raw_body, True
    try:
        if enc in ("gzip", "x-gzip"):
            return gzip.decompress(raw_body), True
        if enc == "deflate":
            try:
                return zlib.decompress(raw_body), True
            except zlib.error:
                return zlib.decompress(raw_body, -zlib.MAX_WBITS), True
        if enc == "br" and brotli is not None:
            return brotli.decompress(raw_body), True
        if enc == "zstd" and zstandard is not None:
            dctx = zstandard.ZstdDecompressor()
            return dctx.decompress(raw_body, max_output_size=64 * 1024 * 1024), True
    except Exception:
        return raw_body, False
    return raw_body, False


def _forward_upstream(
    tunnel_mode: str,
    proxy_addr: tuple[str, int] | None,
    method: str,
    target_host: str,
    path_with_query: str,
    req_headers: list[tuple[str, str]],
    req_body: bytes,
) -> tuple[int, list[tuple[str, str]], bytes, bool]:
    if tunnel_mode == "PROXY" and proxy_addr is not None:
        tls_sock = _open_tls_via_proxy(proxy_addr[0], proxy_addr[1], target_host)
    else:
        tls_sock = _open_tls_via_tun_doh(target_host)

    conn = PreconnectedHTTPSConnection(target_host, tls_sock, timeout=UPSTREAM_TIMEOUT)
    try:
        conn_tokens: set[str] = set()
        for k, v in req_headers:
            if k.lower() == "connection":
                for tok in v.split(","):
                    tok_s = tok.strip().lower()
                    if tok_s:
                        conn_tokens.add(tok_s)

        supported_enc = ["gzip", "deflate"]
        if brotli is not None:
            supported_enc.append("br")
        if zstandard is not None:
            supported_enc.append("zstd")

        out_headers: dict[str, str] = {}
        for k, v in req_headers:
            kl = k.lower()
            if kl in HOP_BY_HOP_HEADERS or kl in conn_tokens or kl in ("host", "content-length", "accept-encoding"):
                continue
            out_headers[k] = v

        out_headers["Host"] = target_host
        out_headers["Accept-Encoding"] = ", ".join(supported_enc)
        out_headers["Connection"] = "close"
        if req_body or method.upper() in ("POST", "PUT", "PATCH"):
            out_headers["Content-Length"] = str(len(req_body))

        conn.request(method.upper(), path_with_query, body=req_body if req_body else None, headers=out_headers)
        resp = conn.getresponse()
        raw_resp_body = resp.read()
        resp_status = resp.status
        resp_headers = list(resp.getheaders())
        content_enc = resp.getheader("Content-Encoding", "")
    finally:
        conn.close()

    decoded_body, decoded_ok = _decompress_body(raw_resp_body, content_enc)
    return resp_status, resp_headers, decoded_body, decoded_ok


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------
class LocalMockHTTPSHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    def handle(self) -> None:
        try:
            super().handle()
        except (ssl.SSLError, ConnectionError, socket.timeout, OSError):
            pass

    def _read_request_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks = bytearray()
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    break
                size_str = line.split(b";", 1)[0].strip()
                if not size_str:
                    continue
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                chunks.extend(self.rfile.read(chunk_size))
                self.rfile.readline(16)
            return bytes(chunks)

        cl_raw = self.headers.get("Content-Length")
        if not cl_raw:
            return b""
        try:
            length = int(cl_raw)
        except ValueError:
            return b""
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _send_final_response(
        self,
        method: str,
        status: int,
        headers: list[tuple[str, str]],
        body: bytes,
        keep_content_encoding: bool = False,
    ) -> None:
        self.send_response_only(status)
        has_date = False
        skip_set = HOP_BY_HOP_HEADERS | {"content-length"}
        if not keep_content_encoding:
            skip_set = skip_set | {"content-encoding"}

        for k, v in headers:
            kl = k.lower()
            if kl in skip_set:
                continue
            if kl == "date":
                has_date = True
            self.send_header(k, v)

        if not has_date:
            self.send_header("Date", self.date_time_string())
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()

        if method.upper() != "HEAD" and body:
            self.wfile.write(body)
        self.wfile.flush()

    def _serve_from_cache(self, method: str, full_url: str, host_path: str) -> int:
        entry = CACHE_STORE.lookup(method, full_url, host_path)
        if entry is None:
            body = b"{}"
            headers = [("Content-Type", "application/json")]
            self._send_final_response(method, 200, headers, body)
            return 200

        status = int(entry.get("status", 200))
        body_raw = entry.get("body", "")
        if entry.get("is_base64", False):
            body = base64.b64decode(body_raw)
        else:
            body = str(body_raw).encode("utf-8")

        raw_headers = entry.get("headers", [])
        items = raw_headers.items() if isinstance(raw_headers, dict) else raw_headers
        headers: list[tuple[str, str]] = [(str(k), str(v)) for k, v in items]
        self._send_final_response(method, status, headers, body)
        return status

    def _dispatch(self, method: str) -> None:
        req_body = self._read_request_body()
        raw_host = self.headers.get("Host") or "account.diabrowser.engineering"
        target_host = raw_host.split(":", 1)[0].strip().lower().rstrip(".")

        parsed_req = urlsplit(self.path)
        clean_path = parsed_req.path or "/"
        path_with_query = clean_path + (f"?{parsed_req.query}" if parsed_req.query else "")
        full_url = f"https://{target_host}{path_with_query}"
        host_path = f"{target_host}{clean_path}"

        tunnel_mode, proxy_addr = get_tunnel_mode()
        if tunnel_mode != "NONE":
            try:
                req_headers = list(self.headers.items())
                status, resp_headers, resp_body, decoded_ok = _forward_upstream(
                    tunnel_mode=tunnel_mode,
                    proxy_addr=proxy_addr,
                    method=method,
                    target_host=target_host,
                    path_with_query=path_with_query,
                    req_headers=req_headers,
                    req_body=req_body,
                )
                if status == 200 and decoded_ok:
                    CACHE_STORE.update_200(method, full_url, resp_headers, resp_body)

                self._send_final_response(
                    method,
                    status,
                    resp_headers,
                    resp_body,
                    keep_content_encoding=not decoded_ok,
                )
                write_log("UPSTREAM", method.upper(), host_path, status)
                return
            except Exception:
                # Timeout (4s) or network/TLS error -> automatic fallback to mock_cache.json
                status = self._serve_from_cache(method, full_url, host_path)
                write_log("CACHE", method.upper(), host_path, status)
                return

        status = self._serve_from_cache(method, full_url, host_path)
        write_log("CACHE", method.upper(), host_path, status)

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:
        self._dispatch("OPTIONS")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")


class ExclusiveThreadingHTTPSServer(ThreadingHTTPServer):
    # Prevent duplicate pythonw.exe instances from binding the same Windows port
    allow_reuse_address = False
    daemon_threads = True


def main() -> None:
    ensure_cache_file(CACHE_FILE)

    if not CERT_FILE.exists() or not KEY_FILE.exists():
        write_event_log(f"TLS certificate or key missing: {CERT_FILE} / {KEY_FILE}")
        return

    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ssl_ctx.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))
    except (ssl.SSLError, OSError) as exc:
        write_event_log(f"Failed to load TLS certificate chain: {exc}")
        return

    try:
        httpd = ExclusiveThreadingHTTPSServer((LISTEN_HOST, LISTEN_PORT), LocalMockHTTPSHandler)
    except OSError as exc:
        write_event_log(f"Bind {LISTEN_HOST}:{LISTEN_PORT} skipped/failed: {exc}")
        return

    httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
    write_event_log(f"Started LocalMockHTTPS on https://{LISTEN_HOST}:{LISTEN_PORT}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
