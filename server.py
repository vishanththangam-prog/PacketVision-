"""Hardened Flask + WebSocket + Scapy live packet capture server for PacketVision."""

from collections import deque
from datetime import datetime, timezone
import hmac
import hashlib
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from flask import Flask, Response, jsonify, make_response, redirect, request

try:
    from flask_sock import Sock
except ImportError as exc:
    raise SystemExit("flask-sock is required. Run: pip install -r requirements.txt") from exc

try:
    from scapy.all import (  # type: ignore
        ARP,
        DNS,
        DNSQR,
        Ether,
        ICMP,
        IP,
        TCP,
        UDP,
        AsyncSniffer,
        conf,
        get_if_list,
    )
    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR = ""
except Exception as exc:  # pragma: no cover
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(exc)

from detector import ThreatDetector

# ---------------------------------------------------------------------------
# Configuration & Security Keys
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

HOST = os.environ.get("PACKETVISION_HOST", "127.0.0.1")
PORT = int(os.environ.get("PACKETVISION_PORT", "5000"))

# Only localhost binding is safe by default; warn if overridden.
LOCALHOST_ORIGINS = {
    f"http://127.0.0.1:{PORT}",
    f"http://localhost:{PORT}",
}

API_TOKEN = os.environ.get("PACKETVISION_TOKEN") or secrets.token_urlsafe(32)
COOKIE_SIGNING_KEY = secrets.token_bytes(32)
SESSION_COOKIE_NAME = "pv_session"
SESSION_TTL_SEC = 8 * 3600
MAX_WS_CLIENTS = 5
MAX_PACKET_HISTORY = 1000
BPF_ALLOWLIST_RE = re.compile(r"^[a-zA-Z0-9\s\.\:\-\/\(\)\!\=\<\>\&\|]{0,120}$")

# ---------------------------------------------------------------------------
# Audit Logger
# ---------------------------------------------------------------------------
audit_logger = logging.getLogger("packetvision.audit")
audit_logger.setLevel(logging.INFO)
_audit_handler = RotatingFileHandler(
    os.path.join(LOG_DIR, "audit.log"),
    maxBytes=1_000_000,
    backupCount=3,
    encoding="utf-8",
)
_audit_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
audit_logger.addHandler(_audit_handler)

recent_audit_events: deque = deque(maxlen=50)


def record_audit(event: str, detail: str = "", level: str = "INFO") -> None:
    """Write a structured security audit event to disk and memory."""
    now_str = datetime.now(timezone.utc).astimezone().strftime("%H:%M:%S")
    entry = {"time": now_str, "level": level, "event": event, "detail": detail}
    recent_audit_events.appendleft(entry)
    msg = f"{event} | {detail}" if detail else event
    if level == "WARNING":
        audit_logger.warning(msg)
    else:
        audit_logger.info(msg)


# ---------------------------------------------------------------------------
# Flask App & Security State
# ---------------------------------------------------------------------------
app = Flask(__name__)
sock = Sock(app)
detector = ThreatDetector()

# Active sessions: session_id -> {"csrf": str, "expires": float}
_sessions: Dict[str, Dict[str, Any]] = {}
_sessions_lock = threading.Lock()

# Brute-force auth throttling: ip -> {"fails": int, "locked_until": float}
_auth_attempts: Dict[str, Dict[str, Any]] = {}
_auth_lock = threading.Lock()


def _sign_session_id(session_id: str) -> str:
    sig = hmac.new(COOKIE_SIGNING_KEY, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{session_id}.{sig}"


def _verify_session_cookie(raw_cookie: Optional[str]) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not raw_cookie or "." not in raw_cookie:
        return None
    session_id, sig = raw_cookie.rsplit(".", 1)
    expected = hmac.new(COOKIE_SIGNING_KEY, session_id.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    with _sessions_lock:
        sess = _sessions.get(session_id)
        if not sess:
            return None
        if time.time() > sess["expires"]:
            _sessions.pop(session_id, None)
            return None
        return session_id, sess


def _create_session() -> Tuple[str, str]:
    session_id = secrets.token_urlsafe(24)
    csrf_token = secrets.token_urlsafe(24)
    with _sessions_lock:
        _sessions[session_id] = {
            "csrf": csrf_token,
            "expires": time.time() + SESSION_TTL_SEC,
        }
    return _sign_session_id(session_id), csrf_token


def _is_rate_limited(client_ip: str) -> Optional[int]:
    now = time.time()
    with _auth_lock:
        rec = _auth_attempts.get(client_ip)
        if rec and rec["locked_until"] > now:
            return int(rec["locked_until"] - now)
    return None


def _record_auth_failure(client_ip: str) -> None:
    now = time.time()
    with _auth_lock:
        rec = _auth_attempts.setdefault(client_ip, {"fails": 0, "locked_until": 0.0})
        rec["fails"] += 1
        if rec["fails"] >= 5:
            rec["locked_until"] = now + 60.0
            rec["fails"] = 0
            record_audit("AUTH_LOCKOUT", f"IP {client_ip} locked for 60s after repeated invalid tokens", "WARNING")


def _clear_auth_failures(client_ip: str) -> None:
    with _auth_lock:
        _auth_attempts.pop(client_ip, None)


def _require_auth_and_csrf(require_csrf: bool = False) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[Response, int]]]:
    verified = _verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not verified:
        return None, (jsonify({"error": "Authentication required"}), 401)
    _, sess = verified
    if require_csrf:
        sent_csrf = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent_csrf, sess["csrf"]):
            record_audit("CSRF_REJECTED", f"Path {request.path}", "WARNING")
            return None, (jsonify({"error": "Invalid CSRF token"}), 403)
    return sess, None


@app.after_request
def apply_security_headers(resp: Response) -> Response:
    """Attach defensive HTTP headers to every response."""
    nonce = getattr(request, "csp_nonce", None)
    script_policy = f"'self' 'nonce-{nonce}' https://cdnjs.cloudflare.com" if nonce else "'self' https://cdnjs.cloudflare.com"
    style_policy = "'self' 'unsafe-inline' https://fonts.googleapis.com"
    csp = (
        f"default-src 'self'; "
        f"script-src {script_policy}; "
        f"style-src {style_policy}; "
        f"font-src 'self' https://fonts.gstatic.com data:; "
        f"img-src 'self' data:; "
        f"connect-src 'self' ws://127.0.0.1:{PORT} ws://localhost:{PORT}; "
        f"object-src 'none'; "
        f"base-uri 'self'; "
        f"frame-ancestors 'none'"
    )
    resp.headers["Content-Security-Policy"] = csp
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------------------
# Packet Capture Manager
# ---------------------------------------------------------------------------
class CaptureManager:
    """Manages Scapy AsyncSniffer lifecycle, packet decoding, and WS fan-out."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sniffer: Optional[Any] = None
        self._running = False
        self._iface: str = ""
        self._bpf: str = ""
        self._last_error: str = ""
        self._packet_seq = 0
        self._history: deque = deque(maxlen=MAX_PACKET_HISTORY)
        self._ws_clients: Set[Any] = set()
        self._ws_lock = threading.Lock()

    def list_interfaces(self) -> List[Dict[str, str]]:
        if not SCAPY_AVAILABLE:
            return []
        interfaces: List[Dict[str, str]] = []
        try:
            for iface_obj in conf.ifaces.values():
                name = getattr(iface_obj, "network_name", None) or getattr(iface_obj, "name", "")
                desc = getattr(iface_obj, "description", None) or name
                ip_addr = getattr(iface_obj, "ip", "") or ""
                if name:
                    label = f"{desc} ({ip_addr})" if ip_addr and ip_addr != "0.0.0.0" else desc
                    interfaces.append({"name": str(name), "label": str(label)})
            if not interfaces:
                for raw_name in get_if_list():
                    interfaces.append({"name": str(raw_name), "label": str(raw_name)})
        except Exception as exc:
            self._last_error = f"Interface enumeration error: {exc}"
        return interfaces

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "scapyAvailable": SCAPY_AVAILABLE,
                "scapyError": SCAPY_IMPORT_ERROR,
                "running": self._running,
                "iface": self._iface,
                "bpf": self._bpf,
                "lastError": self._last_error,
                "capturedCount": self._packet_seq,
                "wsClients": len(self._ws_clients),
            }

    def add_ws(self, ws: Any) -> bool:
        with self._ws_lock:
            if len(self._ws_clients) >= MAX_WS_CLIENTS:
                return False
            self._ws_clients.add(ws)
            return True

    def remove_ws(self, ws: Any) -> None:
        with self._ws_lock:
            self._ws_clients.discard(ws)

    def _broadcast(self, payload: Dict[str, Any]) -> None:
        encoded = json.dumps(payload, separators=(",", ":"))
        dead: List[Any] = []
        with self._ws_lock:
            clients = list(self._ws_clients)
        for ws in clients:
            try:
                ws.send(encoded)
            except Exception:
                dead.append(ws)
        if dead:
            with self._ws_lock:
                for ws in dead:
                    self._ws_clients.discard(ws)

    def _decode_packet(self, pkt: Any) -> Dict[str, Any]:
        self._packet_seq += 1
        now_dt = datetime.now(timezone.utc).astimezone()
        proto = "TCP"
        src_ip = "0.0.0.0"
        dst_ip = "0.0.0.0"
        src_mac = pkt[Ether].src if Ether in pkt else "00:00:00:00:00:00"
        dst_mac = pkt[Ether].dst if Ether in pkt else "ff:ff:ff:ff:ff:ff"
        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        flags = "N/A"
        seq_num = 0
        ack_num = 0
        ttl = 0
        ip_id = 0
        dns_query = ""
        arp_op = "Request"
        info = ""

        if ARP in pkt:
            proto = "ARP"
            src_ip = str(pkt[ARP].psrc)
            dst_ip = str(pkt[ARP].pdst)
            arp_op = "Request" if int(pkt[ARP].op) == 1 else "Reply"
            info = (
                f"Who has {dst_ip}? Tell {src_ip}"
                if arp_op == "Request"
                else f"{src_ip} is at {src_mac}"
            )
        elif IP in pkt:
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
            ttl = int(pkt[IP].ttl)
            ip_id = int(pkt[IP].id)

            if TCP in pkt:
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
                flags = str(pkt[TCP].flags)
                seq_num = int(pkt[TCP].seq)
                ack_num = int(pkt[TCP].ack)
                if dst_port == 443 or src_port == 443:
                    proto = "HTTPS"
                elif dst_port == 80 or src_port == 80:
                    proto = "HTTP"
                else:
                    proto = "TCP"
                info = f"{src_port} -> {dst_port} [{flags}] Seq={seq_num} Ack={ack_num} Len={len(pkt[TCP].payload)}"
            elif UDP in pkt:
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)
                if DNS in pkt or dst_port == 53 or src_port == 53:
                    proto = "DNS"
                    if pkt.haslayer(DNSQR):
                        try:
                            dns_query = pkt[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                        except Exception:
                            dns_query = ""
                    info = f"Standard query {dns_query}" if dns_query else f"{src_port} -> {dst_port} DNS Len={len(pkt[UDP].payload)}"
                else:
                    proto = "UDP"
                    info = f"{src_port} -> {dst_port} Len={len(pkt[UDP].payload)}"
            elif ICMP in pkt:
                proto = "ICMP"
                icmp_type = int(pkt[ICMP].type)
                icmp_code = int(pkt[ICMP].code)
                kind = "Echo request" if icmp_type == 8 else ("Echo reply" if icmp_type == 0 else f"Type {icmp_type}/{icmp_code}")
                info = f"{kind} ttl={ttl} len={len(pkt)}"
        else:
            info = str(pkt.summary())[:140]

        raw_preview = bytes(pkt)[:256].hex()
        decoded = {
            "id": self._packet_seq,
            "timestamp": now_dt.isoformat(),
            "timeStr": now_dt.strftime("%H:%M:%S.") + f"{now_dt.microsecond // 1000:03d}",
            "srcIp": src_ip,
            "dstIp": dst_ip,
            "srcMac": str(src_mac),
            "dstMac": str(dst_mac),
            "protocol": proto,
            "length": len(pkt),
            "srcPort": src_port,
            "dstPort": dst_port,
            "flags": flags,
            "seq": seq_num,
            "ack": ack_num,
            "ttl": ttl,
            "ipId": ip_id,
            "dnsQuery": dns_query,
            "arpOp": arp_op,
            "info": info[:180],
            "rawHex": raw_preview,
            "suspicious": False,
        }
        return decoded

    def _on_packet(self, pkt: Any) -> None:
        try:
            decoded = self._decode_packet(pkt)
            triggered_alerts = detector.inspect(decoded)
            if triggered_alerts:
                decoded["suspicious"] = True
            self._history.appendleft(decoded)
            self._broadcast({"type": "packet", "packet": decoded, "alerts": triggered_alerts})
        except Exception:
            pass

    def start(self, iface: str = "", bpf: str = "") -> Tuple[bool, str]:
        if not SCAPY_AVAILABLE:
            return False, f"Scapy unavailable: {SCAPY_IMPORT_ERROR}"

        clean_bpf = bpf.strip()
        if not BPF_ALLOWLIST_RE.match(clean_bpf):
            return False, "Invalid characters in BPF filter"

        valid_names = {item["name"] for item in self.list_interfaces()}
        if iface and iface not in valid_names:
            return False, "Selected network interface is not recognized"

        with self._lock:
            if self._running and self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
                self._running = False

            try:
                kwargs: Dict[str, Any] = {
                    "prn": self._on_packet,
                    "store": False,
                }
                if iface:
                    kwargs["iface"] = iface
                if clean_bpf:
                    kwargs["filter"] = clean_bpf

                sniffer = AsyncSniffer(**kwargs)
                sniffer.start()
                self._sniffer = sniffer
                self._running = True
                self._iface = iface or "(default)"
                self._bpf = clean_bpf
                self._last_error = ""
                record_audit("CAPTURE_STARTED", f"iface={self._iface} bpf='{clean_bpf}'")
                return True, "Live capture started"
            except PermissionError:
                self._last_error = "Permission denied: run server.py as Administrator (Windows) or root/sudo (Linux/macOS)."
                record_audit("CAPTURE_FAILED", self._last_error, "WARNING")
                return False, self._last_error
            except Exception as exc:
                self._last_error = f"Capture failed: {exc}"
                record_audit("CAPTURE_FAILED", self._last_error, "WARNING")
                return False, self._last_error

    def stop(self) -> None:
        with self._lock:
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
            if self._running:
                record_audit("CAPTURE_STOPPED", f"iface={self._iface}")
            self._running = False

    def clear(self) -> None:
        with self._lock:
            self._history.clear()
            self._packet_seq = 0
        detector.reset()
        record_audit("CAPTURE_CLEARED", "Packet history and detector state reset")


capture_mgr = CaptureManager()


# ---------------------------------------------------------------------------
# HTTP Routes
# ---------------------------------------------------------------------------
@app.route("/")
def serve_index() -> Response:
    """Serve index.html, exchanging ?token=... for an HttpOnly session cookie if present."""
    query_token = request.args.get("token")
    if query_token:
        client_ip = request.remote_addr or "127.0.0.1"
        if _is_rate_limited(client_ip):
            return make_response("Too many invalid authentication attempts. Wait 60s.", 429)
        if hmac.compare_digest(query_token, API_TOKEN):
            _clear_auth_failures(client_ip)
            signed_cookie, _ = _create_session()
            record_audit("AUTH_LOGIN_URL", f"Session created for {client_ip}")
            resp = make_response(redirect("/"))
            resp.set_cookie(
                SESSION_COOKIE_NAME,
                signed_cookie,
                httponly=True,
                samesite="Strict",
                path="/",
                max_age=SESSION_TTL_SEC,
            )
            return resp
        _record_auth_failure(client_ip)
        record_audit("AUTH_FAILED_URL", f"Invalid token from {client_ip}", "WARNING")

    nonce = secrets.token_urlsafe(16)
    request.csp_nonce = nonce  # type: ignore[attr-defined]
    index_path = os.path.join(BASE_DIR, "index.html")
    with open(index_path, "r", encoding="utf-8") as fh:
        html = fh.read()
    # Inject per-request CSP nonce on inline <script> tag so unsafe-inline is unnecessary for JS
    html = html.replace("<script>", f'<script nonce="{nonce}">', 1)
    return Response(html, mimetype="text/html; charset=utf-8")


@app.route("/api/auth", methods=["POST"])
def api_auth() -> Tuple[Response, int]:
    client_ip = request.remote_addr or "127.0.0.1"
    wait_sec = _is_rate_limited(client_ip)
    if wait_sec:
        return jsonify({"error": f"Locked out due to failed attempts. Retry in {wait_sec}s."}), 429

    data = request.get_json(silent=True) or {}
    supplied = str(data.get("token") or "")
    if not supplied or not hmac.compare_digest(supplied, API_TOKEN):
        _record_auth_failure(client_ip)
        record_audit("AUTH_FAILED", f"Invalid token from {client_ip}", "WARNING")
        return jsonify({"error": "Invalid access token"}), 401

    _clear_auth_failures(client_ip)
    signed_cookie, csrf_token = _create_session()
    record_audit("AUTH_SUCCESS", f"Authenticated session for {client_ip}")
    resp = jsonify({"authenticated": True, "csrfToken": csrf_token})
    resp.set_cookie(
        SESSION_COOKIE_NAME,
        signed_cookie,
        httponly=True,
        samesite="Strict",
        path="/",
        max_age=SESSION_TTL_SEC,
    )
    return resp, 200


@app.route("/api/session", methods=["GET"])
def api_session() -> Tuple[Response, int]:
    verified = _verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not verified:
        return jsonify({"authenticated": False, "backendAvailable": True}), 200
    _, sess = verified
    return jsonify({
        "authenticated": True,
        "backendAvailable": True,
        "csrfToken": sess["csrf"],
    }), 200


@app.route("/api/auth/logout", methods=["POST"])
def api_logout() -> Tuple[Response, int]:
    verified = _verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if verified:
        sid, sess = verified
        sent_csrf = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(sent_csrf, sess["csrf"]):
            return jsonify({"error": "Invalid CSRF token"}), 403
        with _sessions_lock:
            _sessions.pop(sid, None)
        record_audit("AUTH_LOGOUT", "Session terminated by user")
    resp = jsonify({"authenticated": False})
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp, 200


@app.route("/api/interfaces", methods=["GET"])
def api_interfaces() -> Tuple[Response, int]:
    _, err = _require_auth_and_csrf(require_csrf=False)
    if err:
        return err
    return jsonify({
        "interfaces": capture_mgr.list_interfaces(),
        "status": capture_mgr.status(),
    }), 200


@app.route("/api/capture/start", methods=["POST"])
def api_capture_start() -> Tuple[Response, int]:
    _, err = _require_auth_and_csrf(require_csrf=True)
    if err:
        return err
    data = request.get_json(silent=True) or {}
    iface = str(data.get("iface") or "")
    bpf = str(data.get("bpf") or "")
    ok, msg = capture_mgr.start(iface=iface, bpf=bpf)
    code = 200 if ok else 400
    return jsonify({"ok": ok, "message": msg, "status": capture_mgr.status()}), code


@app.route("/api/capture/stop", methods=["POST"])
def api_capture_stop() -> Tuple[Response, int]:
    _, err = _require_auth_and_csrf(require_csrf=True)
    if err:
        return err
    capture_mgr.stop()
    return jsonify({"ok": True, "status": capture_mgr.status()}), 200


@app.route("/api/capture/clear", methods=["POST"])
def api_capture_clear() -> Tuple[Response, int]:
    _, err = _require_auth_and_csrf(require_csrf=True)
    if err:
        return err
    capture_mgr.clear()
    return jsonify({"ok": True, "status": capture_mgr.status()}), 200


@app.route("/api/security/status", methods=["GET"])
def api_security_status() -> Tuple[Response, int]:
    _, err = _require_auth_and_csrf(require_csrf=False)
    if err:
        return err
    return jsonify({
        "localhostBound": HOST in ("127.0.0.1", "localhost", "::1"),
        "bindHost": HOST,
        "authMode": "Session Token + HttpOnly SameSite=Strict Cookie + CSRF",
        "wsOriginCheck": True,
        "cspNonceActive": True,
        "auditEvents": list(recent_audit_events)[:15],
        "capture": capture_mgr.status(),
    }), 200


# ---------------------------------------------------------------------------
# Hardened WebSocket Stream
# ---------------------------------------------------------------------------
@sock.route("/ws")
def ws_stream(ws: Any) -> None:
    origin = request.headers.get("Origin", "")
    if origin and origin not in LOCALHOST_ORIGINS:
        record_audit("WS_ORIGIN_BLOCKED", f"Blocked origin={origin}", "WARNING")
        ws.close(1008, "Origin not permitted")
        return

    verified = _verify_session_cookie(request.cookies.get(SESSION_COOKIE_NAME))
    if not verified:
        record_audit("WS_UNAUTH_BLOCKED", "Rejected unauthenticated WebSocket upgrade", "WARNING")
        ws.close(1008, "Authentication required")
        return

    if not capture_mgr.add_ws(ws):
        ws.close(1013, "Too many active monitor clients")
        return

    record_audit("WS_CONNECTED", f"origin={origin or 'same-origin'}")
    try:
        ws.send(json.dumps({"type": "status", "status": capture_mgr.status()}))
        while True:
            msg = ws.receive(timeout=30)
            if msg is None:
                break
    except Exception:
        pass
    finally:
        capture_mgr.remove_ws(ws)
        record_audit("WS_DISCONNECTED", "Monitor client closed")


if __name__ == "__main__":
    record_audit("SERVER_BOOT", f"Listening on http://{HOST}:{PORT} (scapy={SCAPY_AVAILABLE})")
    print("=" * 68)
    print("  PacketVision Secured Live Capture Server")
    print("=" * 68)
    print(f"  Bind Address : http://{HOST}:{PORT}")
    print(f"  Scapy Ready  : {SCAPY_AVAILABLE}" + ("" if SCAPY_AVAILABLE else f" ({SCAPY_IMPORT_ERROR})"))
    print(f"  Access Token : {API_TOKEN}")
    print(f"  Quick Unlock : http://{HOST}:{PORT}/?token={API_TOKEN}")
    print("  Audit Log    : logs/audit.log")
    print("  Note: Run as Administrator (Windows) or sudo (Linux/macOS) for live NIC sniffing.")
    print("=" * 68)
    app.run(host=HOST, port=PORT, threaded=True)
