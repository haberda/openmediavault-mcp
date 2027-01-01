"""MCP over HTTP, for the web server of OMV. This part has no rights at all:
it understands the protocol and passes everything on to omvmcp.tools.

Supports the version without sessions (2026-07-28) and the earlier ones, which
begin with 'initialize'. Local apps like Strata still use those.
"""
import base64
import json
import os
import pwd
import socket
import socketserver
import struct
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from . import VERSION, tools

SOCKET = "/run/openmediavault-mcp/http.sock"
NEW = "2026-07-28"
OLD = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
INFO = {"name": "openmediavault", "title": "OpenMediaVault", "version": VERSION}
META = "io.modelcontextprotocol/"
BODY = 1 << 20


def helper(request):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(115)
        s.connect(tools.SOCKET)
        s.sendall(json.dumps(request).encode() + b"\n")
        with s.makefile("rb") as f:
            return json.loads(f.readline())


class Problem(Exception):
    def __init__(self, status, code, text, data=None):
        super().__init__(text)
        self.status, self.code, self.data = status, code, data


def decoded(value):
    """A header value, which may be packed in base64."""
    if value and value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode()
        except ValueError:
            return None
    return value


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "openmediavault-mcp"
    sys_version = ""
    timeout = 60

    def address_string(self):
        return self.headers.get("X-Real-IP", "-") if getattr(self, "headers", None) else "-"

    def log_message(self, *args):
        pass                    # tools.py keeps the log of what was done

    def reply(self, status, body=None, **headers):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in headers.items():
            self.send_header(key.replace("_", "-"), value)
        if status >= 400:
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(405, {"error": "This is an MCP server. Add its address to an app that supports MCP."}, Allow="POST")

    do_DELETE = do_PUT = do_HEAD = do_OPTIONS = do_GET

    def do_POST(self):
        number = None
        try:
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).netloc.lower() != self.headers.get("Host", "").lower():
                raise Problem(403, -32600, "Requests from other websites are refused.")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                raise Problem(411, -32600, "The length is missing.")
            if not 0 <= length <= BODY:
                raise Problem(413, -32600, "The request is too large.")
            try:
                message = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError):
                raise Problem(400, -32700, "This is not valid JSON.")
            if not isinstance(message, dict) or not isinstance(message.get("method"), str):
                raise Problem(400, -32600, "This is not a single JSON-RPC request.")
            params = message.get("params") or {}
            if not isinstance(params, dict):
                raise Problem(400, -32600, "The parameters must be an object.")
            number = message.get("id")
            new = self.version(message["method"], params)
            reply = self.pass_on(message["method"], params)
            if number is None:
                return self.reply(202)
            result = self.result(message["method"], params, reply, new)
            if new:
                result = {"resultType": "complete", **result, "_meta": {META + "serverInfo": INFO}}
            self.reply(200, {"jsonrpc": "2.0", "id": number, "result": result})
        except Problem as e:
            error = {"code": e.code, "message": str(e)}
            if e.data is not None:
                error["data"] = e.data
            headers = {"WWW_Authenticate": "Bearer"} if e.status == 401 else {}
            self.reply(e.status, {"jsonrpc": "2.0", "id": number, "error": error}, **headers)
        except (OSError, ValueError, KeyError) as e:
            print("Request failed: %r" % e, flush=True)
            self.reply(503, {"jsonrpc": "2.0", "id": number, "error": {
                "code": -32603, "message": "The MCP server on the NAS is not running properly."}})

    def version(self, method, params):
        """Whether this is the new protocol, whose headers must match the body."""
        meta = params.get("_meta")
        said = meta.get(META + "protocolVersion") if isinstance(meta, dict) else None
        header = self.headers.get("MCP-Protocol-Version")
        if said is None and (header is None or header in OLD or method == "initialize"):
            return False
        if said is None:
            if header == NEW:
                raise Problem(400, -32602, "The protocol version is missing in the request.")
            said = header
        elif header != said:
            raise Problem(400, -32020, "Header mismatch: MCP-Protocol-Version")
        if said != NEW:
            raise Problem(400, -32022, "Unsupported protocol version",
                          {"supported": [NEW, *OLD], "requested": said})
        if not isinstance(meta.get(META + "clientCapabilities"), dict):
            raise Problem(400, -32602, "The client capabilities are missing in the request.")
        if self.headers.get("Mcp-Method") != method:
            raise Problem(400, -32020, "Header mismatch: Mcp-Method")
        if method == "tools/call" and decoded(self.headers.get("Mcp-Name")) != params.get("name"):
            raise Problem(400, -32020, "Header mismatch: Mcp-Name")
        return True

    def pass_on(self, method, params):
        scheme, _, key = (self.headers.get("Authorization") or "").partition(" ")
        request = {"op": "call" if method == "tools/call" else "info",
                   "key": key.strip() if scheme.lower() == "bearer" else "",
                   "client": self.headers.get("X-Real-IP", ""),
                   "https": self.headers.get("X-Scheme") == "https",
                   # Somebody else passed this on, so the address means nothing.
                   "proxied": any(h.lower() in ("x-forwarded-for", "forwarded", "cf-connecting-ip", "via") or
                                  h.lower().startswith("tailscale-") for h in self.headers.keys())}
        if method == "tools/call":
            if not isinstance(params.get("name"), str):
                raise Problem(400, -32602, "The name of the tool is missing.")
            request.update(tool=params["name"], args=params.get("arguments") or {})
        reply = helper(request)
        if reply["status"] != 200:
            raise Problem(reply["status"], -32600, reply["text"])
        return reply

    def result(self, method, params, reply, new):
        cache = {"ttlMs": 60000, "cacheScope": "private"} if new else {}
        if method == "tools/call":
            if reply.get("unknown"):
                raise Problem(400 if new else 200, -32602, "There is no tool '%s'." % params["name"])
            return {"content": [{"type": "text", "text": reply["text"]}], "isError": not reply["ok"]}
        if method == "tools/list":
            return {"tools": reply["tools"], **cache}
        if method == "server/discover" and new:
            return {"supportedVersions": [NEW, *OLD], "capabilities": {"tools": {}},
                    "instructions": reply["instructions"], **cache}
        if method == "initialize" and not new:
            wanted = params.get("protocolVersion")
            return {"protocolVersion": wanted if wanted in OLD else OLD[0], "capabilities": {"tools": {}},
                    "serverInfo": INFO, "instructions": reply["instructions"]}
        if method == "ping" and not new:
            return {}
        raise Problem(404 if new else 200, -32601, "Method not found")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 32
    users = ()

    def verify_request(self, request, address):
        """Only the web server may connect, as it says where a request is from."""
        uid = struct.unpack("3i", request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        return uid in self.users

    def get_request(self):
        request, _ = super().get_request()
        return request, ("local", 0)

    def handle_error(self, request, address):
        pass                    # the client went away


def main():
    if os.path.exists(SOCKET):
        os.unlink(SOCKET)
    server = Server(SOCKET, Handler)
    server.users = (0, pwd.getpwnam("www-data").pw_uid)
    os.chmod(SOCKET, 0o666)     # verify_request looks at who connects
    server.serve_forever()
