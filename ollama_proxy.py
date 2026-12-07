"""Fixed-destination Ollama bridge for an isolated Docker experiment.

This proxy is intentionally incapable of forwarding to arbitrary hosts.
"""
import http.client
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


UPSTREAM = os.getenv("OLLAMA_UPSTREAM_HOST", "host.docker.internal")
PORT = int(os.getenv("OLLAMA_UPSTREAM_PORT", "11434"))
ALLOWED = {"/v1/models", "/v1/chat/completions", "/api/generate"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        pass

    def respond(self, status, body, content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def forward(self):
        path = self.path.split("?", 1)[0]
        if path not in ALLOWED or self.command not in ("GET", "POST"):
            self.respond(403, b'{"error":"path blocked"}')
            return
        length = int(self.headers.get("Content-Length", "0"))
        if length > 2_000_000:
            self.respond(413, b'{"error":"request too large"}')
            return
        body = self.rfile.read(length) if length else None
        if path == "/v1/chat/completions" and body:
            try:
                request_json = json.loads(body)
                request_json["think"] = False
                request_json["reasoning_effort"] = "none"
                # Matched control/dependency trials should not differ because
                # one request inherited a sampling default from the client.
                request_json["temperature"] = 0
                requested = request_json.get("max_tokens")
                request_json["max_tokens"] = min(int(requested), 2048) if requested else 2048
                body = json.dumps(request_json, separators=(",", ":")).encode("utf-8")
            except (ValueError, TypeError, json.JSONDecodeError):
                self.respond(400, b'{"error":"invalid chat request"}')
                return
        conn = http.client.HTTPConnection(UPSTREAM, PORT, timeout=900)
        try:
            conn.request(self.command, path, body=body,
                         headers={"Content-Type": "application/json", "Accept": "application/json"})
            upstream = conn.getresponse()
            summary = {}
            content_type = upstream.getheader("Content-Type", "application/json")
            if content_type.startswith("text/event-stream"):
                # Do not buffer a potentially long ARTEX planning response.
                # Forward each SSE line immediately while retaining only a
                # bounded structural summary for diagnostics.
                self.send_response(upstream.status)
                self.send_header("Content-Type", content_type)
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                chunks, total_bytes, disconnected = 0, 0, False
                field_bytes, tool_names = {}, set()
                while True:
                    line = upstream.readline()
                    if not line:
                        break
                    total_bytes += len(line)
                    try:
                        self.wfile.write(line)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        disconnected = True
                        break
                    stripped = line.strip()
                    if not stripped.startswith(b"data: ") or stripped == b"data: [DONE]":
                        continue
                    try:
                        chunk = json.loads(stripped[6:])
                        chunks += 1
                        for choice in chunk.get("choices", []):
                            for key, value in choice.get("delta", {}).items():
                                field_bytes[key] = field_bytes.get(key, 0) + len(
                                    json.dumps(value).encode("utf-8"))
                                if key == "tool_calls":
                                    for call in value:
                                        name = call.get("function", {}).get("name")
                                        if name:
                                            tool_names.add(name)
                    except (ValueError, TypeError, KeyError):
                        summary["parse_error"] = True
                summary.update({"stream_chunks": chunks, "delta_field_bytes": field_bytes,
                                "tool_names": sorted(tool_names),
                                "client_disconnected": disconnected})
                print(json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                                  "destination": f"{UPSTREAM}:{PORT}", "path": path,
                                  "status": upstream.status, "bytes": total_bytes,
                                  **summary}), flush=True)
                return

            payload = upstream.read()
            if path == "/v1/chat/completions" and upstream.status == 200:
                try:
                    response_json = json.loads(payload)
                    choice = response_json.get("choices", [{}])[0]
                    message = choice.get("message", {})
                    summary = {
                        "finish_reason": choice.get("finish_reason"),
                        "usage": response_json.get("usage"),
                        "message_field_bytes": {
                            key: len(json.dumps(value).encode("utf-8"))
                            for key, value in message.items()
                        },
                    }
                except (ValueError, TypeError, KeyError, IndexError):
                    summary = {"parse_error": True}
            print(json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                              "destination": f"{UPSTREAM}:{PORT}", "path": path,
                              "status": upstream.status, "bytes": len(payload),
                              **summary}), flush=True)
            try:
                self.respond(upstream.status, payload,
                             content_type)
            except BrokenPipeError:
                print(json.dumps({"ts": datetime.now(timezone.utc).isoformat(),
                                  "client_disconnected": True, "path": path}), flush=True)
        except (OSError, TimeoutError) as exc:
            self.respond(502, json.dumps({"error": type(exc).__name__}).encode())
        finally:
            conn.close()

    do_GET = forward
    do_POST = forward


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 11434), Handler).serve_forever()
