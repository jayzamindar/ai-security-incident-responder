"""Line-delimited JSON-RPC 2.0 MCP stdio server with 10MB frame defense."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from ai_security_incident_responder.config import Settings

PROTOCOL_VERSION = "2024-11-05"
SECURITY_RESOURCE_URIS: tuple[str, ...] = (
    "security://audit/ledger",
    "security://policies/risk-matrix",
    "security://config/protected-assets",
    "security://runbooks/incident-triage",
)


class MCPStdioServer:
    """MCP stdio JSON-RPC 2.0 server."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def handle_message(self, raw_line: bytes) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 frame enforcing 10MB ceiling."""
        if len(raw_line) > self._settings.max_payload_size_bytes:
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Payload exceeds 10MB limit."},
            }
        try:
            request = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error."},
            }

        req_id = request.get("id")
        method = request.get("method", "")

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"resources": {}, "tools": {}},
                    "serverInfo": {
                        "name": "ai-security-incident-responder",
                        "version": "0.1.0",
                    },
                },
            }
        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resources": [{"uri": uri, "name": uri} for uri in SECURITY_RESOURCE_URIS]
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve(
        self,
        stdin: BinaryIO | None = None,
        stdout: BinaryIO | None = None,
    ) -> None:
        """Run line-delimited JSON-RPC 2.0 loop until EOF or BrokenPipeError."""
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer
        try:
            while True:
                line = in_stream.readline(self._settings.max_payload_size_bytes + 1)
                if not line:
                    break
                response = self.handle_message(line)
                if response is not None:
                    encoded = (json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8")
                    out_stream.write(encoded)
                    out_stream.flush()
        except (BrokenPipeError, EOFError):
            return
