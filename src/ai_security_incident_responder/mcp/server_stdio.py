"""Line-delimited JSON-RPC 2.0 MCP stdio server with 10MB frame defense."""

from __future__ import annotations

import json
import logging
import sys
from typing import Any, BinaryIO

from ai_security_incident_responder.config import Settings
from ai_security_incident_responder.mcp.protocol import (
    PROTOCOL_VERSION,
    SECURITY_RESOURCES,
    MCPProtocolHandler,
)

SECURITY_RESOURCE_URIS: tuple[str, ...] = tuple(item["uri"] for item in SECURITY_RESOURCES)


def _configure_stderr_logging() -> None:
    """Redirect root logging handlers to sys.stderr so stdout stays pure JSON-RPC."""
    root = logging.getLogger()
    for handler in list(root.handlers):
        if isinstance(handler, logging.StreamHandler) and handler.stream is sys.stdout:
            root.removeHandler(handler)
    if not any(
        isinstance(handler, logging.StreamHandler) and handler.stream is sys.stderr
        for handler in root.handlers
    ):
        root.addHandler(logging.StreamHandler(sys.stderr))


class MCPStdioServer:
    """MCP stdio JSON-RPC 2.0 server."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._handler = MCPProtocolHandler(settings)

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
        return self._handler.handle_request(request)

    def _emit_response(self, out_stream: BinaryIO, response: dict[str, Any]) -> None:
        encoded = (json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8")
        out_stream.write(encoded)
        out_stream.flush()

    def serve(
        self,
        stdin: BinaryIO | None = None,
        stdout: BinaryIO | None = None,
    ) -> None:
        """Run line-delimited JSON-RPC 2.0 loop accumulating raw bytes to newline."""
        _configure_stderr_logging()
        in_stream = stdin if stdin is not None else sys.stdin.buffer
        out_stream = stdout if stdout is not None else sys.stdout.buffer
        max_bytes = self._settings.max_payload_size_bytes
        buffer = bytearray()
        oversized_discard = False

        try:
            while True:
                read_fn = getattr(in_stream, "read1", None)
                chunk = read_fn(65536) if callable(read_fn) else in_stream.readline(max_bytes + 1)
                if not chunk:
                    break
                buffer.extend(chunk)

                while True:
                    nl_idx = buffer.find(b"\n")
                    if nl_idx == -1:
                        if len(buffer) > max_bytes:
                            oversized_discard = True
                            buffer.clear()
                        break

                    frame = bytes(buffer[:nl_idx])
                    del buffer[: nl_idx + 1]

                    if oversized_discard:
                        oversized_discard = False
                        self._emit_response(
                            out_stream,
                            {
                                "jsonrpc": "2.0",
                                "id": None,
                                "error": {"code": -32600, "message": "Payload exceeds 10MB limit."},
                            },
                        )
                        continue

                    if not frame.strip():
                        continue
                    response = self.handle_message(frame)
                    if response is not None:
                        self._emit_response(out_stream, response)

            if oversized_discard:
                self._emit_response(
                    out_stream,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Payload exceeds 10MB limit."},
                    },
                )
            elif buffer.strip():
                response = self.handle_message(bytes(buffer))
                if response is not None:
                    self._emit_response(out_stream, response)
        except (BrokenPipeError, EOFError):
            return


__all__ = ["MCPStdioServer", "PROTOCOL_VERSION", "SECURITY_RESOURCE_URIS"]
