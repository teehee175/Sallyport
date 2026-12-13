"""Minimal MCP server over stdio (JSON-RPC 2.0, one message per line). No third-party dependencies."""
from __future__ import annotations

import datetime as dt
import decimal
import inspect
import ipaddress
import json
import logging
import sys
import traceback
import typing
from typing import Any, Callable, Dict, List, Optional

log = logging.getLogger("sallyport.mcp")

SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MAX_TEXT = 400_000


class ToolError(Exception):
    """Error shown to the model as a tool result (isError)."""


class Tool:
    def __init__(self, fn: Callable, name: str, title: str, annotations: Dict[str, Any], docs: Dict[str, str]):
        self.fn = fn
        self.name = name
        self.title = title
        self.annotations = annotations
        self.description = inspect.cleandoc(fn.__doc__ or name)
        self.params = _params(fn, docs)

    def schema(self) -> Dict[str, Any]:
        props = {n: p["schema"] for n, p in self.params.items()}
        required = [n for n, p in self.params.items() if p["required"]]
        out: Dict[str, Any] = {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": {"type": "object", "properties": props, "required": required, "additionalProperties": False},
            "annotations": dict(self.annotations, title=self.title),
        }
        return out


TOOLS: Dict[str, Tool] = {}


def tool(title: str, read_only: bool = True, destructive: bool = False, idempotent: bool = False,
         open_world: bool = False, **docs: str) -> Callable[[Callable], Callable]:
    """Register a function as an MCP tool; keyword args document parameters."""

    def deco(fn: Callable) -> Callable:
        ann = {"readOnlyHint": read_only, "destructiveHint": destructive, "idempotentHint": idempotent,
               "openWorldHint": open_world}
        TOOLS[fn.__name__] = Tool(fn, fn.__name__, title, ann, docs)
        return fn

    return deco


def _json_type(hint: Any) -> Dict[str, Any]:
    origin = typing.get_origin(hint)
    args = typing.get_args(hint)
    if origin is typing.Union:
        inner = [a for a in args if a is not type(None)]
        return _json_type(inner[0]) if len(inner) == 1 else {}
    if origin is typing.Literal:
        return {"type": "string" if all(isinstance(a, str) for a in args) else "integer", "enum": list(args)}
    if origin in (list, List):
        return {"type": "array", "items": _json_type(args[0]) if args else {}}
    if origin in (dict, Dict) or hint is dict:
        return {"type": "object"}
    return {bool: {"type": "boolean"}, int: {"type": "integer"}, float: {"type": "number"},
            str: {"type": "string"}}.get(hint, {})


def _params(fn: Callable, docs: Dict[str, str]) -> Dict[str, Dict[str, Any]]:
    hints = typing.get_type_hints(fn)
    out: Dict[str, Dict[str, Any]] = {}
    for name, p in inspect.signature(fn).parameters.items():
        hint = hints.get(name, str)
        schema = _json_type(hint)
        if name in docs:
            schema["description"] = docs[name]
        required = p.default is inspect.Parameter.empty
        if not required and p.default is not None:
            schema["default"] = p.default
        base = hint
        if typing.get_origin(hint) is typing.Union:
            base = [a for a in typing.get_args(hint) if a is not type(None)][0]
        out[name] = {"schema": schema, "required": required, "hint": base}
    return out


def _coerce(name: str, value: Any, hint: Any) -> Any:
    if value is None:
        return None
    try:
        if hint is bool and isinstance(value, str):
            if value.lower() in ("true", "1", "yes"):
                return True
            if value.lower() in ("false", "0", "no"):
                return False
            raise ValueError(value)
        if hint is int and not isinstance(value, bool):
            return int(value)
        if hint is float:
            return float(value)
        if hint is str and not isinstance(value, str):
            return str(value)
        if typing.get_origin(hint) in (list, List) and isinstance(value, str):
            return [x.strip() for x in value.replace("\n", ",").split(",") if x.strip()]
    except (TypeError, ValueError):
        raise ToolError(f"Argument '{name}' has the wrong type") from None
    return value


def _default(o: Any) -> Any:
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if isinstance(o, decimal.Decimal):
        return float(o)
    if isinstance(o, (ipaddress.IPv4Address, ipaddress.IPv6Address, ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(o)
    if isinstance(o, (set, frozenset, tuple)):
        return list(o)
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    return str(o)


def to_text(result: Any) -> str:
    text = result if isinstance(result, str) else json.dumps(result, default=_default, indent=1, ensure_ascii=False)
    if len(text) > MAX_TEXT:
        text = text[:MAX_TEXT] + f"\n... truncated ({len(text)} chars); narrow the query or lower the limit"
    return text


class Server:
    def __init__(self, name: str, version: str, instructions: str = "",
                 on_call: Optional[Callable[[Tool, Dict[str, Any], bool, str], None]] = None):
        self.name = name
        self.version = version
        self.instructions = instructions
        self.on_call = on_call
        self._out = sys.stdout.buffer
        sys.stdout = sys.stderr

    def _send(self, msg: Dict[str, Any]) -> None:
        self._out.write(json.dumps(msg, default=_default, ensure_ascii=False).encode() + b"\n")
        self._out.flush()

    def _result(self, mid: Any, result: Any) -> None:
        self._send({"jsonrpc": "2.0", "id": mid, "result": result})

    def _error(self, mid: Any, code: int, message: str) -> None:
        self._send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})

    def call_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        t = TOOLS.get(name)
        if t is None:
            return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
        ok, text = True, ""
        try:
            unknown = set(args) - set(t.params)
            if unknown:
                raise ToolError(f"Unknown argument(s): {', '.join(sorted(unknown))}")
            missing = [n for n, p in t.params.items() if p["required"] and args.get(n) is None]
            if missing:
                raise ToolError(f"Missing argument(s): {', '.join(missing)}")
            kwargs = {n: _coerce(n, v, t.params[n]["hint"]) for n, v in args.items()}
            text = to_text(t.fn(**kwargs))
        except ToolError as exc:
            ok, text = False, str(exc)
        except Exception as exc:
            log.error("tool %s failed:\n%s", name, traceback.format_exc())
            ok, text = False, f"{type(exc).__name__}: {exc}"
        if self.on_call:
            try:
                self.on_call(t, args, ok, text)
            except Exception:
                log.exception("audit hook failed")
        return {"content": [{"type": "text", "text": text}], "isError": not ok}

    def handle(self, msg: Dict[str, Any]) -> None:
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") or {}
        if method is None:
            return
        if mid is None:
            return
        if method == "initialize":
            want = params.get("protocolVersion")
            self._result(mid, {
                "protocolVersion": want if want in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": self.name, "version": self.version},
                "instructions": self.instructions,
            })
        elif method == "ping":
            self._result(mid, {})
        elif method == "tools/list":
            self._result(mid, {"tools": [t.schema() for t in TOOLS.values()]})
        elif method == "tools/call":
            self._result(mid, self.call_tool(str(params.get("name")), params.get("arguments") or {}))
        elif method in ("resources/list", "resources/templates/list", "prompts/list"):
            key = {"resources/list": "resources", "resources/templates/list": "resourceTemplates"}.get(method, "prompts")
            self._result(mid, {key: []})
        else:
            self._error(mid, -32601, f"Method not found: {method}")

    def serve(self) -> None:
        for raw in sys.stdin.buffer:
            raw = raw.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw)
            except ValueError:
                self._error(None, -32700, "Parse error")
                continue
            for m in msg if isinstance(msg, list) else [msg]:
                try:
                    self.handle(m)
                except Exception as exc:
                    log.exception("request failed")
                    if isinstance(m, dict) and m.get("id") is not None:
                        self._error(m["id"], -32603, f"Internal error: {exc}")
