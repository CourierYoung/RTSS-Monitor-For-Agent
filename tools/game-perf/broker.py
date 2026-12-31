"""Read-only MCP server for local game performance data."""
import json
from pathlib import Path
import re
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transport as win
from monitor import Registry, encode, MAX_LIFETIME

# Use a separate executable and pipe so only this client connects to the collector.
win.EXE = Path(__file__).resolve().with_name("game-perf.exe")
registry = Registry()
INSTRUCTIONS = (
    "Use game-perf to read FPS and frame times from RTSS. Verify the game PID and check perf_status for active recordings. "
    "Reuse run_id to read an existing recording. To keep recording, call perf_start once and save your lease_id for perf_stop. "
    "Recording continues between queries. Use perf_read or read latest.json. Missing values are unknown. GPU totals include all applications. "
    "Avoid duplicate per-frame logging. Sample game internals sparingly and only for metrics unavailable externally."
)
PID = {"type": "integer", "minimum": 5, "maximum": 4294967295, "description": "Windows process ID of the running game."}
ID = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
SYSTEM = {"type": "boolean", "default": False, "description": "Include system and GPU totals. By default, only RTSS data and the target process's CPU and memory usage are collected."}
SPEC = {
    "perf_status": ("Check RTSS, list active recordings and optionally read FPS for a process. Does not start recording.",
                    registry.status, {"pid": PID, "system": SYSTEM}, []),
    "perf_start": ("Start or join a recording of FPS, frame times and stutters for one process. Returns a shared run_id, a private lease_id and file paths.",
                   registry.start, {"pid": PID, "system": SYSTEM, "seconds": {"type": "integer", "minimum": 1,
                                     "maximum": MAX_LIFETIME, "default": 1800}}, ["pid"]),
    "perf_read": ("Read live or saved data by run_id, including a stutter summary and up to ten recent samples.",
                  registry.read, {"run_id": ID, "recent": {"type": "integer", "minimum": 0,
                                  "maximum": 10, "default": 0}}, ["run_id"]),
    "perf_stop": ("Release only your lease_id. Other subscribers keep recording and the game stays open.",
                  registry.stop, {"lease_id": ID}, ["lease_id"]),
}
TOOLS = [dict(name=k, description=d,
              inputSchema=dict(type="object", properties=p, required=req, additionalProperties=False),
              annotations=dict(readOnlyHint=k in ("perf_status", "perf_read"), destructiveHint=False,
                               idempotentHint=k in ("perf_status", "perf_read"), openWorldHint=False))
         for k, (d, _, p, req) in SPEC.items()]


def execute(name, args):
    if not isinstance(name, str) or name not in SPEC or not isinstance(args, dict):
        raise ValueError("Invalid tool name or argument format.")
    _, fn, props, required = SPEC[name]
    if args.keys() - props.keys() or set(required) - args.keys():
        raise ValueError("Check the required arguments. Extra arguments and custom output paths are not supported.")
    for k, v in args.items():
        rule = props[k]
        if rule["type"] == "integer":
            if type(v) is not int or not rule["minimum"] <= v <= rule["maximum"]:
                raise ValueError(f"{k} must be an integer from {rule['minimum']} to {rule['maximum']}.")
        elif rule["type"] == "boolean":
            if type(v) is not bool:
                raise ValueError(f"{k} must be true or false.")
        elif not isinstance(v, str) or not re.fullmatch(rule["pattern"], v):
            raise ValueError(f"{k} has an invalid identifier format.")
    return fn(**args)


def dispatch(method, params):
    if method == "initialize":
        supported = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
        ver = params.get("protocolVersion")
        return dict(protocolVersion=ver if ver in supported else supported[-1],
                    capabilities={"tools": {"listChanged": False}},
                    serverInfo={"name":"game-perf", "version":"1.1.0"}, instructions=INSTRUCTIONS)
    if method == "ping":
        return {}
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "resources/list":
        return {"resources": []}
    if method == "resources/templates/list":
        return {"resourceTemplates": []}
    if method == "prompts/list":
        return {"prompts": []}
    if method != "tools/call":
        return None
    try:
        result = execute(params.get("name"), params.get("arguments", {}))
    except (PermissionError, OSError) as exc:
        msg = "Cannot read the target process or recording. Check that the process is running and the recording directory is accessible."
        result = {"error": msg, "winerror": getattr(exc, "winerror", None)}
    except ValueError as exc:
        result = {"error": str(exc)}
    except Exception:
        result = {"error": "The collector encountered an unexpected error. Call perf_status to check its state."}
    return dict(isError="error" in result, content=[{"type": "text", "text": encode(result)}],
                structuredContent=result)


guard = threading.Lock()
peers = set()
last = time.monotonic()


def serve(h):
    global last
    try:
        lines = win.lines(h)
        if next(lines) != b"game-perf\tv1":
            return
        for raw in lines:
            reply = {"jsonrpc": "2.0", "id": None}
            try:
                msg = json.loads(raw)
                if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                    raise ValueError()
                if "id" not in msg:
                    continue
                reply["id"] = msg["id"]
                params = msg.get("params", {})
                if not isinstance(params, dict):
                    raise ValueError()
                result = dispatch(msg.get("method"), params)
                if result is None:
                    reply["error"] = {"code": -32601, "message": "Method not found"}
                else:
                    reply["result"] = result
            except (ValueError, RecursionError):
                reply["error"] = {"code": -32600, "message": "Invalid request"}
            win.send(h, (encode(reply)+"\n").encode())
    except (StopIteration, OSError, ValueError):
        pass
    finally:
        win.disconnect(h)
        win.close(h)
        with guard:
            last = time.monotonic()
            peers.discard(h)


def connected(h):
    with guard:
        peers.add(h)
    threading.Thread(target=serve, args=(h,), daemon=True).start()


if __name__ == "__main__":
    listener = threading.Thread(target=win.accept, args=(connected,), daemon=True)
    listener.start()
    while listener.is_alive():
        time.sleep(0.5)
        with guard:
            if not peers and not registry.busy() and time.monotonic()-last >= 8:
                break
