"""Command-line access to the same local collector used by MCP clients."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import threading


def call(name, **arguments):
    link = Path(__file__).resolve().with_name("game-perf.exe")
    with subprocess.Popen([str(link), "game-perf", "v1"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        # On timeout, terminate only this client. Leave the game, RTSS and collector running.
        limit = threading.Timer(25, proc.kill)
        limit.daemon = True
        limit.start()

        def request(number, method, data):
            obj = dict(jsonrpc="2.0", method=method, params=data)
            if number is not None:
                obj["id"] = number
            proc.stdin.write((json.dumps(obj) + "\n").encode())
            proc.stdin.flush()
            if number is None:
                return
            line = proc.stdout.readline(1024 * 1024)
            if not line:
                raise RuntimeError("Cannot reach the collector. Try game-perf MCP or a regular Windows terminal. Use read to access saved recordings.")
            value = json.loads(line)
            if value.get("id") != number or "result" not in value:
                raise RuntimeError("The collector returned an invalid response.")
            return value["result"]

        try:
            result = request(1, "initialize", dict(protocolVersion="2025-06-18", capabilities={},
                              clientInfo=dict(name="game-perf-cli", version="1")))
            if result["serverInfo"]["name"] != "game-perf":
                raise RuntimeError("The connected service is not game-perf.")
            request(None, "notifications/initialized", {})
            answer = request(2, "tools/call", dict(name="perf_" + name, arguments=arguments))
            return answer["structuredContent"]
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            limit.cancel()


def main():
    parser = argparse.ArgumentParser(prog="game-perf", description="Record RTSS data outside the game. Recording continues after the terminal closes.")
    sub = parser.add_subparsers(dest="action", required=True, title="Commands")
    status = sub.add_parser("status", help="Check RTSS and active recordings, optionally filtered by PID")
    status.add_argument("pid", nargs="?", type=int, help="Game process ID. Omit to list the monitor status and active recordings")
    start = sub.add_parser("start", help="Start or join a recording and save the returned lease_id")
    start.add_argument("pid", type=int, help="Process ID of the game rendering the frames")
    start.add_argument("--seconds", type=int, default=1800, help="Recording duration in seconds (default 1800, maximum 14400)")
    for command in (start, status):
        command.add_argument("--system", action="store_true", help="Include system and GPU totals")
    read = sub.add_parser("read", help="Read the latest sample and summary, including after the game exits")
    read.add_argument("run_id", help="Recording ID returned by start")
    read.add_argument("--recent", type=int, default=0, help="Number of recent samples to include (up to 10)")
    stop = sub.add_parser("stop", help="Release your recording request without closing the game or stopping other subscribers")
    stop.add_argument("lease_id", help="Private lease ID returned by start")
    args = {k:v for k,v in vars(parser.parse_args()).items() if v is not None}
    action = args.pop("action")
    try:
        try:
            result = call(action, **args)
        except (OSError, RuntimeError):
            if action != "read":
                raise
            # Read the existing files without changing permissions or starting a new recording.
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from monitor import archived
            result = archived(args["run_id"], args["recent"], file_only=True)
    except (RuntimeError, OSError, ValueError) as exc:
        result = {"error": str(exc)}
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
    return int("error" in result)


if __name__ == "__main__":
    sys.exit(main())
