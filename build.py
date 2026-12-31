"""Build RTSS Monitor For Agent locally. No package installs or client settings changes."""
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


SOURCE = Path(__file__).resolve().parent / "tools" / "game-perf"
EXE = SOURCE / "game-perf.exe"


def build(gcc, replace):
    if sys.platform != "win32" or struct.calcsize("P") != 8 or sys.version_info < (3, 12):
        raise RuntimeError("This build requires Windows x64 and 64-bit Python 3.12 or later.")
    if sys.prefix != sys.base_prefix:
        raise RuntimeError("Use a standard Python installation. A virtual environment launcher can prevent the collector from verifying the client.")
    if SOURCE.is_symlink() or SOURCE.is_junction() or SOURCE.parent.is_symlink() or SOURCE.parent.is_junction():
        raise RuntimeError("Build from a regular directory. Do not use a symlink or junction for the source directory.")
    if os.path.lexists(EXE):
        if EXE.is_symlink() or not EXE.is_file():
            raise RuntimeError("The output path is not a regular file. Check tools/game-perf.")
        if not replace:
            raise RuntimeError("game-perf.exe already exists. To rebuild, stop recording, disconnect clients and run with --replace.")
    compiler = shutil.which(gcc)
    if not compiler:
        raise RuntimeError("MinGW-w64 GCC was not found. Use --gcc to specify the full path to gcc.exe.")
    compiler = str(Path(compiler).resolve(strict=True))
    target = subprocess.check_output([compiler, "-dumpmachine"], encoding="ascii").strip()
    if not (target.startswith("x86_64-") and "mingw" in target):
        raise RuntimeError("Use MinGW-w64 GCC targeting Windows x64.")

    # Use the actual wide character values, including non-ASCII Windows account names.
    python = str(Path(sys.executable).resolve(strict=True))
    units = [str(value) for (value,) in struct.iter_unpack("<H", python.encode("utf-16-le"))]
    header = "static const wchar_t PY_EXE[] = {" + ",".join(units) + ",0};\n"
    with tempfile.TemporaryDirectory(prefix=".build-", dir=SOURCE) as scratch:
        temp = Path(scratch)
        (temp / "pythonpath.h").write_text(header, encoding="ascii")
        shutil.copyfile(SOURCE / "link.c", temp / "link.c")
        subprocess.run([compiler, "-O2", "-static", "-s", "-Wall", "-Wextra", "-Werror",
                        "-municode", "-mwindows", "link.c", "-o", EXE.name, "-ladvapi32"],
                       cwd=temp, check=True)
        if replace:
            os.replace(temp / EXE.name, EXE)
        else:
            os.rename(temp / EXE.name, EXE)


def main():
    parser = argparse.ArgumentParser(description="Build the Windows client for RTSS Monitor For Agent.")
    parser.add_argument("--gcc", default="gcc.exe", help="Path to the MinGW-w64 gcc.exe executable")
    parser.add_argument("--replace", action="store_true", help="Replace the existing client after a successful build")
    args = parser.parse_args()
    try:
        build(args.gcc, args.replace)
    except (OSError, subprocess.CalledProcessError, RuntimeError) as exc:
        print(f"Build failed. {exc}", file=sys.stderr)
        return 1
    print("Built tools/game-perf/game-perf.exe. The configuration examples below are for this computer. No client settings were changed.")
    print(json.dumps({"mcpServers": {"game-perf": {
        "command": str(EXE), "args": ["game-perf", "v1"]}}}, indent=2, ensure_ascii=False))
    print("\nCodex config.toml\n[mcp_servers.game-perf]")
    print("command = " + json.dumps(str(EXE), ensure_ascii=False))
    print('args = ["game-perf", "v1"]')
    return 0


if __name__ == "__main__":
    sys.exit(main())
