"""Read Windows process metrics and the shared memory layouts defined by the RTSS and MSI Afterburner SDKs."""
import ctypes as C
from ctypes import wintypes as W
import math
import os
import struct
import time
from pathlib import Path

K = C.WinDLL("kernel32", use_last_error=True)
P, D, Q = C.c_void_p, W.DWORD, C.c_uint64
MASK = (1 << 32) - 1


def bind(name, result, *args):
    fn = getattr(K, name)
    fn.restype, fn.argtypes = result, args
    return fn


open_process = bind("OpenProcess", P, D, W.BOOL, D)
times = bind("GetProcessTimes", W.BOOL, P, P, P, P, P)
memory = bind("K32GetProcessMemoryInfo", W.BOOL, P, P, D)
wait = bind("WaitForSingleObject", D, P, D)
close = bind("CloseHandle", W.BOOL, P)
open_map = bind("OpenFileMappingW", P, D, W.BOOL, W.LPCWSTR)
view = bind("MapViewOfFile", P, P, D, D, D, C.c_size_t)
unmap = bind("UnmapViewOfFile", W.BOOL, P)
tick = bind("GetTickCount", D)
session_id = bind("ProcessIdToSessionId", W.BOOL, D, P)


def checked(ok):
    if not ok:
        raise C.WinError(C.get_last_error())
    return ok


class Target:
    """Match PID and creation time in this Windows session. Keep a handle to guard against PID reuse."""
    def __init__(self, pid):
        current, other = D(), D()
        if pid <= 4 or not session_id(os.getpid(), C.byref(current)) or not session_id(pid, C.byref(other)):
            raise ValueError("The game process ID is unavailable.")
        if current.value != other.value:
            raise ValueError("The target belongs to a different Windows session.")
        self.pid = pid
        self.handle = checked(open_process(0x00101000, False, pid))  # SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        try:
            if not self.alive():
                raise ValueError("The process has exited.")
            self.created, self.previous = self.cpu()
            self.when = time.monotonic()
        except Exception:
            self.close()
            raise

    def cpu(self):
        start, end, kernel, user = Q(), Q(), Q(), Q()
        checked(times(self.handle, C.byref(start), C.byref(end), C.byref(kernel), C.byref(user)))
        return start.value, kernel.value + user.value

    def alive(self):
        return bool(self.handle) and wait(self.handle, 0) == 258

    def sample(self):
        birth, used = self.cpu()
        if birth != self.created:
            raise ValueError("The target process has changed.")
        now = time.monotonic()
        duration = now - self.when
        cores = round((used - self.previous) / 1e7 / duration, 3) if duration >= .1 else None
        self.previous, self.when = used, now
        # PROCESS_MEMORY_COUNTERS_EX (x64), two DWORD then nine SIZE_T fields.
        buf = (C.c_size_t * 10)()
        ok = C.sizeof(P) == 8 and memory(self.handle, C.byref(buf), C.sizeof(buf))
        return dict(cpu_cores=cores, working_set_mib=round(buf[2] / 1048576, 2) if ok else None,
                    private_commit_mib=round(buf[9] / 1048576, 2) if ok else None)

    def close(self):
        if self.handle:
            close(self.handle)
            self.handle = None


def mapped(name, signature, read):
    """Validate the header, then map the declared size read-only. Never create or retain the shared region."""
    h = open_map(4, False, name)
    if not h:
        return {"state": "access_denied" if C.get_last_error() == 5 else "unavailable"}
    try:
        v = checked(view(h, 4, 0, 0, 24))
        try:
            header = C.string_at(v, 20)
        finally:
            unmap(v)
        sig, version, a, b, c = struct.unpack("<5I", header)
        if sig != signature or version >> 16 != 2:
            return {"state": "invalid_header"}
        step, start, n = (a, b, c) if name == "RTSSSharedMemoryV2" else (c, a, b)
        size = start + step * n
        if not (step >= (284 if name == "RTSSSharedMemoryV2" else 1324) and
                start >= 24 and 0 <= n <= 4096 and size <= 128 * 1024 * 1024):
            return {"state": "invalid_layout"}
        v = checked(view(h, 4, 0, 0, size))
        try:
            if C.string_at(v, 20) != header:
                return {"state": "changing_header"}
            return read(v, version, start, step, n)
        finally:
            unmap(v)
    except OSError:
        return {"state": "read_error"}
    finally:
        close(h)


def rtss(pid=None, previous=None):
    def read(v, version, start, step, count):
        if pid is None:
            return {"state": "available", "version": hex(version)}
        for i in range(count):
            at = v + start + i * step
            if D.from_address(at).value != pid:
                continue
            begin, end, frames, last = struct.unpack("<4I", C.string_at(at + 268, 16))
            age = ((tick() - end) & MASK) if end else None
            interval = (end - begin) & MASK
            # The first interval may start at boot. Discard stale readings after a pause.
            state = ("warming_up" if not end else "stale" if age > 3000 else
                     "warming_up" if not begin or not 0 < interval <= 10000 or not frames else "live")
            result = dict(state=state, age_ms=age, interval_ms=interval if begin and end else None,
                          period_end_ms=end or None,
                          fps=round(1000 * frames / interval, 2) if state == "live" else None,
                          last_frame_ms=round(last / 1000, 3) if state == "live" and last else None)
            if version >= 0x20005 and step >= 5028:
                # Read only new samples. Retry on the next poll if the two cursor readings disagree.
                for _ in range(3):
                    total, pos = D.from_address(at + 920).value, D.from_address(at + 5020).value
                    if pos >= 1024:
                        break
                    data = C.string_at(at + 924, 4096)
                    if (total, pos) != (D.from_address(at + 920).value, D.from_address(at + 5020).value):
                        continue
                    result["_cursor"] = (i, total, pos)
                    if previous and previous[0] != i:
                        result["gap"] = "slot_changed"
                    if previous and previous[0] == i:
                        diff = (total - previous[1]) & MASK
                        if diff >= 0x80000000 or (previous[2] + diff) % 1024 != pos:
                            result["gap"] = "counter_reset"
                        elif diff:
                            n = min(diff, 1024)
                            values = struct.unpack("<1024I", data)
                            us = [values[(pos - n + j) % 1024] for j in range(n)]
                            result["_frames"] = [x for x in us if 0 < x < MASK]
                            result["lost"] = diff - len(result["_frames"])
                    break
            if D.from_address(at).value != pid:
                return {"state": "target_changed"}
            return result
        return {"state": "not_tracked"}
    return mapped("RTSSSharedMemoryV2", 0x52545353, read)


def afterburner():
    # Afterburner cannot reliably identify the game. Never substitute global FPS for per-process RTSS data.
    fields = {0: "gpu_temp_c", 0x30: "gpu_percent", 0x31: "gpu_memory_mb",
              0x61: "gpu_power_w", 0x80: "cpu_temp_c", 0x90: "cpu_percent", 0x91: "ram_mb"}

    def read(v, version, start, step, count):
        stamp = D.from_address(v + 20).value
        age = int(time.time()) - stamp
        if not -1 <= age <= 5:
            return {"state": "stale", "age_s": age}
        metrics = {}
        for i in range(count):
            entry = v + start + step * i
            val, gpu, source = struct.unpack("<f12xII", C.string_at(entry + 1300, 24))
            key = fields.get(source)
            if not key or not math.isfinite(val) or abs(val) >= 1e8:
                continue
            # Numbered temperature and usage rows can represent individual cores. Read unnumbered totals only.
            if source in (0x80, 0x90):
                label = C.string_at(entry, 260).split(b"\0", 1)[0]
                if label not in (b"CPU temperature", b"CPU usage"):
                    continue
            tag = "gpu" + str(gpu) + "." if source < 0x80 else ""
            metrics[tag + key] = round(val, 2)
        return {"state": "live" if metrics else "no_metrics", "age_s": age, "metrics": metrics}
    return mapped("MAHMSharedMemory", 0x4D41484D, read)


class Nvidia:
    """Read GPU totals from the NVIDIA driver without launching nvidia-smi for every sample."""
    def __init__(self):
        self.dll = None
        self.devices = []
        try:
            lib = C.WinDLL(str(Path(os.environ["SystemRoot"]) / "System32" / "nvml.dll"))
            if lib.nvmlInit_v2():
                return
            self.dll = lib
            count = D()
            if not lib.nvmlDeviceGetCount_v2(C.byref(count)):
                for i in range(min(count.value, 8)):
                    dev = P()
                    if not lib.nvmlDeviceGetHandleByIndex_v2(i, C.byref(dev)):
                        self.devices.append((i, dev))
        except (OSError, AttributeError):
            self.close()

    def read(self):
        info = []
        for i, dev in self.devices:
            row = {"index": i}
            for fn, ctype, args, labels, unit in [
                ("UtilizationRates", D * 2, (), ("gpu_percent", "memory_bus_percent"), 1),
                ("Temperature", D * 1, (0,), ("temp_c",), 1),
                ("PowerUsage", D * 1, (), ("power_w",), 1000),
                ("MemoryInfo", Q * 3, (), ("total_mib", "free_mib", "used_mib"), 1048576),
            ]:
                data = ctype()
                call = getattr(self.dll, "nvmlDeviceGet" + fn, None)
                try:
                    if call and not call(dev, *args, C.byref(data)):
                        row.update({key: round(val / unit, 2) for key, val in zip(labels, data)})
                except OSError:
                    pass
            if len(row) > 1:
                info.append(row)
        return {"state": "live" if info else "unavailable", "devices": info}

    def close(self):
        if self.dll:
            self.dll.nvmlShutdown()
            self.dll = None
        self.devices.clear()
