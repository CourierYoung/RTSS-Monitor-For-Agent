"""Keep recording across client disconnects and release resources when the target exits."""
from collections import deque
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import secrets
import threading
import time

import sources

BASE = Path(__file__).resolve().parents[2] / "data" / "game-perf"
INTERVAL = 0.5
MAX_LIFETIME = 14400


def utc():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def check_path(path):
    if path.is_symlink() or path.is_junction():
        raise ValueError("Recording paths cannot use symlinks or junctions.")
    return path


def folder(key):
    if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{32}", key):
        raise ValueError("Invalid run_id format.")
    check_path(BASE.parent)
    check_path(BASE)
    return check_path(BASE / key)


def write_latest(directory, value):
    tmp = check_path(directory / "latest.tmp")
    target = check_path(directory / "latest.json")
    tmp.write_text(encode(value), encoding="utf-8")
    for attempt in range(4):
        try:
            os.replace(tmp, target)
            return True
        except PermissionError:
            if attempt < 3:
                time.sleep(.01)
    return False


def archived(key, recent, *, file_only=False):
    if not 0 <= recent <= 10:
        raise ValueError("The number of recent samples must be between 0 and 10.")
    directory = folder(key)
    path = check_path(directory / "latest.json")
    if not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("Recording not found. Check the run_id.")
    value = json.loads(path.read_text(encoding="utf-8"))
    if value["run_id"] != key:
        raise ValueError("The recording ID does not match the file contents.")
    if file_only:
        value["source"] = "file"
        value["note"] = "Showing a local snapshot as of updated_utc. The collector is unreachable, so recording status is unconfirmed."
    if value["state"] in ("recording", "starting"):
        value.update(state="unconfirmed" if file_only else "interrupted",
                     subscribers=None if file_only else 0, last_sample=value.get("current"), current=None)
    if recent:
        with check_path(directory / "samples.jsonl").open("rb") as src:
            src.seek(max(0, os.fstat(src.fileno()).st_size - 262144))
            if src.tell():
                src.readline()
            rows = []
            for line in deque(src, maxlen=recent):
                try:
                    item = json.loads(line)
                    item.pop("frame_us", None)
                    rows.append(item)
                except ValueError:
                    pass
        value["recent"] = rows
    return value


class Hardware:
    """Share hardware readings across targets and refresh at most once per second."""
    def __init__(self):
        self.lock = threading.Lock()
        self.nvidia = None
        self.last = None
        self.at = -math.inf

    def read(self, keep):
        with self.lock:
            if time.monotonic() - self.at >= 1:
                if self.nvidia is None:
                    self.nvidia = sources.Nvidia()
                self.last = dict(at_utc=utc(), afterburner=sources.afterburner(), nvidia=self.nvidia.read())
                self.at = time.monotonic()
            if not keep and self.nvidia is not None:
                self.nvidia.close()
                self.nvidia = None
            return self.last

    def close(self):
        with self.lock:
            if self.nvidia is not None:
                self.nvidia.close()
                self.nvidia = None
            self.at = -math.inf


class Recording:
    def __init__(self, target):
        self.target = target
        self.key = secrets.token_hex(16)
        self.directory = folder(self.key)
        self.directory.mkdir(parents=True, exist_ok=False)
        self.stream = (self.directory / "samples.jsonl").open("x", encoding="utf-8", newline="\n")
        self.leases = {}
        self.since = time.monotonic()
        self.info = dict(run_id=self.key, pid=target.pid, created_100ns=str(target.created),
                         collector_pid=os.getpid(), started_utc=utc(),
                         latest=str(self.directory / "latest.json"),
                         samples=str(self.directory / "samples.jsonl"))
        self.counts = dict(samples=0, fps_samples=0, frames=0, over_50_ms=0, worst_ms=None,
                           worst_at_s=None, dropped_frames=0, counter_gaps=0, late_samples=0,
                           skipped_latest_writes=0, no_new_frame_samples=0)
        self.total_us = 0
        self.cursor = None
        self.ring_active = False
        self.last_period = None
        self.discard_boundary = True
        self.history = deque(maxlen=12)
        self.wake = threading.Event()
        self.done = threading.Event()
        self.state = "starting"
        self.snapshot = self.describe()

    def subscribe(self, seconds, system):
        if len(self.leases) >= 64:
            raise ValueError("This process has reached its subscriber limit. Use perf_read to read the existing recording.")
        now = time.monotonic()
        token = secrets.token_hex(16)
        deadline = min(now + seconds, self.since + MAX_LIFETIME)
        self.leases[token] = (deadline, system)
        return dict(self.info, lease_id=token, seconds_left=round(deadline-now, 2),
                    subscribers=len(self.leases), reused=len(self.leases) > 1,
                    system_requested=system, interval_ms=int(INTERVAL * 1000))

    def describe(self, item=None):
        summary = dict(self.counts)
        summary["mean_fps_from_intervals"] = (round(summary["frames"]*1e6/self.total_us, 2)
                                               if self.total_us else None)
        if not summary["frames"]:
            summary["over_50_ms"] = None
        if self.state not in ("starting", "recording"):
            summary["unobserved_tail_ms"] = (max(0, round(1000 * (time.monotonic()-self.since-item["t_s"])))
                                             if item else None)
        return dict(self.info, state=self.state, subscribers=len(self.leases),
                    updated_utc=utc(), elapsed_s=round(time.monotonic()-self.since, 3),
                    summary=summary, current=item if self.state=="recording" else None,
                    last_sample=item if self.state!="recording" else None)

    def collect(self, hardware, system):
        seconds = time.monotonic() - self.since
        cpu = self.target.sample()
        rt = sources.rtss(self.target.pid, self.cursor)
        if self.cursor is not None and "_cursor" not in rt:
            rt["gap"] = "lost_tracking"
        new_cursor = rt.pop("_cursor", None)
        us = rt.pop("_frames", [])
        if rt["state"] == "live" and rt["age_ms"] + rt["interval_ms"] > seconds * 1000 + 20:
            rt.update(state="warming_up", fps=None, last_frame_ms=None)
        # RTSS can retain the previous average during a pause. Once per-frame data is available,
        # report FPS only when new frames arrive. Older versions rely on the reporting period.
        if new_cursor is None or "gap" in rt:
            self.ring_active = False
            self.discard_boundary = True
        elif us:
            self.ring_active = True
            if self.discard_boundary:
                # The first interval may begin before recording or tracking resumed.
                us = us[1:]
                rt["excluded_boundary"] = True
                self.discard_boundary = False
        elif self.ring_active and new_cursor == self.cursor and rt["state"] == "live":
            rt.update(state="no_new_frames", fps=None, last_frame_ms=None)
        self.cursor = new_cursor
        rt.setdefault("fps", None)
        peak = round(max(us) / 1000, 3) if us else None
        slow = sum(n > 50000 for n in us)
        item = dict(at_utc=utc(), t_s=round(seconds, 3), process=cpu, rtss=rt,
                    frame_count=len(us), max_frame_ms=peak, over_50_ms=slow if us else None,
                    system=hardware.read(keep=True) if system else None)
        if not self.target.alive():
            return None
        self.stream.write(encode(dict(item, frame_us=us)) + "\n")
        self.stream.flush()
        s = self.counts
        s["samples"] += 1
        if rt["fps"] is not None and rt["period_end_ms"] != self.last_period:
            s["fps_samples"] += 1
            self.last_period = rt["period_end_ms"]
        s["frames"] += len(us)
        self.total_us += sum(us)
        s["no_new_frame_samples"] += int(rt["state"] == "no_new_frames")
        s["over_50_ms"] += slow
        s["dropped_frames"] += rt.get("lost", 0)
        s["counter_gaps"] += int("gap" in rt)
        if peak is not None and peak > (s["worst_ms"] or 0):
            s.update(worst_ms=peak, worst_at_s=item["t_s"])
        return item


class Registry:
    def __init__(self):
        self.lock = threading.RLock()
        self.jobs = {}
        self.finished = deque(maxlen=8)
        self.hardware = Hardware()

    def busy(self):
        with self.lock:
            return bool(self.jobs)

    def status(self, pid=None, system=False):
        target = sources.Target(pid) if pid is not None else None
        try:
            with self.lock:
                jobs = [j for j in self.jobs.values() if target is None or
                        (j.target.pid, j.target.created) == (pid, target.created)]
                active = [dict(run_id=j.key, pid=j.target.pid, subscribers=len(j.leases))
                          for j in jobs]
                current = jobs[0].snapshot.get("current") if target and jobs else None
                if current:
                    rt = dict(current["rtss"], sampled_utc=current["at_utc"])
                else:
                    rt = sources.rtss(pid)
                    rt.pop("_cursor", None)
                    if pid is not None:
                        rt.setdefault("fps", None)
                hw = self.hardware.read(keep=False) if system else None
        finally:
            if target:
                target.close()
        return dict(collector_pid=os.getpid(), active=active, rtss=rt, system=hw,
                    note="FPS is null when data is missing or no new frames arrive. A single query covers the last reporting period. Use perf_start for continuous recording. Optional system metrics cover the whole system or GPU.")

    def start(self, pid, seconds=1800, system=False):
        with self.lock:
            target = sources.Target(pid)
            try:
                for job in self.jobs.values():
                    if (pid, target.created) == (job.target.pid, job.target.created):
                        if not job.leases or job.state not in ("starting", "recording"):
                            raise ValueError("The previous recording is stopping. Try again shortly.")
                        return job.subscribe(seconds, system)
                if len(self.jobs) >= 4:
                    raise ValueError("Four target processes are already being recorded.")
                job = Recording(target)
                info = job.subscribe(seconds, system)
                try:
                    job.snapshot = job.describe()
                    if not write_latest(job.directory, job.snapshot):
                        raise ValueError("Cannot create the latest sample file.")
                    self.jobs[job.key] = job
                    threading.Thread(target=self.run, args=(job,), daemon=True).start()
                except Exception:
                    self.jobs.pop(job.key, None)
                    job.stream.close()
                    raise
                target = None
                return info
            finally:
                if target is not None:
                    target.close()

    def read(self, run_id, recent=0):
        with self.lock:
            job = self.jobs.get(run_id) or next((j for j in self.finished if j.key == run_id), None)
            if job:
                answer = dict(job.snapshot, subscribers=len(job.leases))
                if recent:
                    answer["recent"] = list(job.history)[-recent:]
                return answer
        return archived(run_id, recent)

    def stop(self, lease_id):
        with self.lock:
            job = next((j for j in self.jobs.values() if lease_id in j.leases), None)
            if not job:
                raise ValueError("No active lease matches this ID. It may have expired or the game may have exited.")
            del job.leases[lease_id]
            if job.leases:
                return dict(run_id=job.key, released=True, state="recording", subscribers=len(job.leases))
            job.wake.set()
        if not job.done.wait(4):
            return dict(run_id=job.key, released=True, state="stopping", subscribers=0)
        return dict(job.snapshot, released=True)

    def run(self, job):
        reason = "read_error"
        deadline = job.since
        system = False
        try:
            while True:
                with self.lock:
                    now = time.monotonic()
                    if not job.leases:
                        reason = "stopped"
                        break
                    job.leases = {k:v for k,v in job.leases.items() if v[0] > now}
                    if not job.leases:
                        reason = "expired"
                        break
                    system = any(include for _, include in job.leases.values())
                    if self.hardware.nvidia is not None and not any(
                        include for j in self.jobs.values() for _, include in j.leases.values()
                    ):
                        self.hardware.close()
                if not job.target.alive():
                    reason = "target_exited"
                    break
                item = job.collect(self.hardware, system)
                if item is None:
                    reason = "target_exited"
                    break
                with self.lock:
                    job.state = "recording"
                    job.history.append(item)
                    job.snapshot = job.describe(item)
                if not write_latest(job.directory, job.snapshot):
                    job.counts["skipped_latest_writes"] += 1
                deadline += INTERVAL
                if deadline <= time.monotonic():
                    job.counts["late_samples"] += 1
                    deadline = time.monotonic() + INTERVAL
                job.wake.wait(max(0, deadline - time.monotonic()))
            # Capture the final partial interval on a normal stop. Never estimate missing frames after the game exits.
            if reason in ("stopped", "expired") and job.target.alive() and job.history:
                if time.monotonic() - job.since - job.history[-1]["t_s"] >= .02:
                    item = job.collect(self.hardware, system)
                    if item:
                        with self.lock:
                            job.history.append(item)
        except OSError:
            reason = "io_error" if job.target.alive() else "target_exited"
        except Exception:
            reason = "read_error"
        finally:
            with self.lock:
                job.leases.clear()
                job.state = reason
                job.target.close()
                job.snapshot = job.describe(job.history[-1] if job.history else None)
                try:
                    job.stream.close()
                    if not write_latest(job.directory, job.snapshot):
                        job.snapshot["final_write_failed"] = True
                except OSError:
                    job.snapshot["final_write_failed"] = True
                self.finished.append(job)
                del self.jobs[job.key]
                if not self.jobs:
                    self.hardware.close()
                job.done.set()
