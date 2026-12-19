"""Run Kodi Home under Cxbx with controller input, stall detection and thread snapshots."""

import argparse
import hashlib
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import probe
import psutil
import snapshot

# The raster, USB controller and clock settings Kodi needs. Defaults stay off for
# other titles.
SETTINGS = dict(
    CXBX_ENABLE_VBLANK="1",
    CXBX_DEFAULT_XBE_ON_DISC="1",
    CXBX_NV2A_RASTER="1",
    CXBX_NV2A_SURFACE_PITCH="1",
    CXBX_NV2A_CRC="1",
    CXBX_USB_CONNECT="1",
    CXBX_USB_IRQ="1",
    CXBX_CALIBRATE_CLOCK="1",
)


class Presents:
    """Count presented frames in a growing log without reading it twice."""

    def __init__(self) -> None:
        self.count = 0
        self.tail = b""

    def feed(self, data: bytes) -> int:
        data = self.tail + data
        found = data.count(b"NVCRC|")
        self.tail = data[-5:]
        self.count += found
        return found


def guest(proc: subprocess.Popen[bytes]) -> int | None:
    """The child that has the runtime DLL and the title loaded."""
    parent = psutil.Process(proc.pid)
    for child in (*parent.children(recursive=True), parent):
        try:
            if any(Path(m.path).name.lower() == "cxbx.dll" for m in child.memory_maps()):
                return int(child.pid)
        except psutil.Error:
            pass
    return None


def verdict(report: dict[str, Any]) -> tuple[str, int]:
    if "stalled_after" in report:
        return "stalled", 3
    if report["exceptions"] or not report["presents"] or not report["reached_deadline"]:
        return "failed", 1
    return "passed", 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("sha256")
    p.add_argument("out", type=Path, help="New private folder outside the checkout")
    p.add_argument("--run", type=Path, required=True, help="Trusted cxbx.exe")
    p.add_argument("--symbols", nargs=2, type=Path, required=True, metavar=("PE", "MAP"))
    p.add_argument("--symbolizer", help="llvm-symbolizer for names inside Cxbx.dll")
    p.add_argument("--seconds", type=float, default=120)
    p.add_argument("--input", type=Path, help="Controller script, see browse.txt")
    p.add_argument(
        "--window", action="store_true", help="Show the picture and accept an XInput gamepad"
    )
    p.add_argument("--every", type=float, default=0, help="Seconds between extra snapshots")
    p.add_argument(
        "--stall",
        type=float,
        default=10,
        help="Snapshot twice and stop after this long without a frame, 0 to wait (use 0 with GDB)",
    )
    p.add_argument(
        "--frames", type=int, default=200, help="Save about one BMP a second up to this many"
    )
    p.add_argument("--env", action="append", default=[], metavar="NAME=VALUE")
    a = p.parse_args()
    if a.out.resolve().is_relative_to(probe.ROOT):
        p.error("Keep the private folder outside the checkout")
    out = a.out.resolve()
    report = probe.stage(a.archive, a.sha256, out)
    title = out / "hdd/E/Apps/KodiOmega/default.xbe"
    index = snapshot.symbols(title.read_bytes(), a.symbols[0].read_bytes(), a.symbols[1])
    exe = a.run.resolve(strict=True)
    report["runtime"] = {
        f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (exe, exe.with_name("Cxbx.dll"))
    }
    tmp = out / "tmp"
    tmp.mkdir()
    env = dict(os.environ, TMP=str(tmp), TEMP=str(tmp), **SETTINGS)
    if a.frames:
        env["CXBX_NV2A_SCANOUT_LOG"] = str(a.frames)
    if a.window:
        env["CXBX_NV2A_WINDOW"] = "1"
    if a.input:
        env["CXBX_INPUT_STATE_SEQUENCE"] = "".join(a.input.read_text().split())
    env.update(e.split("=", 1) for e in a.env)
    log = out / "cxbx.log"
    proc = subprocess.Popen([str(exe), "--run", str(title), "--log", str(log)], cwd=out, env=env)
    start = fresh = due = time.monotonic()
    presents, size, shots = Presents(), 0, 0
    pid: int | None = None

    def shoot() -> None:
        nonlocal shots
        try:
            state = snapshot.capture(proc, index, a.symbolizer)
        except Exception as error:  # the guest can exit while it is being read
            print("snapshot", error)
            return
        (out / f"snapshot-{shots}.json").write_text(json.dumps(state, indent=2))
        shots += 1

    try:
        while proc.poll() is None and time.monotonic() - start < a.seconds:
            time.sleep(0.5)
            now = time.monotonic()
            if pid is None:
                pid = guest(proc)
                if pid:
                    print("guest pid", pid, "(gdb -nx -p PID -x tools/kodi/attach.gdb)", flush=True)
            if log.exists() and log.stat().st_size > size:
                with log.open("rb") as f:
                    f.seek(size)
                    data = f.read()
                size += len(data)
                if presents.feed(data):
                    fresh = now
            if a.every and now - due >= a.every:
                due = now
                shoot()
            if a.stall and presents.count and now - fresh >= a.stall:
                report["stalled_after"] = round(fresh - start, 1)
                shoot()
                time.sleep(2)  # compare registers to tell a blocked thread from a busy one
                shoot()
                break
    except KeyboardInterrupt:
        print("Stopping")
    finally:
        report["reached_deadline"] = proc.poll() is None and "stalled_after" not in report
        if proc.poll() is None:
            for child in psutil.Process(proc.pid).children(recursive=True):
                child.kill()
            proc.kill()
        proc.wait()
        report["seconds"] = round(time.monotonic() - start, 1)
        report["presents"] = presents.count
        report.update(probe.diagnostics(log.read_text(errors="replace") if log.exists() else ""))
        report["result"], code = verdict(report)
        (out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(
        report["result"],
        report["presents"],
        "frames",
        report["seconds"],
        "seconds",
        len(report["exceptions"]),
        "exceptions",
        shots,
        "snapshots",
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
