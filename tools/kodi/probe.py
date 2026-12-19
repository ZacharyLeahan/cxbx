"""Audit a trusted retail Kodi Omega ZIP and optionally run a private Windows trial."""

import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
# Named so the formatter keeps syntax that Python before 3.14 accepts.
STOPPED = (subprocess.TimeoutExpired, KeyboardInterrupt)


def retail_imports(image: bytes | bytearray) -> list[int]:
    def word(i: int) -> int:
        return int(struct.unpack_from("<I", image, i)[0])

    if image[:4] != b"XBEH":
        raise ValueError("Missing XBE header")
    base = word(0x104)
    table = word(0x120) - base
    address = word(0x158) ^ 0x5B6D40B6
    if address % 4 or table < 0 or table + word(0x11C) * 56 > len(image):
        raise ValueError("Invalid section or import table")
    for i in range(word(0x11C)):
        section = table + 56 * i
        offset = address - word(section + 4)
        length = min(word(section + 8), word(section + 16))
        start = word(section + 12)
        if not 0 <= offset < length or start + length > len(image):
            continue
        imports: list[int] = []
        for pos in range(start + offset, start + length - 3, 4):
            entry = word(pos)
            if not entry and imports:
                return imports
            if entry <= 0x80000000:
                break
            imports.append(entry & 0x7FFFFFFF)
    raise ValueError("Invalid retail kernel imports")


def stage(archive: Path, expected: str, out: Path) -> dict[str, Any]:
    data = archive.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected.lower():
        raise ValueError("Archive checksum mismatch")
    title = out / "hdd/E/Apps/KodiOmega"
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    count = 0
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for member in z.infolist():
            if not member.filename.startswith("KodiOmega/") or member.is_dir():
                continue
            parts = member.filename.split("/")[1:]
            if any(not p or p in (".", "..") or "\\" in p or ":" in p for p in parts):
                raise ValueError("Invalid title path")
            target = title.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            content = z.read(member)
            with target.open("xb") as stream:
                stream.write(content)
            if content != target.read_bytes():
                raise ValueError("Title file verification failed")
            count += 1
    image = (title / "default.xbe").read_bytes()
    imports = retail_imports(image)
    return dict(
        zip_sha256=digest,
        xbe_sha256=hashlib.sha256(image).hexdigest(),
        files=count,
        imports=len(imports),
        source=audit(imports),
        executed=False,
    )


def audit(imports: Iterable[int]) -> dict[str, str]:
    sys.path.insert(0, str(ROOT / "tools/kernelaudit"))
    from check_kernel_thunks import derive_name, load_thunks

    thunks = load_thunks()
    if len(thunks) < 300:
        raise ValueError("Unrecognized CXBX thunk format")
    return {
        str(k): (derive_name(thunks[k]) or "stub") if k in thunks else "unknown" for k in imports
    }


def diagnostics(log: str) -> dict[str, Any]:
    faults = re.findall(r"Vectored exception \[(0x[\da-f]+)\]@(0x[\da-f]+)", log, re.I)
    return dict(
        exceptions=[dict(code=c, pc=p) for c, p in faults],
        mounts=re.findall(r"XODK: D: [^\r\n]+", log),
    )


def trial(args: argparse.Namespace, report: dict[str, Any]) -> None:
    out = args.out.resolve()
    title = out / "hdd/E/Apps/KodiOmega/default.xbe"
    exe = args.run.resolve(strict=True)
    report["runtime_sha256"] = hashlib.sha256(exe.read_bytes()).hexdigest()
    tmp = out / "tmp"
    tmp.mkdir()
    env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp))
    env.update(
        CXBX_DEFAULT_XBE_ON_DISC="1",
        CXBX_NV2A_CRC="1",
        CXBX_NV2A_DUMP_DRAWS="0:24",
        CXBX_NV2A_DUMP_FRAMES="0:4",
        CXBX_NV2A_DRAW_TRACE="1",
    )
    cmd = [str(exe), "--run", str(title), "--log", str(out / "cxbx.log")]
    with (out / "runtime.log").open("wb") as log:
        proc = subprocess.Popen(cmd, cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT)
        report.update(executed=True, pid=proc.pid)
        try:
            report["exit_code"] = proc.wait(timeout=args.seconds + 10)
        except STOPPED:
            report["stopped_by_probe"] = True
            if proc.poll() is None:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], check=False)
                proc.wait(timeout=10)
    log_path = out / "cxbx.log"
    if log_path.exists():
        report.update(diagnostics(log_path.read_text(errors="replace")))
    if args.symbols:
        from symbolize import resolve, symbols

        pe, link_map = args.symbols
        index = symbols(title.read_bytes(), pe.read_bytes(), link_map)
        for fault in report.get("exceptions", []):
            fault["symbol"] = resolve(index, int(fault["pc"], 16))
    if report.get("exceptions"):
        print("Last observed exception", report["exceptions"][-1])
    report["captures"] = sorted(str(p.relative_to(out)) for p in tmp.glob("cxbx_nv2a_draw/*.bmp"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("sha256")
    parser.add_argument("out", type=Path)
    parser.add_argument("--run", type=Path, help="Trusted Windows cxbx executable")
    parser.add_argument("--seconds", type=int, default=90)
    parser.add_argument(
        "--symbols",
        nargs=2,
        type=Path,
        metavar=("PE", "MAP"),
        help="Resolve exception addresses using local linker outputs",
    )
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("Expected a positive duration")
    if args.out.resolve().is_relative_to(ROOT):
        parser.error("Keep the private staging directory outside the checkout")
    report = stage(args.archive, args.sha256, args.out)
    print("Verified files", report["files"], "imports", report["imports"], flush=True)
    print(
        "Review",
        [k for k, v in report["source"].items() if v in ("stub", "unknown", "review")],
        flush=True,
    )
    try:
        if args.run:
            trial(args, report)
    finally:
        (args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    if args.run:
        print("Runtime result", report.get("exit_code"), "captures", len(report["captures"]))
        if report.get("exit_code") != 0:
            return 1
        if not report["captures"]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
