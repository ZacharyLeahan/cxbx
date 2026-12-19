"""Run with python -B tools/kodi/test_probe.py. No guest binaries needed."""

import hashlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import probe


class ProbeTests(unittest.TestCase):
    def test_diagnostics(self) -> None:
        data = probe.diagnostics("XODK: D: is the disc\nVectored exception [0xC0000005]@0x00123456")
        self.assertEqual(data["exceptions"][0]["pc"], "0x00123456")
        self.assertEqual(data["mounts"], ["XODK: D: is the disc"])

    def test_missing_terminator(self) -> None:
        data = bytearray(516)
        data[:4] = b"XBEH"
        struct.pack_into("<I", data, 0x104, 0x10000)
        struct.pack_into("<II", data, 0x11C, 1, 0x10180)
        struct.pack_into("<I", data, 0x158, 0x11000 ^ 0x5B6D40B6)
        struct.pack_into("<4I", data, 0x184, 0x11000, 4, 512, 4)
        struct.pack_into("<I", data, 512, 0x80000001)
        with self.assertRaises(ValueError):
            probe.retail_imports(data)

    def test_archive_guards(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            archive = Path(d) / "test.zip"
            out = Path(d) / "new"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("KodiOmega/../escape", "data")
            with self.assertRaisesRegex(ValueError, "checksum"):
                probe.stage(archive, "0" * 64, out)
            self.assertFalse(out.exists())
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "title path"):
                probe.stage(archive, digest, out)
            with self.assertRaises(FileExistsError):
                probe.stage(archive, digest, out)

    def test_kodi_exports(self) -> None:
        refs = probe.audit([57, 58, 259, 363, 9999])
        for n, name in [
            (57, "InterlockedPopEntrySList"),
            (58, "InterlockedPushEntrySList"),
            (259, "PsThreadObjectType"),
            (363, "RtlVsnprintf"),
        ]:
            self.assertIn(name, refs[str(n)])
        self.assertIn(refs["9999"], ("unknown", "review"))

    def test_session_frames_and_verdict(self) -> None:
        try:
            import session
        except ImportError as error:  # psutil is only needed to run a session
            self.skipTest(str(error))
        frames = session.Presents()
        self.assertEqual(frames.feed(b"NVCRC| frame=1\nNVC"), 1)
        self.assertEqual(frames.feed(b"RC| frame=2\n"), 1)
        self.assertEqual(frames.feed(b"other\n"), 0)
        self.assertEqual(frames.count, 2)
        good = dict(exceptions=[], presents=5, reached_deadline=True)
        self.assertEqual(session.verdict(good)[1], 0)
        self.assertEqual(session.verdict(dict(good, reached_deadline=False))[1], 1)
        self.assertEqual(session.verdict(dict(good, stalled_after=3.0))[1], 3)


if __name__ == "__main__":
    unittest.main()
