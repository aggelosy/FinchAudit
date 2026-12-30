"""Synthetic tests. No real device, user, log or payload data."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import unittest
import zipfile

app = runpy.run_path(str(Path(__file__).with_name("FinchAudit.py")))


def make_asar(payload, digest):
    entry = {"offset": "0", "size": len(payload),
             "integrity": {"algorithm": "SHA256", "hash": digest}}
    tree = {"files": {"resources": {"files": {"umber-finch.bin": entry}}}}
    index = json.dumps(tree).encode()
    pad = (-len(index)) % 4
    prefix = struct.pack("<4I", 4, len(index)+pad+8, len(index)+pad+4, len(index))
    return prefix + index + bytes(pad) + payload


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.audit = app["Audit"]()

    def summary(self):
        return app["summarize"](self.audit.result())

    def test_synthetic_installer(self):
        data = b"fictional payload"
        archive = make_asar(data, hashlib.sha256(data).hexdigest())
        installer = io.BytesIO()
        with zipfile.ZipFile(installer, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("lib/resources/app.asar", archive)
        installer.seek(0)
        self.audit.package(installer, "demo.nupkg")
        self.assertEqual(self.summary()["known"], 0)
        self.assertEqual(self.summary()["unverified"], 1)
        self.assertEqual(self.summary()["exit_code"], 10)

    def test_mismatch_and_bad_header(self):
        blob = make_asar(b"test", "0"*64)
        self.audit.asar(io.BytesIO(blob), "demo.asar", len(blob))
        self.assertEqual(self.summary()["exit_code"], 30)
        with self.assertRaises((ValueError, struct.error)):
            self.audit.asar(io.BytesIO(b"bad"), "broken.asar", 3)

    def test_log_minimization(self):
        line = b"2000-01-01 01:02:03 [info] [umber-finch] worker forked OMIT_THIS"
        self.audit.log(io.BytesIO(line), "main.log")
        self.assertEqual(self.summary()["worker_start_lines"], 1)
        self.assertNotIn("OMIT_THIS", json.dumps(self.audit.result()))

    def test_settings_are_not_execution(self):
        settings = {"features": {app["SWITCH"]: {"on": True}}, "timestamp": 946684800000}
        data = app["FCACHE"] + gzip.compress(json.dumps(settings).encode())
        self.audit.settings(io.BytesIO(data), "fcache")
        self.assertEqual(self.summary()["worker_start_lines"], 0)
        self.assertEqual(self.summary()["exit_code"], 10)

    def test_filename_only_and_escaping(self):
        self.audit.reference("demo-check.py", "Filename only")
        self.assertEqual(self.summary()["exit_code"], 0)
        self.assertEqual(app["esc"]("<demo>"), "&lt;demo&gt;")


if __name__ == "__main__":
    unittest.main()
