from pathlib import Path
import tempfile, hashlib, json, zipfile, struct, runpy, unittest, os

app = runpy.run_path(str(Path(__file__).with_name("FinchCleanup.py")))
fake = b"x"*191337
app["check_asar"].__globals__["KNOWN"] = hashlib.sha256(fake).hexdigest()


def archive(payload):
    item = {"offset": "0", "size": len(payload)}
    tree = {"files": {"resources": {"files": {"umber-finch.bin": item}}}}
    header = json.dumps(tree).encode()
    pad = (-len(header)) % 4
    return (struct.pack("<4I",4,len(header)+pad+8,len(header)+pad+4,len(header))
            + header + bytes(pad) + payload)


class TestCleanup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()/"Claude"
        self.vault = self.base.parent/"vault"
        self.old = self.base/"app-1.0.0"
        self.active = self.base/"app-2.0.0"
        for folder in (self.old,self.active):
            (folder/"resources").mkdir(parents=True)
            (folder/"resources/app.asar").write_bytes(archive(fake))
            (folder/"claude.exe").touch()
        self.run_id = "20000101-000000-000000"

    def check(self, mode="Quarantine", current="2.0.0", idle=True):
        rows = []
        app["scan"](self.base,self.vault,current,mode,self.run_id,rows.append,lambda:idle)
        return rows

    def test_preview(self):
        self.assertIn("Eligible for quarantine", [r["action"] for r in self.check("Preview")])
        self.assertTrue(self.old.exists())
        self.assertFalse(self.vault.exists())

    def test_roundtrip(self):
        self.check()
        self.assertFalse(self.old.exists())
        self.assertTrue(self.active.exists())
        self.check("Restore")
        self.assertEqual((self.old/"resources/app.asar").read_bytes(), archive(fake))

    def test_refuse_overwrite(self):
        self.check()
        self.old.mkdir()
        self.assertIn("Blocked", self.check("Restore")[-1]["action"])
        self.assertTrue((self.vault/self.run_id/self.old.name).exists())

    def test_guard(self):
        self.check(current=None)
        self.check(idle=False)
        self.assertTrue(self.old.exists())

    def test_unverified(self):
        (self.old/"resources/app.asar").write_bytes(archive(b"y"*191337))
        self.check()
        self.assertTrue(self.old.exists())

    def test_corrupt(self):
        (self.old/"resources/app.asar").write_bytes(b"bad")
        self.assertIn("Blocked", self.check()[0]["action"])
        self.assertTrue(self.old.exists())

    def test_package_index(self):
        packages = self.base/"packages"
        packages.mkdir()
        pkg = packages/"AnthropicClaude-1.0.0-full.nupkg"
        with zipfile.ZipFile(pkg,"w") as z:
            z.writestr("lib/net45/resources/app.asar",archive(fake))
        current = "AnthropicClaude-2.0.0-full.nupkg"
        (packages/"RELEASES").write_text(current+" "+pkg.name)
        self.check()
        self.assertTrue(pkg.exists())
        (packages/"RELEASES").write_text(current)
        self.check()
        self.assertFalse(pkg.exists())
        self.check("Restore")
        self.assertTrue(pkg.exists())

    def test_report(self):
        dest = self.base.parent/"report"
        data = dict(mode="Preview",items=[dict(item="<sample>",finding="test",action="Review")])
        app["write_report"](data,dest)
        self.assertEqual(json.loads(dest.with_suffix(".json").read_bytes()),data)
        self.assertIn("&lt;sample&gt;",dest.with_suffix(".html").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
