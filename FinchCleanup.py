"""FinchCleanup for Windows. Standard user only. Preview by default."""
import argparse
import ctypes
import datetime
import hashlib
import html
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import zipfile

KNOWN = "141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429"
VER = r"\d{1,6}(?:\.\d{1,6}){2,3}"
BUILD = re.compile(r"app-("+VER+r")", re.I)
PACKAGE = re.compile(r"AnthropicClaude-("+VER+r")-full\.nupkg", re.I)
LIMIT = 512 * 1024**2
RUN = re.compile(r"\d{8}-\d{6}-\d{6}")


def version(s):
    if not re.fullmatch(VER, s):
        raise ValueError("unrecognized version")
    return tuple(map(int, s.split("."))) + (0,) * (3 - s.count("."))


def safe(p):
    for part in (p, *p.parents):
        try:
            st = part.lstat()
        except FileNotFoundError:
            continue
        if getattr(st, "st_file_attributes", 0) & 1024 or part.is_symlink():
            raise ValueError("link or reparse point")
    return p


def check_asar(stream, size):
    a, header, inner, length = struct.unpack("<4I", stream.read(16))
    start = header + 8
    if a != 4 or header != inner+4 or length > 32*1024**2 or not 16+length <= start <= size:
        raise ValueError("bad ASAR header")
    tree = json.loads(stream.read(length))
    files = tree["files"].get("resources", {}).get("files", {})
    if "umber-finch.bin" not in files:
        return "Entry absent"
    entry = files["umber-finch.bin"]
    if entry.get("unpacked") or entry.get("link") or entry["size"] != 191337:
        return "Unverified entry"
    pos = start + int(entry["offset"])
    if not start <= pos <= size-191337 or pos > LIMIT:
        raise ValueError("bad entry location")
    stream.seek(pos)
    digest = hashlib.sha256(stream.read(191337)).hexdigest()
    if digest != KNOWN or entry.get("integrity", {}).get("hash", KNOWN).lower() != KNOWN:
        return "Unverified entry"
    return "Known SHA-256"


def inspect(p):
    if BUILD.fullmatch(p.name):
        archive = safe(p / "resources" / "app.asar")
        if not archive.is_file():
            if (p / ".dead").is_file() and not (p / "claude.exe").exists():
                return "Retired stub"
            raise ValueError("missing application archive")
        with archive.open("rb") as f:
            return check_asar(f, os.fstat(f.fileno()).st_size)
    with zipfile.ZipFile(safe(p)) as z:
        entries = [i for i in z.infolist()
                   if i.filename.lower().replace("\\", "/") == "lib/net45/resources/app.asar"]
        if len(entries) != 1 or entries[0].file_size > LIMIT:
            raise ValueError("unsupported package layout")
        with z.open(entries[0]) as f:
            return check_asar(f, entries[0].file_size)


def registered(base):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\AnthropicClaude") as k:
        root = winreg.QueryValueEx(k, "InstallLocation")[0]
        v = winreg.QueryValueEx(k, "DisplayVersion")[0]
    if Path(root) != base:
        raise ValueError("registration differs from installation")
    version(v)
    return v


def idle():
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    code = """$ErrorActionPreference='Stop'
    $p=@(Get-Process | Where-Object { $_.ProcessName -match '^(claude.*|update|squirrel|anthropic.*)$' })
    if ($p.Count) { exit 1 }
    'idle'"""
    proc = subprocess.run([str(exe), "-NoProfile", "-NonInteractive", "-Command", code],
                          capture_output=True, timeout=30)
    return proc.returncode == 0 and proc.stdout.strip() == b"idle"


def location(base, name):
    if BUILD.fullmatch(name):
        return safe(base / name)
    if PACKAGE.fullmatch(name):
        return safe(base / "packages" / name)
    raise ValueError("unexpected filename")


def allowed(base, name, current):
    match = BUILD.fullmatch(name) or PACKAGE.fullmatch(name)
    if not match or not current or version(match[1]) >= version(current):
        return False
    if not safe(base / ("app-"+current) / "claude.exe").is_file():
        return False
    if not safe(base / ("app-"+current) / "resources/app.asar").is_file():
        return False
    if PACKAGE.fullmatch(name):
        index = safe(base / "packages/RELEASES").read_text(encoding="utf-8-sig").lower()
        if name.lower() in index or ("anthropicclaude-"+current+"-full.nupkg").lower() not in index:
            return False
    return True


def scan(base, vault, current, mode, run, record, guard):
    restore = mode == "Restore"
    if restore:
        folders = [safe(vault / run)]
    else:
        folders = [safe(base)]
        packages = safe(base / "packages")
        try:
            packages.stat()
            folders.append(packages)
        except FileNotFoundError:
            pass
    items = []
    for folder in folders:
        for p in folder.iterdir():
            if restore or (folder == base and BUILD.fullmatch(p.name)) or (
                    folder != base and PACKAGE.fullmatch(p.name)):
                items.append(p)
    for p in sorted(items):
        name = p.name
        row = dict(item=name, finding="Unchecked", action="Skipped")
        try:
            original = location(base, name)
            source = safe(p)
            finding = row["finding"] = inspect(source)
            if finding != "Known SHA-256":
                row["action"] = "Review" if restore or finding == "Unverified entry" else "No action"
            elif not restore and not allowed(base, name, current):
                row["action"] = "Protected — update or review installation"
            elif mode == "Preview":
                row["action"] = "Eligible for quarantine"
            else:
                target = original if restore else safe(vault / run / name)
                if os.path.lexists(target):
                    raise FileExistsError("destination exists")
                if not guard():
                    raise RuntimeError("close Claude and updaters or check registration")
                if not restore and not allowed(base, name, current):
                    raise RuntimeError("eligibility changed")
                if inspect(safe(source)) != "Known SHA-256":
                    raise RuntimeError("source changed")
                if not restore:
                    safe(target.parent).mkdir(parents=True, exist_ok=True)
                if not safe(target.parent).is_dir():
                    raise ValueError("missing parent")
                record(dict(row, action="Move pending"))
                # Windows rename is same-volume and refuses existing destinations.
                safe(source).rename(safe(target))
                row["action"] = "Restored" if restore else "Quarantined"
        except Exception as exc:
            row["action"] = "Blocked / " + type(exc).__name__ + ": " + str(exc)
        record(row)
    if not items:
        record(dict(item="Scope", finding="No supported items found", action="Review"))


def write_report(data, dest):
    rows = data["items"]
    body = "".join("<tr>"+"".join("<td>"+html.escape(str(row[k]))+"</td>"
                    for k in ("item","finding","action"))+"</tr>" for row in rows)
    page = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>FinchCleanup report</title><style>
body{font:16px/1.55 system-ui;max-width:980px;margin:5vh auto;padding:20px;color:#183748}
h1{color:#08665d}table{border-collapse:collapse;width:100%}td,th{padding:10px;text-align:left;
overflow-wrap:anywhere;border-bottom:1px solid #ccdce1}th{background:#e8f4f3}code{overflow-wrap:anywhere}
</style><body><h1>FinchCleanup · """ + html.escape(data["mode"]) + "</h1>"
    page += "".join("<p><b>"+html.escape(k.replace("_"," ").title())+"</b> &nbsp; "+
                    html.escape(str(v))+"</p>" for k,v in data.items() if k not in ("items","mode"))
    page += "<table><tr><th>Item</th><th>Evidence</th><th>Result</th></tr>"+body+"</table>"
    page += """<p>Limited to the current user's standard AnthropicClaude installation and full
update packages. A protected match may still be installed. Update Claude through an approved
source and rerun FinchAudit. Restoring a package brings its payload back.</p>
<p>Keep this report private. Quarantine retains whole builds on disk.</p></body></html>"""
    for suffix, content in [(".json",json.dumps(data,indent=2)),(".html",page)]:
        path = dest.with_suffix(suffix)
        tmp = dest.with_suffix(suffix+".tmp")
        with safe(tmp).open("x", encoding="utf-8") as f:
            f.write(content)
        tmp.replace(safe(path))


def main():
    parser = argparse.ArgumentParser(description="Preview or quarantine verified obsolete Claude Desktop builds.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--apply", action="store_true", help="Move eligible old builds into local quarantine")
    group.add_argument("--restore", metavar="RUN_ID", help="Restore a quarantine run without overwriting files")
    parser.add_argument("--out", type=Path, default=Path.cwd()/"FinchReports")
    args = parser.parse_args()
    if os.name != "nt" or sys.version_info < (3,10):
        parser.error("Use Windows with Python 3.10+")
    if args.restore is not None and not RUN.fullmatch(args.restore):
        parser.error("Use the numeric quarantine run ID from the report")
    mode = "Restore" if args.restore else "Quarantine" if args.apply else "Preview"
    now = datetime.datetime.now().astimezone()
    stamp = now.strftime("%Y%m%d-%H%M%S-%f")
    run = args.restore or stamp
    local = Path(os.environ["USERPROFILE"]) / "AppData/Local"
    base = local / "AnthropicClaude"
    vault = local / "FinchQuarantine"
    out = Path(os.path.abspath(args.out))
    safe(out)
    if any(out.is_relative_to(x) for x in (base,vault)):
        parser.error("Choose a report folder outside the installation and quarantine")
    out.mkdir(parents=True, exist_ok=True)
    dest = out / ("FinchCleanup-"+stamp)
    try:
        current = registered(base)
    except Exception:
        current = None
    data = dict(mode=mode, started=now.isoformat(timespec="seconds"), status="In progress",
                registered_version=current or "Unavailable", quarantine_id=run if mode!="Preview" else "None",
                quarantine_root=r"%USERPROFILE%\AppData\Local\FinchQuarantine", items=[])
    def record(row):
        if data["items"] and data["items"][-1]["item"] == row["item"]:
            data["items"][-1] = row
        else:
            data["items"].append(row)
        write_report(data,dest)
    def guard():
        return idle() and (mode=="Restore" or registered(base)==current)
    write_report(data,dest)
    try:
        if mode!="Preview" and ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("run in a non-elevated terminal under the installing account")
        if mode=="Quarantine" and os.path.lexists(vault/run):
            raise FileExistsError("quarantine ID in use")
        scan(base,vault,current,mode,run,record,guard)
    except Exception as exc:
        record(dict(item="Scope",finding="Incomplete",action="Blocked / "+str(exc)))
    review = any(x["action"].startswith(("Protected","Blocked","Review","Move pending","Eligible"))
                 for x in data["items"])
    data["status"] = "Review required" if review else "Finished"
    data["finished"] = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
    write_report(data,dest)
    print(mode, data["status"], dest.with_suffix(".html"), dest.with_suffix(".json"), sep=" | ")
    return 10 if review else 0


if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError) as exc:
        print("Report error:",exc,file=sys.stderr)
        sys.exit(1)
