#!/usr/bin/env python3
r"""Read-only Windows Umber Finch audit. Python 3.10+ and Windows PowerShell.
Run: python -I .\FinchAudit.py [--quick | --root PATH] [--out DIRECTORY]
Only creates reports. Never launches Claude, unpacks files on disk or uploads data.
"""
import argparse
import collections
import concurrent.futures
import ctypes
import datetime as dt
import gzip
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import zipfile

VERSION = "1.0"
MIB = 1024**2
KNOWN = "141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429"
SWITCH = "4002574122"
FCACHE = b"CLF\x03\x00\x9a\xb7\xe2"
NAME = re.compile(r"umber[ ._-]*finch", re.I)
APP = re.compile(r"claude|anthropic", re.I)
PACKAGE = (".nupkg", ".msix", ".appx", ".msixbundle", ".appxbundle", ".zip", ".msixupload", ".vsix")
CODE = (".node", ".dll", ".js", ".cjs", ".mjs", ".jsc", ".wasm", ".exe")
TOKENS = (b"umberfinch", b"umber-finch", b"umber_finch", b"umber finch")
TOKENS += tuple(x.decode().encode("utf-16le") for x in TOKENS)
LOG = re.compile(r"\.log(?:[.-]\d+|\.old)?(?:\.gz)?$|\.log\.\d{4}-\d\d-\d\d(?:\.gz)?$", re.I)
STAMP = re.compile(rb"20\d\d-\d\d-\d\d[ T]\d\d:\d\d:\d\d")
RUNTIME = re.compile(rb"\[umber[-_ ]?finch\]\s*worker forked\b", re.I)
LOGTOK = re.compile(rb"umber[-_ ]?finch|device_check_token|/device_check\b|4002574122", re.I)
BUNDLE_LIMIT = 700 * MIB
HEADER_LIMIT = 64 * MIB
PAYLOAD_LIMIT = 32 * MIB
MAX_ENTRIES = 250000

def now():
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")

def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).astimezone().isoformat(timespec="seconds")

def display(p):
    return str(p).removeprefix("\\\\?\\")

def local(p):
    s = os.path.abspath(p)
    if os.name == "nt":
        if s.startswith("\\\\"):
            raise ValueError("Use a local path with a drive letter")
        return "\\\\?\\" + s
    return s

def fixed_drives():
    k = ctypes.windll.kernel32
    mask = k.GetLogicalDrives()
    return [chr(65+i)+":\\" for i in range(26) if mask & (1 << i)
            and k.GetDriveTypeW(chr(65+i)+":\\") == 3]

# All commands are static. Only matched item names and versions leave PowerShell.
POWERSHELL = r"""
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$pattern = 'anthropic|claude|umber[ ._-]*finch'
function Read-AuditSection($label,$query,$text,$identify) {
  try {
    $items = @(& $query)
    $found = @(foreach ($x in $items) {
      if ((& $text $x) -match $pattern) { [string](& $identify $x) }
    })
    [pscustomobject]@{check=$label; checked=$items.Count; matches=$found; error=$null}
  } catch {
    [pscustomobject]@{check=$label; checked=$null; matches=@(); error=$_.Exception.GetType().Name}
  }
}
Read-AuditSection 'Processes' {Get-CimInstance Win32_Process} {"$($args[0].Name) $($args[0].ExecutablePath)"} {"$($args[0].Name) PID $($args[0].ProcessId)"}
Read-AuditSection 'Services' {Get-CimInstance Win32_Service} {"$($args[0].Name) $($args[0].DisplayName) $($args[0].PathName)"} {$args[0].Name}
Read-AuditSection 'Startup commands' {Get-CimInstance Win32_StartupCommand} {"$($args[0].Name) $($args[0].Command)"} {$args[0].Name}
Read-AuditSection 'Scheduled tasks' {Get-ScheduledTask} {"$($args[0].TaskName) $($args[0].Actions.Execute) $($args[0].Actions.Arguments)"} {$args[0].TaskName}
Read-AuditSection 'Installed programs (current user and machine)' {
  foreach ($key in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
    if (Test-Path -LiteralPath $key) { Get-ItemProperty -Path ($key+'\*') }
  }
} {"$($args[0].DisplayName) $($args[0].Publisher) $($args[0].InstallLocation)"} {"$($args[0].DisplayName) $($args[0].DisplayVersion)"}
Read-AuditSection 'Store packages (current user)' {Get-AppxPackage} {$args[0].Name} {"$($args[0].Name) $($args[0].Version)"}
if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Read-AuditSection 'Store packages (all users)' {Get-AppxPackage -AllUsers} {$args[0].Name} {"$($args[0].Name) $($args[0].Version)"}
}
Read-AuditSection 'Application events 1000, 1001, 1002 (30 days)' {
  try {Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000,1001,1002;StartTime=(Get-Date).AddDays(-30)}}
  catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
} {$args[0].ToXml()} {"$($args[0].TimeCreated.ToString('s')) Event $($args[0].Id)"}
"""

def system_checks():
    exe = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    cmd = "$checks = & {\n" + POWERSHELL + "\n}\nConvertTo-Json -InputObject @($checks) -Depth 4 -Compress"
    try:
        job = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", cmd],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        if job.returncode:
            raise RuntimeError("PowerShell unavailable")
        result = json.loads(job.stdout.decode("utf-8-sig"))
        if not isinstance(result, list) or not result:
            raise ValueError("Missing query results")
        return result
    except Exception as exc:
        return [dict(check="Windows inventory", checked=None, matches=[], error=type(exc).__name__)]

def eligible(n, size, app):
    return (n.endswith(PACKAGE + (".asar",)) or NAME.search(n)
            or (size == 191337) or (app and
            (n.endswith(CODE) or LOG.search(n) or n == "fcache" or n.endswith((".7z",".rar",".msi"))))
            or ("squirrelsetup" in n and ".log" in n))

def directory(path):
    # Avoid following mount points, symbolic links and cloud recall placeholders.
    kids, files, errors = [], [], []
    total = links = offline = 0
    app = bool(APP.search(path))
    try:
        with os.scandir(path) as entries:
            for e in entries:
                try:
                    st = e.stat(follow_symlinks=False)
                    attr = getattr(st, "st_file_attributes", 0)
                    if attr & 0x441000:
                        offline += 1
                        continue
                    if e.is_symlink() or (attr & 1024 and getattr(st, "st_reparse_tag", 0) & 0x20000000):
                        links += 1
                        continue
                    if e.is_dir(follow_symlinks=False):
                        kids.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        total += 1
                        n = e.name.lower()
                        if eligible(n, st.st_size, app or bool(APP.search(n))):
                            files.append((e.path, st.st_size, st.st_mtime))
                except OSError as exc:
                    errors.append((e.path, type(exc).__name__))
    except OSError as exc:
        errors.append((path, type(exc).__name__))
    return kids, files, errors, total, links, offline

def limited(f, limit):
    b = f.read(limit + 1)
    if len(b) > limit:
        raise ValueError("Size limit")
    return b

def entries(tree):
    pending = [("", tree, 0)]
    count = 0
    while pending:
        parent, node, depth = pending.pop()
        if depth > 80:
            raise ValueError("ASAR depth")
        for key, meta in node["files"].items():
            count += 1
            if count > MAX_ENTRIES:
                raise ValueError("ASAR entries")
            path = parent + key
            if "files" in meta:
                pending.append((path + "/", meta, depth+1))
            else:
                yield path, meta

class Audit:
    def __init__(self):
        self.stats = collections.Counter()
        self.rows = {k: [] for k in ("payloads", "references", "state_files", "settings",
                                      "log_indicators", "log_coverage", "windows", "issues")}
        self.issue_totals = collections.Counter()
        self.sources = set()

    def issue(self, where, reason):
        self.issue_totals[reason] += 1
        if self.issue_totals[reason] <= 25:
            self.rows["issues"].append(dict(reason=reason, path=display(where)))

    def reference(self, where, kind):
        self.rows["references"].append(dict(kind=kind, path=display(where)))

    def payload(self, data, where, kind, expected=None, named=False):
        digest = hashlib.sha256(data).hexdigest()
        if digest != KNOWN and not named:
            return
        if not data:
            self.issue(where, "Empty module candidate")
            return
        integrity = "Not provided" if not expected else ("Match" if digest == expected.lower() else "Mismatch")
        if integrity == "Mismatch":
            self.issue(where, "ASAR integrity mismatch")
        self.rows["payloads"].append(dict(
            evidence="Known SHA-256" if digest == KNOWN else "Name only / unverified",
            source=kind, path=display(where), bytes=len(data), sha256=digest, integrity=integrity))

    def asar(self, f, where, size, embedded=False):
        first, header, inner, length = struct.unpack("<4I", f.read(16))
        start = 8 + header
        if first != 4 or header != inner+4 or length > HEADER_LIMIT or not 16+length <= start <= size:
            raise ValueError("Invalid ASAR header")
        tree = json.loads(f.read(length))
        candidates = []
        scripts = []
        for name, meta in entries(tree):
            named = bool(re.search(r"(?:^|[/\\])umber[ ._-]*finch\.(bin|wasm)$", name, re.I))
            if meta.get("unpacked") or "link" in meta:
                if named:
                    self.reference(where+"!"+name, "Unpacked ASAR entry or link")
                continue
            if named or meta.get("size") == 191337:
                offset, n = start + int(meta["offset"]), int(meta["size"])
                if offset < start or not 0 <= n <= PAYLOAD_LIMIT or offset+n > size:
                    self.issue(where+"!"+name, "Invalid offset or module exceeds 32 MiB")
                    continue
                integrity = meta.get("integrity") or {}
                expected = integrity.get("hash") if integrity.get("algorithm") == "SHA256" else None
                candidates.append((offset, n, name, expected, named))
            elif NAME.search(name):
                self.reference(where+"!"+name, "ASAR filename")
            elif (APP.search(where) and name.lower().endswith((".js",".cjs",".mjs"))
                  and (name.startswith(".vite/build/") or name.lower() in ("index.js","main.js"))):
                offset, n = start + int(meta["offset"]), int(meta["size"])
                if offset < start or n < 0 or offset+n > size:
                    self.issue(where+"!"+name, "Invalid script offset")
                elif n <= 24*MIB:
                    scripts.append((offset,n,name))
                else:
                    self.issue(where+"!"+name, "ASAR script exceeds 24 MiB")
        self.stats["Embedded ASAR indexes" if embedded else "ASAR indexes"] += 1
        if APP.search(where):
            self.sources.add(display(where))
        # A forward pass also works on compressed members without extracting them.
        reads = [(o,n,p,h,k,False) for o,n,p,h,k in candidates]
        reads.extend((o,n,p,None,False,True) for o,n,p in scripts)
        used = 0
        previous = start
        for offset,n,name,expected,named,is_script in sorted(reads,key=lambda x:x[0]):
            if embedded and offset < previous:
                self.issue(where+"!"+name, "Overlapping archive entries")
                continue
            if used+n > BUNDLE_LIMIT:
                self.issue(where, "ASAR cumulative read limit")
                break
            if embedded and offset + n > BUNDLE_LIMIT:
                self.issue(where, "Embedded ASAR read limit")
                continue
            f.seek(offset)
            data = f.read(n)
            used += n
            previous = offset+n
            if len(data) != n:
                raise EOFError()
            if is_script:
                self.stats["ASAR scripts checked"] += 1
                lowered = data.lower()
                if any(t in lowered for t in TOKENS[:4]):
                    self.reference(where+"!"+name,"Code marker")
            else:
                self.payload(data, where+"!"+name, "Packaged ASAR" if embedded else "ASAR",
                             expected, named)

    def package(self, f, where, depth=0, budget=None):
        # Inspect the directory and selected entries in memory, never extract to disk.
        if budget is None:
            budget = [2 * 1024 * MIB]
        with zipfile.ZipFile(f) as z:
            self.stats["ZIP package indexes"] += 1
            if len(z.filelist) > MAX_ENTRIES:
                self.issue(where, "Package entry limit")
                return
            for entry in z.infolist():
                n = entry.filename.lower().replace("\\","/")
                dest = where+"!"+entry.filename
                size = entry.file_size
                named = bool(re.fullmatch(r"umber[ ._-]*finch\.(bin|wasm)", n.split("/")[-1]))
                inner = n.endswith(PACKAGE) and (not n.endswith(".zip") or APP.search(n))
                if not (named or n.endswith(".asar") or size == 191337 or inner):
                    continue
                if inner and depth >= 2:
                    self.issue(dest, "Nested archive depth limit")
                    continue
                if size > BUNDLE_LIMIT or size > budget[0] or (inner and size > 384*MIB):
                    self.issue(dest, "Package size limit")
                    continue
                budget[0] -= size
                try:
                    with z.open(entry) as member:
                        if n.endswith(".asar"):
                            self.asar(member, dest, size, True)
                        elif inner:
                            self.package(io.BytesIO(limited(member, 384*MIB)), dest, depth+1, budget)
                        else:
                            self.payload(limited(member, PAYLOAD_LIMIT), dest, "Package member", named=named)
                except Exception as exc:
                    self.issue(dest, "Archive entry / "+type(exc).__name__)

    def settings(self, f, path):
        if f.read(8) != FCACHE:
            self.issue(path, "Unrecognized fcache format")
            return
        with gzip.GzipFile(fileobj=f) as gz:
            data = json.loads(limited(gz, 16*MIB))
        flags = data["features"]
        on = flags.get(SWITCH, {}).get("on")
        status = "ON" if on is True else "OFF" if on is False else "Unknown" if SWITCH in flags else "Absent"
        self.rows["settings"].append(dict(saved=iso(data["timestamp"]/1000), flag=status, path=display(path)))

    def log(self, f, path):
        hits = collections.Counter()
        dates = {}
        first, last = None, None
        total = workers = 0
        while line := f.readline(MIB):
            total += len(line)
            if total > 128*MIB:
                self.issue(path, "Log exceeds 128 MiB")
                break
            if b"\x00" in line[:100]:
                line = line.replace(b"\x00", b"")
            stamp = STAMP.search(line[:40])
            if stamp:
                when = stamp[0].decode()
                first = min(first or when, when)
                last = max(last or when, when)
            if b"worker forked" in line.lower():
                workers += 1
            match = LOGTOK.search(line)
            if match:
                key = ("Worker start" if RUNTIME.search(line) else
                       "Umber Finch mention" if match[0].lower().startswith(b"umber") else
                       "Feature identifier" if match[0] == SWITCH.encode() else "Generic device check")
                hits[key] += 1
                if stamp:
                    lo,hi = dates.get(key,(when,when))
                    dates[key] = (min(lo,when),max(hi,when))
        self.stats["Logs checked"] += 1
        if os.path.basename(path).lower().startswith("main.log") or hits:
            self.rows["log_coverage"].append(dict(path=display(path), first=first, last=last, worker_lines=workers))
        for key, count in hits.items():
            lo,hi = dates.get(key,(None,None))
            self.rows["log_indicators"].append(dict(indicator=key, count=count, first=lo,last=hi,path=display(path)))

    def inspect(self, path, size, mtime):
        n = os.path.basename(path).lower()
        if re.fullmatch(r"umber-finch(?:-[23])?\.json", n):
            self.rows["state_files"].append(dict(path=display(path), modified=iso(mtime), bytes=size))
            return
        named = bool(re.fullmatch(r"umber[ ._-]*finch\.(bin|wasm)", n))
        app = bool(APP.search(path))
        if NAME.search(n) and not named:
            self.reference(path, "Filename only")
            if not (n.endswith(PACKAGE+(".asar",)+CODE) or LOG.search(n) or size == 191337):
                return
        if not size and not named:
            if n.endswith((".asar", ".nupkg")):
                self.issue(path, "Empty archive")
            return
        if n.endswith((".msi", ".7z", ".rar")) and app:
            self.issue(path, "Unsupported installer or archive format")
            return
        with open(path, "rb") as f:
            if named or size == 191337:
                self.payload(limited(f, PAYLOAD_LIMIT), path, "Loose file", named=named)
                if named:
                    return
                f.seek(0)
            if n.endswith(".asar"):
                self.asar(f, path, size)
            elif n.endswith(PACKAGE):
                self.package(f, path)
            elif n == "fcache" and app:
                self.settings(f, path)
            elif LOG.search(n) and (app or "squirrelsetup" in n):
                if n.endswith(".gz"):
                    with gzip.GzipFile(fileobj=f) as gz:
                        self.log(gz, path)
                else:
                    self.log(f, path)
            elif app and n.endswith(CODE):
                if n.endswith(".exe") and ("setup" in n or "install" in n or n.startswith("claude-")) and size > 32*MIB:
                    if zipfile.is_zipfile(f):
                        self.package(f, path)
                    else:
                        self.issue(path, "Opaque executable installer")
                    f.seek(0)
                if size > BUNDLE_LIMIT:
                    self.issue(path, "Code file exceeds 700 MiB")
                    return
                self.stats["Code files checked"] += 1
                tail = b""
                while block := f.read(2*MIB):
                    b = tail + block.lower()
                    if any(t in b for t in TOKENS):
                        self.reference(path, "Code marker")
                        break
                    tail = b[-48:]

    def scan(self, roots):
        pending = collections.deque(roots)
        files = []
        checkpoint = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            while pending:
                batch = [pending.popleft() for _ in range(min(128, len(pending)))]
                for kids, candidates, errors, total, links, offline in pool.map(directory, batch):
                    pending.extend(kids)
                    files.extend(candidates)
                    self.stats["Directory attempts"] += 1
                    self.stats["Files enumerated"] += total
                    self.stats["Links skipped"] += links
                    self.stats["Offline items skipped"] += offline
                    for p, why in errors:
                        self.issue(p, why)
                if time.monotonic() - checkpoint > 15:
                    print(f"Enumerated {self.stats['Files enumerated']:,} files...", flush=True)
                    checkpoint = time.monotonic()
        print(f"Inspecting {len(files):,} candidates...", flush=True)
        for i, (path, size, mtime) in enumerate(files):
            try:
                self.inspect(path, size, mtime)
            except Exception as exc:
                self.issue(path, "File / "+type(exc).__name__)
            if time.monotonic() - checkpoint > 15:
                print(f"Checked {i+1:,} of {len(files):,} candidates...", flush=True)
                checkpoint = time.monotonic()

    def result(self):
        return dict(**self.rows, counts=dict(self.stats), issue_counts=dict(self.issue_totals),
                    claude_archives=sorted(self.sources))


def roots_for(args, audit):
    if args.quick:
        # Derive the real current profile even in a packaged terminal.
        home = Path.home()
        bases = {home/"AppData"/"Local", home/"AppData"/"Roaming"}
        for k in ("LOCALAPPDATA","APPDATA","ProgramFiles","ProgramFiles(x86)","ProgramData"):
            if os.environ.get(k):
                bases.add(Path(os.environ[k]))
        paths = []
        for base in sorted(bases):
            for folder in (base, base/"Packages", base/"Programs", base/"WindowsApps"):
                if folder.name == "WindowsApps" and "program files" not in str(base).lower():
                    continue
                try:
                    with os.scandir(local(folder)) as stream:
                        for e in stream:
                            if (APP.search(e.name) or e.name.lower() == "squirreltemp") and e.is_dir(follow_symlinks=False):
                                paths.append(display(e.path))
                except FileNotFoundError:
                    pass
                except (OSError,ValueError) as exc:
                    audit.issue(folder,type(exc).__name__)
    else:
        paths = args.root or fixed_drives()
    clean = []
    for p in sorted(set(map(os.path.abspath,paths)), key=len):
        if not any((p.casefold().rstrip("\\")+"\\").startswith(q.casefold().rstrip("\\")+"\\") for q in clean):
            try:
                root = local(p)
                attrs = os.lstat(root).st_file_attributes
                if attrs & 0x441400 or not attrs & 16 or ctypes.windll.kernel32.GetDriveTypeW(os.path.splitdrive(p)[0]+"\\") == 4:
                    audit.issue(p,"Not a local directory, offline or reparse point")
                else:
                    clean.append(p)
            except (OSError,ValueError) as exc:
                audit.issue(p,type(exc).__name__)
    if not clean:
        audit.issue("Scan scope", "No accessible scan roots")
    return clean

def summarize(r):
    known = sum(x["evidence"] == "Known SHA-256" for x in r["payloads"])
    unknown = len(r["payloads"])-known
    starts = sum(x["count"] for x in r["log_indicators"] if x["indicator"] == "Worker start")
    failures = sum(bool(x["error"]) for x in r["windows"])
    gaps = sum(r["issue_counts"].values()) + failures
    review = bool(known or unknown or r["state_files"] or r["log_indicators"]
                  or any(x["kind"] == "Code marker" for x in r["references"])
                  or any(x["flag"] == "ON" for x in r["settings"])
                  or any(NAME.search(s) for x in r["windows"] for s in x["matches"]))
    title = ("Known Umber Finch payload found" if known else
             "Unverified module candidates" if unknown else
             "Indicators to review" if review else
             "No payload identified in checked locations")
    return dict(title=title, known=known, unverified=unknown, worker_start_lines=starts,
                issues=gaps, exit_code=(10 if review else 0)+(20 if gaps else 0))

def esc(value):
    if value is None:
        return "—"
    if isinstance(value, list):
        value = ", ".join(value) or "—"
    return html.escape(str(value))

def table(rows, columns):
    if not rows:
        return '<p class="muted">No records returned.</p>'
    head = "".join("<th>"+esc(label)+"</th>" for key,label in columns)
    body = "".join("<tr>"+"".join("<td>"+esc(row.get(key))+"</td>" for key,label in columns)
                   +"</tr>" for row in rows)
    return '<div class="scroll"><table><thead><tr>'+head+'</tr></thead><tbody>'+body+'</tbody></table></div>'

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f2f5f8;color:#182b3c;font:15px/1.53 "Segoe UI",sans-serif}
main{max-width:1120px;padding:32px 22px 65px;margin:auto}header{background:#102b41;color:#fff;padding:27px 30px;border-radius:14px}
h1{font-size:clamp(23px,4vw,36px);line-height:1.16;margin:12px 0}h2{font-size:20px;margin:0 0 11px}
small{letter-spacing:1.6px;font-weight:650;color:#86e6cf}header p{margin:5px 0;color:#d4e5ee}
section,details,.stat{margin:15px 0;padding:20px 24px;background:white;border-radius:12px;border:1px solid #dce5eb}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.stat{margin-bottom:0;font-size:13px;font-weight:600}
b.num{display:block;color:#115e61;font-size:28px}.warn{color:#914310!important}.muted{color:#53677a}
p{margin:8px 0}summary{cursor:pointer;font-weight:650}code,td,header,p{overflow-wrap:anywhere}code{font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:#375469;background:#eff5f8}
td,th{padding:9px 10px;border-bottom:1px solid #deeaee;vertical-align:top}td{min-width:76px;max-width:415px}
.scroll{overflow:auto}details .scroll{margin-top:14px}li{margin:6px 0;overflow-wrap:anywhere}
@media(max-width:680px){.stats{grid-template-columns:repeat(2,1fr)}section,header,details,.stat{padding:14px}main{padding:13px}}
@media print{body{background:white;font-size:10pt}main{padding:0}header,header p,small{color:black}tr,.stat{break-inside:avoid}
.scroll{overflow:visible}td,th{min-width:0;padding:4px}table{font-size:8pt;table-layout:fixed}details{display:none}}
"""

def render(r):
    s=r["summary"]
    parts=['<!doctype html><html lang="en"><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">""",
           '<title>Umber Finch audit</title><style>'+STYLE+'</style><body><main>',
           '<header><small>WINDOWS &nbsp; / &nbsp; CLAUDE DESKTOP</small><h1>'+esc(s["title"])+'</h1>',
           '<p>'+esc(r["host"])+' · '+esc(r["scope"])+' · '+esc(r["finished"])+'</p>',
           '<p>'+esc("Elevated" if r["elevated"] else "Standard access")+' · FinchAudit '+esc(r["version"])+'</p></header>',
           '<div class="stats">']
    for value, label in [(s["known"],"Known copies"),(s["unverified"],"Unverified candidates"),
                         (s["worker_start_lines"],"Worker start log lines"),(s["issues"],"Inspection gaps")]:
        parts.append('<div class="stat"><b class="num '+("warn" if value else "")+'">'+f"{value:,}"+'</b>'+label+'</div>')
    parts.append('</div><section><h2>Interpretation</h2>')
    if s["issues"]:
        parts.append('<p class="warn"><strong>Partial coverage.</strong> Some paths, archive entries or Windows checks could not be inspected. See coverage below.</p>')
    parts.append('<p>'+('A known SHA-256 digest confirms matching bytes on disk. ' if s["known"] else '')+
                 'A named file with an unfamiliar digest needs verification. A setting shows only its saved state. '
                 'Worker log entries can indicate a start. None of these establishes what data, if any, was transmitted.</p>')
    if s["known"] or s["unverified"]:
        parts.append('<p>Check whether the affected archive belongs to the registered installation or an older package. Update Claude through an approved source and scan again. Preserve any records needed for review.</p>')
    parts.append('</section>')
    def section(title, rows, columns, desc="", folded=False):
        tag = "details" if folded else "section"
        heading = "summary" if folded else "h2"
        parts.append(f'<{tag}><{heading}>{esc(title)}</{heading}>'+('<p>'+esc(desc)+'</p>' if desc else '')+
                     table(rows,columns)+f'</{tag}>')
    path=("path","Location")
    section("Module evidence",r["payloads"],[("evidence","Evidence"),path,("bytes","Bytes"),("integrity","ASAR hash"),("sha256","SHA-256")],
            "An exclamation mark separates an archive from its contents. ASAR hash compares the bytes with the archive's own index, which does not authenticate the publisher.")
    section("Saved feature flag",r["settings"],[("flag","Value"),("saved","Saved locally"),path],
            "Feature "+SWITCH+". Missing, unreadable and absent settings do not mean OFF.")
    section("Activity indicators",r["log_indicators"],[("indicator","Indicator"),("count","Lines"),("first","First"),("last","Last"),path],
            "Generic device checks can occur independently. Rotated logs may overlap. Older logs can be missing.")
    section("Named state files",r["state_files"],[path,("modified","Modified"),("bytes","Bytes")],
            "Metadata only. These filenames alone cannot establish execution.")
    section("Log coverage",r["log_coverage"],[path,("first","First timestamp"),("last","Last timestamp"),("worker_lines","Any worker starts")],
            "Main logs and logs containing indicators. Timestamps are shown as recorded. Worker totals include unrelated helpers.")
    section("Windows inventory",r["windows"],[("check","Check"),("checked","Examined"),("matches","Matching names"),("error","Error")],
            "Matches include Claude itself. A worker can run inside the application without a separate Windows process.")
    section("References and filenames",r["references"],[("kind","Type"),path],
            "Supporting code, tools and filename matches are separate from binary evidence.",True)
    section("Claude-related ASAR indexes", [dict(path=p) for p in r["claude_archives"]],[path],folded=True)
    section("Scope and coverage",[dict(item=k,count=f"{v:,}") for k,v in r["counts"].items()],
            [("item","Measure"),("count","Count")],"Started "+r["started"]+". Roots: "+(", ".join(r["roots"]) or "None")+".")
    if r["issue_counts"]:
        section("Filesystem and archive gaps",[dict(reason=k,count=v) for k,v in r["issue_counts"].items()],
                [("reason","Reason"),("count","Count")])
        section("Locations requiring review",r["issues"],[("reason","Reason"),path],"Up to 25 examples per reason.",True)
    parts.append('<section><h2>Limits</h2><p>'+esc(r["limitations"])+'</p><p class="muted">Reports contain local paths and computer names. Review before sharing. All expanded details are available in the JSON file.</p></section></main></body></html>')
    return "".join(parts)

LIMITS = ("The scan uses known names and one verified 191,337-byte fingerprint. It checks accessible file metadata, ASAR indexes, selected ZIP-format packages, Claude-related code, state filenames and logs. "
          "It skips links, offline placeholders and unsupported formats. Nested package depth is limited to two, with size and entry limits. "
          "Renamed or modified builds can be missed. Windows inventory is a point-in-time check. Standard access limits other profiles and Store registration. "
          "This does not inspect deleted files, memory, network history, conversation databases or server-side activity.")

def save(r, folder):
    r["summary"]=summarize(r)
    folder=Path(folder)
    folder.mkdir(exist_ok=True,parents=True)
    stem="FinchAudit-"+dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    output=folder/stem
    report=render(r)
    for ext, data in [(".json",json.dumps(r,indent=2,ensure_ascii=True)),(".html",report)]:
        path=output.with_suffix(ext)
        with path.open("x", encoding="utf-8", errors="replace") as f:
            f.write(data)
        print(path.absolute(),flush=True)
    print(r["summary"]["title"],"|",r["summary"]["issues"],"inspection gaps",flush=True)
    return r["summary"]["exit_code"]

def main():
    parser=argparse.ArgumentParser(description="Read-only Windows audit for Claude Desktop Umber Finch. Default: all fixed drive letters.",
        epilog="Exit codes: 0 no review flags, 10 review findings, 20 coverage gaps, 30 both, 1 execution error. An interrupted scan is incomplete.")
    group=parser.add_mutually_exclusive_group()
    group.add_argument("--quick",action="store_true",help="Common current-user and machine Claude folders only")
    group.add_argument("--root",action="append",metavar="PATH",help="Limit filesystem checks to this local folder. Repeat for more folders.")
    parser.add_argument("--out",type=Path,default=Path.cwd()/"FinchReports",help="Report directory (default: ./FinchReports)")
    parser.add_argument("--no-windows",action="store_true",help="Skip live Windows inventory, for offline folders")
    args=parser.parse_args()
    if os.name!="nt" or sys.version_info<(3,10):
        parser.error("Use Windows and Python 3.10 or later.")
    if hasattr(sys.stdout,"reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    audit=Audit()
    start=now()
    roots=roots_for(args,audit)
    scope="Quick scan" if args.quick else "Selected folders" if args.root else "Fixed drives"
    print(scope, "|",len(roots),"root(s). Collecting inventory...",flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future=None if args.no_windows else pool.submit(system_checks)
        try:
            audit.scan([local(p) for p in roots])
        except KeyboardInterrupt:
            audit.issue("Scan","Interrupted by user")
        if future:
            audit.rows["windows"]=future.result()
        else:
            audit.issue("Windows inventory","Skipped by request")
    data=dict(**audit.result(),started=start,finished=now(),roots=roots,scope=scope,version=VERSION,
              host=os.environ.get("COMPUTERNAME","Windows"),elevated=bool(ctypes.windll.shell32.IsUserAnAdmin()),
              known_sha256=KNOWN,limitations=LIMITS)
    return save(data,args.out)

if __name__=="__main__":
    try:
        sys.exit(main())
    except (OSError,ValueError) as exc:
        print("Scan or report error:",exc,file=sys.stderr)
        sys.exit(1)
