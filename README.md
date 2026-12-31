# FinchAudit for Windows

FinchAudit checks Windows systems for the Umber Finch component in Claude Desktop. It reads installed archives, cached installers, local logs and saved settings, then writes HTML and JSON reports. It does not launch Claude, modify the installation or upload results.

**Keep reports private.** They can contain computer names, user profile paths and installation details. Use an authorized account and store results outside this repository.

## Requirements

Save `FinchAudit.py` in a trusted, writable folder. Open PowerShell in that folder. The script runs with Python 3.10 or later and uses the built-in Windows PowerShell for inventory. No extra Python packages are needed. Use a standard account first. On managed machines, use elevated access only if authorized.

## Run a scan

```powershell
python -I .\FinchAudit.py
```

If your machine uses the Windows Python launcher, substitute `py -3 -I` for `python -I`. The default scan walks accessible fixed drive letters, including accessible profiles. It writes timestamped HTML and JSON files to `FinchReports` under the current directory. Open the HTML locally. The JSON file contains the same evidence for automated review. Both include computer and file names. Protect them as local system inventory.

For a faster check of common current-user and machine Claude folders after an update, run

```powershell
python -I .\FinchAudit.py --quick
```

To select folders and an output location, run

```powershell
python -I .\FinchAudit.py --root "D:\Applications" --root "D:\Users" --out ".\Reports"
```

Replace the example paths with your local folders. Windows inventory always refers to the running PC. Add `--no-windows` for a mounted offline volume or to skip Windows PowerShell. This is recorded as a coverage gap. Use `--help` for all options.

## Cleanup and recovery

`FinchCleanup.py` is a standalone companion for Windows and Python 3.10+. It checks only the current user's standard AnthropicClaude installation. It writes timestamped HTML and JSON reports on each run. Keep both private.

1. Preview in a regular PowerShell terminal under the account that installed Claude.

   ```powershell
   python -I .\FinchCleanup.py
   ```

2. If the registered build is affected, update Claude through an approved source first. Close Claude and any updaters. Preview again and check which items are eligible. To move eligible items, run

   ```powershell
   python -I .\FinchCleanup.py --apply
   ```

3. Open the report in `FinchReports` or specify a separate directory with `--out`. Keep the quarantine ID for recovery. Rerun FinchAudit after cleanup.

The script moves entire older version folders and obsolete full NuGet packages only when the embedded binary matches the known SHA-256. It preserves current and newer versions, packages referenced by RELEASES, unknown hashes, logs, settings and user data. It requires a recognized registration for quarantine and refuses changes in elevated terminals. Close any process named Update or Squirrel before applying. Avoid running installers during cleanup.

Quarantine retains files under `%USERPROFILE%\AppData\Local\FinchQuarantine`. A full disk scan can still detect them there. Quarantine does not disable the current build, permanently erase data or repair an application archive.

For recovery, close Claude and replace the fictional ID below with the quarantine ID printed in the report. Restore only trusted, unchanged quarantine contents. Restoring returns the affected files and will not overwrite an existing destination.

```powershell
python -I .\FinchCleanup.py --restore 20000101-000000-000000
```

Cleanup returns 0 when finished, 10 when review is needed, and 1 or 2 on execution or argument errors. Check each result row for partial moves. If interrupted, compare pending items with the quarantine folder before restoring. Run `python -I test_cleanup.py` to test with synthetic files in a temporary directory.

## Read the evidence

- **Known copy** means the SHA-256 matches the 191,337-byte module verified locally inside Claude Desktop 19.39161.4 and 19.39161.7. Multiple paths may contain identical bytes. A cached installer can survive an update.
- **Unverified candidate** means the scanner found the module name with an unfamiliar digest. A different build may use different bytes. Compare the path with the installed version under Windows inventory.
- **ASAR hash** checks the module against its archive's own metadata. A match does not establish a trusted publisher.
- **Worker start** counts matching log lines. Repeated lines can describe the same event. A saved OFF value applies only to its timestamp. Filenames, generic device checks and settings alone cannot establish that the module ran or sent data.
- **Coverage gaps** include access denials, skipped Windows checks, damaged packages and size limits. Up to 25 example paths per reason appear in the report. Links and offline placeholders have separate skip counts.

The scanner reads archive indexes and selected entries in memory. It does not launch Claude or extract executable files. It checks Electron ASAR, ZIP, NuGet, MSIX, AppX, VSIX, selected ZIP-compatible executable installers, Claude-related scripts and native binaries, feature cache, state filenames and application logs. It checks Windows registration, processes, services, startup commands, scheduled tasks and 30 days of selected Application events. It cannot rule out unknown variants or recover deleted evidence. It does not inspect every byte, process memory, network history or server records.

## Fictional example

Suppose an old installer under `D:\Demo\packages` contains an entry called `resources/umber-finch.bin` with an unfamiliar digest. A summary excerpt could look like this.

```json
{
  "known": 0,
  "unverified": 1,
  "worker_start_lines": 0,
  "issues": 0,
  "exit_code": 10
}
```

This example calls for reviewing the archived installer. It provides no evidence of a worker starting or transmitting data. An installed copy and a cached package may contain the same bytes.

## Tests

Run `python -I test_finchaudit.py` from the directory containing the script. Tests use synthetic data in memory and do not scan the host.

## Automation

Read `$LASTEXITCODE` immediately after Python exits. The same value is in `summary.exit_code` in a successful report.

| Code | Meaning |
|---|---|
| 0 | No review flags or recorded gaps within scope |
| 10 | Findings need review |
| 20 | Coverage gaps, no review flags |
| 30 | Findings and coverage gaps |
| 1 or 2 | Execution or argument error. Check the console |

A review flag may reflect a code reference, a log entry, a state file or an enabled setting. Check `summary.known` for the count of exact payload matches.
