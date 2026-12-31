# <sub>FinchAudit for Windows</sub>

<sub>FinchAudit checks Windows systems for the Umber Finch component in Claude Desktop. It reads installed archives, cached installers, local logs and saved settings, then writes HTML and JSON reports. It does not launch Claude, modify the installation or upload results.</sub>

<sub>**Keep reports private.** They can contain computer names, user profile paths and installation details. Use an authorized account and store results outside this repository.</sub>

## <sub>Requirements</sub>

<sub>Save `FinchAudit.py` in a trusted, writable folder. Open PowerShell in that folder. The script runs with Python 3.10 or later and uses the built-in Windows PowerShell for inventory. No extra Python packages are needed. Use a standard account first. On managed machines, use elevated access only if authorized.</sub>

## <sub>Run a scan</sub>

```powershell
python -I .\FinchAudit.py
```

<sub>If your machine uses the Windows Python launcher, substitute `py -3 -I` for `python -I`. The default scan walks accessible fixed drive letters, including accessible profiles. It writes timestamped HTML and JSON files to `FinchReports` under the current directory. Open the HTML locally. The JSON file contains the same evidence for automated review. Both include computer and file names. Protect them as local system inventory.</sub>

<sub>For a faster check of common current-user and machine Claude folders after an update, run</sub>

```powershell
python -I .\FinchAudit.py --quick
```

<sub>To select folders and an output location, run</sub>

```powershell
python -I .\FinchAudit.py --root "D:\Applications" --root "D:\Users" --out ".\Reports"
```

<sub>Replace the example paths with your local folders. Windows inventory always refers to the running PC. Add `--no-windows` for a mounted offline volume or to skip Windows PowerShell. This is recorded as a coverage gap. Use `--help` for all options.</sub>

## <sub>Cleanup and recovery</sub>

<sub>`FinchCleanup.py` is a standalone companion for Windows and Python 3.10+. It checks only the current user's standard AnthropicClaude installation. It writes timestamped HTML and JSON reports on each run. Keep both private.</sub>

1. <sub>Preview in a regular PowerShell terminal under the account that installed Claude.</sub>

   ```powershell
   python -I .\FinchCleanup.py
   ```

2. <sub>If the registered build is affected, update Claude through an approved source first. Close Claude and any updaters. Preview again and check which items are eligible. To move eligible items, run</sub>

   ```powershell
   python -I .\FinchCleanup.py --apply
   ```

3. <sub>Open the report in `FinchReports` or specify a separate directory with `--out`. Keep the quarantine ID for recovery. Rerun FinchAudit after cleanup.</sub>

<sub>The script moves entire older version folders and obsolete full NuGet packages only when the embedded binary matches the known SHA-256. It preserves current and newer versions, packages referenced by RELEASES, unknown hashes, logs, settings and user data. It requires a recognized registration for quarantine and refuses changes in elevated terminals. Close any process named Update or Squirrel before applying. Avoid running installers during cleanup.</sub>

<sub>Quarantine retains files under `%USERPROFILE%\AppData\Local\FinchQuarantine`. A full disk scan can still detect them there. Quarantine does not disable the current build, permanently erase data or repair an application archive.</sub>

<sub>For recovery, close Claude and replace the fictional ID below with the quarantine ID printed in the report. Restore only trusted, unchanged quarantine contents. Restoring returns the affected files and will not overwrite an existing destination.</sub>

```powershell
python -I .\FinchCleanup.py --restore 20000101-000000-000000
```

<sub>Cleanup returns 0 when finished, 10 when review is needed, and 1 or 2 on execution or argument errors. Check each result row for partial moves. If interrupted, compare pending items with the quarantine folder before restoring. Run `python -I test_cleanup.py` to test with synthetic files in a temporary directory.</sub>

## <sub>Read the evidence</sub>

- <sub>**Known copy** means the SHA-256 matches the 191,337-byte module verified locally inside Claude Desktop 19.39161.4 and 19.39161.7. Multiple paths may contain identical bytes. A cached installer can survive an update.</sub>
- <sub>**Unverified candidate** means the scanner found the module name with an unfamiliar digest. A different build may use different bytes. Compare the path with the installed version under Windows inventory.</sub>
- <sub>**ASAR hash** checks the module against its archive's own metadata. A match does not establish a trusted publisher.</sub>
- <sub>**Worker start** counts matching log lines. Repeated lines can describe the same event. A saved OFF value applies only to its timestamp. Filenames, generic device checks and settings alone cannot establish that the module ran or sent data.</sub>
- <sub>**Coverage gaps** include access denials, skipped Windows checks, damaged packages and size limits. Up to 25 example paths per reason appear in the report. Links and offline placeholders have separate skip counts.</sub>

<sub>The scanner reads archive indexes and selected entries in memory. It does not launch Claude or extract executable files. It checks Electron ASAR, ZIP, NuGet, MSIX, AppX, VSIX, selected ZIP-compatible executable installers, Claude-related scripts and native binaries, feature cache, state filenames and application logs. It checks Windows registration, processes, services, startup commands, scheduled tasks and 30 days of selected Application events. It cannot rule out unknown variants or recover deleted evidence. It does not inspect every byte, process memory, network history or server records.</sub>

## <sub>Fictional example</sub>

<sub>Suppose an old installer under `D:\Demo\packages` contains an entry called `resources/umber-finch.bin` with an unfamiliar digest. A summary excerpt could look like this.</sub>

```json
{
  "known": 0,
  "unverified": 1,
  "worker_start_lines": 0,
  "issues": 0,
  "exit_code": 10
}
```

<sub>This example calls for reviewing the archived installer. It provides no evidence of a worker starting or transmitting data. An installed copy and a cached package may contain the same bytes.</sub>

## <sub>Tests</sub>

<sub>Run `python -I test_finchaudit.py` from the directory containing the script. Tests use synthetic data in memory and do not scan the host.</sub>

## <sub>Automation</sub>

<sub>Read `$LASTEXITCODE` immediately after Python exits. The same value is in `summary.exit_code` in a successful report.</sub>

| <sub>Code</sub> | <sub>Meaning</sub> |
|---|---|
| <sub>0</sub> | <sub>No review flags or recorded gaps within scope</sub> |
| <sub>10</sub> | <sub>Findings need review</sub> |
| <sub>20</sub> | <sub>Coverage gaps, no review flags</sub> |
| <sub>30</sub> | <sub>Findings and coverage gaps</sub> |
| <sub>1 or 2</sub> | <sub>Execution or argument error. Check the console</sub> |

<sub>A review flag may reflect a code reference, a log entry, a state file or an enabled setting. Check `summary.known` for the count of exact payload matches.</sub>
