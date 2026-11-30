# MDM examples

Small example scripts, and one script fragment, that are **not** part of the reference deployment. They are not covered by the test suites in
[`../tests/`](../tests/) and are not used by the Intune wrappers in [`../intune/`](../intune/).

## `Deploy-KiroPolicy-CLM.ps1`

A minimal script for the **policy step** of a custom Microsoft Intune Win32 app: it copies a packaged
`managed-settings.json` to `C:\ProgramData\Kiro\managed-settings.json` and locks the file.

It uses no .NET types, no `Add-Type` and no `New-Object` (only `Get-Content -Encoding Byte`, `ConvertFrom-Json`,
`Copy-Item`, `icacls.exe` and `Get-FileHash`). So it also runs when Windows PowerShell is in **Constrained Language
Mode**, which App Control for Business or AppLocker script enforcement turns on for scripts the policy does not trust.

**It is not a replacement for [`../lockdown-windows.ps1`](../lockdown-windows.ps1).** The reference script also hardens
the ownership and ACL of the folder, checks for symbolic links and junctions at the target paths, writes each file as a new file in an
administrators-only work folder, checks the policy against the documented schema rules (for example it refuses an
`allow` rule), deploys the hooks, sets `UpdateMode` and stages its sources for the Intune wrappers. This example does
none of that. Because it stages nothing, the wrappers in `../intune/` cannot be used with it. Use it only where the
reference script cannot run, and only as a starting point for your own script.

### What it does

1. Checks the packaged file: no UTF-8 BOM, not UTF-16, parses as JSON.
2. Removes the deny entry for `BUILTIN\Users` from the deployed file, if there is one (the entry also stops a write by
   SYSTEM).
3. Copies the packaged file unchanged.
4. Locks the file: owner Administrators, no inheritance, SYSTEM and Administrators Full, Users Read, and a deny entry
   for Users (delete, write, append, write attributes).
5. Verifies that the deployed file has the same SHA-256 as the packaged file and starts with `{`.

When it starts in a 32-bit host, it starts itself again in the 64-bit Windows PowerShell. It writes a log to
`C:\Windows\Temp\kiro-policy-deploy.log`. After an error it tries to put the deny entry back.

### Package and install command

Package two files in one folder: `Deploy-KiroPolicy-CLM.ps1` and your `managed-settings.json` (UTF-8 without BOM).

Validate the policy file **before** you package it, because this example does not check the policy rules:

```powershell
powershell -ExecutionPolicy Bypass -File mdm\lockdown-windows.ps1 -DryRun -Strict -SettingsPath <path>\managed-settings.json
```

`-DryRun` changes nothing and needs no administrator rights. Exit 0 means the file passed; exit 2 means it was refused.

Install command of the Win32 app (install behaviour: System), as in the script header:

```
%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File Deploy-KiroPolicy-CLM.ps1
```

### Exit codes

| Exit code | Meaning |
|-----------|---------|
| 0 | The policy file is deployed, locked and verified |
| 2 | The packaged file is invalid (UTF-8 BOM, UTF-16, or not JSON) |
| 4 | Write or ACL error |
| 5 | Verification failed (hash or first byte) |

### What was measured

Environment for every row: Windows 11 Enterprise 26H2 VM, 2026-11-21, Kiro IDE 1.5.11 installed, Windows PowerShell 5.1,
the script unsigned, emulated Intune context (a SYSTEM scheduled task started from the 32-bit `cmd.exe`; **not a real
Intune tenant**). **One run per row.** Constrained Language Mode came from one lab App Control for Business policy
(built from Microsoft's "AllowMicrosoft" example policy, with script enforcement on). The language mode is taken from
the script's own log.

| ID | Language mode | Case | Measured |
|----|---------------|------|----------|
| R2-61 | FullLanguage (the App Control policy not enforced) | Update with changed content over the locked file | Exit 0 |
| R2-61 | FullLanguage | Packaged file with a UTF-8 BOM | Refused, exit 2 |
| R2-65 | ConstrainedLanguage | Update with changed content over the locked file | Exit 0; hash equals the packaged file; first byte `7B`; deny entry present |
| R2-65 | ConstrainedLanguage | A second update with other content | Exit 0 |
| R2-65 | ConstrainedLanguage | Packaged file with a UTF-8 BOM | Refused, exit 2 |
| R2-81 | ConstrainedLanguage | First deploy (no policy file on the device) | Exit 0; hash equals the packaged file; first byte `7B`; deny entry present |

**Round 3 (batch 11C2, 2026-11-28; the same lab VM and a lab policy of the same construction, built again in each
batch with a new self-signed lab certificate; one counted run per row; not a real Intune tenant).** The lab policy was enforced, and ConstrainedLanguage was read by an unsigned one-line script directly
before and after each row and at the end of the part.

| Test | Case | Measured | Control |
|------|------|----------|---------|
| T-APPC-05a | Update (v1 to v2) over the locked file; the script unsigned, called with the call operator from an unsigned job script | Exit 0; hash equals the packaged file; first byte `7B`; deny entry present; the script's log shows ConstrainedLanguage | T-APPC-04a: a script for the same step that uses .NET method calls ended with exit 4 and left v1 in place |
| T-APPC-06a | Packaged file with a UTF-8 BOM | Refused, exit 2; the deployed file kept its hash | T-APPC-05a |

- **Remedy run in the lab, one run, under a lab policy under which Kiro itself did not start** (recommendation row
  FIX-06: T-APPC-05a, T-APPC-06a): under the enforced lab policy the unsigned script updated the deployed policy file
  and refused a packaged file with a BOM. "Remedy run" means that the recommended action itself was run and gave the
  intended result, in the runs named. Round 3 was produced and reviewed with one AI system; as of 2026-11-30 no person
  has read its results line by line.
- **Not run in Round 3:** a first deploy under the enforced policy. It rests on R2-81 (one run).
- Limits of T-APPC-06a: against its control the packaged file differs in the BOM and in the content, and exit 2 is
  also the script's code for UTF-16 and for invalid JSON; the reason is in the script's log only.

### Limits and what was not tested

- **Not run in a real Intune tenant.** Scheduling, status and error codes in the portal, retries and the Intune
  Management Extension were not tested.
- **One lab App Control policy.** Your App Control or AppLocker policy may behave differently. AppLocker script rules
  were not tested. A signed copy of this script and an allow rule by path or hash were not tested.
- **Header comment.** The file here differs from the script that was run in the lab only in its first comment lines (the description at the top). The code is the same.
- **The file check is small.** The script checks the first bytes and that the file parses as JSON. It does not check
  strict UTF-8 validity, and it does not check the Kiro policy rules. Validate the file with
  `lockdown-windows.ps1 -DryRun -Strict` before you package it (command above).
- Not run with this script: a first deploy in FullLanguage, a repeat with identical content, a UTF-16 file, exit
  codes 4 and 5, a write while Kiro has the policy file open, and PowerShell 7.
- These rows show the file on disk. Whether Kiro loads a file deployed by this script was not tested.
- The results are for this script as it is in this folder. Test your own copy again after any change.

## `Install-KiroIde-CheckFirst.ps1`

> **WARNING: example only.** It starts whatever file is at the path you enter, as the account that runs it. It has no
> check that the file exists or is the vendor's installer:
> no signature check and no hash check. Do not deploy it unedited. Keep the installer in a folder that only
> administrators and SYSTEM can write to (who can write to that folder was not tested). Not tested: its exit code when
> the installer cannot be started; treat exit code 0 as possible in that case.

A small wrapper for the **Kiro IDE installer step**: it looks for a running Kiro before it starts the installer.

1. If a process named `Kiro` exists on the device, it prints
   `Kiro is running (<n> processes); not starting the installer` and ends with **exit code 1618**. The installer is
   not started. Tested was one case only: Kiro of one standard user in the console session (T-FIX-01a). Processes
   of another user or in another session were not tested.
2. Otherwise it starts the system-wide installer with
   `/VERYSILENT /SP- /SUPPRESSMSGBOXES /NORESTART /MERGETASKS=!runcode /LOG="<log file>"`, waits for it and ends with
   the installer's exit code.

**Why.** In the lab, the installer run while a signed-in user had Kiro open ended with exit code 5 and left a
reduced install folder, and the installer's "currently running" stop did not come (Round 3, tests T-INST-11a, T-INST-12a
and T-INST-13a in [`../../kiro-docs/mdm-test-evidence.md`](../../kiro-docs/mdm-test-evidence.md#round-3-spec-driven-re-test-windows-11-kiro-ide-1511-2026-11-27-and-2026-11-28)).
They were measured with a Windows restart pending. In a further run on 2026-11-30, exit code 5 and an install folder
reduced from 6,401 to 596 files were also measured in one run with none of six read signs of a pending Windows
restart present, with a new local standard user, on Windows build 26300.9974 (earlier runs: 26300.9457)
(T-INST-11b). No cause is shown: that run differs from the earlier ones in about ten things, not one, so the pending
restart is not isolated as a factor. The requirement behind the upgrade rows (INST-11) is PASS (expectation met)
since that run; INST-13 has no verdict (owner, session and start method were not separated).
In a re-run on 2026-11-28 the same was measured for Kiro IDE 1.5.11 installed over 1.5.11: exit code 5, and the
install folder went from 6,432 to 614 files (T-INST-14a; with Kiro not running: exit code 0, T-INST-14b).

**Evidence grade of the recommendation.** "Check for a running Kiro before the installer starts": **remedy run in
the lab, one run** (recommendation row FIX-01: T-FIX-01a, T-FIX-01b), for the tested text and with the limits below.
"Stop Kiro before an install or an upgrade" as a whole (row FIX-22): **premise observed in the lab (INST-10, INST-14,
INST-08)**.
FIX-22: expectation met. A Windows restart was pending in the INST-10 run; the one run with Kiro stopped and none of
six read signs of a pending Windows restart present was on the folder that a failed upgrade had left. Kiro was stopped
by force by the test harness. Until the further run on 2026-11-30 the row had no verdict. The row is a
pattern over runs that differ in several respects, not a cause.

### Package and start

Edit the two values in the line marked `EDIT`: the **full path** of the system-wide Kiro IDE installer, and the log
file inside `/LOG="..."` (its folder must exist). In the lab the installer was named by its full path and was in
another folder than the script. A relative path, `$PSScriptRoot` and an installer packaged next to the script were
not tested.

The start that was tested for the lab text, as SYSTEM from a 32-bit host:

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script file>
```

### Exit codes

| Exit code | Meaning |
|-----------|---------|
| 1618 | A process named `Kiro` exists. The value is chosen by this script. Measured once (T-FIX-01a): exit code 1618, the installer log that the text names not written, 6,401 files in the install folder before and after (see "What was measured" below) |
| 0 | Measured once (T-FIX-01b): the installer file was present, Kiro was stopped, the installer ran and ended with exit code 0. **Not tested:** what the script returns when the installer file is missing or cannot be started. Treat the exit code in that case as unknown, and 0 as possible: nothing in the script checks that the installer started before its last statement, `exit $p.ExitCode`, and a command line that ended with `exit $LASTEXITCODE` ended with exit code 0 after the call before it had failed (T-APPC-09c). Do not read 0 as proof of an install: check the version of `Kiro.exe` |
| other | The exit code of the installer. **Not measured through this script.** With the installer started directly the lab saw 1 when the `/LOG=` folder did not exist (T-INST-03a) and 5 when a user's Kiro was open (T-INST-11a; this script is meant to avoid that case). With the installer started directly and a Kiro that ran as SYSTEM the lab saw 1 (T-INST-08a, T-INST-13b); this script with a Kiro that runs as SYSTEM was not tested: treat the result as unknown |

### What was measured

Environment for both rows: one Windows 11 Enterprise 26H2 (Evaluation) lab VM, 2026-11-27, Kiro IDE 1.4.236
installed, the installer is the Kiro IDE 1.5.11 system-wide build, Windows PowerShell in FullLanguage mode (the
version was not read in this batch; the same lab VM read 5.1 in batch 11A-2, T-POL-08a), the lab text (see the
differences below) run as SYSTEM from a scheduled task started from the 32-bit `cmd.exe`; **not a real Intune
tenant**. **One run per row. A Windows restart was pending on the device in both rows.** Before T-FIX-01b the test
harness stopped Kiro by force; Kiro was not closed by a user.

| Test | State | Measured | Control |
|------|-------|----------|---------|
| T-FIX-01a | Kiro open in the standard user's console session (17 `Kiro.exe` processes, none owned by SYSTEM) | Exit code 1618. The install folder had 6,401 files before and after. The user's Kiro processes kept running with the same process IDs. The installer log file that the text names did not exist before and after (the log folder was listed). That the installer was not started follows from these three reads; it is not a check of its own | T-FIX-01b |
| T-FIX-01b | The same device, Kiro stopped | Exit code 0; `Kiro.exe` has version 1.5.11 | T-FIX-01a |

### Limits and what was not tested

- **Not run in a real Intune tenant.** What Microsoft Intune does with exit code 1618 (status, retry) was not
  measured. Check the return codes of your Win32 app; see
  [`../../kiro-docs/intune-deployment.md`](../../kiro-docs/intune-deployment.md#round-3-install-upgrade-and-uninstall-while-a-user-has-kiro-open).
- **The file here is not the text that was run, and it was not run in this form.** It differs in three ways: the
  installer path is a placeholder that you replace by a full path (the tested text held the full path of the lab's
  installer file, in another folder than the script); the log file name inside `/LOG="..."` is another one (the
  tested text held another file name in `C:\Windows\Temp`); and the statements are on separate lines with comment
  lines between them (the tested text was one line). The six statements, their order and the installer switches
  are those of the tested text.
- **The check and the start of the installer are two steps.** A Kiro that starts between them is not covered. Not
  tested.
- The script does not check that the installer file exists or that the installer started, and it does not check
  the signature or the hash of the file. The case "installer file not found" (also: the placeholder path not edited)
  was not tested: treat its exit code in that case as unknown, and exit code 0 as possible (see the exit-code table).
  Check the package, and check the version of `C:\Program Files\Kiro\Kiro.exe` after the install with your
  detection rule. Advice, not tested (premise observed in the lab: `Kiro.exe` was present before and after the
  failed upgrade, T-INST-11a): for an upgrade use a rule on the file version, not on the presence of `Kiro.exe`.
- It calls methods of a .NET process object. Constrained Language Mode (App Control or AppLocker script enforcement)
  was not tested with this script.
- Tested was Kiro of one standard user in the
  console session, none owned by SYSTEM (T-FIX-01a). A Kiro that runs as SYSTEM, and a device where another product
  uses that process name, were not tested.
- Not tested: a start from 64-bit PowerShell (`Sysnative`), PowerShell 7, other Kiro versions, ARM64, the per-user
  build, and an uninstall.
- The results are for the text that was run in the lab, not for this file (see the differences above). Test your own
  copy before use and again after any change.

## `Wrapper-InnerStart-TestedTail.ps1`

A **fragment**, not a script to deploy: one line, the inner start of a detection or remediation wrapper with the call
operator and the tail that was tested in the lab. **The wrappers in [`../intune/`](../intune/) are unchanged**; they
start the staged script with `-File`.

The line replaces the line that begins with `$argv =` in a **copy** of a wrapper:

```powershell
$argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ("& '$Lockdown' $(($Mode + $Options) -join ' '); if (`$null -eq `$LASTEXITCODE) { exit 1 }; exit `$LASTEXITCODE"))
```

The inner command line that the fragment builds (the command line of the inner process itself was not captured in
a test; the wrapper names `powershell.exe` by its full path):

```
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '<staged script>' <mode> <options>; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE"
```

**Why.** Under one enforced lab App Control policy, configured, signed copies of the two detection wrappers with the
inner `-File` start exited 1 on a correct deploy (T-APPC-08a). Copies with the inner call-operator start and the tail
`; exit $LASTEXITCODE` reported it as compliant, but they **exited 0 when the staged script could not start**, for the
cases tested (requirement APPC-09, FAIL = expectation not met): detection "COMPLIANT" for an unknown switch and for a staged file that does
not parse, and "REMEDIATED ... (0 change(s))" from the remediation wrapper for the unknown switch (T-APPC-09a,
T-APPC-09b, T-APPC-09d). The line above is the inner start line of the lab copies that T-FIX-05a, T-FIX-05b and
T-FIX-05c ran.

### What was measured

Environment for all rows: one Windows 11 Enterprise 26H2 (Evaluation) lab VM, 2026-11-28 (batch 11E of Round 3),
Kiro IDE 1.5.11, Windows PowerShell (the version was not read in this batch; the same lab VM read 5.1 in batch
11A-2, T-POL-08a). Lab copies of the three wrappers with `$Options` and the expected policy hash set, signed with a
self-signed lab certificate, run as SYSTEM from a scheduled task started from the 32-bit `cmd.exe`. Each copy was
started from outside with the call operator:
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '<wrapper copy>'; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE"`.
A copy with this line that is itself started from outside with `-File` was not run. One lab App Control policy enforced; ConstrainedLanguage was read at the start and at the end of the part.
**Not a real Intune tenant. One run per row.** "Old tail" is `; exit $LASTEXITCODE`; "new tail" is the line above. An
old-tail copy and its new-tail copy differ in that one line.

| Test | Input | Old tail | New tail |
|------|-------|----------|----------|
| T-APPC-09a (FAIL), T-FIX-05a | An unknown switch passed to the staged script. Remediations detection | Exit 0, "COMPLIANT" | Exit 1, "NON-COMPLIANT: lockdown-windows.ps1 -Check exited 1: (no detail)" |
| T-APPC-09a (FAIL), T-FIX-05a | The same. Win32 detection | Exit 0, "Kiro policy compliant" | Exit 1, no output |
| T-APPC-09d (FAIL), T-FIX-05a | The same. Remediation wrapper, on a correct deploy | Exit 0, "REMEDIATED ... (0 change(s))" | Exit 1, "FAILED: lockdown-windows.ps1 exited 1: (no detail)" |
| T-APPC-09b (FAIL), T-FIX-05c | The staged script replaced by a signed file that does not parse. Remediations detection | Exit 0, "COMPLIANT" | Exit 1 |
| T-APPC-09b (FAIL), T-FIX-05c | The same. Win32 detection | Exit 0, "Kiro policy compliant" | Exit 1, no output |
| T-FIX-05b | A correct deploy, then the user's hook file deleted. Remediations detection and remediation wrapper | not repeated in this batch (batch 11C2, T-APPC-08a: detection 1, remediation 0, detection 0) | Detection 0; after the delete: detection 1 (the staged script's exit code 3 in the log), remediation 0 with 1 change, detection 0 |

- **A measured result (FIX-05n), for the cases tested; whether it replaces the recommendation FIX-05 is not decided.
  Lab copies, under a lab policy under which Kiro itself did not start:** the new tail gave exit 1 where the staged script could not start, and passed the exit codes 0 and 3 of the
  staged script through (added ID FIX-05n, PASS = expectation met).
- **Premise observed in the lab (APPC-07, APPC-08) for the start form; expectation not met for the recommendation
  row.** The row "under App Control, start signed scripts with the call operator" (FIX-05) is FAIL through APPC-09.
  Do not use the old tail. FIX-05n is a measured result, not a PASS of
  that row.

### Limits and what was not tested

- Lab copies were tested, not this file and not the shipped wrappers. The tail text was read back in the Remediations
  detection copy only.
- **Win32 detection wrapper: only the failing side was measured.** A healthy run and a drift run with the new tail
  were not run. Its log never shows the inner error, and exit 1 with no output would also be the result if that
  wrapper had not started (the outer start line of the test ends with the same tail).
- Remediation wrapper: not run with the file that does not parse, and not run with a failing start while a drift was
  present.
- One kind of drift (one deleted file). One lab policy, one self-signed certificate, SYSTEM and the 32-bit host only.
  Not tested: a new-tail copy started from outside with `-File`, no App Control policy, another policy, AppLocker,
  the standard user, a 64-bit host, PowerShell 7.
- The values of `$Mode` and `$Options` are joined into PowerShell code. In the lab they were switch names and
  hexadecimal hashes. A value with a space, a quote, `$` or `;` was not tested.
- A probe outside the wrappers showed, for the unknown switch only, that `$LASTEXITCODE` was unset after the failed
  call and that `exit $LASTEXITCODE` then ended the process with 0 (T-APPC-09c).
- How Microsoft Intune starts a detection or remediation script, and what it shows for these exit codes, was not
  measured.
- Test your own copy on your own devices, also with a deliberately wrong switch name, before you use it. Rows and
  limits: [`../../kiro-docs/mdm-test-evidence.md`](../../kiro-docs/mdm-test-evidence.md#d-app-control-script-enforcement-and-constrained-language-mode-batches-11c2-11c3-and-11e),
  table D.
