# Wrapper-InnerStart-TestedTail.ps1 - example FRAGMENT: the inner start line of a detection or remediation wrapper
# with the call operator and the tail that was tested in the lab.
# Not part of the reference deployment; see README.md in this folder.
#
# THIS FILE IS A FRAGMENT, NOT A SCRIPT TO DEPLOY. It holds one line. That line replaces the line that begins with
# "$argv =" inside the function that starts the staged script in a COPY of a wrapper. It needs the variables of
# that function: $Lockdown (the staged script), $Mode (for example '-Check') and $Options.
#
# THE WRAPPERS IN THIS REPOSITORY ARE UNCHANGED. mdm/intune/Detect-KiroPolicy.ps1, Detect-KiroPolicy-Win32.ps1 and
# Remediate-KiroPolicy.ps1 start the staged script with -File. Their line is:
#   $argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $Lockdown) + $Mode + $Options
#
# Why the fragment exists (Round 3, kiro-docs/mdm-test-evidence.md, table D):
#   - Under one enforced lab App Control policy, configured, signed copies of the two detection wrappers with the
#     inner -File start exited 1 on a correct deploy (T-APPC-08a). Copies with the inner call-operator start
#     exited 0 on it.
#   - With the call-operator start and the tail "; exit $LASTEXITCODE", the lab copies EXITED 0 WHEN THE STAGED
#     SCRIPT COULD NOT START, for the cases tested (requirement APPC-09, FAIL = expectation not met): an unknown
#     switch and a staged file
#     that does not parse gave detection exit 0 and "COMPLIANT"; the remediation wrapper with the unknown switch gave
#     exit 0 and "REMEDIATED ... (0 change(s))" (T-APPC-09a, T-APPC-09b, T-APPC-09d).
#   - The line below has the tail "; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE". It is the inner
#     start line of the lab copies that T-FIX-05a, T-FIX-05b and T-FIX-05c ran (added ID FIX-05n, PASS = expectation
#     met, for the cases tested).
#
# What was tested, and on what (batch 11E, 2026-11-28, one run per test): one Windows 11 Enterprise 26H2
# (Evaluation) lab VM, Kiro IDE 1.5.11, Windows PowerShell (the version was not read in this batch; the same lab
# VM read 5.1 in batch 11A-2, T-POL-08a). Lab copies of the three wrappers with this line, with $Options and the
# expected policy hash set, signed with a self-signed lab certificate (status Valid), started as SYSTEM from a
# scheduled task started from the 32-bit cmd.exe. Each copy was started from outside with the call operator:
#   powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "& '<wrapper copy>'; if ($null -eq $LASTEXITCODE) { exit 1 }; exit $LASTEXITCODE"
# A copy with this line that is itself started with -File was not run. One lab App Control policy enforced (Microsoft's
# "AllowMicrosoft" example policy plus one signer rule for that certificate); ConstrainedLanguage was read at the
# start and at the end of the part. NOT a real Intune tenant.
#   T-FIX-05a, an unknown switch passed to the staged script:
#     Remediations detection: exit 1, "NON-COMPLIANT: lockdown-windows.ps1 -Check exited 1: (no detail)" (with the
#       usual switches: exit 0, "compliant: no drift").
#     Remediation wrapper: exit 1, "FAILED: lockdown-windows.ps1 exited 1: (no detail)".
#     Win32 detection: exit 1, no output; its log holds only "-Check exit=1".
#   T-FIX-05b, a correct deploy, then the user's hook file deleted (Remediations detection and remediation wrapper):
#     detection 0; after the delete detection 1 (the staged script's exit code 3 in the log), remediation 0 with
#     1 change, detection 0. So the exit codes 0 and 3 of the staged script were passed through.
#   T-FIX-05c, the staged script replaced by a signed file that does not parse:
#     Remediations detection: exit 1. Win32 detection: exit 1, no output; its log holds only "-Check exit=1".
#   The copies with the tail "; exit $LASTEXITCODE" gave exit 0 on the same two failing inputs in the same part.
#
# Limits and what was not tested:
#   - Lab copies were tested, not this file and not the shipped wrappers. A copy differed from the copy with the
#     old tail in this one line. The tail text was read back in the Remediations detection copy only.
#   - Win32 detection wrapper: only the failing side was measured. A healthy run and a drift run with this tail were
#     not run. Its log never shows the inner error, and exit 1 with no output would also be the result if that
#     wrapper had not started (the outer start line of the test ends with the same tail).
#   - Remediation wrapper: not run with the file that does not parse, and not run with a failing start while a
#     drift was present.
#   - One kind of drift (one deleted file). One lab policy, one self-signed certificate, SYSTEM and the 32-bit host
#     only, one run per test. Not tested: a copy started from outside with -File, no App Control policy, another
#     policy, AppLocker, the standard user, a 64-bit host, PowerShell 7.
#   - The values of $Mode and $Options are joined into PowerShell code. In the lab they were switch names and
#     hexadecimal hashes. A value with a space, a quote, "$" or ";" was not tested.
#   - A probe outside the wrappers showed for the unknown switch that $LASTEXITCODE was unset after the failed call
#     and that "exit $LASTEXITCODE" then ended the process with 0 (T-APPC-09c). For a file that does not parse this
#     was not read.
#   - For the recommendation "start signed scripts with the call operator" (FIX-05) the expectation was NOT met:
#     its row is FAIL through APPC-09. FIX-05n (lab copies, one run per case, under a lab policy under which Kiro
#     itself did not start) is a measured result for the cases above, not a PASS of that row. Whether it replaces
#     the recommendation FIX-05 is not decided.
#   - Kiro did not start under the enforced lab policy in the one attempt made (T-APPC-11d; the policy has no rule
#     for its signer), and no test measured Kiro running under it. So nothing here is a result for Kiro running
#     under App Control.
#   - Test your own copy on your own devices, also with a deliberately wrong switch name, before you use it.

$argv = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ("& '$Lockdown' $(($Mode + $Options) -join ' '); if (`$null -eq `$LASTEXITCODE) { exit 1 }; exit `$LASTEXITCODE"))
