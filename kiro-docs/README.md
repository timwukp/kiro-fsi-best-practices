# Kiro Reference Documentation

These files are local copies of Kiro platform documentation, included for offline reference and to provide stable snapshots for banking teams operating in restricted network environments.

## Source and Freshness

| File | Source URL | Snapshot Date |
|------|-----------|---------------|
| [mcp-configuration.md](mcp-configuration.md) | https://kiro.dev/docs/mcp/configuration/ + https://kiro.dev/docs/enterprise/governance/mcp/ | 2026-10-08 |
| [mcp-security.md](mcp-security.md) | https://kiro.dev/docs/mcp/security/ + https://kiro.dev/docs/mcp/registry/ | 2026-10-08 |
| [mcp-servers.md](mcp-servers.md) | https://kiro.dev/docs/mcp/servers/ | 2026-02-25 |
| [mcp-usage.md](mcp-usage.md) | https://kiro.dev/docs/mcp/usage/ | 2026-10-08 |
| [privacy-and-security.md](privacy-and-security.md) | https://kiro.dev/docs/privacy-and-security/ (data protection, firewalls, VPC endpoints, compliance) | 2026-10-08 |
| [permissions-and-managed-settings.md](permissions-and-managed-settings.md) † | https://kiro.dev/docs/permissions/ + https://kiro.dev/docs/enterprise/governance/permissions/ + https://kiro.dev/docs/enterprise/governance/sign-in/ + https://kiro.dev/docs/hooks/ + https://kiro.dev/docs/custom-agents/ | 2026-10-08 (applicability and minimum versions: 2026-11-19; Kiro CLI measurements on Windows: 2026-11-19 and 2026-11-20; Kiro IDE 1.5.11 measurements on Windows: 2026-11-21; Round 3 measurements (Kiro IDE 1.5.11): 2026-11-27 and 2026-11-28, added 2026-11-28; repeat counts of 2026-11-30 added) |
| [powers.md](powers.md) | https://kiro.dev/blog/introducing-powers/ | 2026-02-25 |
| [skills-cli.md](skills-cli.md) | https://kiro.dev/docs/cli/skills/ | 2026-02-25 |
| [skills-ide.md](skills-ide.md) | https://kiro.dev/docs/skills/ | 2026-02-25 |
| [anthropic-skills-reference.md](anthropic-skills-reference.md) | https://github.com/anthropics/skills | 2026-02-25 |
| [security-governance-features.md](security-governance-features.md) † | https://kiro.dev/changelog/ + https://kiro.dev/changelog/cli/ + https://kiro.dev/docs/enterprise/enterprise-management/ | 2026-11-19; Windows measurements with Kiro IDE and Kiro CLI: 2026-11-19 and 2026-11-20 |
| [agent-runtime-governance.md](agent-runtime-governance.md) ‡ | Original authored guidance (this repo) | 2026-10-08 (version and Enterprise Management notes: 2026-11-19; Windows measurements with Kiro IDE and Kiro CLI: 2026-11-19 and 2026-11-20; Kiro IDE 1.5.11 letter-case note: 2026-11-21; Round 3 letter-case note: 2026-11-27, added 2026-11-28; repeat count of 2026-11-30 added) |
| [mdm-endpoint-enforcement.md](mdm-endpoint-enforcement.md) ‡ | Original authored guidance (this repo) | 2026-11-19; Windows measurements with Kiro IDE and Kiro CLI: 2026-11-19 and 2026-11-20; Round 3 note on an install while a user has Kiro open: 2026-11-28 |
| [intune-deployment.md](intune-deployment.md) ‡ | Original authored guidance (this repo): Windows runbook for Microsoft Intune (Win32 apps, Remediations, managed updates, per-user hooks and steering, pilot checklist) | 2026-11-19; Windows measurements with Kiro IDE and Kiro CLI: 2026-11-19 and 2026-11-20; Round 2 (Windows 11, Kiro IDE 1.5.11): 2026-11-21; Round 3 (re-test with controls): 2026-11-27, re-run batches 2026-11-28, one further run and eight Kiro-window chats run again 2026-11-30 |
| [aws-integration-test-evidence.md](aws-integration-test-evidence.md) ‡ | Original authored guidance (this repo): sanitized results of `security-tests/aws-integration/`, with the test method, the runs and a coverage table | 2026-11-19 and 2026-11-20 (Windows 11, Kiro IDE, Kiro CLI); 2026-11-19 (Windows / Intune and Linux runners); 2026-10-10 (full run with CDK deployment) |
| [mdm-test-evidence.md](mdm-test-evidence.md) ‡ | Original authored guidance (this repo) | 2026-06-04 (historical; notes added 2026-10-08, 2026-10-10 and 2026-11-19); Round 2 section (Windows 11, Kiro IDE 1.5.11, not historical): 2026-11-21; Round 3 section (spec-driven re-test, not historical): 2026-11-27 and 2026-11-28, one further run and eight Kiro-window chats run again 2026-11-30; it opens with the ranked table "What matters most" |
| [chaos-pentest-evidence.md](chaos-pentest-evidence.md) ‡ | Original authored guidance (this repo) | 2026-06-05 (historical; notes added 2026-10-08, 2026-10-10 and 2026-11-19) |

† Compiled, banking-focused reference synthesized from several official pages or the changelogs — not a verbatim snapshot of a single page.
‡ Original guidance authored for this repo (Layer 4 agent runtime governance) — not a snapshot of an external page.

## Deployable configuration

The reference snapshots above describe Kiro behaviour. The deployable files that implement it live outside this folder:

| Folder | Contents |
|--------|----------|
| [`../managed-settings/`](../managed-settings/) | Admin policy `managed-settings.json` (Option A: IAM Identity Center; Option B: external IdP), user `permissions.yaml` template, MCP registry example, deployment paths and validation commands |
| [`../agent-hooks/`](../agent-hooks/) | Hook scripts and the `banking-secure` custom agent |
| [`../mdm/`](../mdm/) | MDM / endpoint scripts that deploy the policy to the official OS paths; Intune detection and remediation wrappers in `mdm/intune/`; example scripts in `mdm/examples/`: a policy-step script for Constrained Language Mode, a check-first Kiro IDE install wrapper and a fragment with the tested inner start line for a wrapper copy (not part of the reference deployment) |
| [`../security-tests/`](../security-tests/) | Chaos harness (`chaos/`), the sandbox-account integration test (`aws-integration/`, environment in [`architecture.md`](../security-tests/aws-integration/architecture.md)) and the Windows client validation kit (`windows-client/`: W2, issue #43; run on a Windows 11 26H2 VM on 2026-11-19 and 2026-11-20) |

## Maintenance

These documents may become outdated as Kiro evolves. To refresh:

1. Visit the source URL listed above
2. Compare with the local copy for changes
3. Update the local file and snapshot date in this table

**Recommended refresh cadence:** Quarterly, or when upgrading Kiro versions.

**Note:** For the latest documentation, always check [kiro.dev/docs](https://kiro.dev/docs/). These local copies are provided as a convenience for teams in air-gapped or restricted environments.
