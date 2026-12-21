# Release validation — 1.0.0

Released 21 December 2026. Features and changes are documented in the
[changelog](../CHANGELOG.md). The [evaluation report](EVALUATION.md) describes the
test methods, measured results and limitations.

## Validation results

| Check | Result |
|---|---|
| Backend, agent and dashboard suites in the development test environment | 64, 71 and 15 tests passed, respectively |
| Lint, type checks and migrations in that environment | Passed |
| End-to-end verification through Caddy TLS | 43/43 checks passed |
| Simulated-agent load, detection, recovery and storage experiments | Executed; raw data in `evaluation/results/workspace/` |
| Ubuntu 24.04 container agent validation | Installer, journal ingestion, brute-force alerts, posture, recovery and uninstaller exercised |
| Full systemd sandbox enforcement on a booted VM | Not verified |
| Windows Compose and browser certificate trust for 1.0.0 | Not recorded in the evaluation results |
| Initial GitHub Actions run (21 December 2026) | Agent, frontend and Compose passed; backend pytest failed; E2E skipped |

GitHub CI results are available under [Actions](https://github.com/surajshukla-hub/CloudGuard/actions).
The [deployment verification checklist](ACCEPTANCE.md) provides steps to reproduce local checks.

## Further work

- Validate the agent under systemd on a booted Ubuntu VM.
- Repeat load and overhead measurements across additional environments.
- Consider per-key rate limits, capability bounding, an audit-log viewer and notifications.
