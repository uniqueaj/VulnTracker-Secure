# Build and Verification Record

## Source

- Input archive: user-provided `asa-assignment.zip`
- Extracted project root: `asa-assignment/`
- `.git/` metadata was intentionally excluded from the deliverable so the user can initialise and push to a fresh repository.
- Existing `notify/package-lock.json` was preserved and its matching `package.json` dependency versions were not changed.

## Changes

- Added shared report link endpoints, database model, token hashing, 24-hour expiry, optional Argon2id password protection, and failed-password lockout.
- Fixed SQL injection, scan ownership checks, JWT algorithm allowlist, hard-coded secrets, credential logging, exception disclosure, and permissive CORS.
- Added authentication and destination allowlisting to the notification service.
- Added Dockerfile, Helm chart, CI workflows, scan runner, findings, remediation plan, and executive summary.

## Verification performed in this environment

| Check | Result |
|---|---|
| Python syntax compilation | Passed |
| Python API tests | 17 passed |
| Node source syntax (`node --check`) | Passed |
| Helm values/workflow YAML parse | Passed |
| Shell syntax for scan script (`bash -n`) | Passed |
| Docker image build | Not run — Docker CLI/daemon unavailable |
| Node unit tests | Not run — npm dependencies were not installed; registry access unavailable |
| Helm lint/template | Not run — Helm CLI unavailable |
| Semgrep / pip-audit / Trivy / Checkov | Not run — scanner tools unavailable |

Python tests were executed against the available Python 3.13 runtime with pytest plugin autoload disabled. The assignment CI is configured to use Python 3.11 and Node 20; that exact CI environment has not been executed here.

## Evidence integrity

The JSON files under `reports/` are `NOT_RUN` markers that explicitly state why scanner output is absent. They are not raw scanner reports, and they do not indicate a clean scan. The CI workflow and `scripts/run-security-scans.sh` are configured to generate and upload actual reports. Replace the markers with raw tool output before final submission.
