# Security scan report status

These report files are intentionally marked `NOT_RUN` because the authoring environment did not have Docker, Semgrep, pip-audit, Trivy, or Checkov available. They are execution markers, **not raw scanner output and not evidence of a clean scan**.

Run `./scripts/run-security-scans.sh` after installing the tools and Docker. It replaces these markers with raw JSON output from:

- `sast.semgrep.json`
- `sca.pip-audit.json`
- `container.trivy.json`
- `iac.checkov.json`

The GitHub Actions workflow also runs the scans and uploads the JSON files as a workflow artifact. Review all results and update `docs/findings.md` before treating the assessment as complete.
