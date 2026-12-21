# Scanner reports

The four JSON files at the top of this directory are the **raw baseline reports** uploaded from GitHub Actions workflow run `50740955438` (artifact ID `17411739523`).

They were generated before the dependency, Docker, and Helm remediations in this patched project. They are retained for comparison and must not be described as post-fix scan results.

Run `./scripts/run-security-scans.sh` after installing Docker, Helm, Semgrep, pip-audit, Trivy, and Checkov. The script overwrites the top-level JSON files with fresh reports. GitHub Actions uploads them as the `vulntracker-security-reports` artifact even when a scanner reports findings.

`helm/ci-values.yaml` contains a render-only digest fixture for Checkov. **Never deploy with this file.** For a real deployment, set `image.digest` to the immutable digest returned by your container registry.
