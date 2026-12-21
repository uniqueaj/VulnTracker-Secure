# Patched Build Information

## Source and baseline evidence
- Source: the existing VulnTracker project that generated the uploaded scanner reports.
- Baseline reports: user-provided `vulntracker-security-reports.zip`, GitHub Actions run `50740955438`, artifact `17411739523`.
- Raw baseline JSON files are retained under `reports/`; they are not post-remediation results.
- `.git` metadata and local runtime/test artifacts are excluded so the project can be copied into the user's Git repository.

## Remediation changes
- PyJWT upgraded to 2.15.1.
- FastAPI upgraded to 0.168.3 and Starlette pinned to 1.6.0 (FastAPI 0.168.3 requires Starlette >=1.6.0).
- pytest upgraded to 9.0.3 and pytest-asyncio upgraded to 1.5.0. The previous 0.26.0 pin required pytest<9 and conflicted with pytest 9.0.3.
- Docker base changed to an official Python 3.11 slim Bookworm image; apt security upgrades run during build.
- setuptools, wheel, and jaraco.context updated to 84.2.1, 0.48.0, and 6.1.2 in the image build.
- Helm resources use explicit `vulntracker` namespace.
- Helm deployment requires an immutable image digest and uses `imagePullPolicy: Always`.
- Kubernetes secrets are mounted as read-only files; app config supports `SECRET_KEY_FILE` and `NOTIFY_SERVICE_KEY_FILE`.
- CI uses `aquasecurity/setup-trivy@v0.3.1`.
- Checkov scans rendered Kubernetes YAML.
- Added regression tests for secret-file configuration.

## Verification status
- Python API tests: 19 passed in the available runner environment. The upgraded dependency pins were not installed in this environment, so the new pins still require CI verification.
- Python syntax compilation: passed.
- Node.js source/test syntax checks (`node --check`): passed; Node unit tests were not executed.
- Shell syntax (`bash -n scripts/run-security-scans.sh`): passed.
- Docker build, Helm lint/template, and post-remediation scanner runs were not executed here. A fresh GitHub Actions run is required to verify compatibility and actual remaining vulnerability counts. No clean scan or deployment success is claimed.

## CI-only image digest
`helm/ci-values.yaml` contains a deterministic render-only digest fixture so Helm can render and Checkov can inspect generated Kubernetes resources. It is not a real image digest and must never be used to deploy. Production installation requires the digest emitted by the image registry.
