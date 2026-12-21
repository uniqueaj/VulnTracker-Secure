#!/usr/bin/env bash
# Execute all required security scan categories and retain machine-readable reports.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p reports
failed=0

run_scan() {
  local label="$1"
  shift
  echo "==> ${label}"
  "$@"
  local status=$?
  if [ "$status" -ne 0 ]; then
    echo "WARNING: ${label} returned exit code ${status}"
    failed=1
  fi
}

if ! command -v semgrep >/dev/null 2>&1; then
  echo "semgrep is required (pip install semgrep)" >&2
  exit 2
fi
if ! command -v pip-audit >/dev/null 2>&1; then
  echo "pip-audit is required (pip install pip-audit)" >&2
  exit 2
fi
if ! command -v trivy >/dev/null 2>&1; then
  echo "trivy is required (see https://aquasecurity.github.io/trivy/)" >&2
  exit 2
fi
if ! command -v checkov >/dev/null 2>&1; then
  echo "checkov is required (pip install checkov)" >&2
  exit 2
fi
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required for the container scan" >&2
  exit 2
fi
if ! command -v helm >/dev/null 2>&1; then
  echo "Helm is required to render the IaC chart" >&2
  exit 2
fi

run_scan "SAST: Semgrep" semgrep scan --config p/python --config p/owasp-top-ten --severity ERROR --error --json --output reports/sast.semgrep.json app notify/src
run_scan "Python dependency scan: pip-audit" pip-audit -r requirements.txt --format json --output reports/sca.pip-audit.json
run_scan "Build image for Trivy" docker build --pull -t vulntracker-api:assignment .
run_scan "Container scan: Trivy" trivy image --severity CRITICAL,HIGH --exit-code 1 --format json --output reports/container.trivy.json vulntracker-api:assignment
run_scan "Render Helm chart for policy scan" bash -c 'helm template vulntracker helm --namespace vulntracker --values helm/ci-values.yaml > reports/helm-rendered.yaml'
run_scan "IaC scan: Checkov" bash -c 'checkov -f reports/helm-rendered.yaml --framework kubernetes -o json > reports/iac.checkov.json'

echo "Reports written under reports/."
exit "$failed"
