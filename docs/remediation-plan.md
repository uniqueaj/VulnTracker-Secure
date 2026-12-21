# Remediation Plan and Residual Risk

I used the uploaded GitHub Actions reports as a baseline, then made targeted changes in the same project that generated those reports. The baseline JSON files remain in `reports/` as historical evidence. They are not evidence that the patched project passes; a new CI run is required.

## Changes made against baseline findings

| Area | Change I made | Verification still required |
|---|---|---|
| PyJWT | Upgraded PyJWT from 2.10.1 to 2.15.1 in development and production dependency manifests. | Run pip-audit and JWT authentication regression tests. |
| Starlette / FastAPI | Upgraded FastAPI to 0.168.3 and pinned Starlette 1.6.0, above the baseline's reported fixed version. | Confirm resolver compatibility, run `pip check`, and run the complete API test suite. |
| pytest / pytest-asyncio | Upgraded pytest from 8.3.5 to 9.0.3 and pytest-asyncio from 0.26.0 to 1.5.0. Version 0.26.0 declares `pytest<9`, which conflicted with pytest 9.0.3; 1.5.0 requires `pytest>=8.4`. | Run the test suite in GitHub's Python 3.11 environment. |
| Container OS | Switched to an official Python 3.11 slim Trixie image pinned by registry digest; added OS security upgrades during build. | Rebuild with `--pull` and inspect the new Trivy report. |
| Container Python utilities | Updated wheel to 0.46.3 and jaraco.context to 6.1.2 in the image build. | Verify installed versions and rescan the final image. |
| Helm namespace | Added explicit `vulntracker` namespace metadata to namespaced resources. | Run Helm lint/template and Checkov against rendered Kubernetes YAML. |
| Helm image identity | Chart now requires an immutable image digest; tags are not used for deployment identity. | Replace the CI-only digest fixture with the actual registry digest when deploying. |
| Helm pull policy | Set image pull policy to `Always`. | Confirm rendered deployment policy. |
| Secret delivery | Mounted ExternalSecret-backed Kubernetes Secret as a read-only volume; application reads `SECRET_KEY_FILE` and `NOTIFY_SERVICE_KEY_FILE`. | Test secret volume permissions and application startup in a cluster. |

## Residual risks

| Priority | Residual risk | Why it remains | Effort / compensating control |
|---|---|---|---|
| High | Trivy may still identify new OS vulnerabilities after base-image and package updates. | Scanner databases and distro advisories change; a code change cannot guarantee a clean future scan. | Rebuild on every release, keep base digest current, patch promptly, and review fixed/unfixed status. |
| High | Actual deployment digest is environment-specific. | This repository does not yet publish its own image to GHCR/ECR. `helm/ci-values.yaml` contains a render-only digest fixture and must never be used for deployment. | Build and push the image, capture its immutable registry digest, and pass `--set image.digest=sha256:...` to Helm. |
| High | Webhook DNS rebinding and internal egress remain possible if cluster network controls are weak. | Hostname allowlisting is not a complete network-layer SSRF defence. | Enforce egress restrictions or an egress proxy that blocks loopback, private, link-local, and cloud metadata ranges; pin DNS resolution during connection. |
| High | Login and registration have no shared rate-limit store. | Per-share-link password lockout does not protect all authentication endpoints. | Add gateway/IP/account rate limits and alerting. |
| High | Share token and password are carried in URL path/query. | The assignment requires `/share/{token}` and a password query parameter. URL values can enter browser history or proxy logs. | Disable access logging for share paths and redact query strings at ingress; consider a POST/header exchange flow in a future API revision. |
| Medium | Webhook registry is in memory. | Registrations are lost when the notification process restarts. | Persist registrations in a database with migrations and recovery tests. |
| Medium | SQLite is used for the prototype. | It is not the preferred database for a horizontally scaled production API. | Move to managed PostgreSQL with TLS, backups, restore tests, and connection limits. |
| Medium | Kubernetes secret volume permissions and secret-store integration are cluster-specific. | External Secrets Operator, ClusterSecretStore, workload identity, and IAM are not provisioned by this repository. | Validate least-privilege identity, secret rotation, `fsGroup` access, and failure behavior in staging. |

## Release gates

I would not approve production deployment until:
1. `pip check` and all Python tests pass with the upgraded dependencies.
2. Node tests pass.
3. Docker builds from the pinned base image.
4. A fresh Trivy report is reviewed and no unresolved HIGH/CRITICAL finding is silently ignored.
5. A fresh Checkov report is reviewed; any skip must be documented with a specific reason.
6. Helm lint/template passes with a real deployment digest and target namespace.
7. A staging deployment proves secret-file access, TLS, NetworkPolicy, persistence, probes, and notification connectivity.
