# Security Findings — VulnTracker

## Assessment scope and evidence

I reviewed the VulnTracker source, Python dependency manifests, Docker image definition, Helm chart, notification service, and the actual scanner artifact uploaded from GitHub Actions.

The uploaded baseline artifact is from workflow run `50740955438` (artifact ID `17411739523`). The four JSON files in `reports/` are the **raw pre-remediation baseline reports** from that run. They are preserved as evidence; they are not post-patch scan results.

## Baseline scanner summary

| Scan | Baseline result | Interpretation |
|---|---:|---|
| Semgrep SAST | 0 findings | No findings were emitted by the selected Semgrep rules. This does not prove the source is free of vulnerabilities. |
| pip-audit SCA | 38 advisory records / 25 unique advisory IDs | Affected direct packages: PyJWT 2.10.1, Starlette 0.46.2, and pytest 8.3.5. |
| Trivy container | 10 CRITICAL / 140 HIGH records; 74 unique vulnerability IDs | Findings affected Debian 12 OS packages and Python packages including PyJWT, Starlette, wheel, and jaraco.context. |
| Checkov IaC | 88 passed / 7 failed | Seven failed checks: namespace, immutable image digest, pull policy, and secret handling. |

## Prioritised findings

| ID | Detector | Severity | Component | Application-specific impact | Remediation status |
|---|---|---:|---|---|---|
| VT-01 | Manual review | Critical | Starter API search | Unsafe SQL construction could expose another customer's vulnerability records through crafted search input. | Remediated in application code; regression test included. |
| VT-02 | Manual review | High | Starter API scan routes | Missing owner checks could expose scan details, CVEs, affected components, and remediation notes across tenants. | Remediated with owner-scoped queries. |
| VT-03 | Manual review | Critical | API and notification configuration | Embedded signing/service credentials could allow forged sessions or unauthorised notification calls. | Replaced with runtime secrets and External Secrets Operator. |
| VT-04 | Manual review | High | JWT validation | Accepting unsafe JWT algorithms could undermine the API authentication boundary. | Restricted verification to HS256. |
| VT-05 | Manual review | High | Share-link feature | Share URLs are bearer credentials; predictable tokens, plaintext token storage, weak passwords, or missing expiry could expose sensitive scan details. | Random 256-bit token, SHA-256 digest at rest, 24-hour expiry, Argon2id password hash, lockout, owner check, no-store response. |
| VT-06 | Manual review | High | Notification webhook service | Unauthenticated webhook administration and arbitrary outbound destinations could allow notification abuse and SSRF into internal services. | API keys, HTTPS host allowlist, no redirects, bounded body, generic errors. Residual DNS rebinding/egress risk remains. |
| VT-07 | pip-audit SCA | High | PyJWT 2.10.1 | JWT parser and verifier defects could affect authentication decisions or token validation. | Upgraded to PyJWT 2.15.1; rerun pip-audit to confirm. |
| VT-08 | pip-audit SCA | High | Starlette 0.46.2 | Request parsing, URL/path validation, or resource exhaustion defects could affect API availability and request routing. | Upgraded FastAPI and pinned Starlette 1.6.0; rerun pip-audit and tests. |
| VT-09 | pip-audit SCA | High | pytest 8.3.5 | Vulnerable test tooling can affect CI isolation and test execution; it is not part of the production runtime image. | Upgraded pytest to 9.0.3 and pytest-asyncio to 1.5.0 to resolve the pytest<9 constraint in the old plugin; rerun pip-audit. |
| VT-10 | Trivy container | Critical/High | Debian 12 OS packages | Vulnerable OS libraries (including GnuTLS, Kerberos, SQLite, Perl and libc packages) increase risk of compromise or denial of service if reachable through the API/container runtime. | Moved to a digest-pinned Python 3.11 slim Trixie base and added OS security upgrades; rerun Trivy. |
| VT-11 | Trivy container | High | wheel 0.45.1 and jaraco.context 5.3.0 | Vulnerable packaging utilities are present in the image and expand the installed software attack surface. | Updated wheel to 0.46.3 and jaraco.context to 6.1.2 in the image build; rerun Trivy. |
| VT-12 | Checkov IaC | High | Helm namespace metadata | Workloads and services rendered into the default namespace weaken environment isolation and make policy boundaries less explicit. | Explicit `vulntracker` namespace added to namespaced resources. |
| VT-13 | Checkov IaC | High | Helm image reference | Mutable tags can cause a deployment to pull different bytes under the same tag, undermining reproducibility and incident response. | Chart now requires an immutable registry digest. CI uses a clearly labelled render-only fixture; deployment must supply the real digest. |
| VT-14 | Checkov IaC | Medium | Helm image pull policy | `IfNotPresent` can leave a node running a stale image when tags are reused. | Changed to `Always`; digest pinning remains the primary immutability control. |
| VT-15 | Checkov IaC | High | Kubernetes secret delivery | Secret values exposed as container environment variables can be visible through process inspection and diagnostic surfaces. | Replaced secretKeyRef environment values with read-only mounted Secret files and `_FILE` configuration support. |

## Evidence interpretation

- Counts above are from the uploaded **baseline** artifact. They must not be presented as post-remediation results.
- pip-audit includes duplicate advisory records; the unique count deduplicates by advisory ID.
- Trivy can report one CVE against multiple packages; entry count is not unique CVE count.
- Checkov reported no parsing errors. Its failures were configuration findings, not scanner execution errors.
- The patched project must be rescanned in GitHub Actions. The scanner exit code remains non-zero when actionable HIGH/CRITICAL findings are present.

## Selected tools

- Semgrep for SAST across `app/` and `notify/src/`.
- pip-audit for Python dependency advisories.
- Trivy for the built container's OS and Python packages.
- Checkov for Kubernetes manifests rendered from the Helm chart.
