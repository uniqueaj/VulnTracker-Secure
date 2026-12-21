# Security Findings — VulnTracker

**Assessment basis:** I reviewed the uploaded starter source (`app/`, `notify/`, existing tests, dependency manifests, and CI workflow), implemented remediations, and added regression tests. The scanner tools were not available in my build environment. Therefore, every item below is labelled **manual review**; no item is falsely attributed to a scanner. Run the workflow to append tool-confirmed findings.

## Prioritised findings

| ID | Source / detector | Severity | Component | Finding and application-specific business impact | Status |
|---|---|---:|---|---|---|
| VT-01 | Manual review — `app/database.py` | Critical | Starter code | Search interpolated user-controlled text into SQL. An authenticated attacker could manipulate search conditions and potentially expose vulnerability records belonging to other customers. | Remediated: SQLAlchemy bound filters and owner scope. |
| VT-02 | Manual review — `app/main.py` | High | Starter code | `GET /scans/{scan_id}` looked up records by ID without checking ownership. A user who guessed another scan ID could read a customer's vulnerability details, affected component, and remediation notes. | Remediated: owner ID is part of the query predicate. |
| VT-03 | Manual review — `app/config.py`, `notify/src/config.js` | Critical | Starter code | JWT signing material, database credentials, and notification service keys were embedded in source. Anyone with repository access could potentially forge API sessions or impersonate internal services. | Remediated: runtime environment configuration; Helm reads secrets through External Secrets Operator. |
| VT-04 | Manual review — `app/auth.py` | High | Starter code | JWT decoding allowed the `none` algorithm in addition to the configured signing algorithm. This weakens the token verification boundary and can enable forged authentication tokens in vulnerable JWT handling paths. | Remediated: HS256 is the only accepted algorithm. |
| VT-05 | Manual review — `app/main.py` | High | Starter code | Login logging included submitted passwords on successful and failed authentication paths. Logs are commonly accessible to operators and log processors, creating credential exposure and account-takeover risk. | Remediated: credentials are never logged. |
| VT-06 | Manual review — `app/main.py` | Medium | Starter code | The global exception handler returned exception details and stack traces to clients. An attacker could use file paths, SQL details, and internal implementation information to refine further attacks. | Remediated: generic client response; detailed exception stays server-side. |
| VT-07 | Manual review — `app/main.py` | Medium | Starter code | CORS reflected any supplied Origin and enabled credentials. A hostile website could potentially make authenticated cross-origin requests from a user's browser. | Remediated: explicit origin allowlist and restricted methods/headers. |
| VT-08 | Manual review — shared-link implementation | High | New feature | A bearer-style share URL grants external access to vulnerability information. Predictable tokens, plaintext token storage, missing expiry, or weak password handling could expose customer findings. | Implemented: 256-bit random token material, SHA-256 digest at rest, 24-hour expiry, Argon2id optional password, failed-attempt lockout, owner check, and reduced public response. |
| VT-09 | Manual review — `notify/src/index.js` | High | Starter code | Webhook administration and `/notify` were unauthenticated. An external caller could register destinations, inspect/delete registrations, or trigger outbound notifications. | Remediated: separate admin and service keys, timing-safe comparisons, event validation. |
| VT-10 | Manual review — `notify/src/index.js`, `notify/src/dispatcher.js` | High | Starter code | Arbitrary webhook destinations created an SSRF path from the notification service into internal services or cloud metadata endpoints. | Partially remediated: HTTPS-only exact hostname allowlist, reject IP literals/local names, disable redirects. Residual DNS-rebinding and network-egress risk remains. |
| VT-11 | Manual review — `notify/src/index.js` | Medium | Starter code | Unbounded JSON request bodies and stack-bearing error responses increased denial-of-service and information-disclosure risk. | Remediated: 32 KiB JSON limit, no stack disclosure, `X-Powered-By` disabled. |
| VT-12 | Manual review — `notify/src/index.js` | Medium | Starter code | Webhook registrations existed only in memory. Restarting the process loses integrations and can silently interrupt customer notifications. | Deferred: requires durable database storage, migration, and operational retention policy. |

## Severity rationale

- **Critical:** plausible path to broad customer data exposure or authentication compromise, such as injectable SQL and committed signing credentials.
- **High:** direct access-control weakness, cross-tenant disclosure, exposed service control plane, or a network pivot into internal services.
- **Medium:** meaningful information disclosure, unsafe browser policy, or availability/operational weakness with narrower exploitability or impact.

## Selected scan tools

I selected the following tools because they map directly to the assignment's four required scan categories:

- **Semgrep (SAST):** scans the Python API and Node notification source for insecure coding patterns.
- **pip-audit (SCA):** checks the pinned Python production dependencies against the Python advisory database.
- **Trivy (container):** scans the built API image for vulnerable OS and application packages.
- **Checkov (IaC):** evaluates the Helm deployment templates for Kubernetes security misconfigurations.

## Scanner evidence status

As of this build, Semgrep, pip-audit, Trivy, and Checkov have **not** been executed in the authoring environment. The JSON files in `reports/` are explicitly marked `NOT_RUN`; they are not raw scan results and must not be interpreted as clean results. The GitHub Actions workflow runs the tools and uploads their raw output. Update this table with tool-confirmed findings after reviewing those reports.
