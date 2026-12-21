# Remediation Plan and Residual Risk

I prioritised issues that could expose one customer's vulnerability data to another customer or compromise the API's authentication boundary. The following controls are implemented in this repository; the remaining items require environment, infrastructure, or operational work.

## Implemented remediations

| Finding | Change I made | Verification added |
|---|---|---|
| SQL injection and cross-tenant search | Replaced interpolated SQL with SQLAlchemy filters and applied `owner_id` to the search query. | Search injection and tenant-isolation tests. |
| Insecure direct object reference | Added owner predicate to scan detail lookup. Existing update/delete routes retain owner predicates. | Cross-user read/update/delete tests. |
| Hard-coded secrets | Removed embedded keys/passwords; configuration now reads required secret values from environment. | Import-time secret validation; Helm ExternalSecret template. |
| JWT algorithm confusion | JWT decoder now accepts only HS256. | Auth tests and token verification path review. |
| Password exposure in logs | Removed submitted password from all login log statements. | Regression assertion that response does not echo a password; manual log-path review. |
| Error disclosure | Generic 500 response; exception detail remains server-side. | Global handler review. |
| Permissive CORS | Replaced origin reflection with configured origin allowlist. | Middleware configuration review. |
| Share-link security | Random token, digest-at-rest, fixed 24-hour expiry, Argon2id password hash, attempt lockout, owner check, and public response minimisation. | Share access, password, expiry, and ownership tests. |
| Notification service control plane | Added admin/service authentication, timing-safe key comparison, event validation, bounded JSON bodies, and generic errors. | Node tests for missing auth, destination allowlist, and event validation. |
| Webhook SSRF exposure | HTTPS-only destination URLs, exact hostname allowlist, rejection of IP literals and localhost, no redirects. | Node destination validation tests. |

## Residual risks and follow-up work

| Priority | Residual risk | Why I did not claim it fully remediated | Effort estimate | Compensating controls / next action |
|---|---|---|---|---|
| High | DNS rebinding and outbound network reachability from the notification service | Hostname allowlisting does not pin resolved addresses across the complete connection lifecycle. DNS can change after validation. | 1–2 days | Enforce Kubernetes egress policy or an egress proxy that blocks RFC1918, loopback, link-local, and cloud metadata ranges. Resolve and validate destinations at connection time with DNS pinning. |
| High | No general rate limiting for login, registration, and share-link creation | The new share endpoint has per-link failed-password lockout, but the application has no shared rate-limit store or ingress rate policy. | 1 day | Add gateway rate limits, account/IP throttling, and monitoring for repeated authentication failures. |
| High | Share password and bearer token appear in URL paths/query strings | The assignment requires `/share/{token}` and a `password` query parameter. URL values can be retained in browser history and reverse-proxy/access logs. I added `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, but those do not remove values from access logs. | 0.5–1 day | Keep Uvicorn access logging disabled in production (as in the container command) and redact `/share/*` paths and query strings in ingress/proxy access logs. In a future API version, use a POST body or dedicated header for password verification and consider an exchange flow that removes the bearer token from the browser URL. |
| Medium | Notification webhook registry is in memory | The starter service stores registrations in a process-local Map. Authentication does not make this data durable. | 1–2 days | Move registrations to a database, add migrations, and test restart/recovery. |
| Medium | SQLite is used for the prototype | SQLite is not the preferred multi-replica production database; concurrent writes and operational backup/restore are limited. | 1–3 days | Move to managed PostgreSQL, enforce TLS, configure backups, and test restore procedures. |
| Medium | Container and Helm validation not run locally | Docker, Trivy, Checkov, and Helm were not available in the authoring environment. | 0.5 day | Run the CI workflow; review raw artifacts; run `docker build`, `helm lint`, and `helm template` before release. |
| Medium | Dependency scan results pending | The Python dependency scan has not run. The original Node dependency manifest and lockfile were preserved; their current advisories must also be reviewed before production. | 0.5 day | Run the supplied scan script and upgrade vulnerable packages based on current advisories. |
| Medium | TLS and secret-store setup depend on the target cluster | The Helm chart references an existing External Secrets Operator ClusterSecretStore and TLS secret; it does not provision AWS IAM or certificates. | 1–2 days | Configure workload identity/IAM least privilege, validate secret rotation, and provision TLS with the cluster's certificate manager. |

## Release gates

I would not approve a production release until:

1. All four required scan categories have run and the reports have been reviewed.
2. Python and Node test suites pass in CI.
3. Docker build and Trivy image scan pass at the required severity threshold.
4. `helm lint` and `helm template` pass, and Checkov findings are triaged.
5. A cluster test confirms TLS, secret retrieval, NetworkPolicy behavior, persistent storage, health probes, and notification connectivity.
6. Login throttling, central audit logging, backups, and restore testing are in place.
