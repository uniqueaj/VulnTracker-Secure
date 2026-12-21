# VulnTracker — Security Assignment Solution

I used the supplied `asa-assignment.zip` as the source of truth and kept its two-service layout:

- `app/`: the original Python/FastAPI API, extended with secure shared report links.
- `notify/`: the original Node.js/Express notification service, hardened where the review found authentication and webhook-destination risks.

This is an implementation against the uploaded starter, not a claim that every production control is complete. The security tools were not installed in the authoring environment and Docker was unavailable, so I have **not** fabricated scanner output or claimed that image/IaC scans passed. The CI workflow and `scripts/run-security-scans.sh` run the required scans and retain their raw JSON reports.

## What I changed

### Application and shared links
- Added `POST /scans/{scan_id}/share` and public `GET /share/{token}`.
- Share tokens are generated with a cryptographically secure random generator; only SHA-256 token digests are stored.
- Every link expires after 24 hours.
- Optional share passwords are hashed with Argon2id; repeated incorrect attempts trigger a 15-minute lockout.
- Only the owner of a scan can create a share link, read, update, or delete that scan.
- The public share response excludes the internal `owner_id`.
- Search now uses SQLAlchemy-bound parameters and is scoped to the authenticated owner.
- JWT validation accepts only HS256. The signing key is required from the environment.
- Removed credential logging, reflected CORS origins, and stack-trace disclosure.
- Registration and share passwords have length limits and a minimum length.

### Notification service
- Removed the hard-coded service key and require environment-provided admin/service keys.
- Protected webhook administration with `X-Admin-Key`.
- Protected `/notify` with `X-Service-Key`.
- Webhook destinations must use HTTPS and match the explicit `WEBHOOK_ALLOWED_HOSTS` allowlist.
- Disabled redirects during webhook delivery and limited request/response sizes.
- Restricted JSON body size and removed stack traces from API error responses.

### Deployment and automation
- Added a pinned Python 3.11 Docker image, non-root execution, read-only runtime expectations, health check, and persistent `/data` location.
- Added a Helm chart with an External Secrets Operator resource referencing AWS Secrets Manager, TLS ingress, resource requests/limits, pod/container security contexts, a PVC, and a NetworkPolicy.
- Expanded GitHub Actions to run Python and Node tests plus Semgrep, pip-audit, Trivy, and Checkov.

## Run locally

### 1. Python API

Requirements: Python 3.11.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

export SECRET_KEY="$(openssl rand -hex 32)"
export SHARE_BASE_URL="http://localhost:8000"
export DATABASE_URL="sqlite:///./vulntracker.db"

cd app
uvicorn main:app --host 127.0.0.1 --port 8000 --reload --no-access-log
```

Open `http://localhost:8000/docs`.

### 1a. Exercise the shared report link

With the API running, create an account, create a scan, and request a share link:

```bash
TOKEN=$(curl -s http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","email":"analyst1@example.com","password":"StrongPassword123!"}' \
  >/dev/null; \
  curl -s http://localhost:8000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1","password":"StrongPassword123!"}' | python -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

SCAN_ID=$(curl -s http://localhost:8000/scans \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Example finding","severity":"high","affected_component":"demo-api"}' \
  | python -c 'import json,sys; print(json.load(sys.stdin)["id"])')

curl -s -X POST "http://localhost:8000/scans/$SCAN_ID/share" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"password":"SharePassword123!"}'
```

The response contains a unique URL. Open it with `?password=SharePassword123!`. The link expires 24 hours after creation. Use a secure password and remember that query parameters may be recorded by browser/proxy logs.

### 2. Notification service

In a second terminal:

```bash
cd notify
npm ci

export ADMIN_API_KEY="$(openssl rand -hex 32)"
export SERVICE_KEY="$(openssl rand -hex 32)"
export WEBHOOK_ALLOWED_HOSTS="hooks.your-company.example"
npm start
```

When running both services locally, set `NOTIFY_SERVICE_KEY` in the API terminal to the exact same value as `SERVICE_KEY` in the notification service. The API sends it as `X-Service-Key`.

Webhook registration requires `X-Admin-Key`. Example:

```bash
curl -X POST http://localhost:3001/webhooks \
  -H "Content-Type: application/json" \
  -H "X-Admin-Key: $ADMIN_API_KEY" \
  -d '{"url":"https://hooks.your-company.example/vulntracker","events":["scan.created"]}'
```

Only exact hostnames in `WEBHOOK_ALLOWED_HOSTS` are accepted. Do not use a broad wildcard allowlist.

## Run tests

From the repository root:

```bash
source .venv/bin/activate
pytest tests/ -v
```

For the notification service:

```bash
cd notify
npm ci
npm test
```

The Node tests set isolated test-only keys and an allowlisted test hostname before importing the service.

## Build and run the API container

Docker is required.

```bash
docker build -t vulntracker-api:local .
docker volume create vulntracker-data

docker run --rm --name vulntracker-api \
  -p 8000:8000 \
  -e SECRET_KEY="$(openssl rand -hex 32)" \
  -e SHARE_BASE_URL="http://localhost:8000" \
  -e DATABASE_URL="sqlite:////data/vulntracker.db" \
  -v vulntracker-data:/data \
  vulntracker-api:local
```

The container runs as UID/GID `10001`, has a health check, and keeps the SQLite database under `/data`. For production, use a managed database rather than SQLite and terminate TLS at a trusted ingress/reverse proxy.

## Run the four required security scan categories

Install Docker, Semgrep, pip-audit, Trivy, and Checkov first. Node dependencies are installed from the lock file.

```bash
python -m pip install semgrep pip-audit checkov
cd notify && npm ci && cd ..
./scripts/run-security-scans.sh
```

The script writes raw JSON reports into `reports/`:

- `sast.semgrep.json`
- `sca.pip-audit.json`
- `container.trivy.json`
- `iac.checkov.json`

The current `reports/*.json` files are explicitly labelled `NOT_RUN` execution markers, not scanner output. Replace them by running the script. CI uploads the actual scanner reports as the `vulntracker-security-reports` artifact.

## Helm deployment

Prerequisites:
- Kubernetes cluster and Helm 3.
- NGINX Ingress Controller and a TLS certificate secret.
- External Secrets Operator installed.
- A `ClusterSecretStore` named `aws-secretsmanager` configured for AWS Secrets Manager.
- A Secrets Manager entry at `prod/vulntracker/api` with `SECRET_KEY` and `NOTIFY_SERVICE_KEY` properties.
- A default StorageClass or an explicitly configured `persistence.storageClassName`.

Update `helm/values.yaml` with the image repository, hostname, secret store, and remote secret key, then:

```bash
helm lint helm
helm template vulntracker helm
helm upgrade --install vulntracker helm --namespace vulntracker --create-namespace
```

The chart uses an existing External Secrets Operator `ClusterSecretStore`; it does not embed cloud credentials. Review the namespace labels and NetworkPolicy selectors for your cluster before deployment.

## Findings and decisions

- [docs/findings.md](docs/findings.md): prioritised manual-review findings, impact, and remediation state.
- [docs/remediation-plan.md](docs/remediation-plan.md): residual risks and follow-up work.
- [docs/executive-summary.md](docs/executive-summary.md): concise CISO-facing summary.
- [reports/README.md](reports/README.md): scanner execution status and evidence requirements.

## Important limitations before production

1. Run the security scanner workflow and review the actual JSON output. The checked-in `NOT_RUN` markers are not evidence of clean scans.
2. Run Docker build, container scan, Helm lint/template, and deploy-time smoke tests in an environment with those tools.
3. The notification service still uses an in-memory webhook registry; registrations are lost on restart and need durable storage before production.
4. Exact hostname allowlisting is a compensating control, but production egress should also block private, link-local, and metadata-service ranges and defend against DNS rebinding.
5. Passwords are supplied in the required query parameter for the public share endpoint. Query strings can appear in browser history and proxy logs; a future API revision should accept the password in a POST body or a dedicated header.
6. Configure login/register rate limiting, audit logging, backups, TLS, and a managed database before exposing the service to real customer data.

## First-person implementation notes

I reviewed the original code, fixed the issues described in the findings report, added regression tests for the fixes, and added deployment/scanning automation. I have not represented unexecuted scans, a Docker build, or a Kubernetes deployment as successful. Those steps remain explicit verification gates.


## Baseline scan remediation update

I reviewed the raw GitHub Actions reports from workflow run `50740955438` (artifact `17411739523`). Those reports are preserved in `reports/` as **pre-remediation baseline evidence**. The baseline included Python dependency advisories, Debian 12 container vulnerabilities, and seven Checkov failures. See `docs/findings.md` for the interpreted findings.

I then updated the dependencies and container/Helm configuration in this project. These changes are not considered verified until a fresh CI run generates new reports.

### Rebuild and verify after remediation

```bash
python -m pip install -r requirements.txt
python -m pip check
pytest tests/ -v

cd notify
npm ci
npm test
cd ..

docker build --pull -t vulntracker-api:assignment .
helm lint helm --values helm/ci-values.yaml
helm template vulntracker helm --namespace vulntracker --values helm/ci-values.yaml
./scripts/run-security-scans.sh
```

The Helm CI values are only a rendering fixture for Checkov. Do not deploy with that file. For a real release, build and push the API image to your registry, obtain its immutable digest, and install with:

```bash
helm upgrade --install vulntracker helm \
  --namespace vulntracker --create-namespace \
  --set image.repository=ghcr.io/YOUR_ORG/vulntracker-api \
  --set image.digest=sha256:YOUR_REAL_REGISTRY_DIGEST
```

The chart mounts External Secrets Operator-managed Kubernetes secrets as read-only files at `/run/secrets`. The API reads `SECRET_KEY_FILE` and `NOTIFY_SERVICE_KEY_FILE`. Configure the ClusterSecretStore and remote secret properties before deployment.

**Important:** Docker, Helm, and post-remediation scanners were not executed during file generation. Do not treat the baseline report as proof that the patched build passes. Review the fresh GitHub Actions artifact after pushing.

### Dependency resolver correction

`pytest-asyncio==0.26.0` declares `pytest<9`, so it cannot be installed alongside `pytest==9.0.3`. The patched development requirements now use `pytest-asyncio==1.5.0`, whose declared requirement is `pytest>=8.4`. FastAPI 0.168.3 also requires Python 3.11 or newer; the CI and container runtimes are configured for Python 3.11.
