# VulnTracker

VulnTracker is a FastAPI vulnerability tracking API and an Express notification service. This repository includes the shared-report feature, security changes, scan evidence, and a Helm deployment chart.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Set-Location app
python -m uvicorn main:app --reload
```

The API listens at `http://localhost:8000`. Development mode creates a random process-local signing secret; existing login tokens stop working after a restart. In production, supply a signing secret of at least 32 bytes through `JWT_SECRET` or `JWT_SECRET_FILE` and set `APP_ENV=production`.

Run API tests from the repository root:

```powershell
python -m pytest tests/ -v
```

Run the notification service separately:

```powershell
Set-Location notify
npm.cmd ci
npm.cmd start
```

Run its tests from `notify/` with `npm.cmd test` (Node.js 20 is used in CI).

## Share links

- `POST /scans/{scan_id}/share` requires a bearer token. The optional JSON `password` must be at least 12 characters; its hash is stored, never the cleartext password.
- `GET /share/{token}` is public. Password-protected links require `?password=...`.
- Tokens are high-entropy random values; only their SHA-256 digests are persisted. Links expire 24 hours after creation.
- For this prototype, `share_url` uses the configured base URL, defaulting to `http://localhost:8000`. Set `PUBLIC_BASE_URL` to a trusted HTTPS origin before sharing outside local development.

## Docker

Build from the repository root:

```powershell
docker build -t vulntracker-api:1.0.0 .
```

For a local container, create a development signing key file outside the repository and run:

```powershell
$secretPath = "$env:TEMP\vulntracker-jwt-secret"
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 32
$rng.GetBytes($bytes)
[IO.File]::WriteAllText($secretPath, [Convert]::ToBase64String($bytes))
docker volume create vulntracker-data
docker run --rm -p 8000:8000 --mount "type=volume,source=vulntracker-data,target=/data" --mount "type=bind,source=$secretPath,target=/run/secrets/jwt-secret,readonly" vulntracker-api:1.0.0
```

Open `http://localhost:8000/health`. The container defaults to production mode, runs as UID 10001, uses a read-only-root-filesystem-compatible layout, and stores its SQLite database in `/data`. The secret file is mounted read-only and is not included in the image.

## Kubernetes (Helm)

The chart is in `helm/vulntracker`. It expects Kubernetes, the Secrets Store CSI Driver and AWS provider, an AWS Secrets Manager secret with a `jwt_secret` field, appropriate IAM permissions, an ingress controller, and a storage class. Example:

```powershell
helm upgrade --install vulntracker .\helm\vulntracker --namespace vulntracker --create-namespace `
  --set image.repository=YOUR_REGISTRY/vulntracker-api `
  --set image.tag=1.0.0 `
  --set-string secrets.jwtSecretArn=arn:aws:secretsmanager:REGION:ACCOUNT:secret:NAME
```

No signing key value is placed in Helm values: the CSI driver mounts it directly from Secrets Manager. Set `publicBaseUrl` to the final HTTPS origin and `ingress.host` to the same hostname before enabling ingress. Ingress is disabled by default; enable it only after providing a TLS secret and restricting the ingress controller to the intended audience. The chart uses a persistent volume for SQLite; production multi-replica deployments should use a managed database.

## Security evidence

Scan reports are under `reports/`; the assessment and remediation decisions are in [docs/findings.md](docs/findings.md), [docs/remediation-plan.md](docs/remediation-plan.md), and [docs/executive-summary.md](docs/executive-summary.md).
