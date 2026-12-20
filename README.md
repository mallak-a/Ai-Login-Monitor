# AI-Powered Login Monitor

A Flask web application that records every login attempt (successful or failed) in PostgreSQL and shows the activity on a security dashboard. Built for the **CET322 – Cloud Computing** course (SUT).

The project is deployed in stages:

- **Stage 1** – Flask app running directly on an Ubuntu VM behind Nginx.
- **Stage 2** – Flask (Gunicorn) and PostgreSQL in separate Docker containers on a custom network, with the database in a named volume. Nginx can optionally sit in front as a reverse proxy.
- **Stage 3** – Flask app (2 replicas) and PostgreSQL deployed to `minikube` using Kubernetes `Deployment` and `Service` manifests (`k8s/`).
- **Stage 4 (Hybrid)** – Flask app running as Kubernetes Pods on `minikube` connected to PostgreSQL running on a dedicated Database VM.

## Features

- Login form that checks passwords against hashed values (Werkzeug).
- Every attempt is stored: username, client IP, timestamp, success flag, plus real-time behavioral `prediction` (`Normal`, `Suspicious`, `High Risk`) and `risk_score` (`0.04`–`0.99`).
- Dashboard (`/dashboard`, login required) with totals, success/failure rates, unique IPs/users, top IPs, top users, average risk score, a timeline chart, CSV export, and a table of the latest 100 attempts.
- Cloud Runtime & Threat Console (`/system`, login required) displaying the active serving VM/Container/Kubernetes Pod hostname (`Node: <hostname>`), live PostgreSQL latency, and automated Brute-Force source flagging (≥ 3 failures).
- `/health` JSON readiness/liveness endpoint verifying live PostgreSQL connectivity, plus `/logout` session sign-out and optional `TRUSTED_PROXY_COUNT` (`ProxyFix`) header support.
- Configuration through environment variables (no secrets in the repo).

## Project structure

| Path | Purpose |
|------|---------|
| `app.py` | Flask app: routes `/`, `/login` (POST), `/logout`, `/dashboard`, `/system`, `/health`, plus behavioral risk scoring |
| `models.py` | SQLAlchemy models `User` and `LoginAttempt` |
| `init_db.py` | Creates the database tables |
| `seed_user.py` | Creates (or updates the password of) the test user `mallak` |
| `templates/` | `login.html`, `dashboard.html`, `system.html` |
| `static/` | CSS (`app.css`) and JS (`dashboard.js`) |
| `requirements.txt` | Pinned Python dependencies |
| `Dockerfile`, `.dockerignore` | Container image definition (Stage 2) |
| `k8s/` | Kubernetes manifests for Stages 3 and 4 (`app-deployment.yaml`, `app-service.yaml`, `postgres-deployment.yaml`, `secret.example.yaml`) |
| `PROJECT_OVERVIEW.md` | Two-VM setup notes, live Stage 3/4 verification, and Table 7 measurements |

## Tech stack

Python 3.12, Flask, Flask-SQLAlchemy, PostgreSQL (psycopg2), Gunicorn, scikit-learn (for risk scoring), Docker, Nginx.

## Configuration

Create a `.env` file (it is git-ignored) or pass these as environment variables:

```env
DATABASE_URL=postgresql+psycopg2://USER:PASSWORD@HOST:5432/ai_login_monitor
SECRET_KEY=<long random string>
```

Generate a key with `openssl rand -hex 32`. When running in Docker, `HOST` is the database container name (`cet322-postgres`), not `localhost`.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python init_db.py                # create tables
python seed_user.py              # create the test user (asks for a password)
python app.py                    # http://localhost:5000
```

## Native VM deployment (Stage 1)

On a fresh Ubuntu 24.04 VM:

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip nginx postgresql postgresql-contrib
git clone https://github.com/mallak-a/Ai-Login-Monitor.git && cd Ai-Login-Monitor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Configure PostgreSQL database & user, then write .env (never commit secrets)
printf 'DATABASE_URL=postgresql+psycopg2://ai_login_user:<DB_PASS>@127.0.0.1:5432/ai_login_monitor\nSECRET_KEY=%s\nTRUSTED_PROXY_COUNT=1\n' "$(openssl rand -hex 32)" > .env
chmod 600 .env

python init_db.py
python seed_user.py
gunicorn --bind 127.0.0.1:5000 app:app --daemon
```

Point Nginx (`listen 80;`) to `proxy_pass http://127.0.0.1:5000;`, run `sudo nginx -t && sudo systemctl reload nginx`, and open `http://VM_IP/` from the host browser.

## Docker deployment (Stage 2)

Everything uses names starting with `cet322-` so other labs on the machine are not affected.

| Resource | Name |
|----------|------|
| Image | `cet322-login-monitor:v1` |
| App container | `cet322-login-monitor-app` (host port 5002 → 5000) |
| DB container | `cet322-postgres` (`postgres:18`, port 5432 not published) |
| Network | `cet322-login-network` |
| Volume | `cet322-postgres-data` |
| Env files | `~/.env.cet322-postgres`, `~/.env.cet322-login-monitor-docker` |

```
Browser -> http://VM_IP:5002 -> [cet322-login-monitor-app (Gunicorn:5000)] -> [cet322-postgres:5432]
                                         network: cet322-login-network        volume: cet322-postgres-data
```

### Steps

```bash
# 1. Get the code and build the image
git clone https://github.com/mallak-a/Ai-Login-Monitor.git && cd Ai-Login-Monitor
docker build -t cet322-login-monitor:v1 .

# 2. Network and volume
docker network create cet322-login-network
docker volume create cet322-postgres-data

# 3. Database credentials (random password, never printed)
umask 077
DB_PASS="$(openssl rand -hex 24)"
printf 'POSTGRES_DB=ai_login_monitor\nPOSTGRES_USER=ai_login_user\nPOSTGRES_PASSWORD=%s\n' "$DB_PASS" > "$HOME/.env.cet322-postgres"
unset DB_PASS

# 4. PostgreSQL container
docker run -d --name cet322-postgres --restart unless-stopped \
  --network cet322-login-network \
  --env-file "$HOME/.env.cet322-postgres" \
  -v cet322-postgres-data:/var/lib/postgresql \
  --health-cmd "pg_isready -U ai_login_user -d ai_login_monitor" \
  --health-interval 5s --health-timeout 5s --health-retries 10 \
  postgres:18

# 5. App env file (DB host is the container name)
DB_PASS="$(grep '^POSTGRES_PASSWORD=' "$HOME/.env.cet322-postgres" | cut -d= -f2)"
SECRET="$(openssl rand -hex 32)"
printf 'DATABASE_URL=postgresql+psycopg2://ai_login_user:%s@cet322-postgres:5432/ai_login_monitor\nSECRET_KEY=%s\n' "$DB_PASS" "$SECRET" > "$HOME/.env.cet322-login-monitor-docker"
unset DB_PASS SECRET

# 6. App container
docker run -d --name cet322-login-monitor-app --restart unless-stopped \
  --network cet322-login-network \
  --env-file "$HOME/.env.cet322-login-monitor-docker" \
  -p 5002:5000 cet322-login-monitor:v1

# 7. Create tables and the test user
docker exec cet322-login-monitor-app python init_db.py
docker exec -it cet322-login-monitor-app python seed_user.py
```

Open `http://VM_IP:5002/`, log in, and make one wrong attempt to see it on the dashboard. Check stored attempts:

```bash
docker exec cet322-postgres psql -U ai_login_user -d ai_login_monitor \
  -c 'SELECT id, username, ip_address, timestamp, success FROM login_attempts ORDER BY timestamp DESC LIMIT 10;'
```

### Persistence tests

- **Restart:** `docker restart cet322-postgres`, wait for `healthy`, and compare the `login_attempts` row count before and after.
- **Remove and recreate:** stop and `docker rm cet322-postgres`, then run the same `docker run` command from step 4. The volume is kept, so the count must be identical. **Never** run `docker volume rm cet322-postgres-data`.

## Nginx reverse proxy (optional)

Nginx runs on the VM host and forwards to the published Docker port:

```nginx
server {
    listen 80;                      # use 8082 if Stage 1 already uses Nginx
    server_name _;
    access_log /var/log/nginx/cet322-docker-access.log;
    error_log  /var/log/nginx/cet322-docker-error.log;
    client_max_body_size 1m;

    location / {
        proxy_pass http://127.0.0.1:5002;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_connect_timeout 5s;
        proxy_read_timeout 60s;
    }
}
```

Save it as `/etc/nginx/sites-available/cet322-docker-login-monitor`, symlink it into `sites-enabled/`, then run `sudo nginx -t && sudo systemctl reload nginx`. Never edit an existing Stage 1 site file.

**Real client IP:** behind Nginx the app sees the Docker gateway address. The `feature/proxyfix-trusted-proxy` branch (not yet in `main`) adds ProxyFix, enabled with `TRUSTED_PROXY_COUNT=1`. Only trust the header when nobody but Nginx can reach the app port (publish it as `127.0.0.1:PORT:5000`).

## Kubernetes deployment (Stage 3)

Manifests are in `k8s/`. Start `minikube`, load the Stage 2 image, create Secrets (never commit real passwords), and apply the manifests:

```bash
minikube start --driver=docker
minikube image load cet322-login-monitor:v1

DB_PASS="$(openssl rand -hex 16)"
SECRET="$(openssl rand -hex 32)"
kubectl create secret generic login-monitor-db-secrets \
  --from-literal=POSTGRES_DB=ai_login_monitor \
  --from-literal=POSTGRES_USER=ai_login_user \
  --from-literal=POSTGRES_PASSWORD="$DB_PASS"
kubectl create secret generic login-monitor-secrets \
  --from-literal=DATABASE_URL="postgresql+psycopg2://ai_login_user:${DB_PASS}@cet322-postgres:5432/ai_login_monitor" \
  --from-literal=SECRET_KEY="$SECRET"
unset DB_PASS SECRET

kubectl apply -f k8s/postgres-deployment.yaml
kubectl apply -f k8s/app-deployment.yaml
kubectl apply -f k8s/app-service.yaml

kubectl exec deploy/login-monitor-app -- python init_db.py
kubectl exec -it deploy/login-monitor-app -- python seed_user.py
minikube service login-monitor-service --url
```

Self-healing and scaling checks:

```bash
kubectl delete pod <POD_NAME>                              # ReplicaSet replaces the deleted Pod
kubectl scale deployment/login-monitor-app --replicas=4    # Scale 2 -> 4 replicas
```

## Hybrid deployment (Stage 4)

The Flask app runs as Kubernetes Pods on `minikube` while PostgreSQL runs on a dedicated Database VM (with port `5432` published):

```
Browser -> minikube NodePort (:30080) -> [login-monitor-app Pods (2..4 replicas)] -> [DB VM:5432 (cet322-postgres)]
```

Remove the in-cluster database (`kubectl delete -f k8s/postgres-deployment.yaml`) and point `login-monitor-secrets` to the Database VM IP:

```bash
kubectl delete secret login-monitor-secrets --ignore-not-found
kubectl create secret generic login-monitor-secrets \
  --from-literal=DATABASE_URL="postgresql+psycopg2://ai_login_user:<DB_VM_PASS>@<DB_VM_IP>:5432/ai_login_monitor" \
  --from-literal=SECRET_KEY="<SECRET_KEY>"
kubectl apply -f k8s/app-deployment.yaml
kubectl apply -f k8s/app-service.yaml
kubectl rollout restart deployment/login-monitor-app
```

See [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md) for the live two-VM verification details and Table 7 measurements.

## Rules for the team

- Only touch resources named `cet322-*`.
- Never run `docker system|volume|network|container prune`.
- Never commit passwords, `.env` files or tokens, and keep them out of screenshots and reports.
- If Docker says *permission denied*, prefix every `docker` command with `sudo`.

## Known limitations

- Behavioral risk scoring (`risk_score` / `prediction`) uses deterministic velocity heuristics (failed-attempt burst rate per IP and username, unknown-account probing, and off-hours attempts); offline ML retraining can be plugged into the same schema.
- Port 5002 is reachable from the network unless bound to `127.0.0.1`.
- Behind Nginx, set `TRUSTED_PROXY_COUNT=1` only when direct external access to the Gunicorn port is restricted so `X-Forwarded-For` cannot be spoofed.
- With `minikube` using the Docker driver, `NodePort` `30080` is bound to `minikube`'s internal IP (`192.168.49.2`) on the host VM unless exposed via `minikube service`, `kubectl port-forward --address 0.0.0.0`, or Nginx.

## Team roles

Team of 5 (integration, measurement, and documentation duties are shared, with the team lead coordinating Stage 4):

| Member | Role & Responsibilities |
|--------|------------------------|
| **Malak Ahmed** | **Team lead** — Full project setup, core Flask application, database integration, and Stage 4 coordination |
| **Malak Moawad** | **Application developer** — Risk scoring feature (`risk_score` / `prediction`) in the application |
| **Zeyad Mahmoud** | **Container & Kubernetes engineer** — Docker setup (Stage 2), Kubernetes on `minikube` (Stage 3), and Hybrid deployment (Stage 4) |
| **Abram Mina** | **Container & Kubernetes engineer** — Docker setup (Stage 2), Kubernetes on `minikube` (Stage 3), and Hybrid deployment (Stage 4) |
| **Abdelrahman Mostafa** | **VM & Nginx engineer** — Nginx reverse proxy configuration and setup |

## Repository

<https://github.com/mallak-a/Ai-Login-Monitor>
