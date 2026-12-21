# CET 322 Project Overview — Track D (AI-Powered Login Monitor)

This document summarizes the two-VM setup, the issues resolved to get the application running, the Kubernetes manifests created for Stages 3 and 4, and the remaining deliverables for the **CET 322 – One Service, Four Ways** course project.

---

## 1. Two-VM Environment & Fixes Applied

### VM Roles
| Role | IP Address | Host OS | Key Services |
|------|-----------|---------|--------------|
| **App VM** | `192.168.247.128` | Ubuntu 24.04 | Docker (`cet322-login-monitor-app`, `cet322-login-monitor:v1`, port `5002 -> 5000`), Nginx (`80 -> 127.0.0.1:5002`) |
| **Database VM** | `192.168.247.133` | Ubuntu 24.04 | Docker (`cet322-postgres`, `postgres:18`, volume `cet322-postgres-data`, port `5432 -> 5432`) |

### What Was Diagnosed & Fixed
1. **SSH Key Access:**
   - Generated an Ed25519 key pair on Windows (`~/.ssh/id_ed25519_vm`) and installed the public key into `~/.ssh/authorized_keys` on both VMs for user `zeyad-mahmoud`.
2. **PostgreSQL Port Not Published (`Connection refused`):**
   - **Symptom:** `cet322-login-monitor-app` on `192.168.247.128` failed with `psycopg2.OperationalError: connection to server at "192.168.247.133", port 5432 failed: Connection refused`.
   - **Cause:** `cet322-postgres` on `192.168.247.133` was running without `-p 5432:5432` (`HostConfig.PortBindings` was `{}`).
   - **Fix:** Recreated `cet322-postgres` with `-p 5432:5432` while preserving the existing `cet322-postgres-data` named volume and `~/.env.cet322-postgres` credentials, then verified `health: healthy`.
3. **Database Schema & Test User:**
   - Verified password hashes matched between `~/.env.cet322-login-monitor-docker` (App VM) and `~/.env.cet322-postgres` (DB VM).
   - Ran `docker exec cet322-login-monitor-app python init_db.py` on `192.168.247.128` to create the `users` and `login_attempts` tables in `ai_login_monitor`.
   - Created an initial user in `users` via `app.py` / `models.py` (`Zeyad`).
4. **Verification:**
   - Confirmed both `http://192.168.247.128/` (Nginx, port `80`) and `http://192.168.247.128:5002/` return **HTTP 200** from the Windows host.

---

## 2. Kubernetes Manifests (`k8s/`)

All Kubernetes YAML files are stored in [`k8s/`](./k8s/):

| File | Purpose |
|------|---------|
| [`k8s/app-deployment.yaml`](./k8s/app-deployment.yaml) | `Deployment` (`login-monitor-app`) running **2 replicas** of `cet322-login-monitor:v1` (`imagePullPolicy: IfNotPresent`), port `5000`, HTTP probes on `/`, and `envFrom` referencing `login-monitor-secrets`. |
| [`k8s/app-service.yaml`](./k8s/app-service.yaml) | `NodePort` `Service` (`login-monitor-service`) exposing port `80` -> `5000` on `nodePort: 30080`. |
| [`k8s/postgres-deployment.yaml`](./k8s/postgres-deployment.yaml) | **Stage 3 only:** `PersistentVolumeClaim` (`postgres-pvc`), `Deployment` (`cet322-postgres`), and `ClusterIP` `Service` (`cet322-postgres:5432`) for running PostgreSQL inside `minikube`. |
| [`k8s/secret.example.yaml`](./k8s/secret.example.yaml) | Placeholder template showing the required Secret keys. **Never commit real passwords or keys to Git.** |

---

## 3. How to Run Stage 3 (Kubernetes on `minikube`)

```bash
# 1. Start minikube and load the Stage 2 image into minikube
minikube start
minikube image load cet322-login-monitor:v1

# 2. Create Secrets (replace <DB_PASS> and <SECRET_KEY> with generated values)
kubectl create secret generic login-monitor-db-secrets \
  --from-literal=POSTGRES_DB=ai_login_monitor \
  --from-literal=POSTGRES_USER=ai_login_user \
  --from-literal=POSTGRES_PASSWORD='<DB_PASS>'

kubectl create secret generic login-monitor-secrets \
  --from-literal=DATABASE_URL='postgresql+psycopg2://ai_login_user:<DB_PASS>@cet322-postgres:5432/ai_login_monitor' \
  --from-literal=SECRET_KEY='<SECRET_KEY>'

# 3. Deploy PostgreSQL and the Flask app (2 replicas + Service)
kubectl apply -f k8s/postgres-deployment.yaml
kubectl apply -f k8s/app-deployment.yaml
kubectl apply -f k8s/app-service.yaml

# 4. Initialize tables & seed user once Pods are Ready
kubectl get pods
kubectl exec deploy/login-monitor-app -- python init_db.py
kubectl exec -it deploy/login-monitor-app -- python seed_user.py

# 5. Open in browser
minikube service login-monitor-service --url
```

### Stage 3 Required Demonstrations
- **Self-healing:**
  ```bash
  kubectl get pods -l app=login-monitor-app
  kubectl delete pod <POD_NAME>
  kubectl get pods -l app=login-monitor-app -w
  ```
- **Scaling (2 → 4 replicas):**
  ```bash
  kubectl scale deployment/login-monitor-app --replicas=4
  kubectl get pods -l app=login-monitor-app
  ```

---

## 4. How to Run Stage 4 (Hybrid: Kubernetes + Database VM)

In Stage 4, the **application** runs in `minikube` using the Stage 2 container image, while **PostgreSQL** stays on the dedicated Database VM (`192.168.247.133:5432`).

```bash
# 1. Point login-monitor-secrets to the Database VM IP (192.168.247.133)
kubectl delete secret login-monitor-secrets --ignore-not-found
kubectl create secret generic login-monitor-secrets \
  --from-literal=DATABASE_URL='postgresql+psycopg2://ai_login_user:<DB_VM_PASS>@192.168.247.133:5432/ai_login_monitor' \
  --from-literal=SECRET_KEY='<SECRET_KEY>'

# 2. Apply only the app Deployment and Service (do NOT deploy k8s/postgres-deployment.yaml)
kubectl apply -f k8s/app-deployment.yaml
kubectl apply -f k8s/app-service.yaml
kubectl rollout restart deployment/login-monitor-app

# 3. Verify connectivity and data persistence after deleting Pods
minikube service login-monitor-service --url
kubectl delete pod -l app=login-monitor-app
kubectl get pods -l app=login-monitor-app
```

> **Why each component is placed where it is:**
> - **Database on VM (`192.168.247.133`):** Keeps persistent state isolated on a dedicated, stable host with its own volume (`cet322-postgres-data`), independent of container/Pod lifecycles.
> - **Application in Containers + Kubernetes:** Stateless Flask/Gunicorn instances can be scaled (`2 -> 4` replicas) and automatically replaced on failure without losing any login records.

---

## 5. Remaining Course Deliverables Checklist

- [ ] **Stage 1 (Native VM):** Document repeatable non-Docker installation steps (Ubuntu + Python `venv` + Gunicorn + Nginx) in `README.md` and capture screenshots.
- [ ] **Stage 3 & 4 Execution:** Run `minikube` with the `k8s/` manifests, capture screenshots of 2 replicas, self-healing, scaling (`2 -> 4`), and Stage 4 data persistence after Pod deletion.
- [ ] **Measurements (Table 7):** Record start-up time, disk space, idle memory, stop behaviour, and effort to run 4 copies across all 4 models.
- [ ] **Deliverables:** Proposal (`D1`), Lab Checkpoints (`D2`), Git repo (`D3`), ≤8-page Technical Report (`D4`, including AI tools declaration & hybrid diagram), Final Demo (`D5`), ~3-min Backup Video (`D6`), and Contribution Statement (`D7`).

---

## 6. Live Verification & Measured Table 7 Data

### Stage 3 & Stage 4 Execution Results (App VM `192.168.247.128` + DB VM `192.168.247.133`)
- **Stage 3 (Kubernetes on `minikube` v1.39.0 / K8s v1.37.0):**
  - Deployed `cet322-postgres`, `login-monitor-app` (2 replicas), and `login-monitor-service` (`NodePort` `30080`).
  - Verified HTTP `200` on `http://192.168.49.2:30080/`.
  - **Self-healing:** Deleted Pod `login-monitor-app-78985bcbf-glqnq`; ReplicaSet automatically replaced it with `login-monitor-app-78985bcbf-kj9cn`.
  - **Scaling:** Scaled `2 -> 4` replicas with `kubectl scale deployment/login-monitor-app --replicas=4` (all 4 Pods `1/1 Running`).
- **Stage 4 (Hybrid: Kubernetes + Database VM):**
  - Removed in-cluster `cet322-postgres` and pointed `login-monitor-secrets` (`DATABASE_URL`) to `192.168.247.133:5432`.
  - Verified `POST /login` (`Zeyad`) returned HTTP `200` and wrote a row (`ip_address = 10.244.0.1`) to `login_attempts` on `192.168.247.133`.
  - Deleted all `login-monitor-app` Pods; Kubernetes replaced both Pods and the `login_attempts` rows remained intact in the Database VM.

### Measured Data for Table 7 (Collected from Live VMs)
| Measure | Containers (Docker) | Kubernetes (`minikube`) | Hybrid (K8s + DB VM) |
|---------|---------------------|-------------------------|----------------------|
| **Time to start the service** | `~3.06 s` (`docker restart cet322-login-monitor-app` to HTTP `200`) | `~6.28 s` (Pod delete to `Ready` replacement); cluster cold start ~1m12s rollout | `~6.28 s` per Pod replacement |
| **Disk space used** | App image `598 MB` (`cet322-login-monitor:v1`) | `kicbase` `1.89 GB` + app image `598 MB` | `kicbase` `1.89 GB` + app image `598 MB` + DB VM |
| **Memory used when idle** | App container `37.67 MiB`, DB container `27.7 MiB` | `minikube` node `1020 MiB`; each app Pod `~65.2 MiB` (`68.4 MB`) | `minikube` node `1020 MiB` (`~65.2 MiB`/Pod) + DB VM `27.7 MiB` DB container |
| **Behaviour when stopped** | Container stops; `--restart unless-stopped` restarts on crash/reboot, `docker stop` stays down | ReplicaSet immediately replaces deleted Pod (`~6.3 s`), Service keeps traffic up via remaining replica | ReplicaSet replaces Pods (`~6.3 s`); DB on VM stays up with all data intact |
| **Effort to run 4 copies** | 4 `docker run` commands + manual Nginx/port mapping | 1 command: `kubectl scale deployment/login-monitor-app --replicas=4` | 1 command: `kubectl scale deployment/login-monitor-app --replicas=4` |

