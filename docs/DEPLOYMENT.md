# SecBox Deployment Guide

**Deployment options for the SecBox intentionally vulnerable demo application**

Copyright © 2026 **th3-v3ng34nc3 (Aditya Raj)**

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [GitHub Pages (Frontend Only)](#2-github-pages-frontend-only)
3. [Local Development (npm)](#3-local-development-npm)
4. [Docker Compose (Recommended)](#4-docker-compose)
5. [DockerHub + Manual Docker](#5-dockerhub--manual-docker)
6. [Kubernetes (Kind / Minikube / K3s)](#6-kubernetes)
7. [Production Considerations](#7-production-considerations)
8. [Troubleshooting](#8-troubleshooting)

---

## 1. Architecture Overview

Before choosing a deployment mode, understand what each component does:

| Component | Purpose | Static/Dynamic |
|---|---|---|
| **Frontend** | Landing page, dashboard, API explorer | Static (HTML/CSS/JS) |
| **Backend API** | 16 vulnerable endpoints + SQLite database | Dynamic (Node.js/Express) |
| **Database** | Users, orders, comments, config secrets | Dynamic (SQLite file) |

```
┌────────────────────────────────────────┐
│         GitHub Pages (static)          │
│  Frontend: index, dashboard, explorer  │
└──────────────┬─────────────────────────┘
               │ (API calls via fetch())
┌──────────────▼─────────────────────────┐
│     Docker / K8s / Local Server        │
│  Backend API (Node.js) + SQLite DB     │
└────────────────────────────────────────┘
```

**Key insight:** The backend API is where all the vulnerabilities live. You always need the backend running somewhere — the frontend is just a UI over it.

---

## 2. GitHub Pages (Frontend Only)

### What Gets Deployed

The **frontend only** — `frontend/` directory — is deployed to GitHub Pages. This provides:
- The landing page with vulnerability catalog
- The security dashboard (connection to backend is needed for live data)
- The API Explorer (needs a running backend URL to point to)

The backend **cannot** run on GitHub Pages as it only serves static files. You must run the backend separately (Docker, K8s, or local server) and configure the frontend to point to it.

### Automatic Deployment via GitHub Actions

**Step 1:** Push to the `main` branch. The workflow at `.github/workflows/deploy-pages.yml` automatically deploys.

**Step 2:** In your GitHub repo:
1. Go to **Settings → Pages**
2. Set **Source** to **GitHub Actions**
3. The workflow file is already configured

**Step 3:** Push to `main`:
```bash
git add .
git commit -m "Initial deploy"
git push origin main
```

The workflow will:
1. Upload the `frontend/` directory as a Pages artifact
2. Deploy it to `https://th3-v3ng34nc3.github.io/aditya-secBox/`

### Manual Deployment (without Actions)

```bash
# From project root
cd frontend

# Option A: Deploy to gh-pages branch
npx gh-pages -d . --branch gh-pages

# Option B: Use the GitHub CLI
gh repo create th3-v3ng34nc3/aditya-secBox --public --source=.
git checkout -b gh-pages
cp -r frontend/* .
git add . && git commit -m "Deploy to Pages"
git push origin gh-pages
```

### Configuring the Backend URL

When the frontend loads, it looks for the backend at `http://localhost:3000` by default. In the API Explorer, users can change this URL to point to a remote backend.

For demo environments, you can set the default in `frontend/js/app.js`:
```javascript
const API_BASE = 'https://your-backend.example.com';
```

### GitHub Pages Limits

| Limit | Value | Impact |
|---|---|---|
| Build time | 10 min per run | More than enough |
| Bandwidth | 100 GB/month | Sufficient for demos |
| File count | No limit | ~20 files, fine |
| File size | 25 MB per file | Static files are tiny |
| Custom domain | Supported | Configure in repo settings |
| HTTPS | Required | Free Let's Encrypt via GitHub |

---

## 3. Local Development (npm)

### Prerequisites

- Node.js 18+ (tested on Node 20/22/26)
- npm 9+

### Installation

```bash
# Clone the repository
git clone https://github.com/th3-v3ng34nc3/aditya-secBox.git
cd aditya-secBox/backend

# Install dependencies
npm install

# Start the server
npm start
```

### Server Output

```
  🚀 SecBox API Server
  ─────────────────────
  Local:   http://0.0.0.0:3000
  Health:  http://0.0.0.0:3000/api/health
  API:     http://0.0.0.0:3000/api
  ─────────────────────
  ⚠️  This server contains intentional vulnerabilities
  ⚠️  DO NOT deploy in production
```

### Access the Application

| URL | What |
|---|---|
| http://localhost:3000 | Landing page (served via static middleware) |
| http://localhost:3000/dashboard.html | Security dashboard |
| http://localhost:3000/api-explorer.html | API Explorer |
| http://localhost:3000/api/health | Backend health check |
| http://localhost:3000/api/login | Login endpoint |
| http://localhost:3000/api/config/backup | Leaked secrets |

### Development Mode (with auto-reload)

```bash
# Requires Node 18+
npm run dev
```

### Database Location

The SQLite database is created at `backend/data/secbox.db`. To reset:
```bash
rm backend/data/secbox.db
npm start  # Automatically re-seeds
```

---

## 4. Docker Compose

### Prerequisites

- Docker Engine 24+
- Docker Compose v2+

### Quick Start

```bash
# Clone and start
git clone https://github.com/th3-v3ng34nc3/aditya-secBox.git
cd aditya-secBox
docker compose up --build
```

### What Happens

1. Docker builds the image from `backend/Dockerfile`
2. The container runs with:
   - Port 3000 mapped to host (`-p 3000:3000`)
   - SQLite data persisted via a Docker volume
   - Environment variables injected with secrets
3. The Node.js server starts, seeds the database, and listens for requests

### Environment Variables

The `docker-compose.yml` injects secrets as environment variables:

```yaml
environment:
  - JWT_SECRET=secbox-jwt-secret-key-2024
  - AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
  - AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

These are detectable by AccuKnox ASPM secret scanning in container images.

### Useful Commands

```bash
# Start in background
docker compose up -d

# View logs
docker compose logs -f

# Rebuild (after code changes)
docker compose up --build

# Stop and remove
docker compose down

# Reset everything (including database volume)
docker compose down -v

# Check container details
docker inspect secbox-demo

# Get shell access
docker exec -it secbox-demo bash

# Check running as root
docker exec secbox-demo whoami
# root
```

### Port Mapping

| Host Port | Container Port | Service |
|---|---|---|
| 3000 | 3000 | Application |
| 9229 | 9229 | Debugger (exposed vulnerability) |

---

## 5. DockerHub + Manual Docker

### Pull from DockerHub

```bash
# Pull the latest image
docker pull th3v3ng34nc3/secbox:latest

# Run it
docker run -d \
  --name secbox-demo \
  -p 3000:3000 \
  -p 9229:9229 \
  -v secbox-data:/app/data \
  th3v3ng34nc3/secbox:latest
```

### Verify the Container

```bash
# Check it's running
docker ps | grep secbox

# Test the API
curl http://localhost:3000/api/health

# Check security posture
docker inspect secbox-demo --format '{{.HostConfig.Privileged}}'
# false (Docker's default)
```

### Build and Push to DockerHub

```bash
# Build the image
cd backend
docker build -t th3v3ng34nc3/secbox:latest .

# Tag with version
docker tag th3v3ng34nc3/secbox:latest th3v3ng34nc3/secbox:v1.0.0

# Login and push
docker login -u th3v3ng34nc3
docker push th3v3ng34nc3/secbox:latest
docker push th3v3ng34nc3/secbox:v1.0.0
```

### Automated DockerHub Push (CI/CD)

The workflow at `.github/workflows/build-push.yml` automatically builds and pushes when:

1. Code is pushed to `main` branch AND changes occur in `backend/**` or `Dockerfile`
2. A tag matching `v*` is pushed (e.g., `v1.0.0`, `v2.1.0`)
3. The workflow is manually triggered from GitHub Actions UI

**Setup required:**
1. Go to GitHub repo → **Settings → Secrets and variables → Actions**
2. Add `DOCKERHUB_TOKEN` as a repository secret (get token from DockerHub account settings)
3. The workflow uses `th3v3ng34nc3` as the DockerHub username

Tags pushed:
- `latest` — every push to main
- `main` — branch ref
- `v1.0.0` — semver tag format
- `sha-<commit>` — commit SHA

---

## 6. Kubernetes

### Prerequisites

- `kubectl` installed and configured
- A Kubernetes cluster (Kind, Minikube, K3s, or Docker Desktop K8s)

### Option A: Kind (Recommended for Local)

```bash
# Create a Kind cluster
kind create cluster --name secbox-demo

# Apply all manifests
kubectl apply -f kubernetes/

# Port forward to access
kubectl port-forward -n secbox-demo svc/secbox-service 3000:80
```

### Option B: Minikube

```bash
# Start minikube
minikube start --cpus 2 --memory 4096

# Apply manifests
kubectl apply -f kubernetes/

# Get the service URL
minikube service secbox-service -n secbox-demo --url
```

### Option C: K3s (Lightweight)

```bash
# Install k3s
curl -sfL https://get.k3s.io | sh -

# Apply manifests
kubectl apply -f kubernetes/

# Get node port
kubectl get svc -n secbox-demo secbox-service
# Access at http://<node-ip>:30080
```

### What the Manifests Do

```
kubernetes/
├── namespace.yaml       # Creates 'secbox-demo' namespace
├── configmap.yaml       # Application config + leaked credentials
├── secret.yaml          # GCP service account (base64 encoded)
├── deployment.yaml      # Pod spec with privileged container
└── service.yaml         # NodePort service (port 30080)
└── kustomization.yaml   # Bundle everything together
```

### Apply with Kustomize

```bash
# Apply everything at once
kubectl apply -k kubernetes/

# Verify
kubectl get all -n secbox-demo
```

### Verify Deployment

```bash
# Check pods
kubectl get pods -n secbox-demo

# Check logs
kubectl logs -n secbox-demo -l app=secbox

# Test the API
kubectl port-forward -n secbox-demo svc/secbox-service 3000:80 &
curl http://localhost:3000/api/health

# Verify security misconfigurations
kubectl get pod -n secbox-demo -o jsonpath='{.items[0].spec.containers[0].securityContext}'
# {"privileged":true,"runAsUser":0,"allowPrivilegeEscalation":true,...}
```

### Accessing the Application

| Method | URL | Notes |
|---|---|---|
| Port-forward | `http://localhost:3000` | `kubectl port-forward` |
| NodePort | `http://<node-ip>:30080` | Requires node network access |
| Ingress | Custom domain | Need to set up an Ingress controller |

### Adding an Ingress

```yaml
# kubernetes/ingress.yaml (optional)
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secbox-ingress
  namespace: secbox-demo
spec:
  rules:
    - host: secbox.demo.local
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: secbox-service
                port:
                  number: 80
```

Apply with:
```bash
kubectl apply -f kubernetes/ingress.yaml
```

### Cleaning Up

```bash
# Delete everything
kubectl delete namespace secbox-demo

# Or if using kustomize
kubectl delete -k kubernetes/

# Delete kind cluster
kind delete cluster --name secbox-demo
```

---

## 7. Multi-Environment Configuration

### Scenario: Frontend on GitHub Pages + Backend on K8s

This is the most common demo setup. Here's how to wire them together:

```
GitHub Pages (Frontend)                     K8s Cluster (Backend)
┌──────────────────┐                        ┌──────────────────┐
│  Landing Page    │  ── API calls ────►    │  Express Server  │
│  Dashboard       │   (fetch via URL)      │  Vulnerable APIs │
│  API Explorer    │  ◄──── JSON ──────     │  SQLite Database │
└──────────────────┘                        └──────────────────┘
```

**Step 1:** Deploy backend to K8s with an Ingress:
```bash
kubectl apply -k kubernetes/
# Set up Ingress with domain e.g., api.secbox.demo
```

**Step 2:** Update the frontend to point to your backend:

In `frontend/js/app.js`, change:
```javascript
const API_BASE = localStorage.getItem('secbox-api-base') || 'http://localhost:3000';
```

Users can also set the backend URL in the API Explorer UI.

**Step 3:** Deploy frontend to GitHub Pages as described in [Section 2](#2-github-pages-frontend-only).

### Scenario: Everything on a Single VPS

```bash
# Clone, build, and run
git clone https://github.com/th3-v3ng34nc3/aditya-secBox.git
cd aditya-secBox
docker compose up -d

# With Nginx reverse proxy (recommended)
# /etc/nginx/sites-available/secbox
server {
    listen 80;
    server_name secbox.example.com;
    
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

### Scenario: Isolated Demo Environment

For internal demos where you don't want internet access:

```bash
# Pre-pull the image
docker pull th3v3ng34nc3/secbox:latest

# On demo day (no internet needed)
docker run -d -p 3000:3000 th3v3ng34nc3/secbox:latest
```

---

## 8. Troubleshooting

### Common Issues

#### Issue: `EADDRINUSE: address already in use :::3000`

```bash
# Find what's using port 3000
lsof -i :3000

# Kill the process
kill -9 <PID>
```

#### Issue: SQLite database locked

```bash
# Remove stale database files
rm -f backend/data/secbox.db backend/data/secbox.db-wal backend/data/secbox.db-shm
```

#### Issue: Docker build fails

```bash
# Clear Docker build cache
docker compose build --no-cache

# Or rebuild from scratch
docker system prune -a
docker compose build
```

#### Issue: `npm install` fails on native modules

```bash
# The project uses sql.js (WASM, no native compilation)
# If you get errors, ensure you have python3 and make:
python3 --version
make --version
```

#### Issue: K8s pod keeps crashing

```bash
# Check pod logs
kubectl logs -n secbox-demo -l app=secbox

# Check pod events
kubectl describe pod -n secbox-demo

# Check if image can be pulled
kubectl describe pod -n secbox-demo | grep -A5 "Image"
```

#### Issue: GitHub Actions workflow fails

```bash
# For deploy-pages.yml
# 1. Check GitHub Pages is enabled in repo settings
# 2. Ensure GITHUB_TOKEN has pages:write permission
# 3. Verify the workflow file is in .github/workflows/

# For build-push.yml
# 1. Verify DOCKERHUB_TOKEN is set in repo secrets
# 2. Check DockerHub repository exists
```

---

## Quick Reference Card

| Task | Command |
|---|---|
| **Local dev** | `cd backend && npm start` |
| **Docker** | `docker compose up --build` |
| **K8s deploy** | `kubectl apply -k kubernetes/` |
| **K8s port-forward** | `kubectl port-forward -n secbox-demo svc/secbox-service 3000:80` |
| **DockerHub push** | `docker push th3v3ng34nc3/secbox:latest` |
| **GitHub Pages** | Push to `main` (auto-deploys via Actions) |
| **Database reset** | `rm backend/data/secbox.db && npm start` |
| **API health check** | `curl http://localhost:3000/api/health` |
| **SQLi login** | `curl -X POST -d '{"username":"\' OR \'1\'=\'1\' --","password":"x"}' http://localhost:3000/api/login` |
| **Leaked secrets** | `curl http://localhost:3000/api/config/backup` |

---

## Deployment Decision Matrix

| Criterion | GitHub Pages | Local npm | Docker Compose | Kubernetes |
|---|---|---|---|---|
| **Setup time** | 2 min | 1 min | 2 min | 5 min |
| **Internet required** | Yes (hosting) | No | No (after pull) | No (after pull) |
| **Persistence** | N/A | Manual | Docker volume | HostPath |
| **Frontend** | ✅ Full | ✅ Full | ✅ Full | ✅ Full |
| **Backend API** | ❌ No | ✅ Yes | ✅ Yes | ✅ Yes |
| **Demo complexity** | Limited | Medium | Full | Full |
| **Security posture** | Static only | All 16 vulns | All 16 + Docker | All 16 + K8s |
| **Resource usage** | Free | CPU + RAM | 150MB disk | 300MB+ disk |
| **Best for** | Landing page | Dev/testing | Customer demos | Full enterprise demo |

---

## Summary

| Deployment Mode | Frontend (Pages) | Backend APIs | Database | All 16 Vulns | AccuKnox Demo Coverage |
|---|---|---|---|---|---|
| **GitHub Pages only** | ✅ | ❌ | ❌ | ❌ (0/16) | None (static only) |
| **Local npm** | ✅ | ✅ | ✅ (SQLite) | ✅ (16/16) | ASPM only |
| **Docker Compose** | ✅ | ✅ | ✅ (SQLite) | ✅ (16/16) | ASPM + CWPP |
| **Kubernetes** | ✅ | ✅ | ✅ (SQLite) | ✅ (16/16) | ASPM + KSPM + CWPP |

**For the best AccuKnox demo experience, use Docker Compose or Kubernetes** — these cover ASPM, KSPM, and CWPP detections. GitHub Pages alone serves only the static frontend without any vulnerable backend.

---

*Document maintained by **Aditya Raj (th3-v3ng34nc3)** — Copyright © 2026*
