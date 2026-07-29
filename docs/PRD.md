# SecBox — intentionally vulnerable security demo application

**PRD v1.0** | 2026-07-29

---

## 1. Executive Summary

**SecBox** is a deliberately vulnerable web application purpose-built for demonstrating AccuKnox ASPM (Application Security Posture Management), KSPM (Kubernetes Security Posture Management), and CWPP (Cloud Workload Protection Platform) capabilities in customer demo sessions. It contains multiple realistic security vulnerabilities spanning the application, infrastructure, and cloud layers.

The application is designed to be:
- **Beautiful & professional** — production-looking UI that impresses customers
- **Vulnerable by design** — each vulnerability maps to a real-world AccuKnox detection capability
- **Dual-deployment** — GitHub Pages (static frontend) + Kubernetes (full stack)
- **Self-contained** — runs entirely on Docker + SQLite, no external dependencies

**Copyright** © 2026 th3-v3ng34nc3 (Aditya Raj). All rights reserved. Owner and maintainer: Aditya Raj.

---

## 2. Goals & Objectives

### Primary Goals
1. Provide a visually compelling demo environment for AccuKnox sales engineering
2. Cover vulnerabilities detectable by ASPM (SAST/SCA), KSPM (K8s misconfigs), and CWPP (runtime threats)
3. Run identically locally (Docker Compose) and on Kubernetes
4. Be self-documenting — each vulnerability is discoverable through the app's own scan results

### Secondary Goals
- Static frontend serves as a landing/marketing page via GitHub Pages
- Container images publishable to DockerHub
- Minimal external dependencies (single binary deployment)

---

## 3. Target Audience

| Audience | Value |
|---|---|
| **Prospective customers** | See AccuKnox detect real vulnerabilities in a realistic app |
| **Sales engineers** | One-click deploy demo environment |
| **Security researchers** | Practice exploiting OWASP Top 10 vulnerabilities |
| **DevOps teams** | Understand K8s security posture gaps |

---

## 4. Architecture

```
┌─────────────────────────────────────────────────┐
│                  GitHub Pages                    │
│  ┌──────────┐  ┌──────────┐  ┌───────────────┐ │
│  │ Landing  │  │Dashboard │  │ API Explorer  │ │
│  │   Page   │  │  (Static)│  │   (Static)    │ │
│  └──────────┘  └──────────┘  └───────────────┘ │
└──────────────────────┬──────────────────────────┘
                       │ HTTPS
┌──────────────────────▼──────────────────────────┐
│              Kubernetes Cluster                  │
│  ┌──────────────────────────────────────────┐   │
│  │         Node.js / Express Backend        │   │
│  │  ┌────────┐ ┌────────┐ ┌─────────────┐  │   │
│  │  │Routes  │ │ Middle │ │  Config /   │  │   │
│  │  │(Vulns) │ │ -ware  │ │   Secrets   │  │   │
│  │  └────────┘ └────────┘ └─────────────┘  │   │
│  └──────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────┐   │
│  │            SQLite Database                │   │
│  │  (Users, Orders, Comments, Config)       │   │
│  └──────────────────────────────────────────┘   │
└──────────────────────────────────────────────────┘
```

### Layers

| Layer | Technology | Deployment |
|---|---|---|
| **Frontend** | HTML5, CSS3, Vanilla JS | GitHub Pages |
| **Backend API** | Node.js 20 + Express | Docker / K8s |
| **Database** | SQLite (file-based) | Sidecar / Persistent Volume |
| **Container** | Docker multi-stage build | DockerHub |
| **Orchestration** | Kubernetes manifests | Local K8s (kind/minikube) |

---

## 5. Vulnerability Catalog

Each vulnerability includes: CWE mapping, affected component, exploitation difficulty, and which AccuKnox product detects it.

### 5.1 Leaked Secret — CWE-798
- **Location**: `backend/src/config/credentials.js`, `backend/src/config/.env`
- **Type**: Hardcoded AWS Access Key ID and Secret Access Key
- **Detection**: ASPM (Secret Scanning)
- **Difficulty**: Easy

### 5.2 SQL Injection — CWE-89
- **Location**: `backend/src/routes/users.js` (login endpoint), `backend/src/routes/search.js`
- **Type**: Direct string concatenation in SQL queries
- **Detection**: ASPM (SAST)
- **Difficulty**: Medium

### 5.3 Stored XSS — CWE-79
- **Location**: `backend/src/routes/comments.js`
- **Type**: User-supplied comment text rendered without sanitization
- **Detection**: ASPM (SAST/DAST)
- **Difficulty**: Easy

### 5.4 Reflected XSS — CWE-79
- **Location**: `backend/src/routes/search.js`
- **Type**: Search query echoed back in error messages
- **Detection**: ASPM (DAST)
- **Difficulty**: Easy

### 5.5 Leaked Service Account Key — CWE-200
- **Location**: `backend/src/secrets/gcp-service-account.json`, exposed via `/config/backup`
- **Type**: Google Cloud Platform service account JSON key file accessible via API
- **Detection**: ASPM (Secret Scanning), KSPM (Cloud Credentials)
- **Difficulty**: Easy

### 5.6 IDOR — CWE-639
- **Location**: `backend/src/routes/orders.js`
- **Type**: Order details accessible by incrementing order ID without auth check
- **Detection**: ASPM (DAST)
- **Difficulty**: Medium

### 5.7 Command Injection — CWE-78
- **Location**: `backend/src/routes/admin.js` (ping endpoint)
- **Type**: User-supplied hostname passed directly to `exec()`
- **Detection**: ASPM (SAST), CWPP (Runtime)
- **Difficulty**: Medium

### 5.8 SSRF — CWE-918
- **Location**: `backend/src/routes/proxy.js`
- **Type**: URL fetch proxy without allowlist validation
- **Detection**: CWPP (Runtime)
- **Difficulty**: Hard

### 5.9 Broken Authentication — CWE-287
- **Location**: `backend/src/middleware/auth.js`, `backend/src/routes/auth.js`
- **Type**: Weak JWT secret (`"secret"`), no token expiry, no rate limiting
- **Detection**: ASPM (SAST)
- **Difficulty**: Medium

### 5.10 Security Misconfiguration — CWE-200
- **Location**: `backend/src/server.js`
- **Type**: Stack traces exposed in production, CORS `Access-Control-Allow-Origin: *`
- **Detection**: KSPM / CWPP (Runtime analysis)
- **Difficulty**: Easy

### 5.11 Mass Assignment — CWE-915
- **Location**: `backend/src/routes/users.js` (profile update)
- **Type**: User object updated directly from request body without field filtering
- **Detection**: ASPM (SAST)
- **Difficulty**: Medium

### 5.12 Hardcoded Cryptographic Key — CWE-321
- **Location**: `backend/src/config/.env`
- **Type**: Fixed encryption key for "secure" data at rest
- **Detection**: ASPM (Secret Scanning)
- **Difficulty**: Easy

### 5.13 Insecure Deserialization — CWE-502
- **Location**: `backend/src/routes/admin.js`
- **Type**: `JSON.parse()` on user-supplied session cookie without validation
- **Detection**: ASPM (SAST)
- **Difficulty**: Hard

### 5.14 Directory Traversal — CWE-22
- **Location**: `backend/src/routes/admin.js`
- **Type**: File read endpoint without path sanitization
- **Detection**: ASPM (SAST)
- **Difficulty**: Medium

### 5.15 K8s Misconfiguration — KSPM
- **Location**: `kubernetes/deployment.yaml`
- **Type**: Container running as root, privileged mode, hostNetwork, no resource limits, secrets as env vars
- **Detection**: KSPM
- **Difficulty**: Easy

### 5.16 Docker Misconfiguration
- **Location**: `backend/Dockerfile`
- **Type**: `latest` tag, root user, exposed ports without need, multi-stage build leaking build artifacts
- **Detection**: CWPP / ASPM
- **Difficulty**: Easy

---

## 6. Functional Requirements

### 6.1 Frontend (GitHub Pages)

| # | Requirement | Priority |
|---|---|---|
| F1 | Landing page with project branding and vulnerability overview | P0 |
| F2 | Interactive dashboard showing live scan results from backend | P0 |
| F3 | API Explorer — interactive tool to explore vulnerable endpoints | P1 |
| F4 | Responsive design (desktop + mobile) with dark theme | P0 |
| F5 | Documentation section explaining each vulnerability | P1 |

### 6.2 Backend API

| # | Endpoint | Method | Vulnerability | Priority |
|---|---|---|---|---|
| B1 | `/api/login` | POST | SQL Injection (login bypass) | P0 |
| B2 | `/api/users/:id` | GET | IDOR | P0 |
| B3 | `/api/users/profile` | PUT | Mass Assignment | P1 |
| B4 | `/api/orders/:id` | GET | IDOR | P0 |
| B5 | `/api/comments` | GET/POST | Stored XSS | P0 |
| B6 | `/api/search` | GET | Reflected XSS, SQLi | P0 |
| B7 | `/api/admin/ping` | POST | Command Injection | P0 |
| B8 | `/api/admin/read-file` | POST | Directory Traversal | P1 |
| B9 | `/api/proxy/fetch` | POST | SSRF | P1 |
| B10 | `/api/config/backup` | GET | Leaked Service Account | P0 |
| B11 | `/api/config/credentials` | GET | Leaked Secrets | P0 |
| B12 | `/api/health` | GET | Verbose error handling | P2 |
| B13 | `/api/debug/env` | GET | Sensitive data exposure | P1 |
| B14 | `/api/auth/deserialize` | POST | Insecure Deserialization | P2 |

### 6.3 Database Schema

```
Users:      id, username, password_hash, email, role, credit_card, api_key
Orders:     id, user_id, product, amount, status, created_at
Comments:   id, username, text, created_at
Products:   id, name, description, price, category
AuditLog:   id, user_id, action, ip_address, timestamp
```

---

## 7. Non-Functional Requirements

| # | Requirement | Target |
|---|---|---|
| N1 | Container image size | < 150 MB |
| N2 | API response time | < 500ms (p95) |
| N3 | Concurrent users | 50+ |
| N4 | Startup time | < 5 seconds |
| N5 | GitHub Pages load | < 3 seconds |
| N6 | Demo reset capability | Single API call to reseed database |

---

## 8. Deployment Strategy

### 8.1 GitHub Pages
- **Branch**: `gh-pages`
- **Content**: `/frontend/` directory
- **Domain**: `th3-v3ng34nc3.github.io/aditya-secBox`
- **Action**: `.github/workflows/deploy-pages.yml`

### 8.2 DockerHub
- **Repository**: `th3v3ng34nc3/secbox`
- **Tags**: `latest`, `v<semver>`
- **Action**: `.github/workflows/build-push.yml`

### 8.3 Kubernetes
- **Namespace**: `secbox-demo`
- **Resources**: Deployment (1 replica), Service (NodePort), ConfigMap, Secret
- **Volume**: HostPath for SQLite persistence

### 8.4 Local Development
```bash
docker compose up --build
# OR
cd backend && npm install && npm start
```

---

## 9. Directory Structure

```
aditya-secBox/
├── PRD.md
├── README.md
├── LICENSE
├── .gitignore
├── .github/workflows/
│   ├── deploy-pages.yml
│   └── build-push.yml
├── docker-compose.yml
├── frontend/
│   ├── index.html
│   ├── dashboard.html
│   ├── api-explorer.html
│   ├── css/
│   │   └── style.css
│   └── js/
│       ├── app.js
│       ├── dashboard.js
│       └── api-explorer.js
├── backend/
│   ├── package.json
│   ├── Dockerfile
│   ├── .dockerignore
│   ├── .env
│   └── src/
│       ├── server.js
│       ├── seed.js
│       ├── routes/
│       │   ├── auth.js
│       │   ├── users.js
│       │   ├── orders.js
│       │   ├── comments.js
│       │   ├── search.js
│       │   ├── admin.js
│       │   ├── proxy.js
│       │   └── config.js
│       ├── middleware/
│       │   └── auth.js
│       ├── config/
│       │   ├── credentials.js
│       │   └── .env
│       └── secrets/
│           └── gcp-service-account.json
└── kubernetes/
    ├── deployment.yaml
    ├── service.yaml
    └── configmap.yaml
```

---

## 10. Success Metrics

| Metric | Target |
|---|---|
| Vulnerabilities detected by AccuKnox | 15+ |
| Time to deploy demo | < 2 minutes |
| Customer satisfaction during demo | High |
| Repeat usage by sales engineers | Weekly |
| GitHub Pages uptime | 99.9% |

---

## 11. Timeline

| Phase | Tasks | Duration |
|---|---|---|
| **Phase 1** | PRD, project structure, backend core | Day 1 |
| **Phase 2** | Frontend UI, vulnerability implementation | Day 2 |
| **Phase 3** | Docker, K8s, CI/CD pipelines | Day 3 |
| **Phase 4** | Testing, documentation, demo validation | Day 4 |

---

## 12. Appendix

### A. OWASP Top 10 Coverage
- A01:2021 - Broken Access Control → IDOR (5.6)
- A02:2021 - Cryptographic Failures → Leaked Secret (5.1), Hardcoded Key (5.12)
- A03:2021 - Injection → SQL Injection (5.2), Command Injection (5.7)
- A04:2021 - Insecure Design → Mass Assignment (5.11)
- A05:2021 - Security Misconfiguration → CORS (5.10), K8s (5.15)
- A06:2021 - Vulnerable Components → (via package.json with known vulns)
- A07:2021 - Identification & Auth Failures → Broken Auth (5.9)
- A08:2021 - Software & Data Integrity → Insecure Deserialization (5.13)
- A09:2021 - Security Logging & Monitoring → (absence of audit)
- A10:2021 - SSRF → SSRF (5.8)
- Plus: XSS (5.3, 5.4), Directory Traversal (5.14)

### B. AccuKnox Product Alignment
| Vulnerability | ASPM | KSPM | CWPP |
|---|---|---|---|
| Leaked Secret | ✅ | ✅ | — |
| SQL Injection | ✅ | — | — |
| XSS | ✅ | — | — |
| Service Account Key | ✅ | ✅ | — |
| IDOR | ✅ | — | — |
| Command Injection | ✅ | — | ✅ |
| SSRF | — | — | ✅ |
| K8s Misconfig | — | ✅ | — |
| Docker Misconfig | ✅ | — | ✅ |

---

*Document maintained by Aditya Raj (th3-v3ng34nc3)*
