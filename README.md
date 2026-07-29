# SecBox 🔐

**An intentionally vulnerable web application** for demonstrating AccuKnox ASPM (Application Security Posture Management), KSPM (Kubernetes Security Posture Management), and CWPP (Cloud Workload Protection Platform) capabilities.

> **⚠️ WARNING:** This application contains intentional security vulnerabilities.
> **DO NOT deploy in production or expose to the internet.**
> For authorized security demonstrations and educational purposes only.

---

## 📚 Documentation

| Document | Description |
|---|---|
| [Attack Guide](docs/ATTACK_GUIDE.md) | Full exploitation walkthrough for all 16 vulns with curl commands, impact analysis, and remediation |
| [KubeArmor / CWPP Protection](docs/KUBEARMOR_CWPP_PROTECTION.md) | How KubeArmor detects and blocks each attack at runtime — with full policy examples and demo walkthrough |
| [Deployment Guide](docs/DEPLOYMENT.md) | Deploy on GitHub Pages, Docker, K8s, or Vercel — with decision matrix |
| [PRD](docs/PRD.md) | Original product requirements document |

## 🚀 Quick Start

### Option 1: Docker (Recommended)

```bash
git clone https://github.com/th3-v3ng34nc3/aditya-secBox.git
cd aditya-secBox
docker compose up --build
```

Open [http://localhost:3000](http://localhost:3000)

### Option 2: Local Development

```bash
cd backend
npm install
npm start
```

### Option 3: Kubernetes

```bash
kubectl apply -f kubernetes/namespace.yaml
kubectl apply -f kubernetes/
kubectl port-forward -n secbox-demo svc/secbox-service 3000:80
```

---

## 🎯 Vulnerabilities (16 total)

| Severity | Vulnerability | CWE | Detection |
|---|---|---|---|
| 🔴 Critical | Leaked Secret (AWS Keys) | CWE-798 | ASPM |
| 🔴 Critical | SQL Injection | CWE-89 | ASPM |
| 🔴 Critical | Stored XSS | CWE-79 | ASPM |
| 🔴 Critical | Leaked Service Account Key | CWE-200 | ASPM, KSPM |
| 🔴 Critical | Command Injection | CWE-78 | ASPM, CWPP |
| 🔴 Critical | K8s Security Misconfiguration | KSPM | KSPM |
| 🟠 High | Reflected XSS | CWE-79 | ASPM |
| 🟠 High | IDOR | CWE-639 | ASPM |
| 🟠 High | SSRF | CWE-918 | CWPP |
| 🟠 High | Broken Authentication | CWE-287 | ASPM |
| 🟠 High | Insecure Deserialization | CWE-502 | ASPM |
| 🟡 Medium | Mass Assignment | CWE-915 | ASPM |
| 🟡 Medium | Hardcoded Encryption Key | CWE-321 | ASPM |
| 🟡 Medium | Directory Traversal | CWE-22 | ASPM |
| 🟡 Medium | Security Misconfiguration | CWE-200 | KSPM, CWPP |
| 🟡 Medium | Docker Misconfiguration | Container | CWPP, ASPM |

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────┐
│              GitHub Pages                      │
│  Landing | Dashboard | API Explorer            │
└──────────────────────┬───────────────────────┘
                       │ HTTPS
┌──────────────────────▼───────────────────────┐
│           Kubernetes / Docker                  │
│  ┌────────────────────────────────────────┐   │
│  │     Node.js / Express Backend          │   │
│  │  (16 vulnerable endpoints)             │   │
│  └────────────────────────────────────────┘   │
│  ┌────────────────────────────────────────┐   │
│  │          SQLite Database                │   │
│  │  (Users, Orders, Comments, Config)     │   │
│  └────────────────────────────────────────┘   │
└──────────────────────────────────────────────┘
```

---

## 🔬 AccuKnox Product Coverage

| Product | What We Demonstrate |
|---|---|
| **ASPM** | SAST scanning finds SQLi, XSS, command injection. Secret scanning finds AWS keys, GCP SA, JWT secrets. SCA identifies vulnerable dependencies. |
| **KSPM** | Kubernetes misconfigurations: privileged containers, root user, hostPID, no resource limits, secrets as env vars. |
| **CWPP** | Runtime threats: command injection, SSRF, container escape paths, file system monitoring. |

---

## 🐳 DockerHub

```bash
docker pull th3v3ng34nc3/secbox:latest
```

---

## 📋 API Endpoints

| Method | Endpoint | Vulnerability | Auth |
|---|---|---|---|
| POST | `/api/login` | SQL Injection | No |
| GET | `/api/users/:id` | IDOR | JWT |
| PUT | `/api/users/profile` | Mass Assignment | JWT |
| GET | `/api/orders/:id` | IDOR | JWT |
| GET/POST | `/api/comments` | Stored XSS | No |
| GET | `/api/search` | Reflected XSS + SQLi | No |
| POST | `/api/admin/ping` | Command Injection | Admin |
| POST | `/api/admin/read-file` | Directory Traversal | Admin |
| POST | `/api/admin/eval` | Remote Code Execution | Admin |
| POST | `/api/proxy/fetch` | SSRF | JWT |
| GET | `/api/config/backup` | Leaked SA Key | No |
| GET | `/api/config/credentials` | Leaked Secrets | No |
| GET | `/api/health` | Info Disclosure | No |
| POST | `/api/auth/deserialize` | Insecure Deserialization | No |

---

## 📄 License

Copyright © 2026 **th3-v3ng34nc3 (Aditya Raj)**. All rights reserved.

Built for AccuKnox security product demonstrations.

---

## 👤 Author

**th3-v3ng34nc3 (Aditya Raj)** — Owner & Maintainer
