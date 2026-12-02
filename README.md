# Smart Contract Vulnerability Auditor (`v1.0.0`)

![Node.js](https://img.shields.io/badge/Node.js-22%2B%20SQLite%20WAL-339933?style=for-the-badge&logo=nodedotjs&logoColor=white)
![Solidity](https://img.shields.io/badge/Solidity-SWC--101..124%20Analyzer-A78BFA?style=for-the-badge&logo=solidity&logoColor=white)
![SARIF](https://img.shields.io/badge/SARIF-v2.1.0%20Export-22D3EE?style=for-the-badge)
![Docker](https://img.shields.io/badge/Docker-Non--Root%20Read--Only-2496ED?style=for-the-badge&logo=docker&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-Hardened%20Manifests-326CE5?style=for-the-badge&logo=kubernetes&logoColor=white)

A Web3 smart-contract security analyzer and interactive workbench detecting Solidity **SWC-101 through SWC-124** vulnerabilities (`Reentrancy`, `tx.origin`, arbitrary `delegatecall`, unchecked low-level calls, timestamp dependence, pre-0.8 arithmetic overflow, floating pragmas, missing zero-address checks) with **SARIF v2.1.0** export and **Node 22 SQLite WAL** persistence.

## Live Demo & Screenshots

![Smart Contract Auditor Console Screenshot](docs/screenshot.png)

<details>
<summary>Watch Live Vulnerable vs Hardened Vault Analysis & SARIF Walkthrough (GIF)</summary>

![Smart Contract Auditor Live Demo](docs/demo.gif)

</details>

## Architecture

```mermaid
flowchart LR
  CLI["CLI: node auditor.js SampleVault.sol --sarif"] --> ENG["Solidity SWC Static Analyzer"]
  UI["Web3 Audit Workbench (CSP-Strict)"] -->|Bearer JWT / X-API-Key| API["Express 5 + Helmet CSP + Rate Limiter"]
  API --> AUTH["scrypt + HS256 JWT Middleware"]
  AUTH --> ZOD["Zod Request Validator"]
  ZOD --> ENG
  ENG --> SARIF["SARIF v2.1.0 Serializer"]
  SARIF --> DB[("Node 22 SQLite WAL (contract_audits + contract_findings)")]
```

## Quick Start

### 1. Local Setup (Node 22+)

```bash
cp .env.example .env
npm install
npm test

# Web workbench + API
npm start

# CLI audit (exits non-zero on CRITICAL SWC findings)
node auditor.js contracts/HardenedVault.sol
node auditor.js contracts/SampleVault.sol --sarif
```

### 2. Docker (`--read-only` Non-Root)

```bash
docker compose up --build -d
```

Or run standalone container using `.env`:

```bash
docker build -t smart-contract-vuln-auditor:v1.0.0 .
docker run -d --name solidity-auditor \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --tmpfs /app/data:rw,uid=1000,gid=1000 \
  --env-file .env \
  -p 8080:8080 \
  smart-contract-vuln-auditor:v1.0.0
```

### 3. Kubernetes, Render & Ubuntu VM

```bash
kubectl apply -f k8s/
sudo bash deploy/vm/bootstrap.sh
```

Render blueprint included in [`render.yaml`](render.yaml).
