# 🛡️ SentinelGate v2 — Secure API Communication & Token Validation

**SentinelGate v2** is a defense-in-depth Secure API Gateway, cryptographic token validation engine, and real-time **Security Operations Center (SOC)** platform built with Node.js and Express. It protects RESTful API traffic against OWASP API Security Top 10 threats—including Man-in-the-Middle (MitM) interception, payload tampering, packet replay attacks, token forgery, stolen refresh token reuse, and privilege escalation.

---

## 👥 Project Team & Module Ownership

| Member Name | SAP ID | Role | Owned Modules & Security Layers |
| :--- | :--- | :--- | :--- |
| **Harshit Gupta** | `590017909` | **Team Lead** | RBAC & Scope Guard (`rbacGuard.js`), PII-Masked Audit Logging (`auditLogger.js`), Live SOC Telemetry & Dashboard (`socTelemetry.js`, `socRoutes.js`, `public/index.html`) |
| **Kaustuv** | `590019141` | **Core Developer** | Asymmetric RS256 JWT Engine, RFC 7517 JWKS Discovery (`/.well-known/jwks.json`), Refresh Token Rotation & Reuse Detection, JTI Revocation (`tokenValidator.js`) |
| **Utsav Kumar** | `590014566` | **Core Developer** | TLS 1.3 Enforcement, Forward-Secrecy Cipher Hardening, HSTS & mTLS Hook (`tlsEnforcement.js`), HMAC-SHA256 Payload Integrity (`hmacIntegrity.js`) |
| **Kishan Kumar** | `590018992` | **Core Developer** | Sliding-Window Timestamp & Nonce Replay Defense (`replayDefense.js`), Redis / In-Memory TTL Cache (`cacheStore.js`), Sliding-Window Rate Limiting |
| **Ankit** | `TBD` | **Core Developer** | Automated 9-Stage Penetration & Attack Simulation (`scripts/simulate_attacks.js`), Cryptographic Asset Provisioning (`scripts/generate_crypto_assets.js`), Salted `scrypt` Password Security (`passwordCrypto.js`) |

---

## ✨ Core Security Capabilities

* **Transport Layer Hardening (TLS 1.2 / TLS 1.3):** Enforces native HTTPS with forward-secrecy AEAD cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`), rejects plaintext HTTP (`426`) and deprecated TLS versions (`403`), applies HSTS and Helmet CSP headers, and includes an optional mTLS client certificate hook.
* **Deterministic Replay Attack Defense:** Requires high-entropy `X-Request-Nonce` and `X-Request-Timestamp` headers on protected endpoints, enforces a strict $\pm 30\text{s}$ clock-skew window (`401`), and performs atomic `SETNX` nonce tracking with TTL via Redis (or automatic in-memory fallback) to block duplicate nonces (`409`).
* **HMAC-SHA256 Payload & Header Integrity:** Verifies `X-Request-Signature` across `METHOD | PATH | TIMESTAMP | NONCE | BODY` using constant-time `crypto.timingSafeEqual` to catch in-transit MitM payload tampering (`401`).
* **Asymmetric RS256 JWT, JWKS & Refresh Rotation:** Signs tokens with a 2048-bit RSA private key, verifies strictly with `algorithms: ['RS256']` to prevent `alg: none` and key-confusion exploits, publishes public keys at `/.well-known/jwks.json` (RFC 7517), revokes entire session families on stolen refresh token reuse, and supports instant `jti` blacklisting.
* **Granular RBAC & Salted `scrypt` Hashing:** Enforces both role hierarchy (`viewer`, `analyst`, `admin`) and fine-grained permission scopes (`records:read`, `records:write`, `system:audit`) while securing credentials with per-user salted `crypto.scryptSync` hashes.
* **Real-Time SOC Dashboard & PII-Masked Logging:** Streams live security telemetry via Server-Sent Events (SSE) to `https://localhost:8443/` and writes structured JSON audit trails to `logs/security-audit.log` with automatic redaction of passwords, tokens, and `Authorization` headers.

---

## 🏗️ Security Pipeline Architecture

```text
Client / Browser / API Consumer
       │
       │  HTTPS (TLS 1.3 + Forward-Secrecy AEAD Ciphers)
       ▼
┌────────────────────────────────────────────────────────────────────────┐
│               SentinelGate v2 — Security Middleware Pipeline           │
│                                                                        │
│  [1] Audit Correlation & PII Masker        (Harshit Gupta - 590017909) │
│  [2] TLS 1.3 / Cipher / HSTS Guard         (Utsav Kumar   - 590014566) │
│  [3] Sliding-Window Rate Limiter           (Kishan Kumar  - 590018992) │
│  [4] Nonce & Timestamp Replay Guard        (Kishan Kumar  - 590018992) │
│  [5] HMAC-SHA256 Payload Integrity         (Utsav Kumar   - 590014566) │
│  [6] RS256 JWT / JWKS / JTI Blacklist      (Kaustuv       - 590019141) │
│  [7] RBAC Role & Scope Policy Guard        (Harshit Gupta - 590017909) │
└───────────────────┬─────────────────────────────────┬──────────────────┘
                    │                                 │
                    ▼                                 ▼
     Redis / In-Memory TTL Cache         Live SOC Dashboard (SSE) &
   (Nonces, JTI Blacklist, Families)       logs/security-audit.log
                    │
                    ▼
        Protected Business API Routes
        (Verified by Ankit's 9-Stage Attack Suite)
```

---

## 📂 Repository Structure

```text
sentinelgate_secure_api_v2/
├── package.json                        # Dependencies & npm scripts
├── .env.example                        # Environment configuration template
├── README.md                           # Project documentation
├── certs/                              # [Auto-generated] X.509 TLS certificate & key
├── keys/                               # [Auto-generated] 2048-bit RSA keypair for RS256
├── logs/                               # Structured PII-masked JSON audit logs
├── public/
│   └── index.html                      # Interactive Live SOC Dashboard & Attack Simulator
├── scripts/
│   ├── generate_crypto_assets.js       # Provisions RSA-2048 keys & X.509 TLS certificates
│   └── simulate_attacks.js             # 9-stage automated penetration & security test suite
└── src/
    ├── server.js                       # HTTPS TLS 1.3 API Gateway entry point
    ├── config/
    │   └── securityConfig.js           # Central TLS, JWT, HMAC, Replay & Rate-Limit policy
    ├── middleware/
    │   ├── auditLogger.js              # Correlation ID, Winston JSON logger & PII redaction
    │   ├── tlsEnforcement.js           # TLS version, cipher inspection, HSTS & mTLS check
    │   ├── replayDefense.js            # Nonce & ±30s timestamp sliding-window defense
    │   ├── hmacIntegrity.js            # Constant-time HMAC-SHA256 payload verification
    │   ├── tokenValidator.js           # RS256 JWT engine, JWKS exporter & token rotation
    │   └── rbacGuard.js                # Role hierarchy & permission scope enforcement
    ├── routes/
    │   ├── authRoutes.js               # Login, Refresh Rotation & JTI Revocation endpoints
    │   ├── resourceRoutes.js           # Tiered RBAC-protected business API endpoints
    │   └── socRoutes.js                # SOC metrics snapshot & SSE real-time stream
    └── utils/
        ├── cacheStore.js               # Redis SETNX client with in-memory TTL fallback
        ├── passwordCrypto.js           # scrypt salted hashing & timing-safe comparison
        └── socTelemetry.js             # Real-time KPI aggregator & EventEmitter bus
```

---

## 🛠️ Setup & Execution

### Prerequisites
* **Node.js** v18+ (tested on v20 / v24 LTS)
* **OpenSSL CLI** (pre-installed on macOS/Linux; bundled with Git Bash on Windows)
* **Redis** *(Optional)* — set `USE_REDIS=true` in `.env` for distributed caching; otherwise the built-in in-memory TTL store runs automatically.

### Installation & Provisioning
```bash
cd sentinelgate_secure_api_v2
npm install
cp .env.example .env
npm run setup-keys
```

### Start the Live HTTPS Gateway & SOC Dashboard
```bash
npm start
```
Open **`https://localhost:8443/`** in Chrome (click **Advanced** $\rightarrow$ **Proceed to localhost** for the local self-signed certificate) to launch the interactive SOC dashboard and 1-click attack simulator.

### Run the 9-Stage Automated Penetration Test Suite
Ensure port `8443` is free, then run:
```bash
npm run test-suite
```
This verifies JWKS discovery (`200`), TLS 1.3 login (`200`), HMAC-signed authorized access (`200`), duplicate nonce replay (`409`), stale timestamp drift (`401`), MitM payload tampering (`401`), RBAC privilege escalation (`403`), refresh token reuse trap (`401`), and revoked token rejection (`401`).

---

## 🔌 API Endpoints & Demo Accounts

| Method | Endpoint | Access / Controls | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | TLS 1.2/1.3 | Interactive Live SOC Dashboard & Attack Simulator |
| `GET` | `/health` | TLS 1.2/1.3 | Gateway health, active TLS version & cipher suite |
| `GET` | `/.well-known/jwks.json` | TLS 1.2/1.3 | RFC 7517 public RSA key set (`kid: sg-rsa-2026-01`) |
| `POST` | `/api/v1/auth/token` | TLS, Replay, HMAC | Authenticates user & mints RS256 Access + Refresh tokens |
| `POST` | `/api/v1/auth/refresh` | TLS, Replay | Rotates refresh token & traps reused tokens |
| `POST` | `/api/v1/auth/revoke` | TLS, Replay, JWT | Blacklists active access token `jti` immediately |
| `GET` | `/api/v1/resources/financial-records` | `viewer`, `analyst`, `admin` | Reads protected records (`records:read`) |
| `POST` | `/api/v1/resources/financial-records` | `analyst`, `admin` | Creates a transaction record (`records:write`) |
| `DELETE` | `/api/v1/resources/system-audit-purge` | `admin` only | Executes privileged admin action (`system:audit`) |
| `GET` | `/api/v1/soc/stream` | TLS 1.2/1.3 | Real-time Server-Sent Events (SSE) security stream |

**Demo Credentials (`scrypt` Hashed):**
* `admin_harshit` / `AdminPassword@2026!` (`admin`)
* `analyst_kaustuv` / `AnalystPassword@2026!` (`analyst`)
* `viewer_utsav` / `ViewerPassword@2026!` (`viewer`)

---

## 🔧 Troubleshooting

* **`EADDRINUSE: address already in use 127.0.0.1:8443`:** Stop the running server with `Ctrl + C`, or free the port on macOS/Linux via `lsof -ti:8443 | xargs kill -9`.
* **Self-Signed Certificate Warning:** Expected for local certificates generated by `npm run setup-keys`; proceed past the browser warning or use `curl -k`.
* **Dashboard Buttons Blocked by CSP:** Ensure `scriptSrcAttr: ["'unsafe-inline'"]` is present in the Helmet CSP directives inside `src/server.js`.

---

## 📄 License

Developed for academic cybersecurity evaluation under the **MIT License**.