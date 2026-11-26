# 🛡️ SentinelGate v2 — Secure API Communication & Token Validation

**SentinelGate v2** is a defense-in-depth Secure API Gateway, cryptographic token validation engine, and real-time **Security Operations Center (SOC)** dashboard built with Node.js and Express. It protects RESTful API traffic against modern OWASP API Security Top 10 threats—including man-in-the-middle (MitM) interception, payload tampering, packet replay attacks, token forgery, stolen refresh token reuse, and privilege escalation.

---

## 👥 Team Roster & Module Ownership

| Member Name | SAP ID | Role | Owned Modules & Security Layers |
| :--- | :--- | :--- | :--- |
| **Harshit Gupta** | `590017909` | **Team Lead** | RBAC & Scope Guard (`rbacGuard.js`), PII-Masked Audit Logging (`auditLogger.js`), Live SOC Telemetry & Dashboard (`socTelemetry.js`, `socRoutes.js`, `public/index.html`) |
| **Kaustuv** | `590019141` | **Core Developer** | Asymmetric RS256 JWT Engine, RFC 7517 JWKS Discovery (`/.well-known/jwks.json`), Refresh Token Rotation & Reuse Detection, JTI Revocation (`tokenValidator.js`) |
| **Utsav Kumar** | `590014566` | **Core Developer** | TLS 1.3 Enforcement, Forward-Secrecy Cipher Hardening, HSTS & mTLS Hook (`tlsEnforcement.js`), HMAC-SHA256 Payload Integrity (`hmacIntegrity.js`) |
| **Kishan Kumar** | `590018992` | **Core Developer** | Sliding-Window Timestamp & Nonce Replay Defense (`replayDefense.js`), Redis / In-Memory TTL Cache (`cacheStore.js`), Sliding-Window Rate Limiting |

---

## ✨ Key Cybersecurity Features

1. **Strict Transport Layer Security (TLS 1.2 / TLS 1.3):**
   - Native HTTPS server enforcing modern AEAD forward-secrecy cipher suites (`TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`).
   - Rejects unencrypted plaintext HTTP (`426 Upgrade Required`) and deprecated TLS versions (`403 Forbidden`).
   - Enforces `Strict-Transport-Security` (HSTS), `Cache-Control: no-store`, Helmet security headers, and optional Mutual TLS (mTLS) client certificate checks.

2. **Deterministic Replay Attack Defense:**
   - Requires `X-Request-Nonce` (high-entropy UUID) and `X-Request-Timestamp` (Unix epoch or ISO-8601) headers on protected endpoints.
   - Rejects requests outside a configurable $\pm 30\text{s}$ clock-skew window (`401 Unauthorized`).
   - Performs atomic `SETNX` nonce tracking with TTL via Redis (with automatic in-memory TTL fallback) to immediately block duplicate nonces (`409 Conflict`).

3. **HMAC-SHA256 Request & Payload Integrity:**
   - Verifies `X-Request-Signature` across `METHOD | PATH | TIMESTAMP | NONCE | BODY` using `crypto.timingSafeEqual`.
   - Detects in-transit Man-in-the-Middle (MitM) payload tampering (`401 Integrity Check Failed`).

4. **Asymmetric RS256 JWT, RFC 7517 JWKS & Refresh Token Rotation:**
   - Signs tokens with a 2048-bit RSA private key and verifies strictly with `algorithms: ['RS256']` to defeat `alg: none` and `HS256` key-confusion exploits.
   - Publishes the public key dynamically at `/.well-known/jwks.json` (RFC 7517).
   - Implements **Refresh Token Rotation** bound to session families—replaying an already-rotated refresh token triggers automatic revocation of the entire session family.
   - Supports instant access-token logout via `jti` blacklisting (`POST /api/v1/auth/revoke`).

5. **Granular RBAC, Scopes & `scrypt` Password Hashing:**
   - Enforces both role hierarchy (`viewer`, `analyst`, `admin`) and fine-grained permission scopes (`records:read`, `records:write`, `system:audit`).
   - Stores credentials using per-user 16-byte salted `crypto.scryptSync` hashes with timing-safe verification.

6. **Live SOC Dashboard & PII-Masked Audit Telemetry:**
   - Interactive web console at `https://localhost:8443/` with real-time KPI counters, 1-click cyberattack simulators, decoded JWT inspector, and a **Server-Sent Events (SSE)** live security feed.
   - Automatically redacts sensitive fields (`password`, `authorization`, `token`, `secret`, `refreshToken`) before writing structured JSON logs to `logs/security-audit.log`.

---

## 🏗️ System Architecture

```text
Client / Browser / API Consumer
       │
       │  HTTPS (TLS 1.3 + Forward-Secrecy AEAD Ciphers)
       ▼
┌──────────────────────────────────────────────────────────────────────┐
│              SentinelGate v2 — Security Middleware Pipeline          │
│                                                                      │
│  [1] Audit Correlation & PII Masker      (Harshit Gupta - 590017909) │
│  [2] TLS 1.3 / Cipher / HSTS Guard       (Utsav Kumar   - 590014566) │
│  [3] Sliding-Window Rate Limiter         (Kishan Kumar  - 590018992) │
│  [4] Nonce & Timestamp Replay Guard      (Kishan Kumar  - 590018992) │
│  [5] HMAC-SHA256 Payload Integrity       (Utsav Kumar   - 590014566) │
│  [6] RS256 JWT / JWKS / JTI Blacklist    (Kaustuv       - 590019141) │
│  [7] RBAC Role & Scope Policy Guard      (Harshit Gupta - 590017909) │
└───────────────────┬───────────────────────────────┬──────────────────┘
                    │                               │
                    ▼                               ▼
     Redis / In-Memory TTL Cache       Live SOC Dashboard (SSE) &
   (Nonces, JTI Blacklist, Families)     logs/security-audit.log
                    │
                    ▼
        Protected Business API Routes
```

---

## 📂 Project Directory Structure

```text
sentinelgate_secure_api_v2/
├── package.json                        # Dependencies & npm run scripts
├── .env.example                        # Environment configuration template
├── README.md                           # Project documentation
├── certs/                              # [Auto-generated] X.509 TLS certificate & key
├── keys/                               # [Auto-generated] 2048-bit RSA keypair for RS256
├── logs/                               # Structured PII-masked JSON security audit logs
├── public/
│   └── index.html                      # Interactive Live SOC Dashboard & Attack Simulator
├── scripts/
│   ├── generate_crypto_assets.js       # Provisions RSA-2048 keys & X.509 TLS certs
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

## 🛠️ Prerequisites & Installation

### Prerequisites
- **Node.js** v18+ (tested on v20 / v24 LTS)
- **OpenSSL CLI** (pre-installed on macOS/Linux; bundled with Git Bash on Windows)
- **Redis Server** *(Optional)* — set `USE_REDIS=true` in `.env` to enable distributed Redis caching; otherwise the gateway seamlessly uses its built-in in-memory TTL store.

### Setup Steps

```bash
# 1. Navigate into the project directory
cd sentinelgate_secure_api_v2

# 2. Install all required npm libraries
npm install

# 3. Create your local environment file
cp .env.example .env

# 4. Generate 2048-bit RSA JWT keys and X.509 TLS certificates
npm run setup-keys
```

---

## 🚀 Running the Project

### 1. Start the Live HTTPS Gateway & SOC Dashboard
```bash
npm start
```
Open **`https://localhost:8443/`** in your browser. Because the gateway uses a locally generated self-signed TLS certificate, click **Advanced $\rightarrow$ Proceed to localhost (unsafe)** to open the **Live SOC Dashboard**.

### 2. Run the 9-Stage Automated Penetration Test Suite
Make sure port `8443` is not already occupied by `npm start`, then run:
```bash
npm run test-suite
```
This script boots the gateway and automatically verifies:
1. RFC 7517 JWKS Discovery (`200 OK`)
2. TLS 1.3 Login & RS256 Token Pair Issuance (`200 OK`)
3. Authorized `GET` with HMAC-SHA256 Integrity (`200 OK`)
4. Replay Attack using Duplicate Nonce (`409 Conflict`)
5. Stale Timestamp Attack at $-120\text{s}$ (`401 Unauthorized`)
6. MitM Payload Tampering via HMAC Mismatch (`401 Unauthorized`)
7. RBAC Privilege Escalation (`viewer` attempting `admin` DELETE $\rightarrow$ `403 Forbidden`)
8. Refresh Token Rotation + Stolen Refresh Token Reuse Trap (`401 Unauthorized`)
9. Revoked Access Token Reuse Attempt (`401 Unauthorized`)

---

## 🔌 API Endpoints & Demo Personas

### Core Endpoints
| Method | Endpoint | Security Controls Required | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | TLS 1.2/1.3 | Interactive Live SOC Dashboard & Attack Simulator |
| `GET` | `/health` | TLS 1.2/1.3 | Gateway status, active TLS protocol & cipher suite |
| `GET` | `/.well-known/jwks.json` | TLS 1.2/1.3 | RFC 7517 public RSA key set (`kid: sg-rsa-2026-01`) |
| `POST` | `/api/v1/auth/token` | TLS, Replay, HMAC | Authenticates user & mints RS256 Access + Refresh tokens |
| `POST` | `/api/v1/auth/refresh` | TLS, Replay | Rotates refresh token & traps reused tokens |
| `POST` | `/api/v1/auth/revoke` | TLS, Replay, JWT | Blacklists active access token `jti` immediately |
| `GET` | `/api/v1/resources/financial-records` | All 5 Layers (`viewer`+) | Reads protected financial records (`records:read`) |
| `POST` | `/api/v1/resources/financial-records` | All 5 Layers (`analyst`+) | Creates a new transaction record (`records:write`) |
| `DELETE` | `/api/v1/resources/system-audit-purge` | All 5 Layers (`admin`) | Privileged administrative action (`system:audit`) |
| `GET` | `/api/v1/soc/stream` | TLS 1.2/1.3 | Real-time Server-Sent Events (SSE) security log stream |

### Pre-Configured Demo Accounts (`scrypt` Hashed)
| Username | Password | Role | Scopes |
| :--- | :--- | :--- | :--- |
| `admin_harshit` | `AdminPassword@2026!` | `admin` | `records:read`, `records:write`, `system:audit`, `users:manage` |
| `analyst_kaustuv` | `AnalystPassword@2026!` | `analyst` | `records:read`, `records:write` |
| `viewer_utsav` | `ViewerPassword@2026!` | `viewer` | `records:read` |

---

## 🔧 Troubleshooting

- **`Error: listen EADDRINUSE: address already in use 127.0.0.1:8443`**  
  Another instance of the server is already running on port `8443`. Stop it with `Ctrl + C` in the active terminal, or free the port on macOS/Linux with:
  ```bash
  lsof -ti:8443 | xargs kill -9
  ```
- **Browser shows "Your connection is not private" (`ERR_CERT_AUTHORITY_INVALID`)**  
  Expected for local self-signed certificates generated via `npm run setup-keys`. Click **Advanced $\rightarrow$ Proceed to localhost** in Chrome, or use `curl -k` from the terminal.
- **Dashboard buttons blocked by CSP**  
  Ensure `scriptSrcAttr: ["'unsafe-inline'"]` is included in the `helmet({ contentSecurityPolicy: { directives: ... } })` configuration inside `src/server.js`.

---

## 📄 License
This project was developed for academic demonstration and cybersecurity evaluation under the **MIT License**.