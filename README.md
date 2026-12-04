# SewaSetu

SewaSetu is a portfolio project that combines a Flask pension application portal with two role-separated Model Context Protocol (MCP) servers. It demonstrates Python web development, PostgreSQL workflows, OAuth 2.1 with PKCE, Docker Compose, and AI assistant tool integration.

> **Portfolio prototype:** SewaSetu is fictional software. It is not operated by, affiliated with, or approved by a government agency. It does not provide real benefits, send real SMS messages, or process real applications. Use only synthetic data.

## What it does

- Guides a citizen through mobile verification, a multi-step pension application, age-proof upload, declaration, and status lookup.
- Checks pension eligibility and reads the signed-in citizen's own application through the Citizen MCP server.
- Gives an authorized officer a separate MCP endpoint to review pending applications and approve or reject them.
- Uses OAuth authorization-code sign-in and PKCE. Citizens sign in with the simulated OTP gateway; the local demo officer signs in with the configured admin account.
- Stores application decisions and notes in PostgreSQL audit records.
- Runs a scheduler that applies the configured 15-day deemed-approval rule.

## Architecture

```mermaid
flowchart LR
    Browser[Citizen or officer browser] --> Portal[Flask portal and OAuth server]
    Portal --> DB[(PostgreSQL)]
    Portal --> SMS[Simulated SMS gateway]
    Scheduler[Approval scheduler] --> DB
    CitizenAI[Citizen MCP client] --> CitizenMCP[Citizen MCP :8101]
    OfficerAI[Officer MCP client] --> OfficerMCP[Officer MCP :8102]
    CitizenMCP -->|Citizen scope and audience| Portal
    OfficerMCP -->|Officer scope and audience| Portal
    CitizenMCP --> DB
    OfficerMCP --> DB
```

The OAuth server issues tokens for one configured resource at a time. The Citizen MCP accepts only citizen tokens for its URL; the Officer MCP accepts only officer tokens for its own URL. Both verify the issuer, signature, expiry, audience, role, and scope.

## Citizen MCP tools

| Tool | Purpose |
| --- | --- |
| `get_scheme_guidance` | Explain the configured scheme rules. |
| `check_pension_eligibility` | Check age, location, proof, and application-window rules. |
| `get_my_application_status` | Read the latest application for the authenticated citizen only. |

## Officer MCP tools

| Tool | Purpose |
| --- | --- |
| `list_pending_applications` | Review a limited queue, optionally filtered by configured block. |
| `get_application_details` | Read an application; mobile and bank account values are masked. |
| `approve_application` | Approve a pending application and record an optional note. |
| `reject_application` | Reject a pending application; a reason is required. |

The demo has one configured officer login, so it demonstrates role separation rather than per-officer or per-block identity management. It is not ready for use with real applicant records.

## Technology

- Python 3.11, Flask, Gunicorn
- PostgreSQL 15 and psycopg2
- MCP Python SDK with Streamable HTTP transport
- OAuth 2.1-style authorization code flow, PKCE S256, RS256 JWTs, JWKS, and resource indicators
- Docker and Docker Compose
- Simulated Flask SMS gateway

## Scheme configuration: original and demo

The default [app.ini](app/config/app.ini) preserves the original scheme settings, including the **October 31, 2026** application deadline. Since that date has passed, new applications are closed when running the default configuration. The original rules are not changed to make the demo appear open.

For a successful walkthrough, [docker-compose.demo.yml](docker-compose.demo.yml) mounts [app.demo.ini](app/config/app.demo.ini) into the Flask portal, scheduler, and both MCP services. It keeps the same age, block, and SLA rules and sets a separate demonstration deadline of December 31, 2030. The demo configuration is for local testing only.

## Run locally

Requirements: Docker Desktop with Docker Compose, Python 3.11+ for the smoke test.

1. Copy the example environment file and edit the local values:

   ```powershell
   Copy-Item .env.example .env
   ```

   The values in `.env.example` are for local development. Do not use them on a public host.

2. Start the original configuration (the original application deadline is closed):

   ```powershell
   docker compose --env-file .env up --build -d
   ```

3. For a working application walkthrough, use the separate demo configuration:

   ```powershell
   docker compose --env-file .env -f docker-compose.yml -f docker-compose.demo.yml up --build -d
   ```

4. Open the local services:

   - Portal: <http://localhost:8000>
   - Citizen MCP: <http://localhost:8101/mcp>
   - Officer MCP: <http://localhost:8102/mcp>
   - Simulated SMS inbox: <http://localhost:8000/__gateway/> (local demo only)

   The local officer username and password are `ADMIN_USERNAME` and `ADMIN_PASSWORD` from `.env`.
   Citizen OTPs appear in the simulated SMS inbox. No real SMS is sent.

5. View service logs or stop the services:

   ```powershell
   docker compose --env-file .env logs -f app citizen-mcp officer-mcp
   docker compose --env-file .env down
   ```

The Compose database seed runs only when PostgreSQL initializes an empty data volume. Changing a seed file does not replace records in an existing volume.

## Run the end-to-end smoke test

The smoke test uses a separate Compose project, database volume, and ports. It does not reuse the default project database.

1. Start the isolated test stack:

   ```powershell
   docker compose --env-file .env.test.example -f docker-compose.yml -f docker-compose.demo.yml -p sewasetu-test up --build -d
   ```

2. Run the checks:

   ```powershell
   python tests/smoke.py
   ```

The script exercises both OAuth sign-ins and PKCE exchanges (including a token request with `resource=undefined`), all seven MCP tools, role separation, web application submission, status lookup, duplicate rejection, approval and rejection, and audit notes. Its test credentials and data are local-only examples.

To stop the isolated containers while keeping their test database volume:

```powershell
docker compose --env-file .env.test.example -f docker-compose.yml -f docker-compose.demo.yml -p sewasetu-test down
```

## Configuration for a hosted demo

Set these values in a private environment file or your hosting platform; do not commit secrets:

- `PUBLIC_BASE_URL`: the HTTPS portal URL used as the OAuth issuer.
- `MCP_RESOURCE_URL`: the HTTPS Citizen MCP URL.
- `MCP_OFFICER_RESOURCE_URL`: the HTTPS Officer MCP URL.
- `ADMIN_PASSWORD`, `SECRET_KEY`, and `DB_PASSWORD`: strong, unique secrets.
- `ENABLE_SMS_GATEWAY_CONSOLE=false`: keep the development OTP inbox disabled.

Place the services behind HTTPS and ensure each MCP resource URL is exactly the URL clients use. Never expose the local SMS inbox or use real citizen data. The included SMS gateway is only a simulator; a real deployment would need an approved SMS provider and a separate security review.

## Repository contents

```text
app/                    Flask portal, OAuth server, shared scheme configuration
mcp_services/citizen/   Citizen-only MCP server
mcp_services/officer/   Officer-only MCP server
smsgw/                  Local simulated SMS gateway
seed/seed-demo.sql      Small fictional dataset used by Docker Compose
tests/smoke.py          End-to-end local smoke test
docker-compose.yml      Main local service definitions
docker-compose.demo.yml Future-deadline overlay for demonstrations
```

The original raw seed file and assignment materials are excluded from Git by `.gitignore`. Do not force-add them: the raw seed contains personal and financial data. The project uses only the fictional `seed-demo.sql` file when initializing a new database.

## Screenshots

### Citizen portal

![SewaSetu fictional citizen portal home page](docs/images/portal-home.png)

The smoke test also walks through the officer queue and decisions using synthetic data; see the end-to-end test output for that workflow.
