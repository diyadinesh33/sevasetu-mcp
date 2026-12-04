"""Officer-only MCP tools for reviewing and deciding pension applications."""

import configparser
import os
from datetime import datetime
from functools import lru_cache
from typing import Optional

import jwt
import psycopg2
from jwt import PyJWKClient
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse, Response

ISSUER_URL = os.environ["MCP_ISSUER_URL"].rstrip("/")
JWKS_URL = os.environ["MCP_JWKS_URL"]
RESOURCE_URL = os.environ["MCP_RESOURCE_URL"].rstrip("/")
CONFIG_PATH = os.getenv("SCHEME_CONFIG_PATH", "/app/config/app.ini")

config = configparser.ConfigParser()
if not config.read(CONFIG_PATH):
    raise RuntimeError("Could not load shared SewaSetu scheme configuration")
ALLOWED_BLOCKS = [x.strip() for x in config.get("pension", "blocks").split(",") if x.strip()]

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "db"),
    "port": os.getenv("DB_PORT", "5432"),
    "dbname": os.getenv("DB_NAME", "sewasetu"),
    "user": os.getenv("DB_USER", "sewasetu"),
    "password": os.getenv("DB_PASSWORD", ""),
}


@lru_cache(maxsize=1)
def get_jwks_client():
    return PyJWKClient(JWKS_URL)


def program_token_is_active(jti: str) -> bool:
    """Program tokens remain revocable through the portal's token registry."""
    if not jti:
        return False
    with psycopg2.connect(**DB_CONFIG) as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT 1 FROM oauth_program_tokens "
                "WHERE jti = %s AND revoked_at IS NULL AND expires_at > %s",
                (jti, datetime.now()),
            )
            return cursor.fetchone() is not None


class OfficerTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> Optional[AccessToken]:
        try:
            signing_key = get_jwks_client().get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=ISSUER_URL,
                audience=RESOURCE_URL,
                options={"require": ["exp", "iss", "aud", "sub", "kind"]},
            )
            if claims.get("role") != "officer" or claims.get("scope") != "officer":
                return None
            if claims.get("kind") not in ("access", "program"):
                return None
            subject = claims.get("sub", "")
            if not subject.startswith("officer:") or not subject.removeprefix("officer:"):
                return None
            if claims["kind"] == "program" and not program_token_is_active(claims.get("jti", "")):
                return None
            return AccessToken(
                token=token,
                client_id=str(claims.get("client_id", "unknown")),
                scopes=["officer"],
                expires_at=int(claims["exp"]),
                resource=RESOURCE_URL,
                subject=subject,
                claims=claims,
            )
        except Exception:
            return None


mcp = FastMCP(
    "Sewa Setu Officer Assistant",
    instructions=(
        "Help authorized officers review pension applications and record decisions. "
        "Only decide pending applications, and give a clear reason when rejecting one."
    ),
    token_verifier=OfficerTokenVerifier(),
    auth=AuthSettings(
        issuer_url=ISSUER_URL,
        resource_server_url=RESOURCE_URL,
        required_scopes=["officer"],
        validate_token_resource=True,
    ),
    stateless_http=True,
)


@mcp.custom_route("/.well-known/oauth-protected-resource", methods=["GET", "OPTIONS"])
async def protected_resource_metadata(request):
    headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "86400",
    }
    if request.method == "OPTIONS":
        return Response(status_code=204, headers=headers)
    return JSONResponse(
        {
            "resource": RESOURCE_URL,
            "authorization_servers": [ISSUER_URL],
            "scopes_supported": ["officer"],
            "bearer_methods_supported": ["header"],
        },
        headers=headers,
    )


def _officer_actor() -> str:
    access_token = get_access_token()
    if access_token is None:
        raise ValueError("An officer sign-in is required.")
    claims = access_token.claims or {}
    subject = access_token.subject or ""
    if (
        claims.get("role") != "officer"
        or claims.get("scope") != "officer"
        or claims.get("kind") not in ("access", "program")
        or not subject.startswith("officer:")
    ):
        raise ValueError("A valid officer sign-in is required.")
    return subject


def _mask(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    return "*" * max(0, len(value) - 4) + value[-4:]


@mcp.tool()
def list_pending_applications(block: Optional[str] = None, limit: int = 50) -> dict:
    """List pending applications, optionally limited to one configured block."""
    _officer_actor()
    if block and block not in ALLOWED_BLOCKS:
        return {"error": "Choose a block from the configured scheme list."}
    if not isinstance(limit, int) or limit < 1 or limit > 100:
        return {"error": "limit must be between 1 and 100."}
    try:
        with psycopg2.connect(**DB_CONFIG) as connection:
            with connection.cursor() as cursor:
                if block:
                    cursor.execute(
                        "SELECT application_no, applicant_name, village, block, status, submitted_at "
                        "FROM applications WHERE status = 'PENDING' AND block = %s "
                        "ORDER BY submitted_at ASC LIMIT %s",
                        (block, limit),
                    )
                else:
                    cursor.execute(
                        "SELECT application_no, applicant_name, village, block, status, submitted_at "
                        "FROM applications WHERE status = 'PENDING' "
                        "ORDER BY submitted_at ASC LIMIT %s",
                        (limit,),
                    )
                rows = cursor.fetchall()
        return {
            "count": len(rows),
            "applications": [
                {
                    "application_number": row[0],
                    "applicant_name": row[1],
                    "village": row[2],
                    "block": row[3],
                    "status": row[4],
                    "submitted_at": row[5].isoformat() if row[5] else None,
                }
                for row in rows
            ],
        }
    except psycopg2.Error:
        return {"error": "The application database is temporarily unavailable."}


@mcp.tool()
def get_application_details(application_number: str) -> dict:
    """Read one application for an authorized review, with sensitive identifiers masked."""
    _officer_actor()
    if not application_number or len(application_number) > 20:
        return {"error": "Enter a valid application number."}
    try:
        with psycopg2.connect(**DB_CONFIG) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "SELECT a.application_no, a.applicant_name, a.mobile, a.dob, a.gender, "
                    "a.marital_status, a.village, a.block, a.status, a.submitted_at, "
                    "a.decided_at, a.decided_by, a.bank_account, "
                    "(SELECT note FROM audit_log l WHERE l.application_id = a.id "
                    "AND l.action IN ('APPROVED', 'REJECTED') ORDER BY l.at DESC LIMIT 1) "
                    "FROM applications a WHERE a.application_no = %s",
                    (application_number,),
                )
                row = cursor.fetchone()
        if not row:
            return {"found": False, "message": "No application matched that number."}
        return {
            "found": True,
            "application_number": row[0],
            "applicant_name": row[1],
            "mobile_masked": _mask(row[2]),
            "date_of_birth": row[3].isoformat() if row[3] else None,
            "gender": row[4],
            "marital_status": row[5],
            "village": row[6],
            "block": row[7],
            "status": row[8],
            "submitted_at": row[9].isoformat() if row[9] else None,
            "decided_at": row[10].isoformat() if row[10] else None,
            "decided_by": row[11],
            "bank_account_masked": _mask(row[12]),
            "decision_note": row[13],
        }
    except psycopg2.Error:
        return {"error": "The application database is temporarily unavailable."}


def _decide(application_number: str, status: str, note: str) -> dict:
    actor = _officer_actor()
    if not application_number or len(application_number) > 20:
        return {"updated": False, "error": "Enter a valid application number."}
    note = (note or "").strip()
    if status == "REJECTED" and not note:
        return {"updated": False, "error": "A reason is required when rejecting an application."}
    if len(note) > 500:
        return {"updated": False, "error": "The decision note must be 500 characters or fewer."}
    try:
        with psycopg2.connect(**DB_CONFIG) as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE applications SET status = %s, decided_at = %s, decided_by = %s "
                    "WHERE application_no = %s AND status = 'PENDING' "
                    "RETURNING id, application_no",
                    (status, datetime.now(), actor.removeprefix("officer:")[:50], application_number),
                )
                row = cursor.fetchone()
                if not row:
                    return {
                        "updated": False,
                        "message": "No pending application matched that number; it may already be decided.",
                    }
                cursor.execute(
                    "INSERT INTO audit_log (application_id, action, actor, note, at) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (row[0], status, actor[:50], note, datetime.now()),
                )
        return {"updated": True, "application_number": row[1], "status": status}
    except psycopg2.Error:
        return {"updated": False, "error": "The application database is temporarily unavailable."}


@mcp.tool()
def approve_application(application_number: str, note: str = "") -> dict:
    """Approve a pending application and write the decision to the audit trail."""
    return _decide(application_number, "APPROVED", note)


@mcp.tool()
def reject_application(application_number: str, reason: str) -> dict:
    """Reject a pending application. A reason is required and recorded in the audit trail."""
    return _decide(application_number, "REJECTED", reason)


if __name__ == "__main__":
    mcp.settings.host = "0.0.0.0"
    mcp.settings.port = int(os.getenv("PORT", "8102"))
    mcp.run(transport="streamable-http")
