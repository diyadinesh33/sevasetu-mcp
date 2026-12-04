
import configparser
import os
from functools import lru_cache
from datetime import datetime
from zoneinfo import ZoneInfo

import jwt
import psycopg2
from jwt import PyJWKClient
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.auth.middleware.auth_context import get_access_token
from starlette.responses import JSONResponse, Response

ISSUER_URL = os.environ["MCP_ISSUER_URL"].rstrip("/")
JWKS_URL = os.environ["MCP_JWKS_URL"]
RESOURCE_URL = os.environ["MCP_RESOURCE_URL"].rstrip("/")
CONFIG_PATH = os.getenv("SCHEME_CONFIG_PATH", "/app/config/app.ini")

config = configparser.ConfigParser()
if not config.read(CONFIG_PATH):
    raise RuntimeError("Could not load shared SewaSetu scheme configuration")
MIN_AGE = config.getint("pension", "min_age")
SCHEME_DEADLINE = datetime.strptime(config.get("pension", "scheme_deadline"), "%Y-%m-%d %H:%M")
ALLOWED_BLOCKS = [x.strip() for x in config.get("pension", "blocks").split(",") if x.strip()]

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "db"),
    "dbname": os.getenv("DB_NAME", "sewasetu"),
    "user": os.getenv("DB_USER", "sewasetu"),
    "password": os.environ["DB_PASSWORD"],
}


@lru_cache(maxsize=1)
def get_jwks_client():
    return PyJWKClient(JWKS_URL)


class CitizenTokenVerifier(TokenVerifier):
    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            signing_key = get_jwks_client().get_signing_key_from_jwt(token)

            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                issuer=ISSUER_URL,
                audience=RESOURCE_URL,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )

            if claims.get("role") != "citizen":
                return None
            if claims.get("scope") != "citizen":
                return None
            if claims.get("kind") != "access":
                return None

            subject = claims.get("sub", "")
            if not subject.startswith("citizen:"):
                return None

            mobile = subject.removeprefix("citizen:")
            if not mobile.isdigit():
                return None

            return AccessToken(
                token=token,
                client_id=str(claims.get("client_id", "unknown")),
                scopes=["citizen"],
                expires_at=int(claims["exp"]),
                resource=RESOURCE_URL,
                subject=subject,
                claims=claims,
            )

        except Exception:
            return None


mcp = FastMCP(
    "Sewa Setu Citizen Assistant",
    instructions=(
        "Explain pension rules and help citizens check their own applications. "
        "Never access another person's records or invent application details."
    ),
    token_verifier=CitizenTokenVerifier(),
    auth=AuthSettings(
        issuer_url=ISSUER_URL,
        resource_server_url=RESOURCE_URL,
        required_scopes=["citizen"],
        validate_token_resource=True,
    ),
    stateless_http=True,
)

@mcp.custom_route(
    "/.well-known/oauth-protected-resource",
    methods=["GET", "OPTIONS"],
)
async def protected_resource_metadata(request):
    cors_headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "86400",
    }

    if request.method == "OPTIONS":
        return Response(
            status_code=204,
            headers=cors_headers,
        )

    return JSONResponse(
        {
            "resource": RESOURCE_URL,
            "authorization_servers": [ISSUER_URL],
            "scopes_supported": ["citizen"],
            "bearer_methods_supported": ["header"],
        },
        headers=cors_headers,
    )

@mcp.tool()
def get_scheme_guidance() -> dict:
    """Explain known eligibility rules and application requirements."""
    return {
        "scheme": "Old Age Pension",
        "minimum_age": MIN_AGE,
        "known_requirements": [
            "Applicant must be at least %d years old." % MIN_AGE,
            "Required personal, address, and bank details must be provided.",
            "Age-proof documentation is required.",
            "The scheme application window must be open.",
            "An active application for the same mobile number prevents duplicates.",
        ],
        "note": (
            "Confirm current scheme eligibility and the application window "
            "through the official portal."
        ),
    }

@mcp.tool()
def check_pension_eligibility(
    date_of_birth: str,
    village: str,
    block: str,
    has_age_proof: bool
) -> dict:
    """Check basic eligibility for the Old Age Pension scheme."""

    errors = []
    now_ist = datetime.now(ZoneInfo("Asia/Kolkata")).replace(tzinfo=None)
    today = now_ist.date()

    try:
        dob = datetime.strptime(date_of_birth, "%d/%m/%Y").date()

        age = today.year - dob.year - (
                (today.month, today.day) < (dob.month, dob.day)
            )

        if age < MIN_AGE:
            errors.append("Applicant must be at least %d years old." % MIN_AGE)

    except ValueError:
        age = None
        errors.append("Date of birth must be in DD/MM/YYYY format.")

    # Validate block
    if block not in ALLOWED_BLOCKS:
        errors.append("Invalid block selected.")

    if not village.strip():
        errors.append("Village is required.")

    if not has_age_proof:
        errors.append("Age-proof document is required.")

    if now_ist > SCHEME_DEADLINE:
        errors.append("The scheme application window has closed.")

    return {
        "eligible": len(errors) == 0,
        "age": age,
        "errors": errors,
        "message": (
            "Applicant meets the checked requirements."
            if not errors
            else "Applicant does not currently meet all requirements."
        )
    }

def get_signed_in_mobile() -> str:
    """Read the identity from the verified MCP request context."""
    access_token = get_access_token()

    if access_token is None:
        raise ValueError("Authentication is required.")

    claims = access_token.claims or {}
    subject = access_token.subject or ""

    if (
        claims.get("role") != "citizen"
        or claims.get("scope") != "citizen"
        or claims.get("kind") != "access"
        or not subject.startswith("citizen:")
    ):
        raise ValueError("A valid citizen session is required.")

    mobile = subject.removeprefix("citizen:")

    if not mobile.isdigit():
        raise ValueError("The citizen identity is invalid.")

    return mobile


@mcp.tool()
def get_my_application_status() -> dict:
    """Check the latest pension application for the signed-in citizen."""
    mobile = get_signed_in_mobile()
    connection = None

    try:
        connection = psycopg2.connect(**DB_CONFIG)

        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT application_no, applicant_name, status,
                       submitted_at, decided_at, decided_by, block, village
                FROM applications
                WHERE mobile = %s
                ORDER BY submitted_at DESC NULLS LAST, id DESC
                LIMIT 1
                """,
                (mobile,),
            )
            row = cursor.fetchone()

        if row is None:
            return {
                "found": False,
                "message": "No application was found for your signed-in account.",
            }

        app_no, name, status, submitted, decided, decided_by, block, village = row

        return {
            "found": True,
            "application_number": app_no,
            "applicant_name": name,
            "status": status,
            "submitted_at": submitted.isoformat() if submitted else None,
            "decision_date": decided.isoformat() if decided else None,
            "decision_by": decided_by,
            "block": block,
            "village": village,
        }

    except psycopg2.Error:
        return {"error": "The application database is temporarily unavailable."}

    finally:
        if connection is not None:
            connection.close()


if __name__ == "__main__":
    mcp.settings.host = "0.0.0.0"
    mcp.settings.port = int(os.getenv("PORT", "8101"))
    mcp.run(transport="streamable-http")
