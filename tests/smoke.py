"""End-to-end checks for the isolated local demo stack.

Start the services with the command in README.md, then run `python tests/smoke.py`.
Only synthetic demo identities and the simulated SMS gateway are used.
"""

import base64
import hashlib
import io
import json
import re
import secrets
import time
import urllib.parse
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]


def read_env(path):
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


ENV = read_env(ROOT / ".env.test.example")
PORTAL = ENV["PUBLIC_BASE_URL"]
CITIZEN_RESOURCE = ENV["MCP_RESOURCE_URL"]
OFFICER_RESOURCE = ENV["MCP_OFFICER_RESOURCE_URL"]
REDIRECT_URI = "http://127.0.0.1:8765/callback"


def assert_pass(condition, message):
    if not condition:
        raise AssertionError(message)
    print("PASS", message)


def oauth_token(scope, resource, mobile=None):
    session = requests.Session()
    registration = session.post(
        PORTAL + "/oauth/register",
        json={"client_name": "SewaSetu local smoke check", "redirect_uris": [REDIRECT_URI]},
        timeout=10,
    )
    assert_pass(registration.status_code == 201, scope + " client registration")
    client_id = registration.json()["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    response = session.get(
        PORTAL + "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": scope,
            "state": "smoke-check",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": resource,
        },
        allow_redirects=False,
        timeout=10,
    )
    assert_pass(response.status_code == 302, scope + " authorize request")
    login_page = session.get(urllib.parse.urljoin(PORTAL, response.headers["Location"]), timeout=10)
    rid = urllib.parse.parse_qs(urllib.parse.urlparse(login_page.url).query)["rid"][0]

    if scope == "citizen":
        mobile = mobile or "9999999101"
        sent = session.post(PORTAL + "/oauth/login?rid=" + rid, data={"mobile": mobile}, timeout=10)
        assert_pass(sent.status_code == 200, "citizen OTP requested through simulated gateway")
        message = None
        for _ in range(10):
            messages = session.get(
                PORTAL + "/__gateway/api/messages", params={"to": mobile}, timeout=10
            ).json()["messages"]
            latest = max(messages, key=lambda item: item["id"])
            if latest.get("delivered") and latest.get("text"):
                message = latest["text"]
                break
            time.sleep(1)
        assert_pass(message is not None, "latest simulated OTP delivered")
        otp = re.search(r"\b(\d{6})\b", message).group(1)
        response = session.post(
            PORTAL + "/oauth/login?rid=" + rid, data={"otp": otp}, allow_redirects=False, timeout=10
        )
    else:
        response = session.post(
            PORTAL + "/oauth/login?rid=" + rid,
            data={"username": ENV["ADMIN_USERNAME"], "password": ENV["ADMIN_PASSWORD"]},
            allow_redirects=False,
            timeout=10,
        )
    assert_pass(response.status_code == 302, scope + " sign-in")
    consent_page = session.get(urllib.parse.urljoin(PORTAL, response.headers["Location"]), timeout=10)
    consent_rid = urllib.parse.parse_qs(urllib.parse.urlparse(consent_page.url).query)["rid"][0]
    approved = session.post(
        PORTAL + "/oauth/consent?rid=" + consent_rid,
        data={"decision": "allow"},
        allow_redirects=False,
        timeout=10,
    )
    assert_pass(approved.status_code == 302, scope + " consent")
    code = urllib.parse.parse_qs(urllib.parse.urlparse(approved.headers["Location"]).query)["code"][0]
    token_request = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": verifier,
    }
    other_resource = OFFICER_RESOURCE if scope == "citizen" else CITIZEN_RESOURCE
    rejected = session.post(
        PORTAL + "/oauth/token",
        data={**token_request, "resource": other_resource},
        timeout=10,
    )
    assert_pass(
        rejected.status_code == 400 and rejected.json().get("error") == "invalid_target",
        scope + " token exchange rejects a different audience without consuming the code",
    )
    token_response = session.post(
        PORTAL + "/oauth/token",
        data={
            **token_request,
            # MCP Inspector has sent this literal value in the token exchange.
            "resource": "undefined",
        },
        timeout=10,
    )
    assert_pass(token_response.status_code == 200, scope + " PKCE token exchange with resource=undefined")
    token_data = token_response.json()
    claims = json.loads(base64.urlsafe_b64decode(token_data["access_token"].split(".")[1] + "=="))
    assert_pass(claims["aud"] == resource, scope + " token uses the configured resource audience")
    assert_pass(claims["scope"] == scope and claims["role"] == scope, scope + " role and scope claims")
    rejected = session.post(
        PORTAL + "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": token_data["refresh_token"],
            "resource": other_resource,
        },
        timeout=10,
    )
    assert_pass(
        rejected.status_code == 400 and rejected.json().get("error") == "invalid_target",
        scope + " refresh rejects a different audience without revoking the refresh token",
    )
    refreshed = session.post(
        PORTAL + "/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": token_data["refresh_token"],
            "resource": "undefined",
        },
        timeout=10,
    )
    assert_pass(refreshed.status_code == 200, scope + " refresh token rotates after omitted resource")
    refreshed_claims = json.loads(
        base64.urlsafe_b64decode(refreshed.json()["access_token"].split(".")[1] + "==")
    )
    assert_pass(refreshed_claims["aud"] == resource, scope + " refresh keeps the configured audience")
    return refreshed.json()["access_token"], session


def assert_resource_scope_binding():
    session = requests.Session()
    registration = session.post(
        PORTAL + "/oauth/register",
        json={"client_name": "SewaSetu mismatch check", "redirect_uris": [REDIRECT_URI]},
        timeout=10,
    )
    assert_pass(registration.status_code == 201, "resource mismatch client registration")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    response = session.get(
        PORTAL + "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": registration.json()["client_id"],
            "redirect_uri": REDIRECT_URI,
            "scope": "officer",
            "state": "mismatch",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "resource": CITIZEN_RESOURCE,
        },
        allow_redirects=False,
        timeout=10,
    )
    query = urllib.parse.parse_qs(urllib.parse.urlparse(response.headers["Location"]).query)
    assert_pass(query.get("error") == ["invalid_target"], "OAuth rejects a resource from the other role")


def rpc(endpoint, token, payload, session_id=None, notification=False):
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-03-26",
    }
    if session_id:
        headers["MCP-Session-Id"] = session_id
    response = requests.post(endpoint, headers=headers, json=payload, timeout=20)
    if notification and response.status_code == 202:
        return None, response.headers.get("MCP-Session-Id", session_id)
    assert_pass(response.status_code == 200, "MCP request " + payload["method"])
    session_id = response.headers.get("MCP-Session-Id", session_id)
    if "text/event-stream" in response.headers.get("Content-Type", ""):
        data_lines = [line[6:].strip() for line in response.text.splitlines() if line.startswith("data: ")]
        assert_pass(bool(data_lines), "MCP server returned an SSE result")
        return json.loads(data_lines[-1]), session_id
    return response.json(), session_id


def mcp_initialize(endpoint, token):
    result, session_id = rpc(
        endpoint,
        token,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "sewasetu-smoke", "version": "1"},
            },
        },
    )
    rpc(
        endpoint,
        token,
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        session_id,
        notification=True,
    )
    return session_id


def tool_call(endpoint, token, session_id, name, arguments, request_id):
    result, session_id = rpc(
        endpoint,
        token,
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
        session_id,
    )
    assert_pass(not result["result"].get("isError"), name + " tool call")
    tool_result = result["result"]
    structured = tool_result.get("structuredContent")
    if structured is None:
        text_item = next((item["text"] for item in tool_result.get("content", []) if item.get("type") == "text"), "{}")
        try:
            structured = json.loads(text_item)
        except json.JSONDecodeError:
            structured = {"text": text_item}
    return structured, session_id


def submit_application(session, mobile, expect_duplicate=False):
    page = session.get(PORTAL + "/apply", timeout=10)
    numbers = re.search(r"What is (\d+) \+ (\d+)", page.text)
    assert_pass(numbers is not None, "application form loaded")
    answer = int(numbers.group(1)) + int(numbers.group(2))
    response = session.post(
        PORTAL + "/apply", data={"mobile": mobile, "captcha": str(answer)}, allow_redirects=False, timeout=10
    )
    assert_pass(response.status_code == 302, "application OTP requested")
    message = None
    for _ in range(10):
        messages = session.get(
            PORTAL + "/__gateway/api/messages", params={"to": mobile}, timeout=10
        ).json()["messages"]
        latest = max(messages, key=lambda item: item["id"])
        if latest.get("delivered") and latest.get("text"):
            message = latest["text"]
            break
        time.sleep(1)
    assert_pass(message is not None, "application OTP delivered")
    otp = re.search(r"\b(\d{6})\b", message).group(1)
    response = session.post(PORTAL + "/verify", data={"otp": otp}, allow_redirects=False, timeout=10)
    assert_pass(response.status_code == 302, "application OTP accepted")
    response = session.post(
        PORTAL + "/form/1",
        data={"applicant_name": "Portfolio Demo Citizen", "dob": "01/01/1950",
              "gender": "Female", "marital_status": "Unmarried"},
        allow_redirects=False,
        timeout=10,
    )
    response = session.post(PORTAL + "/form/2", data={"village": "Demo Village", "block": "Sonari"},
                            allow_redirects=False, timeout=10)
    response = session.post(
        PORTAL + "/form/3", data={"bank_account": "000000000004", "ifsc": "DEMO0000004"},
        allow_redirects=False, timeout=10,
    )
    response = session.post(
        PORTAL + "/upload",
        files={"document": ("age-proof.pdf", io.BytesIO(b"%PDF-1.4 demo"), "application/pdf")},
        allow_redirects=False,
        timeout=10,
    )
    assert_pass(response.status_code == 302, "age-proof upload accepted")
    response = session.get(urllib.parse.urljoin(PORTAL, response.headers["Location"]), timeout=10)
    assert_pass("Submit Application" in response.text, "declaration page ready")
    response = session.post(
        PORTAL + "/declaration", data={"agree": "on"}, allow_redirects=expect_duplicate, timeout=10
    )
    if expect_duplicate:
        assert_pass("already exists" in response.text, "duplicate application is refused")
        return ""
    assert_pass("Application Submitted" in response.text, "application submitted")
    match = re.search(r"SSP\d{8}", response.text)
    assert_pass(match is not None, "application number displayed")
    return match.group(0)


def main():
    assert_resource_scope_binding()
    citizen_mobile = "7" + str(100000000 + secrets.randbelow(899999999))
    citizen_token, citizen_session = oauth_token("citizen", CITIZEN_RESOURCE, citizen_mobile)
    officer_token, _ = oauth_token("officer", OFFICER_RESOURCE)

    citizen_session_id = mcp_initialize(CITIZEN_RESOURCE, citizen_token)
    citizen_tools, citizen_session_id = rpc(
        CITIZEN_RESOURCE,
        citizen_token,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        citizen_session_id,
    )
    citizen_names = {tool["name"] for tool in citizen_tools["result"]["tools"]}
    assert_pass(
        citizen_names == {"get_scheme_guidance", "check_pension_eligibility", "get_my_application_status"},
        "Citizen endpoint exposes only its three tools",
    )

    mobile = citizen_mobile
    application_number = submit_application(citizen_session, mobile)
    status_login = citizen_session.post(
        PORTAL + "/status", data={"mobile": mobile, "password": "01011950"},
        allow_redirects=True, timeout=10,
    )
    assert_pass("PENDING" in status_login.text and application_number in status_login.text,
                "submitted application is visible in the status portal")

    guidance, citizen_session_id = tool_call(
        CITIZEN_RESOURCE, citizen_token, citizen_session_id, "get_scheme_guidance", {}, 3
    )
    assert_pass(guidance["minimum_age"] == 60, "scheme guidance data")
    eligibility, citizen_session_id = tool_call(
        CITIZEN_RESOURCE, citizen_token, citizen_session_id, "check_pension_eligibility",
        {"date_of_birth": "01/01/1950", "village": "Demo Village", "block": "Sonari", "has_age_proof": True}, 4
    )
    assert_pass(eligibility["eligible"], "valid demo eligibility check")
    invalid, citizen_session_id = tool_call(
        CITIZEN_RESOURCE, citizen_token, citizen_session_id, "check_pension_eligibility",
        {"date_of_birth": "not-a-date", "village": "", "block": "Unknown", "has_age_proof": False}, 5
    )
    assert_pass(not invalid["eligible"], "invalid eligibility input rejected")
    my_status, citizen_session_id = tool_call(
        CITIZEN_RESOURCE, citizen_token, citizen_session_id, "get_my_application_status", {}, 6
    )
    assert_pass(my_status["application_number"] == application_number,
                "citizen status tool returns only the signed-in citizen's application")

    officer_session_id = mcp_initialize(OFFICER_RESOURCE, officer_token)
    officer_tools, officer_session_id = rpc(
        OFFICER_RESOURCE, officer_token,
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, officer_session_id,
    )
    officer_names = {tool["name"] for tool in officer_tools["result"]["tools"]}
    expected_officer = {
        "list_pending_applications", "get_application_details", "approve_application", "reject_application"
    }
    assert_pass(officer_names == expected_officer, "Officer endpoint exposes only its four tools")
    pending, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "list_pending_applications", {"limit": 50}, 3
    )
    assert_pass(any(x["application_number"] == application_number for x in pending["applications"]),
                "officer queue includes the new pending application")
    approved, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "approve_application",
        {"application_number": application_number, "note": "Synthetic portfolio test approval"}, 4
    )
    assert_pass(approved["status"] == "APPROVED", "officer approval updates the database")
    details, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "get_application_details",
        {"application_number": application_number}, 5
    )
    assert_pass(details["decision_note"] == "Synthetic portfolio test approval",
                "approval note is recorded in the audit trail")
    my_status_after_decision, citizen_session_id = tool_call(
        CITIZEN_RESOURCE, citizen_token, citizen_session_id, "get_my_application_status", {}, 7
    )
    assert_pass(my_status_after_decision["status"] == "APPROVED",
                "citizen status reflects the officer's committed decision")
    rejection_mobile = "7" + str(100000000 + secrets.randbelow(899999999))
    rejection_application = submit_application(citizen_session, rejection_mobile)
    rejected, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "reject_application",
        {"application_number": rejection_application, "reason": "Synthetic portfolio test rejection"}, 6
    )
    assert_pass(rejected["status"] == "REJECTED", "officer rejection updates the database")
    missing_reason, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "reject_application",
        {"application_number": rejection_application, "reason": ""}, 8
    )
    assert_pass(not missing_reason["updated"], "officer rejection requires a reason")
    already_decided, officer_session_id = tool_call(
        OFFICER_RESOURCE, officer_token, officer_session_id, "approve_application",
        {"application_number": application_number, "note": "duplicate decision check"}, 9
    )
    assert_pass(not already_decided["updated"], "officer cannot change an already decided application")

    for endpoint, token, label in (
        (OFFICER_RESOURCE, citizen_token, "citizen token denied by Officer MCP"),
        (CITIZEN_RESOURCE, officer_token, "officer token denied by Citizen MCP"),
    ):
        denied = requests.post(
            endpoint,
            headers={"Authorization": "Bearer " + token,
                     "Content-Type": "application/json",
                     "Accept": "application/json, text/event-stream",
                     "MCP-Protocol-Version": "2025-03-26"},
            json={"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}},
            timeout=10,
        )
        assert_pass(denied.status_code == 401, label)

    submit_application(requests.Session(), mobile, expect_duplicate=True)


if __name__ == "__main__":
    main()
