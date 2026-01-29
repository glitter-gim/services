import json
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.responses import Response

from db import Base, engine, SessionLocal
from models import User, PasskeyCredential, PasskeyState
from settings import (
    ALLOWED_ORIGINS,
    COOKIE_SECURE,
    COOKIE_SAMESITE,
    RP_ID,
    STATE_COOKIE_NAME,
    STATE_TTL_SEC,
)
from auth import issue_login

from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
    options_to_json,
    base64url_to_bytes,
    bytes_to_base64url,
)
from webauthn.helpers.structs import PublicKeyCredentialDescriptor


app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(ALLOWED_ORIGINS) if ALLOWED_ORIGINS else ["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["content-type"],
)

Base.metadata.create_all(engine)

def _now_utc():
    return datetime.now(timezone.utc)

def _options_to_dict(options_obj):
    try:
        from webauthn.helpers import options_to_json_dict
        return options_to_json_dict(options_obj)
    except Exception:
        return json.loads(options_to_json(options_obj))

def _origin(request: Request) -> str:
    o = (request.headers.get("origin") or "").strip()
    if o:
        return o
    return ALLOWED_ORIGINS[0] if ALLOWED_ORIGINS else ""

def _require_origin_allowed(request: Request) -> str:
    o = _origin(request)
    if not o:
        raise HTTPException(status_code=400, detail="missing_origin")
    if ALLOWED_ORIGINS and o not in ALLOWED_ORIGINS:
        raise HTTPException(status_code=400, detail="invalid_origin")
    return o

def _ensure_state_cookie(request: Request, response: Response) -> str:
    v = (request.cookies.get(STATE_COOKIE_NAME) or "").strip()
    if v:
        return v
    v = secrets.token_urlsafe(32)
    samesite = COOKIE_SAMESITE if COOKIE_SAMESITE in ("lax", "strict", "none") else "lax"
    response.set_cookie(
        key=STATE_COOKIE_NAME,
        value=v,
        max_age=STATE_TTL_SEC,
        expires=_now_utc() + timedelta(seconds=STATE_TTL_SEC),
        path="/",
        secure=COOKIE_SECURE,
        httponly=True,
        samesite=samesite,
    )
    return v

def _require_state_cookie(request: Request) -> str:
    v = (request.cookies.get(STATE_COOKIE_NAME) or "").strip()
    if not v:
        raise HTTPException(status_code=401, detail="missing_state")
    return v

def _upsert_state(db, state: str, mode: str, email: str | None, challenge: str):
    expires_at = _now_utc() + timedelta(seconds=STATE_TTL_SEC)
    row = db.query(PasskeyState).filter(PasskeyState.state == state).first()
    if row:
        row.mode = mode
        row.email = email
        row.challenge = challenge
        row.expires_at = expires_at
    else:
        db.add(
            PasskeyState(
                state=state,
                mode=mode,
                email=email,
                challenge=challenge,
                expires_at=expires_at,
            )
        )

def _consume_state(db, state: str, mode: str) -> PasskeyState:
    row = db.query(PasskeyState).filter(PasskeyState.state == state, PasskeyState.mode == mode).first()
    if not row:
        raise HTTPException(status_code=401, detail="invalid_state")
    if row.expires_at < _now_utc():
        db.delete(row)
        db.commit()
        raise HTTPException(status_code=401, detail="expired_state")
    db.delete(row)
    db.commit()
    return row

def _require_user(db, email: str) -> User:
    u = db.query(User).filter(User.email == email).first()
    if not u:
        raise HTTPException(status_code=404, detail="user_not_found")
    return u

def _allowed_creds_for_user(db, user_id: int):
    rows = (
        db.query(PasskeyCredential)
        .filter(PasskeyCredential.user_id == user_id, PasskeyCredential.is_active.is_(True))
        .all()
    )
    return rows

def _require_credential_by_id(db, credential_id_b64: str) -> PasskeyCredential:
    pk = (
        db.query(PasskeyCredential)
        .filter(PasskeyCredential.credential_id == credential_id_b64, PasskeyCredential.is_active.is_(True))
        .first()
    )
    if not pk:
        raise HTTPException(status_code=401, detail="unregistered_credential")
    return pk

@app.get("/", response_class=HTMLResponse)
def root():
    return HTMLResponse(
        """
        <!doctype html>
        <html lang="en">
        <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>passkey-bridge</title></head>
        <body><main><h1>passkey-bridge</h1><p>Service is running.</p></main></body>
        </html>
        """
    )

@app.post("/webauthn/register/begin")
async def register_begin(request: Request):
    origin = _require_origin_allowed(request)
    payload = await request.json()
    email = str((payload or {}).get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="missing_email")

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name="passkey-bridge",
        user_id=secrets.token_bytes(32),
        user_name=email,
    )
    opts = _options_to_dict(options)
    challenge_b64 = str(opts.get("challenge") or "").strip()
    if not challenge_b64:
        raise HTTPException(status_code=500, detail="missing_challenge")

    resp = JSONResponse({"publicKey": opts, "origin": origin})
    state = _ensure_state_cookie(request, resp)

    db = SessionLocal()
    try:
        _require_user(db, email)
        _upsert_state(db, state=state, mode="register", email=email, challenge=challenge_b64)
        db.commit()
    finally:
        db.close()

    return resp

@app.post("/webauthn/register/finish")
async def register_finish(request: Request):
    origin = _require_origin_allowed(request)
    state = _require_state_cookie(request)
    body = await request.json()
    email = str((body or {}).get("email") or "").strip().lower()
    cred = (body or {}).get("credential")
    if not email:
        raise HTTPException(status_code=400, detail="missing_email")
    if not cred:
        raise HTTPException(status_code=400, detail="invalid_request")

    db = SessionLocal()
    try:
        st = _consume_state(db, state=state, mode="register")
        if (st.email or "").strip().lower() != email:
            raise HTTPException(status_code=401, detail="invalid_state")

        user = _require_user(db, email)

        verification = verify_registration_response(
            credential=cred,
            expected_challenge=base64url_to_bytes(st.challenge),
            expected_rp_id=RP_ID,
            expected_origin=origin,
            require_user_verification=False,
        )

        v = json.loads(verification.json())
        credential_id_b64 = str(v.get("credential_id") or "").strip()
        public_key_b64 = str(v.get("credential_public_key") or "").strip()
        sign_count = int(v.get("sign_count") or 0)

        if not credential_id_b64 or not public_key_b64:
            raise HTTPException(status_code=500, detail="invalid_verification_payload")

        pk = db.query(PasskeyCredential).filter(PasskeyCredential.credential_id == credential_id_b64).first()
        if pk:
            pk.user_id = user.id
            pk.public_key = base64url_to_bytes(public_key_b64)
            pk.sign_count = sign_count
            pk.is_active = True
        else:
            db.add(
                PasskeyCredential(
                    user_id=user.id,
                    credential_id=credential_id_b64,
                    public_key=base64url_to_bytes(public_key_b64),
                    sign_count=sign_count,
                    is_active=True,
                )
            )
        db.commit()
    finally:
        db.close()

    return JSONResponse({"ok": True}, status_code=200)

@app.post("/webauthn/auth/begin")
async def auth_begin(request: Request):
    origin = _require_origin_allowed(request)
    payload = await request.json()
    email = str((payload or {}).get("email") or "").strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="missing_email")

    db = SessionLocal()
    try:
        user = _require_user(db, email)
        creds = _allowed_creds_for_user(db, user.id)
        if not creds:
            raise HTTPException(status_code=409, detail="passkey_not_registered")

        allow = [PublicKeyCredentialDescriptor(id=base64url_to_bytes(c.credential_id)) for c in creds]
        options = generate_authentication_options(rp_id=RP_ID, allow_credentials=allow)
        opts = _options_to_dict(options)
        challenge_b64 = str(opts.get("challenge") or "").strip()
        if not challenge_b64:
            raise HTTPException(status_code=500, detail="missing_challenge")

        resp = JSONResponse({"publicKey": opts, "origin": origin, "state": ""})
        state = _ensure_state_cookie(request, resp)
        _upsert_state(db, state=state, mode="auth", email=email, challenge=challenge_b64)
        db.commit()
        return resp
    finally:
        db.close()

@app.post("/webauthn/auth/finish")
async def auth_finish(request: Request):
    origin = _require_origin_allowed(request)
    state = _require_state_cookie(request)
    body = await request.json()
    returned_state = str((body or {}).get("state") or "").strip()
    cred = (body or {}).get("credential"
    )
    if returned_state and returned_state != state:
        raise HTTPException(status_code=401, detail="invalid_state")
    if not cred:
        raise HTTPException(status_code=400, detail="invalid_request")

    credential_id_b64 = str((cred or {}).get("id") or "").strip()
    if not credential_id_b64:
        raise HTTPException(status_code=400, detail="invalid_credential")

    db = SessionLocal()
    try:
        st = _consume_state(db, state=state, mode="auth")
        email = str((st.email or "")).strip().lower()
        if not email:
            raise HTTPException(status_code=401, detail="invalid_state")

        user = _require_user(db, email)
        pk = _require_credential_by_id(db, credential_id_b64)
        if pk.user_id != user.id:
            raise HTTPException(status_code=403, detail="credential_user_mismatch")

        verification = verify_authentication_response(
            credential=cred,
            expected_challenge=base64url_to_bytes(st.challenge),
            expected_rp_id=RP_ID,
            expected_origin=origin,
            credential_public_key=pk.public_key,
            credential_current_sign_count=pk.sign_count,
            require_user_verification=False,
        )

        new_sc = getattr(verification, "new_sign_count", None)
        if new_sc is None:
            try:
                v = json.loads(verification.json())
                new_sc = int(v.get("new_sign_count")) if "new_sign_count" in v else pk.sign_count
            except Exception:
                new_sc = pk.sign_count

        pk.sign_count = int(new_sc or pk.sign_count)
        pk.last_used_at = _now_utc()
        db.commit()
    finally:
        db.close()

    return issue_login(email)

@app.post("/webauthn/auth/discover/begin")
async def discover_begin(request: Request):
    origin = _require_origin_allowed(request)

    options = generate_authentication_options(rp_id=RP_ID)
    opts = _options_to_dict(options)
    challenge_b64 = str(opts.get("challenge") or "").strip()
    if not challenge_b64:
        raise HTTPException(status_code=500, detail="missing_challenge")

    resp = JSONResponse({"publicKey": opts, "origin": origin, "state": ""})
    state = _ensure_state_cookie(request, resp)

    db = SessionLocal()
    try:
        _upsert_state(db, state=state, mode="discover", email=None, challenge=challenge_b64)
        db.commit()
    finally:
        db.close()

    return resp

@app.post("/webauthn/auth/discover/finish")
async def discover_finish(request: Request):
    origin = _require_origin_allowed(request)
    state = _require_state_cookie(request)
    body = await request.json()
    returned_state = str((body or {}).get("state") or "").strip()
    cred = (body or {}).get("credential")
    if returned_state and returned_state != state:
        raise HTTPException(status_code=401, detail="invalid_state")
    if not cred:
        raise HTTPException(status_code=400, detail="invalid_request")

    credential_id_b64 = str((cred or {}).get("id") or "").strip()
    if not credential_id_b64:
        raise HTTPException(status_code=400, detail="invalid_credential")

    db = SessionLocal()
    try:
        st = _consume_state(db, state=state, mode="discover")
        pk = _require_credential_by_id(db, credential_id_b64)
        user = db.query(User).filter(User.id == pk.user_id).first()
        if not user:
            raise HTTPException(status_code=401, detail="user_not_found")

        verification = verify_authentication_response(
            credential=cred,
            expected_challenge=base64url_to_bytes(st.challenge),
            expected_rp_id=RP_ID,
            expected_origin=origin,
            credential_public_key=pk.public_key,
            credential_current_sign_count=pk.sign_count,
            require_user_verification=False,
        )

        new_sc = getattr(verification, "new_sign_count", None)
        if new_sc is None:
            try:
                v = json.loads(verification.json())
                new_sc = int(v.get("new_sign_count")) if "new_sign_count" in v else pk.sign_count
            except Exception:
                new_sc = pk.sign_count

        pk.sign_count = int(new_sc or pk.sign_count)
        pk.last_used_at = _now_utc()
        db.commit()

        email = str(user.email or "").strip().lower()
        if not email:
            raise HTTPException(status_code=401, detail="user_not_found")
    finally:
        db.close()

    return issue_login(email)
