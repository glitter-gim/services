from datetime import datetime
from jose import jwt
from fastapi.responses import RedirectResponse
from settings import AUTH_SECRET_KEY, DEFAULT_REDIRECT_URL

ALG = "HS256"

def issue_login(email: str, redirect_to: str | None = None):
    token = jwt.encode(
        {"sub": email, "iat": int(datetime.utcnow().timestamp())},
        AUTH_SECRET_KEY,
        algorithm=ALG,
    )
    r = RedirectResponse(url=redirect_to or DEFAULT_REDIRECT_URL, status_code=302)
    r.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return r
