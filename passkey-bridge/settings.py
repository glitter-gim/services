import os

DATABASE_URL = (os.getenv("DATABASE_URL") or "").strip()
AUTH_SECRET_KEY = (os.getenv("AUTH_SECRET_KEY") or "").strip()
BASE_URL = (os.getenv("BASE_URL") or "").strip()
RP_ID = (os.getenv("RP_ID") or "").strip()
ALLOWED_ORIGINS = tuple(o.strip() for o in (os.getenv("ALLOWED_ORIGINS") or "").split(",") if o.strip())
DEFAULT_REDIRECT_URL = (os.getenv("DEFAULT_REDIRECT_URL") or "").strip()
STATE_COOKIE_NAME = (os.getenv("STATE_COOKIE_NAME") or "pb_state").strip() or "pb_state"
STATE_TTL_SEC = int((os.getenv("STATE_TTL_SEC") or "180").strip() or "180")
COOKIE_SAMESITE = (os.getenv("COOKIE_SAMESITE") or "lax").strip().lower() or "lax"
COOKIE_SECURE = (os.getenv("COOKIE_SECURE") or "1").strip().lower() in ("1", "true", "yes", "on")
