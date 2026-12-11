import asyncio
import base64
import hashlib
import logging
import os
import secrets
import time
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import asyncpg
import bcrypt
import httpx
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, EmailStr, Field

log = logging.getLogger("algoscout-auth")

# ---------- config ----------
ISSUER = os.environ["ISSUER_URL"].rstrip("/")  # e.g. https://algoscout-auth.onrender.com
DATABASE_URL = os.environ["DATABASE_URL"]  # USER Supabase project connection string (pooler is fine)
PRIVATE_KEY_PEM = os.environ["AUTH_PRIVATE_KEY"].replace("\\n", "\n")
ALLOWED_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]
FRONTEND_URL = os.environ.get("FRONTEND_URL", "").rstrip("/")
RESEND_API_KEY = os.environ.get("RESEND_API_KEY")
MAIL_FROM = os.environ.get("MAIL_FROM", "AlgoScout <no-reply@algoscoutai.com>")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET")

ACCESS_TTL = 3600  # seconds
REFRESH_TTL_DAYS = 30
MAX_SESSIONS = 5  # newest logins kept per user; the oldest is dropped on the 6th login
REUSE_GRACE_SECONDS = 10  # lets two tabs/devices refresh at the same time without logging out
MAX_FAILED = 5
LOCK_MINUTES = 15

# ---------- signing key + JWKS ----------
_private_key = serialization.load_pem_private_key(PRIVATE_KEY_PEM.encode(), password=None)
_nums = _private_key.public_key().public_numbers()


def _b64u_int(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


_N, _E = _b64u_int(_nums.n), _b64u_int(_nums.e)
KID = hashlib.sha256(f"{_N}.{_E}".encode()).hexdigest()[:16]
JWKS = {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID, "n": _N, "e": _E}]}


def make_access_token(user_id, email: str) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": str(user_id),
        "aud": "authenticated",
        "role": "authenticated",  # Supabase needs this claim from third-party issuers
        "email": email,
        "iat": now,
        "exp": now + ACCESS_TTL,
    }
    return jwt.encode(claims, _private_key, algorithm="RS256", headers={"kid": KID})


# ---------- passwords ----------
ph = PasswordHasher(time_cost=2, memory_cost=32768, parallelism=1)
DUMMY_HASH = ph.hash("dummy-password-for-timing")
NO_PASSWORD = "!oauth"  # marker for accounts that only sign in with Google; never matches any password


def hash_pw(password: str) -> str:
    return ph.hash(password)


def verify_pw(password: str, stored: str) -> tuple[bool, bool]:
    """returns (ok, needs_rehash). Handles argon2 (new) and bcrypt (Supabase-imported)."""
    if stored.startswith("$argon2"):
        try:
            ph.verify(stored, password)
            return True, ph.check_needs_rehash(stored)
        except (VerifyMismatchError, InvalidHashError):
            return False, False
    if stored.startswith("$2"):
        try:
            ok = bcrypt.checkpw(password.encode()[:72], stored.encode())
        except ValueError:
            ok = False
        return ok, ok  # upgrade bcrypt -> argon2 on successful login
    return False, False


def check_password(p: str):
    if len(p) < 8:
        raise HTTPException(400, "Password should be at least 8 characters")
    if len(p) > 128:
        raise HTTPException(400, "Password too long")


# ---------- small helpers ----------
def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def new_token() -> str:
    return secrets.token_urlsafe(48)


def client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    return xff.split(",")[0].strip() if xff else (request.client.host if request.client else "unknown")


_hits: dict[str, deque] = defaultdict(deque)


def rate_limit(key: str, limit: int, window: int):
    now = time.monotonic()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "Too many requests. Try again later.")
    q.append(now)


def with_params(url: str, **params) -> str:
    p = urlparse(url)
    q = dict(parse_qsl(p.query))
    q.update({k: v for k, v in params.items() if v})
    return urlunparse(p._replace(query=urlencode(q)))


def safe_return_to(value: str) -> str:
    """Only ever redirect back to one of your own frontend origins."""
    default = f"{FRONTEND_URL}/algoscout/auth"
    if not value:
        return default
    p = urlparse(value)
    return value if f"{p.scheme}://{p.netloc}" in ALLOWED_ORIGINS else default


async def issue_session(conn, user_id, email: str, family_id=None, full_name=None) -> dict:
    raw = new_token()
    await conn.execute(
        "insert into authx.refresh_tokens (user_id, family_id, token_hash, expires_at) "
        "values ($1, $2, $3, now() + $4::interval)",
        user_id, family_id or uuid.uuid4(), sha(raw), timedelta(days=REFRESH_TTL_DAYS),
    )
    await conn.execute(
        "delete from authx.refresh_tokens where user_id = $1 and (revoked_at is not null or token_hash not in "
        "(select token_hash from authx.refresh_tokens where user_id = $1 and revoked_at is null "
        "order by expires_at desc limit $2))",
        user_id, MAX_SESSIONS,
    )
    return {
        "access_token": make_access_token(user_id, email),
        "refresh_token": raw,
        "token_type": "bearer",
        "expires_in": ACCESS_TTL,
        "user": {"id": str(user_id), "email": email, "full_name": full_name},
    }


async def send_reset_email(to: str, link: str):
    if not RESEND_API_KEY:
        log.warning("RESEND_API_KEY not set, reset link for %s: %s", to, link)
        return
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(
                "https://api.resend.com/emails",
                headers={"Authorization": f"Bearer {RESEND_API_KEY}"},
                json={
                    "from": MAIL_FROM,
                    "to": [to],
                    "subject": "Reset your AlgoScout password",
                    "html": f'<p>Click to reset your password (valid for 1 hour):</p><p><a href="{link}">{link}</a></p>'
                            "<p>If you did not ask for this, ignore this email.</p>",
                },
            )
            if r.status_code >= 300:
                log.error("Resend error %s: %s", r.status_code, r.text)
    except Exception:
        log.exception("failed to send reset email")


# ---------- app ----------
pool: asyncpg.Pool


@asynccontextmanager
async def lifespan(_: FastAPI):
    global pool
    # statement_cache_size=0 is required when going through Supabase's transaction pooler
    pool = await asyncpg.create_pool(DATABASE_URL, min_size=1, max_size=5, statement_cache_size=0)
    await pool.execute("delete from authx.refresh_tokens where expires_at < now() - interval '1 day'")
    await pool.execute("delete from authx.password_resets where expires_at < now() - interval '1 day'")
    await pool.execute("delete from authx.oauth_states where expires_at < now()")
    await pool.execute("delete from authx.oauth_codes where expires_at < now()")
    flusher = asyncio.create_task(_flusher())
    cleaner = asyncio.create_task(_cleaner())
    yield
    flusher.cancel()
    cleaner.cancel()
    await _flush_all("shutdown")
    await pool.close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(GZipMiddleware, minimum_size=1000)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


class Creds(BaseModel):
    email: EmailStr
    password: str


class SignupBody(Creds):
    full_name: str | None = None


class RefreshBody(BaseModel):
    refresh_token: str


class ForgotBody(BaseModel):
    email: EmailStr


class ResetBody(BaseModel):
    token: str
    password: str


class CodeBody(BaseModel):
    code: str


@app.get("/health")
async def health():
    return {"ok": True}


# --- OIDC discovery (Supabase reads these) ---
@app.get("/.well-known/openid-configuration")
async def discovery():
    return {
        "issuer": ISSUER,
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    }


@app.get("/.well-known/jwks.json")
async def jwks():
    return JWKS


# --- email + password ---
@app.post("/auth/signup")
async def signup(body: SignupBody, request: Request):
    rate_limit(f"signup:{client_ip(request)}", 5, 3600)
    check_password(body.password)
    email = body.email.lower()
    full_name = (body.full_name or "").strip()[:120] or None
    pw_hash = await asyncio.to_thread(hash_pw, body.password)
    async with pool.acquire() as conn:
        try:
            row = await conn.fetchrow(
                "insert into authx.users (email, password_hash, full_name) values ($1, $2, $3) returning id",
                email, pw_hash, full_name,
            )
        except asyncpg.UniqueViolationError:
            raise HTTPException(409, "Email already registered")
        return await issue_session(conn, row["id"], email, full_name=full_name)


@app.post("/auth/login")
async def login(body: Creds, request: Request):
    email = body.email.lower()
    rate_limit(f"login-ip:{client_ip(request)}", 20, 300)
    rate_limit(f"login-email:{email}", 10, 300)
    async with pool.acquire() as conn:
        u = await conn.fetchrow(
            "select id, email, full_name, password_hash, locked_until from authx.users where email = $1", email
        )
        if u and u["locked_until"] and u["locked_until"] > datetime.now(timezone.utc):
            raise HTTPException(429, "Account temporarily locked. Try again later.")
        ok, rehash = await asyncio.to_thread(
            verify_pw, body.password, u["password_hash"] if u else DUMMY_HASH
        )
        if not u or not ok:
            if u:
                await conn.execute(
                    "update authx.users set failed_attempts = failed_attempts + 1, "
                    "locked_until = case when failed_attempts + 1 >= $2 then now() + $3::interval "
                    "else locked_until end where id = $1",
                    u["id"], MAX_FAILED, timedelta(minutes=LOCK_MINUTES),
                )
            raise HTTPException(401, "Invalid email or password")
        new_hash = await asyncio.to_thread(hash_pw, body.password) if rehash else None
        await conn.execute(
            "update authx.users set failed_attempts = 0, locked_until = null, last_login = now(), "
            "password_hash = coalesce($2, password_hash) where id = $1",
            u["id"], new_hash,
        )
        return await issue_session(conn, u["id"], u["email"], full_name=u["full_name"])


@app.post("/auth/refresh")
async def refresh(body: RefreshBody, request: Request):
    rate_limit(f"refresh:{client_ip(request)}", 120, 300)
    # One row per login: the same refresh token keeps working and its expiry moves forward. No new rows.
    t = await pool.fetchrow(
        "update authx.refresh_tokens r set expires_at = now() + $2::interval "
        "from authx.users u "
        "where r.token_hash = $1 and r.revoked_at is null and r.expires_at > now() and u.id = r.user_id "
        "returning r.user_id, u.email, u.full_name",
        sha(body.refresh_token), timedelta(days=REFRESH_TTL_DAYS),
    )
    if t is None:
        raise HTTPException(401, "Invalid or expired session")
    return {
        "access_token": make_access_token(t["user_id"], t["email"]),
        "refresh_token": body.refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TTL,
        "user": {"id": str(t["user_id"]), "email": t["email"], "full_name": t["full_name"]},
    }

@app.post("/auth/logout")
async def logout(body: RefreshBody):
    await pool.execute(
        "update authx.refresh_tokens set revoked_at = coalesce(revoked_at, now()) "
        "where family_id = (select family_id from authx.refresh_tokens where token_hash = $1)",
        sha(body.refresh_token),
    )
    return {"ok": True}


@app.post("/auth/forgot-password")
async def forgot_password(body: ForgotBody, request: Request):
    email = body.email.lower()
    rate_limit(f"forgot-ip:{client_ip(request)}", 5, 3600)
    rate_limit(f"forgot-email:{email}", 3, 3600)
    u = await pool.fetchrow("select id from authx.users where email = $1", email)
    if u:
        raw = new_token()
        await pool.execute(
            "insert into authx.password_resets (user_id, token_hash, expires_at) "
            "values ($1, $2, now() + interval '1 hour')",
            u["id"], sha(raw),
        )
        # lands on your existing Auth page, which shows the "Set a new password" step
        await send_reset_email(email, f"{FRONTEND_URL}/algoscout/auth?reset=1&token={raw}")
    return {"ok": True}  # same answer whether the email exists or not


@app.post("/auth/reset-password")
async def reset_password(body: ResetBody, request: Request):
    rate_limit(f"reset:{client_ip(request)}", 10, 3600)
    check_password(body.password)
    new_hash = await asyncio.to_thread(hash_pw, body.password)
    async with pool.acquire() as conn, conn.transaction():
        r = await conn.fetchrow(
            "update authx.password_resets set used_at = now() "
            "where token_hash = $1 and used_at is null and expires_at > now() returning user_id",
            sha(body.token),
        )
        if not r:
            raise HTTPException(400, "Invalid or expired reset link")
        u = await conn.fetchrow(
            "update authx.users set password_hash = $2, failed_attempts = 0, locked_until = null, "
            "email_verified = true where id = $1 returning id, email, full_name",
            r["user_id"], new_hash,
        )
        await conn.execute(
            "update authx.refresh_tokens set revoked_at = coalesce(revoked_at, now()) where user_id = $1",
            r["user_id"],
        )
        # like Supabase's recovery flow: after setting the new password the user is signed in
        return await issue_session(conn, u["id"], u["email"], full_name=u["full_name"])


# --- Google sign-in (authorization code flow, handled here, never in the browser) ---
@app.get("/auth/google/start")
async def google_start(request: Request, return_to: str = ""):
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        raise HTTPException(503, "Google sign-in is not configured")
    rate_limit(f"google-start:{client_ip(request)}", 30, 300)
    state = new_token()
    await pool.execute(
        "insert into authx.oauth_states (state_hash, return_to, expires_at) values ($1, $2, now() + interval '10 minutes')",
        sha(state), safe_return_to(return_to),
    )
    params = {
        "client_id": GOOGLE_CLIENT_ID,
        "redirect_uri": f"{ISSUER}/auth/google/callback",
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    }
    return RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params), status_code=302)


async def google_identity(code: str) -> dict | None:
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": f"{ISSUER}/auth/google/callback",
                "grant_type": "authorization_code",
            },
        )
    if r.status_code != 200:
        log.error("Google token exchange failed: %s %s", r.status_code, r.text)
        return None
    # The id_token came straight from Google's token endpoint over TLS, so no signature check is needed;
    # we still check who it is for and that the email is verified.
    claims = jwt.decode(r.json().get("id_token", ""), options={"verify_signature": False})
    if (
        claims.get("aud") != GOOGLE_CLIENT_ID
        or claims.get("iss") not in ("https://accounts.google.com", "accounts.google.com")
        or not claims.get("email")
        or not claims.get("email_verified")
    ):
        return None
    return claims


@app.get("/auth/google/callback")
async def google_callback(code: str = "", state: str = "", error: str = ""):
    st = await pool.fetchrow(
        "delete from authx.oauth_states where state_hash = $1 and expires_at > now() returning return_to", sha(state)
    )
    if not st:
        raise HTTPException(400, "Invalid or expired sign-in attempt")
    back = st["return_to"]
    if error or not code:
        return RedirectResponse(with_params(back, oauth_error="cancelled"), status_code=302)
    claims = await google_identity(code)
    if not claims:
        return RedirectResponse(with_params(back, oauth_error="failed"), status_code=302)

    email = claims["email"].lower()
    name = (claims.get("name") or "").strip()[:120] or None
    async with pool.acquire() as conn, conn.transaction():
        u = await conn.fetchrow("select id, email_verified from authx.users where email = $1", email)
        if u is None:
            uid = (await conn.fetchrow(
                "insert into authx.users (email, password_hash, full_name, email_verified) "
                "values ($1, $2, $3, true) returning id",
                email, NO_PASSWORD, name,
            ))["id"]
        else:
            uid = u["id"]
            await conn.execute("update authx.users set full_name = coalesce(full_name, $2) where id = $1", uid, name)
            if not u["email_verified"]:
                # Nobody proved they own this mailbox when the password account was made. Google just proved it,
                # so drop the old password and sessions (stops someone pre-registering your email).
                await conn.execute(
                    "update authx.users set password_hash = $2, email_verified = true where id = $1", uid, NO_PASSWORD
                )
                await conn.execute(
                    "update authx.refresh_tokens set revoked_at = coalesce(revoked_at, now()) where user_id = $1", uid
                )
        one_time = new_token()
        await conn.execute(
            "insert into authx.oauth_codes (code_hash, user_id, expires_at) values ($1, $2, now() + interval '2 minutes')",
            sha(one_time), uid,
        )
    return RedirectResponse(with_params(back, oauth_code=one_time), status_code=302)


@app.post("/auth/oauth/exchange")
async def oauth_exchange(body: CodeBody, request: Request):
    rate_limit(f"oauth-exchange:{client_ip(request)}", 30, 300)
    async with pool.acquire() as conn, conn.transaction():
        r = await conn.fetchrow(
            "delete from authx.oauth_codes where code_hash = $1 and expires_at > now() returning user_id", sha(body.code)
        )
        if not r:
            raise HTTPException(401, "Invalid or expired code")
        u = await conn.fetchrow("select id, email, full_name from authx.users where id = $1", r["user_id"])
        return await issue_session(conn, u["id"], u["email"], full_name=u["full_name"])

# --- account deletion: called by the delete-account edge function with the user's own token ---
def _user_from_bearer(request: Request) -> dict:
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    if not token:
        raise HTTPException(401, "Not signed in")
    try:
        return jwt.decode(
            token, _private_key.public_key(), algorithms=["RS256"], issuer=ISSUER, audience="authenticated"
        )
    except jwt.ExpiredSignatureError:
        print(f"[auth] 401 expired access token ip={client_ip(request)}", flush=True)
        raise HTTPException(401, "Invalid or expired session")
    except jwt.PyJWTError as e:
        print(f"[auth] 401 bad token ({type(e).__name__}) ip={client_ip(request)}", flush=True)
        raise HTTPException(401, "Invalid or expired session")


@app.post("/auth/delete-account")
async def delete_account(request: Request):
    claims = _user_from_bearer(request)
    rate_limit(f"delete:{client_ip(request)}", 5, 3600)
    # refresh_tokens and password_resets go with the user (on delete cascade)
    await pool.execute("delete from authx.users where id = $1", uuid.UUID(claims["sub"]))
    return {"ok": True}


# --- swipe log: Render holds each user's swipes, then writes ONE packed row at 20 swipes or at midnight (UTC) ---
from array import array

FLUSH_AT = 20
MAX_AGE_HOURS = float(os.environ.get("SWIPE_MAX_AGE_HOURS", "0"))  # 0 = off: only 20 swipes or midnight


class BatchItem(BaseModel):
    j: str = Field(min_length=1, max_length=128)     # job hash, swapped for a number below
    m: int = Field(ge=0, le=2_147_483_647)           # packed: action, reasons, score, slot, seconds


class BatchIn(BaseModel):
    id: uuid.UUID                                    # the phone's send id: a retry is ignored
    items: list[BatchItem] = Field(default_factory=list, max_length=60)
    shown: list[str] = Field(default_factory=list, max_length=300)


class _Buf:
    __slots__ = ("user_no", "is_test", "day", "born", "jobs", "meta", "shown")

    def __init__(self, user_no: int, is_test: bool, day: int):
        self.user_no, self.is_test, self.day, self.born = user_no, is_test, day, time.time()
        self.jobs, self.meta, self.shown = array("i"), array("i"), array("i")


_buffers: dict[uuid.UUID, _Buf] = {}
_users: dict[uuid.UUID, tuple[int, bool, float]] = {}   # account id -> (user_no, is_test, fetched_at)
_job_no: dict[str, int] = {}                            # job hash -> job number (cache)
_seen_ids: dict[uuid.UUID, None] = {}                   # recent phone send ids
_buf_lock = asyncio.Lock()
_BOOT = datetime.now(timezone.utc)          # anything before this moment is unknown to this process
_dirty: dict[uuid.UUID, datetime] = {}      # per user: the last time anything /me/sync could return changed


def _touch(uid: uuid.UUID) -> None:
    _dirty[uid] = datetime.now(timezone.utc)
_INSERT = (
    "insert into analytics.swipe_batches (batch_id, user_no, day, is_test, n, jobs, meta, shown) "
    "values ($1, $2, $3, $4, $5, $6, $7, $8)"
)


def _day() -> int:
    return (datetime.now(timezone.utc).date() - datetime(2026, 1, 1).date()).days


async def _restore(uid: uuid.UUID, b: _Buf) -> None:
    # a failed write goes back into memory so the next run retries it
    async with _buf_lock:
        cur = _buffers.get(uid)
        if cur is not None:  # the user swiped again meanwhile: merge, the older day wins
            b.jobs.extend(cur.jobs)
            b.meta.extend(cur.meta)
            b.shown.extend(cur.shown)
        _buffers[uid] = b


async def _persist(items: list[tuple[uuid.UUID, _Buf]]) -> tuple[int, int]:
    """Writes the buffers it is given, 1000 rows per call. A chunk that fails goes back into memory."""
    written = failed = 0
    items = [(u, b) for u, b in items if b.jobs or b.shown]
    for k in range(0, len(items), 1000):
        chunk = items[k:k + 1000]
        try:
            await pool.executemany(
                _INSERT,
                [(uuid.uuid4(), b.user_no, b.day, b.is_test, len(b.jobs), list(b.jobs), list(b.meta), list(b.shown))
                 for _, b in chunk],
            )
            written += len(chunk)
        except Exception:
            failed += len(chunk)
            log.exception("swipe write failed; kept in memory for the next run")
            for u, b in chunk:
                await _restore(u, b)
    return written, failed


async def _flush_all(reason: str, older_than: float | None = None) -> None:
    async with _buf_lock:
        now = time.time()
        take = [(u, b) for u, b in _buffers.items() if older_than is None or now - b.born >= older_than]
        for u, _ in take:
            del _buffers[u]
    if not take:
        return
    written, failed = await _persist(take)
    print(f"[swipes] {reason} flush: {written} rows written, {failed} failed", flush=True)


async def _flush_user(uid: uuid.UUID) -> None:
    """Writes one user's held swipes now (called when they log in). Never raises, so login can't fail because of it."""
    try:
        async with _buf_lock:
            b = _buffers.pop(uid, None)
        if b is not None:
            await _persist([(uid, b)])
    except Exception:
        log.exception("login flush failed")


async def _cleaner() -> None:
    while True:
        await asyncio.sleep(6 * 3600)
        try:
            await pool.execute("delete from authx.refresh_tokens where expires_at < now() - interval '1 day' or revoked_at < now() - interval '1 day'")
            await pool.execute("delete from authx.password_resets where expires_at < now() - interval '1 day'")
            await pool.execute("delete from authx.oauth_states where expires_at < now()")
            await pool.execute("delete from authx.oauth_codes where expires_at < now()")
        except Exception:
            log.exception("token cleanup failed")


async def _flusher() -> None:
    last_day = _day()
    while True:
        await asyncio.sleep(60)
        try:
            today = _day()
            if today != last_day:
                last_day = today
                pass  # no midnight flush: held swipes are written at 20, at login, or at shutdown
            elif MAX_AGE_HOURS > 0:
                await _flush_all("age", older_than=MAX_AGE_HOURS * 3600)
        except Exception:
            log.exception("swipe flusher failed")


@app.post("/events")
async def post_events(body: BatchIn, request: Request):
    # Retired: swipes now arrive through /me/taps, the one store. Older app versions still call this, so acknowledge and drop.
    _user_from_bearer(request)
    return {"ok": True, "stored": 0}

# --- /me/profile: the browser talks to Render, Render talks to Postgres. No user token ever reaches Supabase. ---
import json as _json

_P_TEXT = [
    "email", "full_name", "education", "work_summary", "experience_summary", "experience_level",
    "location", "current_country", "current_city", "user_region", "bucket", "country",
    "base_resume_text", "current_salary",
]
_P_ARR = [
    "skills", "work_preference", "job_type", "preferred_workspaces", "preferred_employment_types",
    "preferred_locations", "target_countries", "excluded_companies", "preferred_titles",
    "dismissed_target_roles", "dismissed_skipped_roles",
]
_P_JSON = ["auto_apply_profile"]
_P_WRITE: dict[str, str] = {
    **{c: "" for c in _P_TEXT},
    **{c: "::text[]" for c in _P_ARR},
    **{c: "::jsonb" for c in _P_JSON},
}
_P_READ = (
    ["id", "created_at", "updated_at", "beta_access", "embedding_model", "embedding_text_hash",
     "embedding_sparse_model", "snapshot_key", "snapshot_made"]
    + list(_P_WRITE)
)


class ProfileIn(BaseModel):
    data: dict


@app.get("/me/profile")
async def get_my_profile(request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"profile-get:{uid}", 120, 300)
    row = await pool.fetchrow(f"select {', '.join(_P_READ)} from public.profiles where id = $1", uid)
    if row is None:
        return {"profile": None}
    out = {k: v for k, v in dict(row).items() if k not in _DEVICE_COLS}
    for c in _P_JSON:
        if isinstance(out.get(c), str):
            out[c] = _json.loads(out[c])
    return {"profile": out}


@app.post("/me/profile")
async def save_my_profile(body: ProfileIn, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"profile-save:{uid}", 60, 300)
    bad = [k for k in body.data if k not in _P_WRITE]
    if bad:
        raise HTTPException(400, f"Field not allowed: {', '.join(bad)}")
    if not body.data:
        return {"ok": True}
    if len(_json.dumps(body.data)) > 500_000:
        raise HTTPException(413, "Too large")
    cols, ph, vals = [], [], []
    for k, v in body.data.items():
        if k in _P_JSON:
            v = _json.dumps(v)
        elif k in _P_ARR and v is not None and not isinstance(v, list):
            raise HTTPException(400, f"{k} must be a list")
        vals.append(v)
        cols.append(k)
        ph.append(f"${len(vals) + 1}{_P_WRITE[k]}")
    sets = ", ".join(f"{c} = excluded.{c}" for c in cols)
    await pool.execute(
        f"insert into public.profiles (id, {', '.join(cols)}) values ($1, {', '.join(ph)}) "
        f"on conflict (id) do update set {sets}, updated_at = now()",
        uid, *vals,
    )
    _touch(uid)
    return {"ok": True}

# --- /me/taps: the one door for swipes, bookmarks and status changes. ---
# Render turns each tap into a packed swipe (job number + one number), holds them per user, and writes ONE row to
# analytics.swipe_batches at 20 swipes, at midnight, at login or at shutdown. /me/sync rebuilds each job's latest
# status from those packs plus whatever Render still holds, so there are no per-job rows to read back.
_SW_APPLIED, _SW_SKIPPED, _SW_BOOKMARK, _SW_EXCLUDE, _SW_UNDO, _SW_BM_DEL = 2, 3, 4, 5, 6, 7
_REASON_BITS = {
    "role_fit": 1, "other_work": 2, "low_pay": 4, "pay_hidden": 128,
    "unclear_reqs": 8, "culture": 16, "hours_tz": 32, "location": 64,
}


class TapIn(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    kind: str = Field(max_length=32)
    job_id: str = Field(min_length=1, max_length=128)
    payload: dict = Field(default_factory=dict)


class TapsBody(BaseModel):
    actions: list[TapIn] = Field(max_length=100)


_seen_taps: dict[str, None] = {}   # recent tap ids: a phone retry is acknowledged, never stored twice
_Q_EXCLUDE = (
    "update public.profiles set excluded_companies = case "
    "when $2::text = any(coalesce(excluded_companies, '{}')) then excluded_companies "
    "else coalesce(excluded_companies, '{}') || $2::text end, updated_at = now() where id = $1"
)


def _tap_meta(t: TapIn):
    """(action, reasons) for the packed number, or None for a tap that is not stored (hide)."""
    p, k = t.payload, t.kind
    if k == "approve":
        return _SW_APPLIED, 0
    if k == "reject_skip":
        return _SW_SKIPPED, 0
    if k == "reject_submit":
        r = 0
        raw = p.get("reasons")
        for code in (raw if isinstance(raw, list) else []):
            r |= _REASON_BITS.get(str(code)[:40], 0)
        return _SW_SKIPPED, r
    if k == "reject_exclude":
        return _SW_EXCLUDE, 0
    if k == "bookmark_upsert":
        return _SW_BOOKMARK, (1 if p.get("type") == "explore" else 2)
    if k == "bookmark_delete":
        return _SW_BM_DEL, 0
    if k == "status_update":
        st = p.get("status") or "pending"
        if st == "approved":
            return _SW_APPLIED, 0
        if st == "rejected":
            return _SW_SKIPPED, 0
        if st == "pending":
            return _SW_UNDO, 0
        raise ValueError("bad status")
    if k == "applied_hide":
        return None
    raise ValueError("unknown kind")


def _pack_meta(action: int, reasons: int, m) -> int:
    # action 3 bits | reasons 8 | score 6 | slot 6 | seconds 8. The phone may send its own number;
    # only its score/slot/seconds part is trusted, the action and reasons are rebuilt here.
    hi = 0
    if isinstance(m, int) and not isinstance(m, bool) and 0 <= m <= 2_147_483_647:
        hi = (m >> 11) << 11
    return action | (reasons << 3) | hi


async def _user_info(uid: uuid.UUID) -> tuple:
    cached = _users.get(uid)
    if cached is None or time.time() - cached[2] > 600:
        u = await pool.fetchrow("select user_no, is_test from authx.users where id = $1", uid)
        if u is None:
            print(f"[auth] 401 unknown user {str(uid)[:8]}", flush=True)
            raise HTTPException(401, "Unknown user")
        cached = (u["user_no"], u["is_test"], time.time())
        _users[uid] = cached
    return cached[0], cached[1]


async def _job_numbers(hashes: set) -> dict:
    if len(_job_no) > 500_000:
        _job_no.clear()
    missing = [h for h in hashes if h not in _job_no]
    if missing:
        await pool.execute(
            "insert into analytics.job_ids (hash) select unnest($1::text[]) on conflict (hash) do nothing", missing
        )
        for r in await pool.fetch("select hash, no from analytics.job_ids where hash = any($1::text[])", missing):
            _job_no[r["hash"]] = r["no"]
    return {h: _job_no[h] for h in hashes if h in _job_no}


@app.post("/me/taps")
async def post_taps(body: TapsBody, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"taps:{uid}", 120, 300)
    user_no, is_test = await _user_info(uid)

    done: list = []
    failed: list = []
    good: list = []   # (tap, action, reasons)
    for t in body.actions:
        try:
            am = _tap_meta(t)
        except Exception:
            log.warning("tap rejected: %s", t.kind)
            failed.append(t.id)
            continue
        if am is None or t.id in _seen_taps:
            done.append(t.id)          # a hide, or a retry Render already holds
            continue
        if am[0] == _SW_EXCLUDE:
            company = str(t.payload.get("company") or "").strip()[:200]
            if company:
                try:
                    await pool.execute(_Q_EXCLUDE, uid, company)
                except Exception:
                    log.exception("exclude failed")
                    failed.append(t.id)
                    continue
        good.append((t, am[0], am[1]))

    if good:
        _touch(uid)
        nums = await _job_numbers({t.job_id for t, _, _ in good})
        to_write = None
        async with _buf_lock:
            b = _buffers.get(uid)
            if b is None:
                b = _buffers[uid] = _Buf(user_no, is_test, _day())
            for t, action, reasons in good:
                if t.id in _seen_taps:
                    done.append(t.id)
                    continue
                n = nums.get(t.job_id)
                if n is None:
                    failed.append(t.id)
                    continue
                meta = _pack_meta(action, reasons, t.payload.get("m"))
                is_bm = action in (_SW_BOOKMARK, _SW_BM_DEL)
                for i in range(len(b.jobs)):
                    if b.jobs[i] == n and ((b.meta[i] & 7) in (_SW_BOOKMARK, _SW_BM_DEL)) == is_bm:
                        b.meta[i] = meta   # same job, same kind of action: the newer one replaces it
                        break
                else:
                    b.jobs.append(n)
                    b.meta.append(meta)
                _seen_taps[t.id] = None
                done.append(t.id)
            if len(_seen_taps) > 50_000:
                for k in list(_seen_taps)[:10_000]:
                    del _seen_taps[k]
            if len(b.jobs) >= FLUSH_AT:
                to_write = _buffers.pop(uid)
        if to_write is not None:
            await _persist([(uid, to_write)])
    return {"done": done, "failed": failed}


# --- /me/sync and /me/activity: the read half. Packs (oldest first) + what Render still holds. ---
def _parse_since(raw):
    if not raw:
        return None
    try:
        d = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None  # unreadable cursor: fall back to a full pull
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


async def _held(uid: uuid.UUID) -> tuple:
    async with _buf_lock:
        b = _buffers.get(uid)
        return (list(b.jobs), list(b.meta)) if b else ([], [])


async def _read_packs(user_no: int, since) -> list:
    if since is None:
        return await pool.fetch(
            "select jobs, meta, created_at from analytics.swipe_batches where user_no = $1 order by created_at",
            user_no)
    return await pool.fetch(
        "select jobs, meta, created_at from analytics.swipe_batches "
        "where user_no = $1 and created_at > $2 order by created_at", user_no, since)


async def _replay(user_no: int, uid: uuid.UUID, since) -> tuple:
    held = await _held(uid)                       # read Render's buffer BEFORE the packs: a flush in between is never missed
    rows = await _read_packs(user_no, since)
    steps = [(r["created_at"], list(r["jobs"]), list(r["meta"])) for r in rows]
    steps.append((datetime.now(timezone.utc), held[0], held[1]))
    nos = list({n for _, jobs, _ in steps for n in jobs})
    hashes: dict = {}
    if nos:
        for r in await pool.fetch("select no, hash from analytics.job_ids where no = any($1::int[])", nos):
            hashes[r["no"]] = r["hash"]
    status: dict = {}
    bm: dict = {}
    for ts, jobs, metas in steps:
        for n, m in zip(jobs, metas):
            h = hashes.get(n)
            if h is None:
                continue
            a, reasons = m & 7, (m >> 3) & 255
            if a == _SW_APPLIED:
                status[h] = ("approved", ts)
            elif a in (_SW_SKIPPED, _SW_EXCLUDE):
                status[h] = ("rejected", ts)
            elif a == _SW_UNDO:
                status[h] = ("pending", ts)
            elif a == _SW_BOOKMARK:
                bm[h] = ("explore" if reasons == 1 else "later", False, ts)
            elif a == _SW_BM_DEL:
                bm[h] = ("later", True, ts)
    return status, bm


@app.get("/me/sync")
async def me_sync(request: Request, since: str | None = None):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"sync:{uid}", 120, 300)
    cur = _parse_since(since)
    now = datetime.now(timezone.utc) - timedelta(seconds=30)   # margin: a pack being written is caught next time
    if cur is not None and cur > max(_BOOT, _dirty.get(uid, _BOOT)):
        # Nothing this user could be sent has changed since their cursor: answer without touching the database.
        print("[sync] quiet", flush=True)
        return {"now": now.isoformat(), "profile": None, "bookmarks": [], "interactions": []}
    user_no, _ = await _user_info(uid)

    cols = ", ".join(_P_READ)
    if cur is None:   # full pull
        prow = await pool.fetchrow(f"select {cols} from public.profiles where id = $1", uid)
    else:             # profile only if it changed since the cursor
        prow = await pool.fetchrow(
            f"select {cols} from public.profiles where id = $1 and coalesce(updated_at, created_at) > $2", uid, cur)

    status, bm = await _replay(user_no, uid, cur)

    its = []
    for h, (st, ts) in status.items():
        if cur is None and st == "pending":
            continue   # on a full pull "pending" is the same as no row
        its.append({"job_id": h, "status": st, "updated_at": ts.isoformat()})
    bms = []
    for h, (typ, deleted, ts) in bm.items():
        if cur is None and deleted:
            continue
        bms.append({"job_id": h, "bookmark_type": typ, "deleted": deleted})

    profile = None
    if prow is not None:
        profile = {k: v for k, v in dict(prow).items() if k not in _DEVICE_COLS}
        for c in _P_JSON:
            if isinstance(profile.get(c), str):
                profile[c] = _json.loads(profile[c])

    return {"now": now.isoformat(), "profile": profile, "bookmarks": bms, "interactions": its}


@app.get("/me/activity")
async def me_activity(request: Request, since: str | None = None):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"activity:{uid}", 60, 300)
    user_no, _ = await _user_info(uid)
    cur = _parse_since(since) or (datetime.now(timezone.utc) - timedelta(days=7))
    held_jobs, held_meta = await _held(uid)
    rows = await pool.fetch(
        "select meta, created_at from analytics.swipe_batches "
        "where user_no = $1 and created_at >= $2 order by created_at limit 500", user_no, cur)
    events = []

    def add(m: int, ts) -> None:
        a = m & 7
        if a == _SW_APPLIED:
            events.append({"status": "approved", "updated_at": ts.isoformat()})
        elif a in (_SW_SKIPPED, _SW_EXCLUDE):
            events.append({"status": "rejected", "updated_at": ts.isoformat()})

    for r in rows:
        for m in r["meta"]:
            add(m, r["created_at"])
    now = datetime.now(timezone.utc)
    for m in held_meta:
        add(m, now)
    return {"events": events[-1000:]}

# --- /me/embed-profile and /me/create-snapshot: ports of the two Supabase edge functions ---
MODAL_SPARSE_URL = os.environ.get("MODAL_SPARSE_URL", "")
MODAL_MATCHER_URL = os.environ.get("MODAL_MATCHER_URL", "")
MODAL_KEY = os.environ.get("MODAL_KEY", "")
MODAL_SECRET = os.environ.get("MODAL_SECRET", "")
SPARSE_TAG = "bge-m3-sparse-v2"


class FnIn(BaseModel):
    profile: dict | None = None
    force: bool = False
    check: bool = False
    snapshot_key: str | None = None


_fn_locks: dict[tuple, asyncio.Lock] = {}


def _lock_for(key: tuple) -> asyncio.Lock:
    return _fn_locks.setdefault(key, asyncio.Lock())


def _jload(v):
    return _json.loads(v) if isinstance(v, str) else v


def _modal_headers() -> dict:
    return {"Content-Type": "application/json", "Modal-Key": MODAL_KEY, "Modal-Secret": MODAL_SECRET}


def _squash(parts: list) -> str:
    return " ".join(". ".join(str(p) for p in parts if p).split())


def _embed_text(p: dict) -> str:
    return _squash([", ".join(str(s) for s in (p.get("skills") or [])), p.get("work_summary"), p.get("education")])


def _snapshot_text(p: dict) -> str:
    roles = p.get("preferred_titles") if isinstance(p.get("preferred_titles"), list) else []
    aap = p.get("auto_apply_profile") if isinstance(p.get("auto_apply_profile"), dict) else {}
    pri = aap.get("priority_skills") if isinstance(aap.get("priority_skills"), list) else []
    return _squash([
        ("Target roles: " + ", ".join(str(r) for r in roles)) if roles else "",
        ("Priority skills: " + ", ".join(str(s) for s in pri)) if pri else "",
        ", ".join(str(s) for s in (p.get("skills") or [])),
        p.get("experience_summary"),
        p.get("work_summary"),
        p.get("education"),
    ])


@app.post("/me/embed-profile")
async def me_embed_profile(body: FnIn, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"embed:{uid}", 30, 3600)
    async with _lock_for((uid, "embed")):
        row = await pool.fetchrow(
            "select skills, work_summary, education, embedding_text_hash, embedding_sparse, embedding_sparse_model "
            "from public.profiles where id = $1", uid)
        if row is None:
            raise HTTPException(404, "profile row not found")
        row = dict(row)
        sp = _jload(row["embedding_sparse"]) or {}
        text = _embed_text(body.profile or row)
        if not text:
            return {"success": False, "message": "No embeddable profile text"}
        h = hashlib.sha256(text.encode()).hexdigest()
        current = (
            len(sp.get("i") or []) > 0
            and row["embedding_sparse_model"] == SPARSE_TAG
            and row["embedding_text_hash"] == h
        )
        if current and not body.force:
            return {"success": True, "cached": True} if body.check else {"success": True, "sparse": sp, "cached": True}
        if not MODAL_SPARSE_URL:
            raise HTTPException(503, "Embedding is not configured")
        try:
            async with httpx.AsyncClient(timeout=140) as c:
                r = await c.post(MODAL_SPARSE_URL, headers=_modal_headers(), json={"text": text, "max_length": 8192})
        except Exception:
            log.exception("modal sparse call failed")
            raise HTTPException(502, "Sparse embedding failed")
        if r.status_code != 200:
            log.error("modal sparse HTTP %s", r.status_code)
            raise HTTPException(502, "Sparse embedding failed")
        m = r.json()
        idx, vals = m.get("indices"), m.get("values")
        if not (isinstance(idx, list) and isinstance(vals, list) and idx and len(idx) == len(vals)):
            raise HTTPException(502, "Sparse embedding produced no terms")
        sparse = {"i": idx, "v": vals}
        await pool.execute(
            "update public.profiles set embedding_sparse = $2::jsonb, embedding_sparse_model = $3, "
            "embedding_text_hash = $4, embedding = null, embedding_model = null, updated_at = now() where id = $1",
            uid, _json.dumps(sparse), SPARSE_TAG, h,
        )
        _touch(uid)
        return {"success": True, "sparse": sparse, "cached": False}


@app.post("/me/create-snapshot")
async def me_create_snapshot(body: FnIn, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"snap:{uid}", 30, 3600)
    async with _lock_for((uid, "snap")):
        row = await pool.fetchrow(
            "select skills, preferred_titles, experience_summary, work_summary, education, auto_apply_profile, "
            "snapshot_key, snapshot_made from public.profiles where id = $1", uid)
        if row is None:
            raise HTTPException(404, "profile row not found")
        row = dict(row)
        row["auto_apply_profile"] = _jload(row["auto_apply_profile"])
        if not body.force and row["snapshot_key"] and not body.snapshot_key:
            return {"success": True, "user_id": str(uid), "key": row["snapshot_key"],
                    "made": row["snapshot_made"], "cached": True}
        text = _snapshot_text(body.profile or row)
        if not text:
            raise HTTPException(400, "No embeddable profile text")
        if not MODAL_MATCHER_URL:
            raise HTTPException(503, "Snapshots are not configured")
        payload: dict = {"text": text, "write": True}
        if body.snapshot_key:
            payload["snapshot_key"] = body.snapshot_key
        try:
            async with httpx.AsyncClient(timeout=180) as c:
                r = await c.post(MODAL_MATCHER_URL, headers=_modal_headers(), json=payload)
        except Exception:
            log.exception("modal matcher call failed")
            raise HTTPException(502, "Snapshot creation failed")
        if r.status_code != 200:
            log.error("modal matcher HTTP %s %s", r.status_code, r.text[:300])
            raise HTTPException(502, "Snapshot creation failed")
        result = r.json()
        if result.get("error"):
            log.error("modal matcher error: %s", result["error"])
            raise HTTPException(502, "Snapshot creation failed")
        if not result.get("key"):
            raise HTTPException(502, "Modal returned no snapshot key")
        made = result.get("made") or int(time.time())
        await pool.execute(
            "update public.profiles set snapshot_key = $2, snapshot_made = $3, updated_at = now() where id = $1",
            uid, result["key"], made,
        )
        _touch(uid)
        return {
            "success": True, "user_id": str(uid), "key": result["key"], "made": made,
            "count": result.get("count"), "pool": result.get("pool"),
            "dead_through": result.get("dead_through"), "ms": result.get("ms"), "cached": False,
        }

@app.post("/me/delete-account")
async def me_delete_account(request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"delete-me:{uid}", 5, 3600)
    async with _buf_lock:
        _buffers.pop(uid, None)  # held swipes are dropped with the account
    async with pool.acquire() as conn, conn.transaction():
        row = await conn.fetchrow("select user_no from authx.users where id = $1", uid)
        if row is not None:
            await conn.execute("delete from analytics.swipe_batches where user_no = $1", row["user_no"])
        for tbl in ("job_interactions", "bookmarks"):   # old tables: skipped once they are dropped
            if await conn.fetchval("select to_regclass($1) is not null", f"public.{tbl}"):
                await conn.execute(f"delete from public.{tbl} where user_id = $1", uid)
        await conn.execute("delete from public.profiles where id = $1", uid)
        await conn.execute("delete from authx.users where id = $1", uid)  # sessions cascade
    _users.pop(uid, None)
    return {"ok": True}

# --- /me/extract-profile: port of the extract-profile edge function (resume text -> structured profile) ---
import random
import re as _re

_MAX_BODY_CHARS = 100_000
_MAX_INPUT_CHARS = 30_000
_CALL_TIMEOUT = 15
_cool_until: dict[str, float] = {}


def _load_keys(prefix: str) -> list[str]:
    out: list[str] = []
    for name in [prefix] + [f"{prefix}_{i}" for i in range(1, 51)]:
        k = (os.environ.get(name) or "").strip()
        if k and k not in out:
            out.append(k)
    return out


def _providers() -> list[dict]:
    return [
        {"name": "groq", "url": "https://api.groq.com/openai/v1/chat/completions",
         "model": os.environ.get("GROQ_PARSE_MODEL") or "openai/gpt-oss-20b", "keys": _load_keys("GROQ_API_KEY")},
        {"name": "gemini", "url": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
         "model": os.environ.get("GEMINI_MODEL") or "gemini-3-flash-preview", "keys": _load_keys("GEMINI_API_KEY")},
    ]


async def _call_llm(messages: list, max_tokens: int) -> str:
    started = time.time()
    last_err = "no LLM key configured"
    async with httpx.AsyncClient(timeout=_CALL_TIMEOUT) as client:
        for p in _providers():
            now = time.time()
            ready = [k for k in p["keys"] if _cool_until.get(k, 0) <= now]
            cooling = [k for k in p["keys"] if _cool_until.get(k, 0) > now]
            random.shuffle(ready)
            random.shuffle(cooling)
            for key in ready + cooling:
                if time.time() - started > 85:
                    break
                label = f"{p['name']} key#{p['keys'].index(key) + 1}"
                try:
                    res = await client.post(
                        p["url"],
                        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                        json={
                            "model": p["model"],
                            "max_tokens": max(max_tokens, 8000) if p["name"] == "gemini" else max_tokens,
                            "reasoning_effort": (os.environ.get("GEMINI_REASONING") or "minimal") if p["name"] == "gemini"
                                                else (os.environ.get("GROQ_REASONING") or "low"),
                            "response_format": {"type": "json_object"},
                            "messages": messages,
                        },
                    )
                except Exception as e:
                    last_err = f"{label} threw: {e}"
                    log.error("[llm] %s", last_err)
                    _cool_until[key] = time.time() + 15
                    continue
                if res.status_code != 200:
                    last_err = f"{label} HTTP {res.status_code}: {res.text[:200]}"
                    log.error("[llm] %s", last_err)
                    sc = res.status_code
                    if sc == 429:
                        try:
                            wait = float(res.headers.get("retry-after", ""))
                        except ValueError:
                            wait = 0
                        _cool_until[key] = time.time() + (min(wait, 300) if wait > 0 else 60)
                    elif sc in (401, 403):
                        _cool_until[key] = time.time() + 3600
                    elif sc >= 500:
                        _cool_until[key] = time.time() + 15
                    elif sc in (400, 404):
                        break
                    continue
                try:
                    text = res.json()["choices"][0]["message"]["content"]
                except Exception:
                    text = None
                if text:
                    return str(text)
                last_err = f"{label} returned empty content"
    raise RuntimeError(last_err)


def _parse_json(text: str) -> dict:
    try:
        v = _json.loads(text)
        return v if isinstance(v, dict) else {}
    except Exception:
        pass
    m = _re.search(r"\{[\s\S]*\}", text)
    if m:
        try:
            v = _json.loads(m.group(0))
            return v if isinstance(v, dict) else {}
        except Exception:
            pass
    return {}


def _decode_text(b64: str) -> str:
    raw = base64.b64decode(_re.sub(r"^data:[^;]+;base64,", "", b64))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


_EXTRACT_PROMPT = """Extract information from this resume and return ONLY a JSON object with exactly these four fields:

- skills: flat array of individual skill names
- experience_summary: 2-3 sentences
- work_summary: complete work history (every job + every project)
- education: one line (e.g. "B.Sc Computer Science, University of Lagos"), or empty string

Rules:

1. Never invent employers, dates, tools, metrics, or projects. Use only what the resume says.
2. Never use pronouns (he, she, they, his, her, their). Write in implied first person ("Built retrieval-backed assistants..." not "he built...").
3. skills:
   - Flat array only. No category labels ("Software:", "Languages:", "Tools:", etc.).
   - Split any comma-separated lists into separate items.
   - Use common job-posting forms (e.g. "RAG" not "Retrieval Augmented Generation").
   - No version tags as separate skills (e.g. no "ES6+").
   - Include a skill only if it is specifically evidenced or strongly implied by the resume (tools used, responsibilities held, achievements described).
   - Do not invent generic soft skills (e.g. "communication", "teamwork", "leadership") unless the resume clearly demonstrates them in a concrete way.
   - Prefer concrete, matchable skills over vague ones.
4. work_summary:
   - One plain-text paragraph per job or project, separated by newlines.
   - Include role, employer, dates, and what was done/built (tools, results, numbers) exactly as written.
   - Include every project: name, stack, and what it does.
   - Do not condense, merge, summarize, or omit anything.
   - Empty string if none.
5. experience_summary stays short (2-3 sentences). Do not expand it into a work history.
6. Return nothing else. No name, contact details, location, links, or years of experience.

Resume:
__RESUME__"""


class ExtractIn(BaseModel):
    resume_text: str | None = Field(default=None, max_length=200_000)
    resumeBase64: str | None = Field(default=None, max_length=300_000)


@app.post("/me/extract-profile")
async def me_extract_profile(body: ExtractIn, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"extract:{uid}", 10, 3600)
    text = ""
    try:
        if body.resume_text is not None:
            text = body.resume_text
        elif body.resumeBase64 is not None:
            text = _decode_text(body.resumeBase64)
    except Exception:
        raise HTTPException(400, "bad_base64")
    text = text.replace("\r\n", "\n").strip()
    if not text:
        raise HTTPException(400, "no_text")
    if len(text) > _MAX_BODY_CHARS:
        raise HTTPException(413, "too_large")
    try:
        out = await _call_llm(
            [
                {"role": "system", "content": "You are a resume parser. Extract structured fields only. Always return valid JSON. No markdown, no explanation."},
                {"role": "user", "content": _EXTRACT_PROMPT.replace("__RESUME__", text[:_MAX_INPUT_CHARS])},
            ],
            4000,
        )
    except Exception as e:
        log.error("[extract-profile] all keys failed: %s", e)
        raise HTTPException(503, "I couldn't read your resume automatically right now. You can fill it in by hand.")
    parsed = _parse_json(out)
    seen: set[str] = set()
    skills: list[str] = []
    for s in (parsed.get("skills") if isinstance(parsed.get("skills"), list) else []):
        s = str(s).strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            skills.append(s)
    skills = skills[:80]

    def _s(v) -> str:
        return v.strip() if isinstance(v, str) else ""

    return {
        "success": True,
        "profile": {
            "skills": skills,
            "experience_summary": _s(parsed.get("experience_summary")),
            "work_summary": _s(parsed.get("work_summary")),
            "education": _s(parsed.get("education")),
            "raw_resume_text": text,
        },
    }

_DEVICE_COLS = {
    "country", "current_country", "target_countries", "location", "current_city", "preferred_locations",
    "work_preference", "preferred_workspaces", "job_type", "preferred_employment_types", "user_region", "bucket",
}

_DEVICE_COLS = {
    "country", "current_country", "target_countries", "location", "current_city", "preferred_locations",
    "work_preference", "preferred_workspaces", "job_type", "preferred_employment_types", "user_region", "bucket",
}

# one experience field only: work_summary
_SYNCED = ["skills", "work_summary", "education", "preferred_titles"]
for _k in list(_P_WRITE):
    if _k not in _SYNCED:
        del _P_WRITE[_k]
# accepted on write (onboarding/settings), not sent back on every sync pull
for _k, _cast in (("full_name", ""), ("email", ""), ("base_resume_text", ""), ("auto_apply_profile", "::jsonb")):
    _P_WRITE[_k] = _cast
_P_READ = ["id", "updated_at", "snapshot_key", "snapshot_made"] + _SYNCED
_SYNC_PROFILE_COLS = ", ".join(_P_READ)