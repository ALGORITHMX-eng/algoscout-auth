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
    yield
    flusher.cancel()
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
        await _flush_user(u["id"])
        return await issue_session(conn, u["id"], u["email"], full_name=u["full_name"])


@app.post("/auth/refresh")
async def refresh(body: RefreshBody, request: Request):
    rate_limit(f"refresh:{client_ip(request)}", 120, 300)
    now = datetime.now(timezone.utc)
    session = None
    async with pool.acquire() as conn:
        async with conn.transaction():
            t = await conn.fetchrow(
                "select t.id, t.user_id, t.family_id, t.expires_at, t.revoked_at, u.email, u.full_name "
                "from authx.refresh_tokens t join authx.users u on u.id = t.user_id "
                "where t.token_hash = $1 for update of t",
                sha(body.refresh_token),
            )
            if t and t["expires_at"] > now:
                if t["revoked_at"] is None:
                    # normal rotation
                    await conn.execute("update authx.refresh_tokens set revoked_at = now() where id = $1", t["id"])
                    session = await issue_session(conn, t["user_id"], t["email"], t["family_id"], t["full_name"])
                elif (now - t["revoked_at"]).total_seconds() <= REUSE_GRACE_SECONDS:
                    # parallel refresh from another tab/device: allow, do not log anyone out
                    session = await issue_session(conn, t["user_id"], t["email"], t["family_id"], t["full_name"])
                else:
                    # old token replayed after grace: treat as theft, kill the whole family
                    await conn.execute(
                        "update authx.refresh_tokens set revoked_at = coalesce(revoked_at, now()) "
                        "where family_id = $1",
                        t["family_id"],
                    )
    if session is None:
        raise HTTPException(401, "Invalid or expired session")
    return session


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
        await _flush_user(u["id"])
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
    except jwt.PyJWTError:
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


async def _flusher() -> None:
    last_day = _day()
    while True:
        await asyncio.sleep(60)
        try:
            today = _day()
            if today != last_day:
                last_day = today
                await _flush_all("midnight")
            elif MAX_AGE_HOURS > 0:
                await _flush_all("age", older_than=MAX_AGE_HOURS * 3600)
        except Exception:
            log.exception("swipe flusher failed")


@app.post("/events")
async def post_events(body: BatchIn, request: Request):
    claims = _user_from_bearer(request)
    uid = uuid.UUID(claims["sub"])
    rate_limit(f"events:{uid}", 120, 300)
    if not body.items and not body.shown:
        return {"ok": True, "stored": 0}

    cached = _users.get(uid)
    if cached is None or time.time() - cached[2] > 600:
        u = await pool.fetchrow("select user_no, is_test from authx.users where id = $1", uid)
        if u is None:
            raise HTTPException(401, "Unknown user")
        cached = (u["user_no"], u["is_test"], time.time())
        _users[uid] = cached
    user_no, is_test = cached[0], cached[1]

    if len(_job_no) > 500_000:
        _job_no.clear()
    hashes = {i.j for i in body.items} | set(body.shown)
    missing = [h for h in hashes if h not in _job_no]
    if missing:
        await pool.execute(
            "insert into analytics.job_ids (hash) select unnest($1::text[]) on conflict (hash) do nothing", missing
        )
        for r in await pool.fetch("select hash, no from analytics.job_ids where hash = any($1::text[])", missing):
            _job_no[r["hash"]] = r["no"]

    to_write: _Buf | None = None
    async with _buf_lock:
        if body.id in _seen_ids:
            return {"ok": True, "stored": 0, "duplicate": True}
        b = _buffers.get(uid)
        if b is None:
            b = _buffers[uid] = _Buf(user_no, is_test, _day())
        for i in body.items:
            b.jobs.append(_job_no[i.j])
            b.meta.append(i.m)
        for h in body.shown:
            if len(b.shown) < 600:
                b.shown.append(_job_no[h])
        _seen_ids[body.id] = None
        if len(_seen_ids) > 50_000:
            for k in list(_seen_ids)[:10_000]:
                del _seen_ids[k]
        if len(b.jobs) >= FLUSH_AT:
            to_write = _buffers.pop(uid)
    if to_write is not None:
        await _persist([(uid, to_write)])
    return {"ok": True, "stored": len(body.items)}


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
    out = dict(row)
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
    return {"ok": True}

# --- /me/taps: swipes, bookmarks and status changes. The browser sends actions, Render writes them. ---
_STATUSES = {"pending", "approved", "rejected"}


class TapIn(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    kind: str = Field(max_length=32)
    job_id: str = Field(min_length=1, max_length=128)
    payload: dict = Field(default_factory=dict)


class TapsBody(BaseModel):
    actions: list[TapIn] = Field(max_length=100)


_Q_INTERACTION = (
    "insert into public.job_interactions (user_id, job_id, status, payload) values ($1, $2, $3, $4::jsonb) "
    "on conflict (user_id, job_id) do update set status = excluded.status, payload = excluded.payload"
)
_Q_HIDE = (
    "insert into public.job_interactions (user_id, job_id, status, payload, applied_hidden) "
    "values ($1, $2, 'approved', '{}'::jsonb, true) "
    "on conflict (user_id, job_id) do update set status = 'approved', payload = '{}'::jsonb, applied_hidden = true"
)
_Q_BM_ADD = (
    "insert into public.bookmarks (user_id, job_id, bookmark_type, deleted_at) values ($1, $2, $3, null) "
    "on conflict (user_id, job_id) do update set bookmark_type = excluded.bookmark_type, deleted_at = null"
)
_Q_BM_DEL = (
    "insert into public.bookmarks (user_id, job_id, deleted_at) values ($1, $2, now()) "
    "on conflict (user_id, job_id) do update set deleted_at = now()"
)
_Q_EXCLUDE = (
    "update public.profiles set excluded_companies = case "
    "when $2::text = any(coalesce(excluded_companies, '{}')) then excluded_companies "
    "else coalesce(excluded_companies, '{}') || $2::text end where id = $1"
)


async def _apply_tap(conn, uid: uuid.UUID, t: TapIn) -> None:
    p = t.payload
    if t.kind == "approve":
        await conn.execute(_Q_INTERACTION, uid, t.job_id, "approved", "{}")
    elif t.kind == "reject_skip":
        await conn.execute(_Q_INTERACTION, uid, t.job_id, "rejected", "{}")
    elif t.kind == "reject_submit":
        reasons = [str(r)[:40] for r in (p.get("reasons") or [])][:10]
        await conn.execute(_Q_INTERACTION, uid, t.job_id, "rejected", _json.dumps({"reasons": reasons}))
    elif t.kind == "reject_exclude":
        company = str(p.get("company") or "").strip()[:200]
        if company:
            await conn.execute(_Q_EXCLUDE, uid, company)
        await conn.execute(_Q_INTERACTION, uid, t.job_id, "rejected", _json.dumps({"excluded_company": company}))
    elif t.kind == "status_update":
        st = p.get("status") or "pending"
        if st not in _STATUSES:
            raise ValueError("bad status")
        await conn.execute(_Q_INTERACTION, uid, t.job_id, st, "{}")
    elif t.kind == "applied_hide":
        await conn.execute(_Q_HIDE, uid, t.job_id)
    elif t.kind == "bookmark_upsert":
        bt = p.get("type")
        await conn.execute(_Q_BM_ADD, uid, t.job_id, bt if bt in ("explore", "later") else None)
    elif t.kind == "bookmark_delete":
        await conn.execute(_Q_BM_DEL, uid, t.job_id)
    else:
        raise ValueError("unknown kind")


@app.post("/me/taps")
async def post_taps(body: TapsBody, request: Request):
    uid = uuid.UUID(_user_from_bearer(request)["sub"])
    rate_limit(f"taps:{uid}", 120, 300)
    done: list[str] = []
    failed: list[str] = []
    async with pool.acquire() as conn:
        for t in body.actions:
            try:
                await _apply_tap(conn, uid, t)
                done.append(t.id)
            except Exception:
                log.exception("tap failed: %s", t.kind)
                failed.append(t.id)
    return {"done": done, "failed": failed}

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
        await conn.execute("delete from public.job_interactions where user_id = $1", uid)
        await conn.execute("delete from public.bookmarks where user_id = $1", uid)
        await conn.execute("delete from public.profiles where id = $1", uid)
        await conn.execute("delete from authx.users where id = $1", uid)  # sessions cascade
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