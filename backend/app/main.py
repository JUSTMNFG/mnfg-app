"""
MNFG Authentication Backend
File: backend/app/main.py

Final rules implemented:
- Gmail-only email addresses.
- Registration / password-reset OTP: exactly 5 minutes.
- Cookie expiry: 9999-12-31 (no Max-Age).
- Application sessions have no expiry (PostgreSQL infinity).
- Multiple devices can stay logged in simultaneously.
- Heartbeat only updates last_seen_at.
- Logout revokes only the current session and clears only this browser's cookie.
- No user/session/OTP rows are deleted. Old OTP rows are marked consumed instead.
- No device-lock table is used.

Required environment variables:
SUPABASE_URL
SUPABASE_PUBLISHABLE_KEY
SUPABASE_SERVICE_ROLE_KEY
DATABASE_URL
SESSION_SECRET_KEY
GMAIL_ADDRESS
GMAIL_APP_PASSWORD

Optional:
APP_ENV=production
SESSION_COOKIE_NAME=mnfg_session
CORS_ORIGINS=https://your-frontend.example,http://localhost:5500
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import secrets
import smtplib
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Annotated, Literal
from urllib.parse import quote

import asyncpg
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    supabase_url: str
    supabase_publishable_key: str
    supabase_service_role_key: str
    database_url: str
    session_secret_key: str
    gmail_address: str
    gmail_app_password: str
    app_env: str
    session_cookie_name: str
    cors_origins: tuple[str, ...]

    @property
    def cookie_secure(self) -> bool:
        return self.app_env.lower() == "production"


def get_settings() -> Settings:
    required = {
        "SUPABASE_URL": os.getenv("SUPABASE_URL", "").strip(),
        "SUPABASE_PUBLISHABLE_KEY": os.getenv("SUPABASE_PUBLISHABLE_KEY", "").strip(),
        "SUPABASE_SERVICE_ROLE_KEY": os.getenv("SUPABASE_SERVICE_ROLE_KEY", "").strip(),
        "DATABASE_URL": os.getenv("DATABASE_URL", "").strip(),
        "SESSION_SECRET_KEY": os.getenv("SESSION_SECRET_KEY", "").strip(),
        "GMAIL_ADDRESS": os.getenv("GMAIL_ADDRESS", "").strip(),
        "GMAIL_APP_PASSWORD": os.getenv("GMAIL_APP_PASSWORD", "").strip(),
    }
    missing = [key for key, value in required.items() if not value]
    if missing:
        raise RuntimeError(
            "Missing required environment variables: " + ", ".join(missing)
        )

    if len(required["SESSION_SECRET_KEY"]) < 32:
        raise RuntimeError("SESSION_SECRET_KEY must contain at least 32 characters.")

    origins = tuple(
        item.strip()
        for item in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5500,http://127.0.0.1:5500",
        ).split(",")
        if item.strip()
    )

    return Settings(
        supabase_url=required["SUPABASE_URL"].rstrip("/"),
        supabase_publishable_key=required["SUPABASE_PUBLISHABLE_KEY"],
        supabase_service_role_key=required["SUPABASE_SERVICE_ROLE_KEY"],
        database_url=required["DATABASE_URL"],
        session_secret_key=required["SESSION_SECRET_KEY"],
        gmail_address=required["GMAIL_ADDRESS"],
        gmail_app_password=required["GMAIL_APP_PASSWORD"].replace(" ", ""),
        app_env=os.getenv("APP_ENV", "development").strip(),
        session_cookie_name=os.getenv("SESSION_COOKIE_NAME", "mnfg_session").strip(),
        cors_origins=origins,
    )


COOKIE_EXPIRES = datetime(
    9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc
)
OTP_VALIDITY_SECONDS = 5 * 60
OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_MAX_ATTEMPTS = 5
OTP_LENGTH = 6


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class EmailPurposeRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    purpose: Literal["register", "reset_password", "login"] = "register"
    password: str | None = Field(default=None, min_length=1, max_length=128)


class VerifyOTPRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    purpose: Literal["register", "reset_password", "login"] = "register"


class RegisterRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    password: str = Field(min_length=6, max_length=128)
    full_name: str | None = Field(default=None, max_length=120)
    address: str | None = Field(default=None, max_length=300)


class LoginRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ResetPasswordRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    new_password: str = Field(min_length=6, max_length=128)


# ---------------------------------------------------------------------------
# General helpers
# ---------------------------------------------------------------------------

def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@gmail\.com", email):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="শুধু বৈধ Gmail ঠিকানা ব্যবহার করা যাবে।",
        )
    return email


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_http(request: Request) -> httpx.AsyncClient:
    return request.app.state.http


def get_pool(request: Request) -> asyncpg.Pool:
    return request.app.state.pool


def otp_digest(settings: Settings, email: str, purpose: str, otp: str) -> str:
    message = f"{email}:{purpose}:{otp}".encode("utf-8")
    return hmac.new(
        settings.session_secret_key.encode("utf-8"),
        message,
        hashlib.sha256,
    ).hexdigest()


def sign_session_id(settings: Settings, session_id: str) -> str:
    signature = hmac.new(
        settings.session_secret_key.encode("utf-8"),
        session_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{session_id}.{signature}"


def verify_signed_session_id(settings: Settings, cookie_value: str | None) -> str | None:
    if not cookie_value or "." not in cookie_value:
        return None
    session_id, supplied_signature = cookie_value.rsplit(".", 1)
    expected_signature = hmac.new(
        settings.session_secret_key.encode("utf-8"),
        session_id.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(supplied_signature, expected_signature):
        return None
    try:
        return str(uuid.UUID(session_id))
    except ValueError:
        return None


def set_auth_cookie(response: Response, settings: Settings, session_id: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=sign_session_id(settings, session_id),
        expires=COOKIE_EXPIRES,
        httponly=True,
        secure=True,
        samesite="none",
        path="/",
        # Intentionally no max_age: application does not impose a day limit.
    )


def supabase_headers(settings: Settings, *, admin: bool = False) -> dict[str, str]:
    key = (
        settings.supabase_service_role_key
        if admin
        else settings.supabase_publishable_key
    )
    headers = {"apikey": key, "Content-Type": "application/json"}
    if admin:
        headers["Authorization"] = f"Bearer {settings.supabase_service_role_key}"
    return headers


async def supabase_request(
    http: httpx.AsyncClient,
    settings: Settings,
    method: str,
    path: str,
    *,
    admin: bool = False,
    json_body: dict | None = None,
) -> dict:
    url = f"{settings.supabase_url}{path}"
    try:
        response = await http.request(
            method,
            url,
            headers=supabase_headers(settings, admin=admin),
            json=json_body,
        )
    except httpx.HTTPError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication service is temporarily unavailable.",
        )

    try:
        data = response.json() if response.content else {}
    except ValueError:
        data = {}

    if response.is_error:
        message = (
            data.get("msg")
            or data.get("message")
            or data.get("error_description")
            or data.get("error")
            or "Authentication request failed."
        )
        raise HTTPException(
            status_code=response.status_code if response.status_code < 500 else 502,
            detail=message,
        )
    return data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# Gmail OTP delivery
# ---------------------------------------------------------------------------

def send_gmail_otp(settings: Settings, email: str, otp: str, purpose: str) -> None:
    if purpose == "register":
        subject = "MNFG - Email Verification Code"
        intro = "তোমার MNFG অ্যাকাউন্ট Registration সম্পন্ন করার Verification Code:"
    else:
        subject = "MNFG - Password Reset Code"
        intro = "তোমার MNFG Password Reset করার Verification Code:"

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.gmail_address
    message["To"] = email
    message.set_content(
        f"{intro}\n\n"
        f"{otp}\n\n"
        "এই কোড ৫ মিনিট পর্যন্ত বৈধ।\n"
        "তুমি যদি এই অনুরোধ না করে থাকো, তাহলে এই ইমেইল উপেক্ষা করো।"
    )

    def _send() -> None:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(settings.gmail_address, settings.gmail_app_password)
            server.send_message(message)

    # FastAPI endpoint calls this through asyncio.to_thread.
    _send()


# ---------------------------------------------------------------------------
# OTP database helpers
# ---------------------------------------------------------------------------

async def create_otp_table(pool: asyncpg.Pool) -> None:
    # Additive only: creates the OTP table if absent. No existing table/data
    # is dropped, truncated, or deleted.
    async with pool.acquire() as connection:
        await connection.execute(
            """
            CREATE TABLE IF NOT EXISTS public.mnfg_auth_otps (
                id UUID PRIMARY KEY,
                email TEXT NOT NULL,
                purpose TEXT NOT NULL
                    CHECK (purpose IN ('register', 'reset_password')),
                code_hash TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                expires_at TIMESTAMPTZ NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                verified_at TIMESTAMPTZ NULL,
                consumed_at TIMESTAMPTZ NULL
            )
            """
        )
        await connection.execute(
            """
            CREATE INDEX IF NOT EXISTS mnfg_auth_otps_lookup_idx
            ON public.mnfg_auth_otps (email, purpose, created_at DESC)
            """
        )


async def latest_verified_otp(
    connection: asyncpg.Connection,
    email: str,
    purpose: str,
    otp_hash: str,
) -> asyncpg.Record | None:
    return await connection.fetchrow(
        """
        SELECT id, expires_at, verified_at, consumed_at
        FROM public.mnfg_auth_otps
        WHERE email = $1
          AND purpose = $2
          AND code_hash = $3
          AND verified_at IS NOT NULL
          AND consumed_at IS NULL
          AND expires_at > NOW()
        ORDER BY created_at DESC
        LIMIT 1
        """,
        email,
        purpose,
        otp_hash,
    )


# ---------------------------------------------------------------------------
# Application session helpers
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CurrentSession:
    session_id: str
    user_id: str


async def get_current_session(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
) -> CurrentSession:
    cookie_value = request.cookies.get(settings.session_cookie_name)
    session_id = verify_signed_session_id(settings, cookie_value)
    if not session_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Login required.",
        )

    async with pool.acquire() as connection:
        row = await connection.fetchrow(
            """
            SELECT id, user_id
            FROM public.mnfg_auth_sessions
            WHERE id = $1
              AND revoked_at IS NULL
            LIMIT 1
            """,
            uuid.UUID(session_id),
        )

    if not row:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session is not active. Please log in again.",
        )

    return CurrentSession(
        session_id=str(row["id"]),
        user_id=str(row["user_id"]),
    )


async def create_application_session(
    pool: asyncpg.Pool,
    user_id: str,
) -> str:
    session_id = uuid.uuid4()
    # device_hash remains a required unique identifier in the existing Phase-1
    # table. It is random per session and is NOT used as a device lock.
    device_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()

    async with pool.acquire() as connection:
        await connection.execute(
            """
            INSERT INTO public.mnfg_auth_sessions
                (id, user_id, device_hash, created_at, last_seen_at, expires_at)
            VALUES
                ($1, $2, $3, NOW(), NOW(), 'infinity'::timestamptz)
            """,
            session_id,
            uuid.UUID(user_id),
            device_hash,
        )
    return str(session_id)


# ---------------------------------------------------------------------------
# FastAPI lifecycle and app
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    pool = await asyncpg.create_pool(
        dsn=settings.database_url,
        min_size=1,
        max_size=10,
        command_timeout=30,
    )
    http = httpx.AsyncClient(timeout=httpx.Timeout(20.0))
    app.state.settings = settings
    app.state.pool = pool
    app.state.http = http

    try:
        await create_otp_table(pool)
        yield
    finally:
        await http.aclose()
        await pool.close()


app = FastAPI(
    title="MNFG Authentication API",
    version="1.0.0",
    lifespan=lifespan,
)

# Explicit GitHub Pages allowlist; wildcard origins are not permitted.
cors_origins = ["https://justmnfg.github.io"]
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# ---------------------------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------------------------

@app.get("/health")
async def health():
    return {"status": "ok", "service": "mnfg-auth"}


@app.post("/auth/send-otp")
async def send_otp(
    body: EmailPurposeRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    email = normalize_email(body.email)
    purpose = body.purpose

    if purpose == "reset_password":
        # Read-only lookup in Supabase Auth's user table; no account data changes.
        async with pool.acquire() as connection:
            found = await connection.fetchval(
                "SELECT EXISTS (SELECT 1 FROM auth.users WHERE lower(email) = $1)",
                email,
            )
        if not found:
            # Generic response avoids exposing whether an account exists.
            return {"message": "যদি অ্যাকাউন্ট থাকে, OTP ইমেইলে পাঠানো হবে।"}

    if purpose == "login":
        if not body.password:
            raise HTTPException(status_code=422, detail="Login-এর জন্য পাসওয়ার্ড দিতে হবে।")
        # Validate password before issuing OTP; no session is created yet.
        await supabase_request(
            get_http(request), settings, "POST", "/auth/v1/token?grant_type=password",
            json_body={"email": email, "password": body.password},
        )

    async with pool.acquire() as connection:
        recent = await connection.fetchval(
            """
            SELECT EXISTS (
                SELECT 1
                FROM public.mnfg_auth_otps
                WHERE email = $1
                  AND purpose = $2
                  AND created_at > NOW() - INTERVAL '60 seconds'
            )
            """,
            email,
            purpose,
        )
        if recent:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="নতুন OTP পাঠানোর আগে ৬০ সেকেন্ড অপেক্ষা করো।",
            )

    otp = f"{secrets.randbelow(10 ** OTP_LENGTH):0{OTP_LENGTH}d}"
    code_hash = otp_digest(settings, email, purpose, otp)

    async with pool.acquire() as connection:
        async with connection.transaction():
            # Retain old rows; mark any previous unused code as consumed.
            await connection.execute(
                """
                UPDATE public.mnfg_auth_otps
                SET consumed_at = NOW()
                WHERE email = $1
                  AND purpose = $2
                  AND consumed_at IS NULL
                """,
                email,
                purpose,
            )
            await connection.execute(
                """
                INSERT INTO public.mnfg_auth_otps
                    (id, email, purpose, code_hash, created_at, expires_at)
                VALUES
                    ($1, $2, $3, $4, NOW(), NOW() + INTERVAL '5 minutes')
                """,
                uuid.uuid4(),
                email,
                purpose,
                code_hash,
            )

    try:
        await asyncio.to_thread(send_gmail_otp, settings, email, otp, purpose)
    except Exception:
        # Do not delete the OTP row; mark it consumed so it cannot be used.
        async with pool.acquire() as connection:
            await connection.execute(
                """
                UPDATE public.mnfg_auth_otps
                SET consumed_at = NOW()
                WHERE email = $1
                  AND purpose = $2
                  AND code_hash = $3
                  AND consumed_at IS NULL
                """,
                email,
                purpose,
                code_hash,
            )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="ইমেইলে OTP পাঠানো যায়নি। Gmail SMTP settings পরীক্ষা করো।",
        )

    return {"message": "OTP ইমেইলে পাঠানো হয়েছে। এটি ৫ মিনিট বৈধ থাকবে।"}


@app.post("/auth/verify-otp")
async def verify_otp(
    body: VerifyOTPRequest,
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    email = normalize_email(body.email)
    code_hash = otp_digest(settings, email, body.purpose, body.otp)

    invalid_code = False
    invalid_or_expired = False
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow(
                """
                SELECT id, code_hash, attempts, expires_at, verified_at, consumed_at
                FROM public.mnfg_auth_otps
                WHERE email = $1
                  AND purpose = $2
                  AND consumed_at IS NULL
                ORDER BY created_at DESC
                LIMIT 1
                FOR UPDATE
                """,
                email,
                body.purpose,
            )

            if (
                not row
                or row["expires_at"] <= datetime.now(timezone.utc)
                or row["attempts"] >= OTP_MAX_ATTEMPTS
            ):
                invalid_or_expired = True
            elif not hmac.compare_digest(row["code_hash"], code_hash):
                await connection.execute(
                    """
                    UPDATE public.mnfg_auth_otps
                    SET attempts = attempts + 1
                    WHERE id = $1
                    """,
                    row["id"],
                )
                invalid_code = True
            else:
                await connection.execute(
                    """
                    UPDATE public.mnfg_auth_otps
                    SET verified_at = NOW()
                    WHERE id = $1
                    """,
                    row["id"],
                )

    if invalid_or_expired:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP-এর মেয়াদ শেষ অথবা OTP আর ব্যবহারযোগ্য নয়।",
        )
    if invalid_code:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="OTP সঠিক নয়।",
        )

    if body.purpose == "login":
        # A successful login OTP is single-use; create the session only now.
        async with pool.acquire() as connection:
            async with connection.transaction():
                row = await connection.fetchrow(
                    """
                    SELECT id FROM public.mnfg_auth_otps
                    WHERE email = $1 AND purpose = 'login'
                      AND verified_at IS NOT NULL AND consumed_at IS NULL
                      AND expires_at > NOW()
                    ORDER BY created_at DESC LIMIT 1 FOR UPDATE
                    """,
                    email,
                )
                if not row:
                    raise HTTPException(status_code=400, detail="Login OTP আর ব্যবহারযোগ্য নয়।")
                await connection.execute(
                    "UPDATE public.mnfg_auth_otps SET consumed_at = NOW() WHERE id = $1",
                    row["id"],
                )
                user_id = await connection.fetchval(
                    "SELECT id FROM auth.users WHERE lower(email) = $1 LIMIT 1", email
                )
                if not user_id:
                    raise HTTPException(status_code=401, detail="এই Gmail-এর অ্যাকাউন্ট পাওয়া যায়নি।")
                session_id = await create_application_session(pool, str(user_id))
        set_auth_cookie(response, settings, session_id)
        return {
            "verified": True, "authenticated": True,
            "message": "OTP Verify সফল হয়েছে। Login সম্পন্ন।",
            "user": {"id": str(user_id), "email": email},
        }

    return {"verified": True, "message": "OTP সঠিকভাবে যাচাই হয়েছে।"}


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
async def register(
    body: RegisterRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    email = normalize_email(body.email)
    code_hash = otp_digest(settings, email, "register", body.otp)

    # Consume the verified OTP exactly once, without deleting its row.
    async with pool.acquire() as connection:
        async with connection.transaction():
            otp_row = await latest_verified_otp(
                connection, email, "register", code_hash
            )
            if not otp_row:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Registration OTP যাচাই করা হয়নি অথবা মেয়াদ শেষ।",
                )
            await connection.execute(
                """
                UPDATE public.mnfg_auth_otps
                SET consumed_at = NOW()
                WHERE email = $1
                  AND purpose = 'register'
                  AND code_hash = $2
                  AND consumed_at IS NULL
                """,
                email,
                code_hash,
            )

    http = get_http(request)
    created = await supabase_request(
        http,
        settings,
        "POST",
        "/auth/v1/admin/users",
        admin=True,
        json_body={
            "email": email,
            "password": body.password,
            "email_confirm": True,
            "user_metadata": {
                "full_name": body.full_name,
                "address": body.address,
            },
        },
    )

    user = created.get("user") or created
    user_id = user.get("id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Supabase থেকে User ID পাওয়া যায়নি।",
        )

    session_id = await create_application_session(pool, user_id)
    set_auth_cookie(response, settings, session_id)

    return {
        "message": "Registration সফল হয়েছে।",
        "user": {
            "id": user_id,
            "email": email,
            "full_name": body.full_name,
        },
    }


@app.post("/auth/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    email = normalize_email(body.email)
    http = get_http(request)

    # Supabase verifies the password. Its short-lived JWT is not used as the
    # MNFG browser session; MNFG creates its own persistent DB-backed session.
    auth_data = await supabase_request(
        http,
        settings,
        "POST",
        "/auth/v1/token?grant_type=password",
        json_body={"email": email, "password": body.password},
    )

    user = auth_data.get("user") or {}
    user_id = user.get("id")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="ইমেইল অথবা পাসওয়ার্ড সঠিক নয়।",
        )

    session_id = await create_application_session(pool, user_id)
    set_auth_cookie(response, settings, session_id)

    return {
        "message": "Login সফল হয়েছে।",
        "user": {
            "id": user_id,
            "email": user.get("email", email),
            "user_metadata": user.get("user_metadata", {}),
        },
    }


@app.get("/auth/me")
async def me(
    request: Request,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    http = get_http(request)
    user = await supabase_request(
        http,
        settings,
        "GET",
        f"/auth/v1/admin/users/{quote(current.user_id, safe='')}",
        admin=True,
    )
    return {
        "authenticated": True,
        "user": {
            "id": user.get("id", current.user_id),
            "email": user.get("email"),
            "user_metadata": user.get("user_metadata", {}),
        },
        "session": {"id": current.session_id},
    }


@app.post("/auth/heartbeat")
async def heartbeat(
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        result = await connection.execute(
            """
            UPDATE public.mnfg_auth_sessions
            SET last_seen_at = NOW()
            WHERE id = $1
              AND user_id = $2
              AND revoked_at IS NULL
            """,
            uuid.UUID(current.session_id),
            uuid.UUID(current.user_id),
        )

    return {"updated": result.endswith("1"), "message": "Heartbeat updated."}


@app.post("/auth/logout")
async def logout(
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        await connection.execute(
            """
            UPDATE public.mnfg_auth_sessions
            SET revoked_at = NOW(),
                revocation_reason = 'logout'
            WHERE id = $1
              AND user_id = $2
              AND revoked_at IS NULL
            """,
            uuid.UUID(current.session_id),
            uuid.UUID(current.user_id),
        )

    # Per the current no-cookie-deletion instruction, the browser cookie is
    # left in place. Its session ID is now revoked server-side and cannot
    # authenticate. Other devices and their sessions remain active.
    return {"message": "এই ডিভাইস থেকে Logout হয়েছে।"}


@app.post("/auth/reset-password")
async def reset_password(
    body: ResetPasswordRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    email = normalize_email(body.email)
    code_hash = otp_digest(settings, email, "reset_password", body.otp)

    async with pool.acquire() as connection:
        async with connection.transaction():
            otp_row = await latest_verified_otp(
                connection, email, "reset_password", code_hash
            )
            if not otp_row:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Password Reset OTP যাচাই করা হয়নি অথবা মেয়াদ শেষ।",
                )
            await connection.execute(
                """
                UPDATE public.mnfg_auth_otps
                SET consumed_at = NOW()
                WHERE email = $1
                  AND purpose = 'reset_password'
                  AND code_hash = $2
                  AND consumed_at IS NULL
                """,
                email,
                code_hash,
            )

    http = get_http(request)
    # Read-only lookup; password update is then performed through Supabase Admin API.
    async with pool.acquire() as connection:
        user_id = await connection.fetchval(
            "SELECT id FROM auth.users WHERE lower(email) = $1 LIMIT 1",
            email,
        )

    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="এই Gmail-এর কোনো অ্যাকাউন্ট পাওয়া যায়নি।",
        )

    await supabase_request(
        http,
        settings,
        "PUT",
        f"/auth/v1/admin/users/{quote(str(user_id), safe='')}",
        admin=True,
        json_body={"password": body.new_password},
    )

    # Existing application sessions are intentionally not deleted or revoked.
    return {"message": "Password সফলভাবে পরিবর্তন হয়েছে।"}


# ---------------------------------------------------------------------------
# Run locally:
# uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
# ---------------------------------------------------------------------------