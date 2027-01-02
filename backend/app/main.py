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

Email delivery (configure in Render):
RESEND_API_KEY
RESEND_FROM_EMAIL (must use a verified Resend sending domain)

Optional:
APP_ENV=production
SESSION_COOKIE_NAME=mnfg_session
CORS_ORIGINS=https://your-frontend.example,http://localhost:5500
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import hmac
import os
import re
import secrets
import uuid
import json
import time

import phonenumbers
from pywebpush import WebPushException, webpush
import pycountry
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Annotated, Literal
from urllib.parse import quote

import asyncpg
import httpx
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Settings:
    supabase_url: str
    supabase_publishable_key: str
    supabase_service_role_key: str
    supabase_auth_admin_jwt: str
    database_url: str
    session_secret_key: str
    resend_api_key: str
    resend_from_email: str
    app_env: str
    session_cookie_name: str
    cors_origins: tuple[str, ...]
    vapid_public_key: str
    vapid_private_key: str
    vapid_subject: str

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
        # Legacy service_role JWT is needed only by Supabase Auth admin routes.
        # Keep it optional at startup so the API can boot before Render is configured.
        supabase_auth_admin_jwt=os.getenv("SUPABASE_AUTH_ADMIN_JWT", "").strip(),
        database_url=required["DATABASE_URL"],
        session_secret_key=required["SESSION_SECRET_KEY"],
        # Resend credentials are optional at startup so the service can deploy
        # before the owner adds these values in Render.
        resend_api_key=os.getenv("RESEND_API_KEY", "").strip(),
        resend_from_email=os.getenv("RESEND_FROM_EMAIL", "").strip(),
        app_env=os.getenv("APP_ENV", "development").strip(),
        session_cookie_name=os.getenv("SESSION_COOKIE_NAME", "mnfg_session").strip(),
        cors_origins=origins,
        vapid_public_key=os.getenv("VAPID_PUBLIC_KEY", "").strip(),
        vapid_private_key=os.getenv("VAPID_PRIVATE_KEY", "").strip(),
        vapid_subject=os.getenv("VAPID_SUBJECT", "mailto:admin@mnfg.app").strip(),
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
    purpose: Literal["register", "reset_password"] = "register"


class VerifyOTPRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    purpose: Literal["register", "reset_password"] = "register"


class RegisterRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    password: str = Field(min_length=6, max_length=128)
    full_name: str | None = Field(default=None, max_length=120)
    address: str | None = Field(default=None, max_length=300)
    domain: Literal["home", "audio"] = "home"
    invite_guest_token: str | None = Field(default=None, max_length=256)


class LoginRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    domain: Literal["home", "audio"] = "home"


class AccountCompletionRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)
    phone_number: str = Field(min_length=7, max_length=24)
    country: str = Field(min_length=2, max_length=100)
    district: str = Field(min_length=1, max_length=100)
    birthdate: str = Field(pattern=r"^\d{4}-\d{2}-\d{2}$")
    gender: str = Field(min_length=1, max_length=30)
    address: str = Field(min_length=1, max_length=300)
    profile_photo: str = Field(default="", max_length=2800000)


class ProfilePhotoUpdateRequest(BaseModel):
    profile_photo: str = Field(min_length=30, max_length=2800000)

class ProfileNameUpdateRequest(BaseModel):
    full_name: str = Field(min_length=1, max_length=120)


class ContactMatchRequest(BaseModel):
    phone_number: str = Field(min_length=5, max_length=24)


class SaveContactRequest(BaseModel):
    contact_user_id: str = Field(min_length=36, max_length=36)
    display_name: str = Field(min_length=1, max_length=80)


class RenameContactRequest(BaseModel):
    display_name: str = Field(min_length=1, max_length=80)


class FriendRequestCreateRequest(BaseModel):
    recipient_user_id: str = Field(min_length=36, max_length=36)


class InviteRedeemRequest(BaseModel):
    invite_code: str = Field(min_length=30, max_length=120)


class InviteGuestRequest(BaseModel):
    guest_token: str = Field(min_length=30, max_length=120)


class ResetPasswordRequest(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    otp: str = Field(pattern=r"^[0-9]{6}$")
    new_password: str = Field(min_length=6, max_length=128)



class PostCreateRequest(BaseModel):
    content: str | None = Field(default=None, max_length=5000)
    image_path: str | None = Field(default=None, max_length=180)

class PostCommentCreateRequest(BaseModel):
    content: str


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


def set_auth_cookie(response: Response, settings: Settings, session_id: str, domain: str = "home") -> None:
    cookie_name = "mnfg_audio_session" if domain == "audio" else "mnfg_home_session"
    response.set_cookie(
        key=cookie_name,
        value=sign_session_id(settings, session_id),
        expires=COOKIE_EXPIRES,
        httponly=True,
        secure=True,
        samesite="none",
        path="/",
        # Intentionally no max_age: application does not impose a day limit.
    )


def supabase_admin_headers(
    settings: Settings,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, str]:
    key = settings.supabase_service_role_key
    headers = {"apikey": key}
    if extra_headers:
        headers.update(extra_headers)
    # Legacy service_role keys are JWTs and must also be sent as Bearer tokens.
    # New sb_secret_ keys are opaque API keys and must only use the apikey header.
    if key.startswith("eyJ"):
        headers["Authorization"] = f"Bearer {key}"
    return headers


def supabase_headers(settings: Settings, *, admin: bool = False) -> dict[str, str]:
    if admin:
        return supabase_admin_headers(
            settings,
            {"Content-Type": "application/json"},
        )
    return {
        "apikey": settings.supabase_publishable_key,
        "Content-Type": "application/json",
    }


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
    headers = supabase_headers(settings, admin=admin)

    # Supabase Auth /admin/* routes still require a JWT with the service_role
    # claim in Authorization. A new sb_secret_ API key is opaque (not a JWT),
    # so it must stay in apikey and a separate legacy service_role JWT is used
    # only as the Auth Admin Bearer credential.
    if admin and path.startswith("/auth/v1/admin/"):
        auth_admin_jwt = settings.supabase_auth_admin_jwt
        if not auth_admin_jwt and settings.supabase_service_role_key.startswith("eyJ"):
            # Backward compatibility when the existing setting still contains
            # the legacy service_role JWT.
            auth_admin_jwt = settings.supabase_service_role_key
        if not auth_admin_jwt:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Supabase Auth Admin requires the backend-only "
                    "SUPABASE_AUTH_ADMIN_JWT Render environment variable "
                    "containing the legacy service_role JWT."
                ),
            )
        headers["Authorization"] = f"Bearer {auth_admin_jwt}"

    try:
        response = await http.request(
            method,
            url,
            headers=headers,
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

async def send_resend_otp(
    http: httpx.AsyncClient,
    settings: Settings,
    email: str,
    otp: str,
    purpose: str,
) -> dict:
    if not settings.resend_api_key:
        raise RuntimeError("RESEND_API_KEY is not configured in the Render environment.")
    if not settings.resend_from_email:
        raise RuntimeError(
            "RESEND_FROM_EMAIL is not configured. Set it to an address on a verified Resend domain."
        )

    if purpose == "register":
        subject = "MNFG - Email Verification Code"
        intro = "তোমার MNFG অ্যাকাউন্ট Registration সম্পন্ন করার Verification Code:"
    else:
        subject = "MNFG - Password Reset Code"
        intro = "তোমার MNFG Password Reset করার Verification Code:"

    text_body = (
        f"{intro}\n\n"
        f"{otp}\n\n"
        "এই কোড ৫ মিনিট পর্যন্ত বৈধ।\n"
        "তুমি যদি এই অনুরোধ না করে থাকো, তাহলে এই ইমেইল উপেক্ষা করো।"
    )

    response = await http.post(
        "https://api.resend.com/emails",
        headers={
            "Authorization": f"Bearer {settings.resend_api_key}",
            "Content-Type": "application/json",
            "User-Agent": "MNFG-Auth/1.0",
        },
        json={
            "from": settings.resend_from_email,
            "to": [email],
            "subject": subject,
            "text": text_body,
        },
    )

    try:
        result = response.json() if response.content else {}
    except ValueError:
        result = {"message": response.text[:1000]}

    if response.is_error:
        # Do not log request headers or the API key.
        raise RuntimeError(
            f"Resend API returned HTTP {response.status_code}: "
            f"{result.get('message') or result.get('name') or result}"
        )

    return result if isinstance(result, dict) else {}


# ---------------------------------------------------------------------------
# OTP database helpers
# ---------------------------------------------------------------------------

async def ensure_call_type_column(pool: asyncpg.Pool) -> None:
    """Add an explicit media type to existing call records without changing old rows."""
    async with pool.acquire() as connection:
        await connection.execute(
            """
            ALTER TABLE public.mnfg_calls
            ADD COLUMN IF NOT EXISTS call_type TEXT NOT NULL DEFAULT 'audio'
            """
        )
        await connection.execute(
            """
            DO $migration$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'mnfg_calls_call_type_check'
                      AND conrelid = 'public.mnfg_calls'::regclass
                ) THEN
                    ALTER TABLE public.mnfg_calls
                    ADD CONSTRAINT mnfg_calls_call_type_check
                    CHECK (call_type IN ('audio', 'video'));
                END IF;
            END
            $migration$;
            """
        )




async def ensure_translation_tables(pool: asyncpg.Pool) -> None:
    """Create private translation cache and usage counters; additive migration only."""
    async with pool.acquire() as connection:
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_message_translations (
                id BIGSERIAL PRIMARY KEY,
                text_hash CHAR(64) NOT NULL,
                target_language TEXT NOT NULL,
                source_language TEXT,
                original_text TEXT NOT NULL,
                translated_text TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE (text_hash, target_language)
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_translation_usage (
                user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
                translation_count BIGINT NOT NULL DEFAULT 0,
                api_request_count BIGINT NOT NULL DEFAULT 0,
                api_characters BIGINT NOT NULL DEFAULT 0,
                last_translated_at TIMESTAMPTZ
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_translation_daily_usage (
                usage_date DATE PRIMARY KEY,
                api_request_count BIGINT NOT NULL DEFAULT 0,
                api_characters BIGINT NOT NULL DEFAULT 0
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_voice_transcripts (
                voice_message_id UUID PRIMARY KEY REFERENCES public.mnfg_voice_messages(id) ON DELETE CASCADE,
                conversation_id UUID NOT NULL,
                original_text TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_voice_message_translations (
                voice_message_id UUID NOT NULL REFERENCES public.mnfg_voice_messages(id) ON DELETE CASCADE,
                target_language TEXT NOT NULL,
                original_text TEXT NOT NULL,
                translated_text TEXT NOT NULL,
                source_language TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (voice_message_id, target_language)
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_voice_translation_usage (
                user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
                usage_date DATE NOT NULL,
                voice_message_id UUID NOT NULL REFERENCES public.mnfg_voice_messages(id) ON DELETE CASCADE,
                plan_tier TEXT NOT NULL CHECK (plan_tier IN ('free','paid')),
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                PRIMARY KEY (user_id, usage_date, voice_message_id)
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_voice_translation_entitlements (
                user_id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
                is_paid BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        await connection.execute("""
            ALTER TABLE public.mnfg_message_translations ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_translation_usage ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_translation_daily_usage ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_voice_transcripts ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_voice_message_translations ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_voice_translation_usage ENABLE ROW LEVEL SECURITY;
            ALTER TABLE public.mnfg_voice_translation_entitlements ENABLE ROW LEVEL SECURITY;
        """)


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
        SELECT id, created_at, expires_at, verified_at, consumed_at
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
    domain: str
    account_id: str


async def get_current_session(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
) -> CurrentSession:
    domain = request_account_domain(request)
    cookie_name = "mnfg_audio_session" if domain == "audio" else "mnfg_home_session"
    cookie_value = request.cookies.get(cookie_name)
    # Backward compatibility: the former shared cookie is accepted for Home only.
    if domain == "home" and not cookie_value:
        cookie_value = request.cookies.get(settings.session_cookie_name)
    session_id = verify_signed_session_id(settings, cookie_value)
    if not session_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required.")

    async with pool.acquire() as connection:
        row = await connection.fetchrow(
            """
            SELECT id, user_id, domain, domain_account_id
            FROM public.mnfg_auth_sessions
            WHERE id = $1 AND domain = $2 AND revoked_at IS NULL
            LIMIT 1
            """,
            uuid.UUID(session_id), domain,
        )

    if not row or not row["domain_account_id"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="এই Section-এর আলাদা Account দিয়ে Login করুন।",
        )

    return CurrentSession(
        session_id=str(row["id"]),
        user_id=str(row["user_id"]),
        domain=str(row["domain"]),
        account_id=str(row["domain_account_id"]),
    )


async def fetch_auth_user(
    request: Request,
    settings: Settings,
    user_id: str,
) -> dict:
    return await supabase_request(
        get_http(request),
        settings,
        "GET",
        f"/auth/v1/admin/users/{quote(user_id, safe='')}",
        admin=True,
    )


def calculate_age(birthdate: str | None) -> int | None:
    if not birthdate:
        return None
    try:
        born = datetime.strptime(str(birthdate), "%Y-%m-%d").date()
        today = datetime.now(timezone.utc).date()
        if born > today:
            return None
        return today.year - born.year - ((today.month, today.day) < (born.month, born.day))
    except (TypeError, ValueError):
        return None


def account_profile_complete(metadata: dict | None) -> bool:
    data = metadata or {}
    required = ("full_name", "phone_number", "country", "district", "birthdate", "gender", "address")
    return all(str(data.get(key) or "").strip() for key in required) and data.get("gender") in {"ছেলে", "মেয়ে", "তৃতীয় লিঙ্গ"} and calculate_age(data.get("birthdate")) is not None


async def get_completed_session(
    request: Request,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
) -> CurrentSession:
    if not await domain_profile_complete(pool, current.account_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="এই Section-এর Account Profile Complete করুন।",
        )
    return current


async def create_application_session(
    pool: asyncpg.Pool,
    user_id: str,
    domain: str = "home",
) -> str:
    session_id = uuid.uuid4()
    device_hash = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    async with pool.acquire() as connection:
        async with connection.transaction():
            account = await connection.fetchrow(
                """
                SELECT id FROM public.mnfg_domain_accounts
                WHERE domain=$1 AND auth_user_id=$2
                LIMIT 1
                """,
                domain, uuid.UUID(user_id),
            )
            if not account:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=("এই Audio Account এখনো তৈরি হয়নি। Audio Account Registration করুন।"
                            if domain == "audio" else "Home Account পাওয়া যায়নি।"),
                )
            await connection.execute(
                """
                INSERT INTO public.mnfg_auth_sessions
                    (id, user_id, domain, domain_account_id, device_hash,
                     created_at, last_seen_at, expires_at)
                VALUES ($1, $2, $3, $4, $5, NOW(), NOW(), 'infinity'::timestamptz)
                """,
                session_id, uuid.UUID(user_id), domain, account["id"], device_hash,
            )
    return str(session_id)


POST_IMAGES_BUCKET = "mnfg-post-images"
POST_IMAGE_MAX_BYTES = 5 * 1024 * 1024
# Reuse the same signed image URL during its valid lifetime. The URL is private
# and expires after 24 hours; cache it slightly less than that.
POST_IMAGE_SIGNED_URL_CACHE: dict[str, tuple[str, float]] = {}


async def post_image_signed_url(
    http: httpx.AsyncClient,
    settings: Settings,
    image_path: str,
) -> str:
    cached = POST_IMAGE_SIGNED_URL_CACHE.get(image_path)
    now = time.monotonic()
    if cached and cached[1] > now:
        return cached[0]
    if len(POST_IMAGE_SIGNED_URL_CACHE) > 5000:
        for key, value in list(POST_IMAGE_SIGNED_URL_CACHE.items()):
            if value[1] <= now:
                POST_IMAGE_SIGNED_URL_CACHE.pop(key, None)
    encoded_path = quote(image_path, safe="/")
    try:
        response = await http.post(
            f"{settings.supabase_url}/storage/v1/object/sign/{POST_IMAGES_BUCKET}/{encoded_path}",
            headers=supabase_admin_headers(
                settings,
                {"Content-Type": "application/json"},
            ),
            json={"expiresIn": 86400},
        )
    except httpx.HTTPError as exc:
        logger.exception("Post image signed URL request failed.")
        raise HTTPException(status_code=503, detail=f"Supabase Storage connection error while creating image link: {str(exc)[:250]}")
    if response.is_error:
        try:
            sign_error = response.json()
            sign_reason = sign_error.get("message") or sign_error.get("error_description") or sign_error.get("error") or response.text
        except ValueError:
            sign_reason = response.text
        sign_reason = str(sign_reason or response.reason_phrase).strip()[:350]
        logger.error("Post image signed URL request failed: Storage HTTP %s: %s", response.status_code, sign_reason)
        raise HTTPException(status_code=502, detail=f"Supabase Storage signed URL error (HTTP {response.status_code}): {sign_reason}")
    try:
        data = response.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="Supabase Storage signed URL response was not valid JSON.")
    signed = data.get("signedURL") or data.get("signedUrl")
    if not signed:
        raise HTTPException(status_code=502, detail=f"Supabase Storage did not return a signed image URL: {str(data)[:250]}")
    final_url = signed if signed.startswith(("http://", "https://")) else f"{settings.supabase_url}/storage/v1{signed if signed.startswith('/') else '/' + signed}"
    POST_IMAGE_SIGNED_URL_CACHE[image_path] = (final_url, time.monotonic() + 23 * 60 * 60)
    return final_url


async def ensure_post_images_bucket(http: httpx.AsyncClient, settings: Settings) -> None:
    """Best-effort Storage setup; an unavailable image bucket must not block API startup."""
    url = f"{settings.supabase_url}/storage/v1/bucket"
    bucket_url = f"{url}/{POST_IMAGES_BUCKET}"
    headers = supabase_headers(settings, admin=True)
    options = {
        "id": POST_IMAGES_BUCKET,
        "name": POST_IMAGES_BUCKET,
        "public": False,
        "file_size_limit": POST_IMAGE_MAX_BYTES,
        "allowed_mime_types": ["image/webp", "image/jpeg", "image/png", "image/gif"],
    }

    try:
        # Check first: this bucket may already have been created manually or by
        # an earlier deployment. Re-creating an existing bucket can return 400.
        current = await http.get(bucket_url, headers=headers)

        if current.status_code == 404:
            created = await http.post(url, headers=headers, json=options)
            if not created.is_error:
                logger.info("MNFG post image bucket is ready.")
                return

            # Another instance may have created it between GET and POST.
            current = await http.get(bucket_url, headers=headers)
            if current.is_error:
                logger.warning(
                    "MNFG post image bucket could not be created or verified "
                    "(create HTTP %s: %s; verify HTTP %s: %s). Image uploads "
                    "will remain unavailable, but the API will continue starting.",
                    created.status_code,
                    created.text[:500],
                    current.status_code,
                    current.text[:500],
                )
                return
        elif current.is_error:
            logger.warning(
                "Could not check MNFG post image bucket (HTTP %s: %s). "
                "Skipping Storage setup; the API will continue starting.",
                current.status_code,
                current.text[:500],
            )
            return

        bucket = current.json()
        allowed_image_types = ["image/webp", "image/jpeg", "image/png", "image/gif"]
        if (
            bucket.get("public") is not False
            or bucket.get("file_size_limit") != POST_IMAGE_MAX_BYTES
            or set(bucket.get("allowed_mime_types") or []) != set(allowed_image_types)
        ):
            updated = await http.put(
                bucket_url,
                headers=headers,
                json={
                    "public": False,
                    "file_size_limit": POST_IMAGE_MAX_BYTES,
                    "allowed_mime_types": allowed_image_types,
                },
            )
            if updated.is_error:
                logger.warning(
                    "MNFG post image bucket exists but could not be configured "
                    "(HTTP %s: %s). Image uploads may not work as expected; "
                    "the API will continue starting.",
                    updated.status_code,
                    updated.text[:500],
                )
                return

        logger.info("MNFG post image bucket is ready.")
    except Exception:
        # Storage is an optional feature dependency. Keep login, text posts,
        # and the rest of the API available if Storage is temporarily unavailable.
        logger.exception(
            "Unexpected error while checking/configuring MNFG post image bucket. "
            "Skipping Storage setup; the API will continue starting."
        )


async def ensure_domain_account_tables(pool: asyncpg.Pool) -> None:
    """
    Add independent Home/Audio account identities without rewriting or deleting
    legacy Auth users, posts, friendships, conversations, messages, or calls.
    Existing Audio records stay attached to their original Auth principal and
    receive a separate Audio account mapping.
    """
    test_ids = (
        uuid.UUID("4a0caa58-7c6e-460f-a6f5-d345f330e6af"),
        uuid.UUID("835f36a1-0e37-4b60-a38d-cd63b749fd23"),
    )
    async with pool.acquire() as connection:
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_domain_accounts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                domain TEXT NOT NULL CHECK (domain IN ('home','audio')),
                auth_user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
                is_test_account BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                UNIQUE(domain, auth_user_id)
            )
        """)
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_domain_profiles (
                account_id UUID PRIMARY KEY REFERENCES public.mnfg_domain_accounts(id) ON DELETE CASCADE,
                full_name TEXT NOT NULL DEFAULT '',
                phone_number TEXT NOT NULL DEFAULT '',
                country TEXT NOT NULL DEFAULT '',
                district TEXT NOT NULL DEFAULT '',
                birthdate TEXT NOT NULL DEFAULT '',
                gender TEXT NOT NULL DEFAULT '',
                address TEXT NOT NULL DEFAULT '',
                profile_photo TEXT NOT NULL DEFAULT '',
                profile_complete BOOLEAN NOT NULL DEFAULT FALSE,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )
        """)
        await connection.execute("""
            ALTER TABLE public.mnfg_auth_sessions
            ADD COLUMN IF NOT EXISTS domain TEXT NOT NULL DEFAULT 'home'
        """)
        await connection.execute("""
            ALTER TABLE public.mnfg_auth_sessions
            ADD COLUMN IF NOT EXISTS domain_account_id UUID
        """)
        await connection.execute("""
            INSERT INTO public.mnfg_domain_accounts(domain, auth_user_id, is_test_account)
            SELECT 'home', u.id, u.id = ANY($1::uuid[])
            FROM auth.users u
            ON CONFLICT(domain, auth_user_id) DO UPDATE
            SET is_test_account = public.mnfg_domain_accounts.is_test_account OR EXCLUDED.is_test_account
        """, list(test_ids))
        await connection.execute("""
            INSERT INTO public.mnfg_domain_accounts(domain, auth_user_id, is_test_account)
            SELECT 'audio', legacy.user_id, legacy.user_id = ANY($1::uuid[])
            FROM (
                SELECT id AS user_id FROM auth.users WHERE id = ANY($1::uuid[])
                UNION SELECT user_id FROM public.mnfg_conversation_members
                UNION SELECT sender_id FROM public.mnfg_messages
                UNION SELECT caller_id FROM public.mnfg_calls
                UNION SELECT callee_id FROM public.mnfg_calls
                UNION SELECT sender_id FROM public.mnfg_voice_messages
                UNION SELECT owner_id FROM public.mnfg_saved_contacts
                UNION SELECT contact_user_id FROM public.mnfg_saved_contacts
                UNION SELECT sender_id FROM public.mnfg_audio_messages
                UNION SELECT recipient_id FROM public.mnfg_audio_messages
                UNION SELECT caller_id FROM public.mnfg_audio_calls
                UNION SELECT callee_id FROM public.mnfg_audio_calls
            ) AS legacy
            JOIN auth.users u ON u.id = legacy.user_id
            ON CONFLICT(domain, auth_user_id) DO UPDATE
            SET is_test_account = public.mnfg_domain_accounts.is_test_account OR EXCLUDED.is_test_account
        """, list(test_ids))
        await connection.execute("""
            INSERT INTO public.mnfg_domain_profiles
                (account_id, full_name, phone_number, country, district, birthdate,
                 gender, address, profile_photo, profile_complete)
            SELECT a.id,
                   COALESCE(u.raw_user_meta_data->>'full_name',''),
                   COALESCE(u.raw_user_meta_data->>'phone_number',''),
                   COALESCE(u.raw_user_meta_data->>'country',''),
                   COALESCE(u.raw_user_meta_data->>'district',''),
                   COALESCE(u.raw_user_meta_data->>'birthdate',''),
                   COALESCE(u.raw_user_meta_data->>'gender',''),
                   COALESCE(u.raw_user_meta_data->>'address',''),
                   COALESCE(u.raw_user_meta_data->>'profile_photo',''),
                   (
                     COALESCE(u.raw_user_meta_data->>'full_name','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'phone_number','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'country','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'district','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'birthdate','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'gender','') <> '' AND
                     COALESCE(u.raw_user_meta_data->>'address','') <> ''
                   )
            FROM public.mnfg_domain_accounts a
            JOIN auth.users u ON u.id = a.auth_user_id
            ON CONFLICT(account_id) DO NOTHING
        """)
        await connection.execute("""
            UPDATE public.mnfg_auth_sessions s
            SET domain = COALESCE(NULLIF(s.domain,''),'home'),
                domain_account_id = a.id
            FROM public.mnfg_domain_accounts a
            WHERE a.domain = 'home'
              AND a.auth_user_id = s.user_id
              AND s.domain_account_id IS NULL
        """)
        await connection.execute("""
            DO $migration$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'mnfg_auth_sessions_domain_check'
                      AND conrelid = 'public.mnfg_auth_sessions'::regclass
                ) THEN
                    ALTER TABLE public.mnfg_auth_sessions
                    ADD CONSTRAINT mnfg_auth_sessions_domain_check
                    CHECK (domain IN ('home','audio'));
                END IF;
                IF NOT EXISTS (
                    SELECT 1 FROM pg_constraint
                    WHERE conname = 'mnfg_auth_sessions_domain_account_fkey'
                      AND conrelid = 'public.mnfg_auth_sessions'::regclass
                ) THEN
                    ALTER TABLE public.mnfg_auth_sessions
                    ADD CONSTRAINT mnfg_auth_sessions_domain_account_fkey
                    FOREIGN KEY (domain_account_id)
                    REFERENCES public.mnfg_domain_accounts(id) ON DELETE CASCADE;
                END IF;
            END
            $migration$;
        """)
        await connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_mnfg_domain_accounts_auth
            ON public.mnfg_domain_accounts(domain, auth_user_id)
        """)
        await connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_mnfg_auth_sessions_domain
            ON public.mnfg_auth_sessions(domain, domain_account_id, revoked_at)
        """)


async def ensure_domain_account(
    pool: asyncpg.Pool,
    auth_user_id: str,
    domain: str,
) -> str:
    if domain not in {"home", "audio"}:
        raise HTTPException(status_code=400, detail="Invalid account section.")
    account_id = None
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow("""
                INSERT INTO public.mnfg_domain_accounts(domain, auth_user_id)
                VALUES ($1, $2)
                ON CONFLICT(domain, auth_user_id) DO UPDATE SET auth_user_id=EXCLUDED.auth_user_id
                RETURNING id
            """, domain, uuid.UUID(auth_user_id))
            account_id = str(row["id"])
            await connection.execute("""
                INSERT INTO public.mnfg_domain_profiles(account_id)
                VALUES ($1)
                ON CONFLICT(account_id) DO NOTHING
            """, uuid.UUID(account_id))
    return account_id


async def domain_profile_complete(pool: asyncpg.Pool, account_id: str) -> bool:
    async with pool.acquire() as connection:
        return bool(await connection.fetchval(
            "SELECT profile_complete FROM public.mnfg_domain_profiles WHERE account_id=$1",
            uuid.UUID(account_id),
        ))


def request_account_domain(request: Request) -> str:
    path = request.url.path
    if path.startswith(("/audio/", "/friends/", "/contacts/")) or path == "/invites/claim":
        return "audio"
    if path in {"/auth/me", "/account/me", "/account/complete",
                "/account/profile-name", "/account/profile-photo",
                "/auth/heartbeat", "/auth/logout"}:
        requested = request.query_params.get("domain", "home").strip().lower()
        return requested if requested in {"home", "audio"} else "home"
    return "home"


async def ensure_invite_tables(pool: asyncpg.Pool) -> None:
    async with pool.acquire() as connection:
        await connection.execute("""
            CREATE TABLE IF NOT EXISTS public.mnfg_invite_links (
                id uuid PRIMARY KEY,
                code_hash text NOT NULL UNIQUE,
                inviter_id uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
                created_at timestamptz NOT NULL DEFAULT NOW(),
                expires_at timestamptz NOT NULL,
                revoked_at timestamptz,
                redeemed_at timestamptz,
                guest_token_hash text UNIQUE,
                guest_expires_at timestamptz,
                claimed_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,
                claimed_at timestamptz
            )
        """)
        await connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_mnfg_invite_links_inviter
            ON public.mnfg_invite_links(inviter_id, created_at DESC)
        """)
        await connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_mnfg_invite_links_guest_expiry
            ON public.mnfg_invite_links(guest_token_hash, guest_expires_at)
        """)
        await connection.execute("ALTER TABLE public.mnfg_invite_links ENABLE ROW LEVEL SECURITY")
        await connection.execute("REVOKE ALL ON TABLE public.mnfg_invite_links FROM anon, authenticated")


# ---------------------------------------------------------------------------
# FastAPI lifecycle and app
# --------------------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    pool = await asyncpg.create_pool(
        dsn=settings.database_url,
        min_size=1,
        max_size=10,
        command_timeout=30,
        # Supavisor transaction pooling can move queries between PostgreSQL
        # backends; disable asyncpg's prepared-statement cache for compatibility.
        statement_cache_size=0,
    )
    http = httpx.AsyncClient(timeout=httpx.Timeout(20.0))
    app.state.settings = settings
    app.state.pool = pool
    app.state.http = http

    try:
        await create_otp_table(pool)
        await ensure_domain_account_tables(pool)
        await ensure_invite_tables(pool)
        await ensure_call_type_column(pool)
        await ensure_translation_tables(pool)
        await ensure_post_images_bucket(http, settings)
        yield
    finally:
        await http.aclose()
        await pool.close()


app = FastAPI(
    title="MNFG Authentication API",
    version="1.0.0",
    lifespan=lifespan,
)

# Read the allowed frontend origins from Render environment configuration.
# Wildcard origins are not permitted when credentials are enabled.
cors_origins = [
    item.strip()
    for item in os.getenv(
        "CORS_ORIGINS",
        "https://justmnfg.github.io",
    ).split(",")
    if item.strip()
]
# Keep the configured origins here; the outer ASGI wrapper below applies CORS
# around FastAPI's ServerErrorMiddleware too, so even unhandled 500 responses
# retain CORS headers instead of becoming opaque browser "Failed to fetch" errors.


# Return structured diagnostics for otherwise-unhandled FastAPI exceptions.
# This runs inside Starlette's ServerErrorMiddleware, before it emits its default
# plain-text "Internal Server Error" body.
@app.exception_handler(Exception)
async def unhandled_exception_diagnostic(request: Request, exc: Exception):
    error_type = type(exc).__name__
    message = str(exc).replace("\\n", " ").strip()[:500] or "No exception message"
    logger.exception(
        "UNHANDLED_HTTP_EXCEPTION path=%s error_type=%s",
        request.url.path, error_type,
    )
    return JSONResponse(
        status_code=500,
        content={
            "detail": {
                "error_type": error_type,
                "message": message,
                "stage": "fastapi_exception_handler",
                "path": request.url.path,
            }
        },
    )


# ---------------------------------------------------------------------------
# Public endpoints
# ---------------------------------------------------------------------------

@app.get("/__meta/version")
async def runtime_version():
    """Public, non-secret deployment fingerprint for live verification."""
    return {
        "service": os.getenv("RENDER_SERVICE_NAME", "mnfg-auth"),
        "git_commit": os.getenv("RENDER_GIT_COMMIT", "unknown"),
        "git_branch": os.getenv("RENDER_GIT_BRANCH", "unknown"),
        "git_repo": os.getenv("RENDER_GIT_REPO_SLUG", "unknown"),
        "render": os.getenv("RENDER", "false").lower() == "true",
        "instance_id": os.getenv("RENDER_INSTANCE_ID", "local"),
    }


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
        resend_result = await send_resend_otp(
            get_http(request), settings, email, otp, purpose
        )
        logger.info(
            "Resend accepted OTP email (purpose=%s, email_id=%s)",
            purpose,
            resend_result.get("id", "unknown"),
        )
    except Exception as exc:
        # Log the provider exception for server diagnostics; never log the OTP or API key.
        logger.exception("Resend OTP email delivery failed (purpose=%s)", purpose)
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
        # Return the provider/configuration reason to the client without exposing
        # request headers, credentials, OTP values, or a traceback.
        reason = (str(exc).strip() or "Email provider did not return an error message.")[:500]
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "error_code": "OTP_DELIVERY_FAILED",
                "message": "ইমেইলে OTP পাঠানো যায়নি।",
                "reason": reason,
            },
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

    # Verify that this OTP is valid, but do not consume it yet. If Auth or
    # session creation fails, the same verified OTP can be retried until expiry.
    async with pool.acquire() as connection:
        otp_row = await latest_verified_otp(
            connection, email, "register", code_hash
        )
        if not otp_row:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Registration OTP যাচাই করা হয়নি অথবা মেয়াদ শেষ।",
            )

    http = get_http(request)
    invite_valid = False
    if body.invite_guest_token:
        token_hash = hashlib.sha256(body.invite_guest_token.encode("utf-8")).hexdigest()
        async with pool.acquire() as connection:
            invite_valid = bool(await connection.fetchval("""
                SELECT EXISTS(
                    SELECT 1 FROM public.mnfg_invite_links
                    WHERE guest_token_hash=$1
                      AND revoked_at IS NULL
                      AND guest_expires_at > NOW()
                )
            """, token_hash))
        if not invite_valid:
            raise HTTPException(status_code=410, detail="ইনভাইট লিংকটি আর ব্যবহারযোগ্য নয়। নতুন Invite Link নিন।")

    # Recover interrupted registration, or attach a separately registered
    # Audio identity to an existing Home Auth principal after password proof.
    async with pool.acquire() as connection:
        existing_user = await connection.fetchrow(
            """
            SELECT id, created_at, raw_user_meta_data
            FROM auth.users
            WHERE lower(email) = $1
            LIMIT 1
            """,
            email,
        )

    if existing_user:
        existing_metadata = existing_user["raw_user_meta_data"] or {}
        same_pending_registration = (
            existing_user["created_at"] >= otp_row["created_at"]
            and existing_metadata.get("full_name") == body.full_name
            and existing_metadata.get("address") == body.address
        )
        auth_user_id = str(existing_user["id"])
        if same_pending_registration:
            try:
                await supabase_request(
                    http, settings, "PUT",
                    f"/auth/v1/admin/users/{quote(auth_user_id, safe='')}",
                    admin=True, json_body={"password": body.password},
                )
            except HTTPException as exc:
                logger.error("Registration retry password finalization failed: status=%s detail=%s",
                             exc.status_code, str(exc.detail)[:1000])
                raise
        elif body.domain == "audio":
            # Audio identity registration may be separate from an existing Home
            # identity. Verify the existing credential; do not create/merge Auth users.
            await supabase_request(
                http, settings, "POST", "/auth/v1/token?grant_type=password",
                json_body={"email": email, "password": body.password},
            )
            async with pool.acquire() as connection:
                already = await connection.fetchval("""
                    SELECT EXISTS(SELECT 1 FROM public.mnfg_domain_accounts
                                  WHERE domain='audio' AND auth_user_id=$1)
                """, uuid.UUID(auth_user_id))
            if already:
                raise HTTPException(status_code=409, detail="এই Audio Account আগে থেকেই আছে। Audio Login করুন।")
        else:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="এই Gmail দিয়ে আগে থেকেই Home Account আছে। Login করুন।",
            )
        user_id = auth_user_id
    else:
        try:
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
        except HTTPException as exc:
            # Log the actual Supabase Auth response status and message. Never log
            # passwords, OTP values, API keys, or request headers.
            logger.error(
                "Registration Supabase Auth request failed: status=%s email=%s detail=%s",
                exc.status_code,
                email,
                str(exc.detail)[:1000],
            )
            raise

        user = created.get("user") or created
        user_id = user.get("id")
        if not user_id:
            logger.error(
                "Registration Supabase Auth response did not include a user id (email=%s response_keys=%s).",
                email,
                sorted(created.keys()),
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Supabase থেকে User ID পাওয়া যায়নি।",
            )

    # mnfg_auth_sessions.user_id references auth.users(id). Supabase Auth owns
    # that table; never insert directly into auth.users from application code.
    async with pool.acquire() as connection:
        auth_user = await connection.fetchrow(
            """
            SELECT id
            FROM auth.users
            WHERE id = $1 AND lower(email) = $2
            LIMIT 1
            """,
            uuid.UUID(str(user_id)),
            email,
        )
    if not auth_user:
        logger.error(
            "Registration Auth API returned user_id=%s but auth.users has no matching row (email=%s).",
            user_id,
            email,
        )
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Supabase Auth user তৈরি হয়েছে বলে response দিয়েছে, কিন্তু auth.users-এ record পাওয়া যায়নি।",
        )

    account_id = await ensure_domain_account(pool, str(user_id), body.domain)
    audio_invite_account_created = False
    if body.domain == "home" and invite_valid:
        await ensure_domain_account(pool, str(user_id), "audio")
        audio_invite_account_created = True
    session_id = await create_application_session(pool, str(user_id), body.domain)
    audio_session_id = (
        await create_application_session(pool, str(user_id), "audio")
        if audio_invite_account_created else None
    )

    # Consume the OTP only after the domain account(s) and application session(s) exist.
    async with pool.acquire() as connection:
        async with connection.transaction():
            consumed = await connection.fetchrow(
                """
                UPDATE public.mnfg_auth_otps
                SET consumed_at = NOW()
                WHERE email = $1
                  AND purpose = 'register'
                  AND code_hash = $2
                  AND verified_at IS NOT NULL
                  AND consumed_at IS NULL
                  AND expires_at > NOW()
                RETURNING id
                """,
                email,
                code_hash,
            )
            if not consumed:
                # Revoke the just-created session so a concurrent/replayed
                # registration cannot leave an unconsumed OTP session active.
                await connection.execute(
                    """
                    UPDATE public.mnfg_auth_sessions
                    SET revoked_at = NOW(), revocation_reason = 'security_action'
                    WHERE id = $1 AND revoked_at IS NULL
                    """,
                    uuid.UUID(session_id),
                )
                if audio_session_id:
                    await connection.execute("""
                        UPDATE public.mnfg_auth_sessions
                        SET revoked_at=NOW(), revocation_reason='security_action'
                        WHERE id=$1 AND revoked_at IS NULL
                    """, uuid.UUID(audio_session_id))
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Registration OTP ইতিমধ্যে ব্যবহার হয়েছে অথবা মেয়াদ শেষ। আবার OTP নিন।",
                )

    set_auth_cookie(response, settings, session_id, body.domain)
    if audio_session_id:
        set_auth_cookie(response, settings, audio_session_id, "audio")

    return {
        "message": "Registration সফল হয়েছে।",
        "domain": body.domain,
        "audio_account_created": body.domain == "audio" or audio_invite_account_created,
        "account_id": account_id,
        "profile_complete": False,
        "redirectUrl": "account-complete.html?domain=audio" if body.domain == "audio" else "account-complete.html",
        "user": {
            "id": user_id,
            "account_id": account_id,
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
    domain = body.domain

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

    domain = body.domain
    session_id = await create_application_session(pool, user_id, domain)
    set_auth_cookie(response, settings, session_id, domain)
    account_id = await ensure_domain_account(pool, user_id, domain)
    profile_complete = await domain_profile_complete(pool, account_id)
    return {
        "message": "Login সফল হয়েছে।",
        "domain": domain,
        "profile_complete": profile_complete,
        "redirectUrl": ("audio.html" if domain == "audio" else "home.html") if profile_complete
                       else ("account-complete.html?domain=audio" if domain == "audio" else "account-complete.html"),
        "user": {
            "id": user_id,
            "account_id": account_id,
            "email": user.get("email", email),
            "profile_complete": profile_complete,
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
    async with request.app.state.pool.acquire() as connection:
        profile = await connection.fetchrow(
            "SELECT full_name, profile_photo, profile_complete FROM public.mnfg_domain_profiles WHERE account_id=$1",
            uuid.UUID(current.account_id),
        )
    return {
        "authenticated": True,
        "domain": current.domain,
        "account_id": current.account_id,
        "profile_complete": bool(profile["profile_complete"]) if profile else False,
        "user": {
            "id": user.get("id", current.user_id),
            "account_id": current.account_id,
            "full_name": profile["full_name"] if profile else "",
            "profile_photo": profile["profile_photo"] if profile else "",
            "email": user.get("email"),
        },
        "session": {"id": current.session_id, "domain": current.domain},
    }


@app.get("/account/me")
async def account_me(
    request: Request,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    user = await fetch_auth_user(request, settings, current.user_id)
    async with pool.acquire() as connection:
        profile = await connection.fetchrow(
            "SELECT * FROM public.mnfg_domain_profiles WHERE account_id=$1",
            uuid.UUID(current.account_id),
        )
    p = dict(profile) if profile else {}
    return {
        "domain": current.domain,
        "account_id": current.account_id,
        "profile_complete": bool(p.get("profile_complete")),
        "profile": {
            "id": current.account_id,
            "auth_user_id": current.user_id,
            "email": user.get("email"),
            "full_name": p.get("full_name", ""),
            "phone_number": p.get("phone_number", ""),
            "country": p.get("country", ""),
            "district": p.get("district", ""),
            "birthdate": p.get("birthdate", ""),
            "gender": p.get("gender", ""),
            "age": calculate_age(p.get("birthdate", "")),
            "address": p.get("address", ""),
            "profile_photo": p.get("profile_photo", ""),
        },
    }


@app.post("/account/complete")
async def account_complete(
    body: AccountCompletionRequest,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    name = body.full_name.strip()
    phone = re.sub(r"[\s().-]", "", body.phone_number.strip())
    country = body.country.strip()
    district = body.district.strip()
    birthdate = body.birthdate.strip()
    gender = body.gender.strip()
    address = body.address.strip()
    photo = body.profile_photo.strip()
    if not name or not country or not district or not address:
        raise HTTPException(status_code=422, detail="নাম, Country, District ও ঠিকানা বাধ্যতামূলক।")
    if gender not in {"ছেলে", "মেয়ে", "তৃতীয় লিঙ্গ"}:
        raise HTTPException(status_code=422, detail="সঠিক Gender নির্বাচন করুন।")
    if calculate_age(birthdate) is None:
        raise HTTPException(status_code=422, detail="সঠিক Birthdate দিন।")
    if not re.fullmatch(r"\+?[0-9]{7,20}", phone):
        raise HTTPException(status_code=422, detail="সঠিক Phone Number দিন।")
    if photo and not re.fullmatch(r"data:image/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+", photo):
        raise HTTPException(status_code=422, detail="JPG, PNG অথবা WebP Profile Photo দিন।")

    profile_values = (name, phone, country, district, birthdate, gender, address, photo, uuid.UUID(current.account_id))
    async with pool.acquire() as connection:
        await connection.execute("""
            UPDATE public.mnfg_domain_profiles
            SET full_name=$1, phone_number=$2, country=$3, district=$4,
                birthdate=$5, gender=$6, address=$7,
                profile_photo=CASE WHEN $8='' THEN profile_photo ELSE $8 END,
                profile_complete=TRUE, updated_at=NOW()
            WHERE account_id=$9
        """, *profile_values)

        # An invite registration creates both identities. Copy the initial
        # completed details once into its separate Audio profile; subsequent
        # edits remain independent and never sync across sections.
        if current.domain == "home":
            await connection.execute("""
                UPDATE public.mnfg_domain_profiles ap
                SET full_name=$1, phone_number=$2, country=$3, district=$4,
                    birthdate=$5, gender=$6, address=$7,
                    profile_photo=CASE WHEN $8='' THEN ap.profile_photo ELSE $8 END,
                    profile_complete=TRUE, updated_at=NOW()
                FROM public.mnfg_domain_accounts aa
                WHERE aa.id=ap.account_id AND aa.domain='audio'
                  AND aa.auth_user_id=$9 AND ap.profile_complete=FALSE
            """, *profile_values)

    # Keep legacy Auth metadata aligned with Home only for backward compatibility.
    # Audio profile edits never modify the Home identity or shared Auth metadata.
    if current.domain == "home":
        existing = await fetch_auth_user(request, settings, current.user_id)
        metadata = existing.get("user_metadata") or {}
        metadata.update({
            "full_name": name, "phone_number": phone, "country": country,
            "district": district, "birthdate": birthdate, "gender": gender,
            "address": address, "profile_complete": True,
        })
        if photo:
            metadata["profile_photo"] = photo
        await supabase_request(
            get_http(request), settings, "PUT",
            f"/auth/v1/admin/users/{quote(current.user_id, safe='')}",
            admin=True, json_body={"user_metadata": metadata},
        )
    return {
        "profile_complete": True,
        "domain": current.domain,
        "redirectUrl": "audio.html" if current.domain == "audio" else "home.html",
        "message": "Account Complete সফল হয়েছে।",
    }


@app.post("/account/profile-name")
async def update_profile_name(
    body: ProfileNameUpdateRequest,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    # Only the authenticated user's display name is editable here.
    name = body.full_name.strip()
    if not name or len(name) > 120:
        raise HTTPException(status_code=422, detail="নাম ১ থেকে ১২০ অক্ষরের মধ্যে হতে হবে।")
    async with request.app.state.pool.acquire() as connection:
        await connection.execute(
            "UPDATE public.mnfg_domain_profiles SET full_name=$1, updated_at=NOW() WHERE account_id=$2",
            name, uuid.UUID(current.account_id),
        )
    if current.domain == "home":
        existing = await fetch_auth_user(request, settings, current.user_id)
        metadata = existing.get("user_metadata") or {}
        metadata["full_name"] = name
        await supabase_request(
            get_http(request), settings, "PUT",
            f"/auth/v1/admin/users/{quote(current.user_id, safe='')}",
            admin=True, json_body={"user_metadata": metadata},
        )
    return {"updated": True, "full_name": name, "domain": current.domain}


@app.post("/account/profile-photo")
async def update_profile_photo(
    body: ProfilePhotoUpdateRequest,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    photo = body.profile_photo.strip()
    if not re.fullmatch(r"data:image/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+", photo):
        raise HTTPException(status_code=422, detail="JPG, PNG অথবা WebP Profile Photo দিন।")
    async with request.app.state.pool.acquire() as connection:
        await connection.execute(
            "UPDATE public.mnfg_domain_profiles SET profile_photo=$1, updated_at=NOW() WHERE account_id=$2",
            photo, uuid.UUID(current.account_id),
        )
    if current.domain == "home":
        existing = await fetch_auth_user(request, settings, current.user_id)
        metadata = existing.get("user_metadata") or {}
        metadata["profile_photo"] = photo
        await supabase_request(
            get_http(request), settings, "PUT",
            f"/auth/v1/admin/users/{quote(current.user_id, safe='')}",
            admin=True, json_body={"user_metadata": metadata},
        )
    return {"updated": True, "profile_photo": photo, "domain": current.domain}


@app.get("/profiles/{user_id}")
async def get_profile(
    user_id: str,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        auth_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Profile পাওয়া যায়নি।")
    async with pool.acquire() as connection:
        row = await connection.fetchrow("""
            SELECT a.id AS account_id, p.full_name, p.profile_photo, p.profile_complete
            FROM public.mnfg_domain_accounts a
            JOIN public.mnfg_domain_profiles p ON p.account_id=a.id
            WHERE a.domain=$1 AND a.auth_user_id=$2
            LIMIT 1
        """, current.domain, auth_uuid)
    if not row or not row["profile_complete"]:
        raise HTTPException(status_code=404, detail="এই Section-এর Profile পাওয়া যায়নি।")
    # Public profiles expose only the display name and profile photo.
    return {"profile": {
        "id": str(auth_uuid),
        "account_id": str(row["account_id"]),
        "domain": current.domain,
        "full_name": row["full_name"],
        "profile_photo": row["profile_photo"],
    }}


def _country_region(value: str) -> str | None:
    raw = (value or "").strip()
    if len(raw) == 2 and raw.isalpha():
        return raw.upper()
    try:
        country = pycountry.countries.lookup(raw)
        return country.alpha_2
    except LookupError:
        return None


def _e164_candidates(local_number: str) -> set[str]:
    digits = re.sub(r"\D", "", local_number)
    if not 5 <= len(digits) <= 15:
        return set()
    candidates: set[str] = set()
    for region in phonenumbers.SUPPORTED_REGIONS:
        try:
            parsed = phonenumbers.parse(digits, region)
            if phonenumbers.is_valid_number(parsed):
                candidates.add(phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164))
        except phonenumbers.NumberParseException:
            continue
    return candidates


def _stored_phone_e164(phone: str, country: str) -> str | None:
    raw = re.sub(r"[\s().-]", "", (phone or "").strip())
    try:
        if raw.startswith("+"):
            parsed = phonenumbers.parse(raw, None)
        else:
            region = _country_region(country)
            if not region:
                return None
            parsed = phonenumbers.parse(raw, region)
        if phonenumbers.is_valid_number(parsed):
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except phonenumbers.NumberParseException:
        return None
    return None


@app.post("/contacts/invite-link")
async def create_contact_invite_link(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    code = secrets.token_urlsafe(32)
    code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
    invite_id = uuid.uuid4()
    inviter_id = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        async with connection.transaction():
            # Keep only one active invite per inviter; this also invalidates any
            # guest sessions created from the inviter's previous link.
            await connection.execute(
                "UPDATE public.mnfg_invite_links SET revoked_at=NOW() WHERE inviter_id=$1 AND revoked_at IS NULL",
                inviter_id,
            )
            row = await connection.fetchrow("""
                INSERT INTO public.mnfg_invite_links
                    (id, code_hash, inviter_id, expires_at)
                VALUES ($1, $2, $3, NOW() + interval '7 days')
                RETURNING expires_at
            """, invite_id, code_hash, inviter_id)
    invite_url = "https://justmnfg.github.io/mnfg-app/home.html?invite=" + code
    return {"invite_url": invite_url, "expires_at": row["expires_at"].isoformat(), "single_use": True}


@app.post("/contacts/invite-link/revoke")
async def revoke_contact_invite_link(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        result = await connection.execute(
            "UPDATE public.mnfg_invite_links SET revoked_at=NOW() WHERE inviter_id=$1 AND revoked_at IS NULL",
            uuid.UUID(current.user_id),
        )
    return {"revoked": not result.endswith(" 0")}


@app.post("/invites/redeem")
async def redeem_contact_invite(
    body: InviteRedeemRequest,
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    code_hash = hashlib.sha256(body.invite_code.encode("utf-8")).hexdigest()
    guest_token = secrets.token_urlsafe(32)
    guest_token_hash = hashlib.sha256(guest_token.encode("utf-8")).hexdigest()
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow("""
                UPDATE public.mnfg_invite_links
                SET redeemed_at=NOW(),
                    guest_token_hash=$2,
                    guest_expires_at=LEAST(expires_at, NOW() + interval '7 days')
                WHERE code_hash=$1
                  AND revoked_at IS NULL
                  AND redeemed_at IS NULL
                  AND expires_at > NOW()
                RETURNING inviter_id, guest_expires_at
            """, code_hash, guest_token_hash)
            if not row:
                raise HTTPException(status_code=410, detail="ইনভাইট লিংকটি মেয়াদোত্তীর্ণ, বাতিল অথবা আগে ব্যবহার করা হয়েছে।")
            inviter = await connection.fetchrow(
                "SELECT raw_user_meta_data FROM auth.users WHERE id=$1",
                row["inviter_id"],
            )
    metadata = inviter["raw_user_meta_data"] if inviter else {}
    if isinstance(metadata, str):
        try: metadata = json.loads(metadata)
        except ValueError: metadata = {}
    if not isinstance(metadata, dict) or not metadata.get("full_name"):
        raise HTTPException(status_code=410, detail="আমন্ত্রণকারীর Account এখন পাওয়া যাচ্ছে না।")
    return {
        "guest_token": guest_token,
        "expires_at": row["guest_expires_at"].isoformat(),
        "inviter": {
            "full_name": str(metadata.get("full_name") or "MNFG User")[:120],
            "profile_photo": str(metadata.get("profile_photo") or "")[:2000],
        },
    }


@app.post("/invites/guest")
async def get_invite_guest_home(
    body: InviteGuestRequest,
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    token_hash = hashlib.sha256(body.guest_token.encode("utf-8")).hexdigest()
    async with pool.acquire() as connection:
        row = await connection.fetchrow("""
            SELECT u.raw_user_meta_data, l.guest_expires_at
            FROM public.mnfg_invite_links l
            JOIN auth.users u ON u.id=l.inviter_id
            WHERE l.guest_token_hash=$1
              AND l.revoked_at IS NULL
              AND l.guest_expires_at > NOW()
        """, token_hash)
    if not row:
        raise HTTPException(status_code=410, detail="অতিথি সেশনটির মেয়াদ শেষ হয়েছে অথবা ইনভাইট বাতিল করা হয়েছে।")
    metadata = row["raw_user_meta_data"] or {}
    if isinstance(metadata, str):
        try: metadata = json.loads(metadata)
        except ValueError: metadata = {}
    return {
        "inviter": {
            "full_name": str(metadata.get("full_name") or "MNFG User")[:120],
            "profile_photo": str(metadata.get("profile_photo") or "")[:2000],
        },
        "expires_at": row["guest_expires_at"].isoformat(),
    }


@app.post("/invites/claim")
async def claim_invite_after_registration(
    body: InviteGuestRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    token_hash = hashlib.sha256(body.guest_token.encode("utf-8")).hexdigest()
    user_id = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        row = await connection.fetchrow("""
            UPDATE public.mnfg_invite_links
            SET claimed_by=COALESCE(claimed_by,$2),
                claimed_at=COALESCE(claimed_at,NOW())
            WHERE guest_token_hash=$1
              AND revoked_at IS NULL
              AND guest_expires_at > NOW()
              AND inviter_id <> $2
              AND (claimed_by IS NULL OR claimed_by=$2)
            RETURNING inviter_id
        """, token_hash, user_id)
        if not row:
            raise HTTPException(status_code=410, detail="এই ইনভাইটটি আর ব্যবহার করা যাবে না।")
        inviter = await connection.fetchrow(
            "SELECT raw_user_meta_data FROM auth.users WHERE id=$1",
            row["inviter_id"],
        )
    metadata = inviter["raw_user_meta_data"] if inviter else {}
    if isinstance(metadata, str):
        try: metadata = json.loads(metadata)
        except ValueError: metadata = {}
    return {
        "inviter": {
            "id": str(row["inviter_id"]),
            "full_name": str(metadata.get("full_name") or "MNFG User")[:120],
            "profile_photo": str(metadata.get("profile_photo") or "")[:2000],
        }
    }


@app.post("/contacts/match")
async def match_contacts(
    body: ContactMatchRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    raw = re.sub(r"[\s().-]", "", body.phone_number.strip())
    if not re.fullmatch(r"[0-9]{5,15}", raw):
        raise HTTPException(status_code=422, detail="শুধু বৈধ লোকাল ফোন নম্বর লিখুন।")
    candidates = _e164_candidates(raw)
    if not candidates:
        return {"contacts": [], "ambiguous": False}
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT id, raw_user_meta_data
            FROM auth.users
            WHERE id <> $1
            """,
            uuid.UUID(current.user_id),
        )
    matches = []
    for row in rows:
        data = row["raw_user_meta_data"] or {}
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except ValueError:
                data = {}
        if not account_profile_complete(data):
            continue
        stored = _stored_phone_e164(data.get("phone_number", ""), data.get("country", ""))
        if stored and stored in candidates:
            matches.append({
                "id": str(row["id"]),
                "full_name": data.get("full_name", ""),
                "profile_photo": data.get("profile_photo", ""),
            })
    return {"contacts": matches, "ambiguous": len(matches) > 1}


@app.get("/contacts/saved")
async def list_saved_contacts(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT c.id, c.contact_user_id, c.display_name,
                   u.raw_user_meta_data
            FROM public.mnfg_saved_contacts c
            JOIN auth.users u ON u.id = c.contact_user_id
            WHERE c.owner_id = $1
            ORDER BY c.created_at DESC
            """,
            uuid.UUID(current.user_id),
        )
    contacts = []
    for row in rows:
        data = row["raw_user_meta_data"] or {}
        if isinstance(data, str):
            try: data = json.loads(data)
            except ValueError: data = {}
        contacts.append({
            "id": str(row["id"]),
            "contact_user_id": str(row["contact_user_id"]),
            "display_name": row["display_name"],
            "profile_photo": data.get("profile_photo", ""),
        })
    return {"contacts": contacts}


@app.post("/contacts/saved")
async def save_contact(
    body: SaveContactRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    if not body.display_name.strip():
        raise HTTPException(status_code=422, detail="Contact-এর নাম লিখুন।")
    if body.contact_user_id == current.user_id:
        raise HTTPException(status_code=422, detail="নিজের Account Save করা যাবে না।")
    async with pool.acquire() as connection:
        result = await connection.execute(
            """
            INSERT INTO public.mnfg_saved_contacts(owner_id, contact_user_id, display_name)
            SELECT $1, u.id, $3
            FROM auth.users u
            WHERE u.id = $2
            ON CONFLICT (owner_id, contact_user_id)
            DO UPDATE SET display_name = EXCLUDED.display_name
            """,
            uuid.UUID(current.user_id),
            uuid.UUID(body.contact_user_id),
            body.display_name.strip(),
        )
    if result.endswith(" 0"):
        raise HTTPException(status_code=404, detail="MNFG Account পাওয়া যায়নি।")
    return {"saved": True, "message": "Contact Save হয়েছে।"}


@app.patch("/contacts/saved/{contact_id}")
async def rename_saved_contact(
    contact_id: str,
    body: RenameContactRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        result = await connection.execute(
            """
            UPDATE public.mnfg_saved_contacts
            SET display_name = $3
            WHERE id = $1 AND owner_id = $2
            """,
            uuid.UUID(contact_id), uuid.UUID(current.user_id), body.display_name.strip(),
        )
    if result.endswith(" 0"):
        raise HTTPException(status_code=404, detail="Saved Contact পাওয়া যায়নি।")
    return {"saved": True}


@app.delete("/contacts/saved/{contact_id}")
async def remove_saved_contact(
    contact_id: str,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        result = await connection.execute(
            "DELETE FROM public.mnfg_saved_contacts WHERE id = $1 AND owner_id = $2",
            uuid.UUID(contact_id), uuid.UUID(current.user_id),
        )
    if result.endswith(" 0"):
        raise HTTPException(status_code=404, detail="Saved Contact পাওয়া যায়নি।")
    return {"removed": True}



@app.post("/friends/requests")
async def send_friend_request(body: FriendRequestCreateRequest, current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)]):
    try:
        recipient_id = uuid.UUID(body.recipient_user_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="সঠিক Account নির্বাচন করুন।")
    sender_id = uuid.UUID(current.user_id)
    if recipient_id == sender_id:
        raise HTTPException(status_code=422, detail="নিজেকে Friend Request পাঠানো যাবে না।")
    async with pool.acquire() as connection:
        async with connection.transaction():
            if not await connection.fetchval("SELECT EXISTS(SELECT 1 FROM auth.users WHERE id=$1)", recipient_id):
                raise HTTPException(status_code=404, detail="MNFG Account পাওয়া যায়নি।")
            low_id, high_id = sorted((sender_id, recipient_id))
            if await connection.fetchval("SELECT EXISTS(SELECT 1 FROM public.mnfg_friendships WHERE pair_low=$1 AND pair_high=$2)", low_id, high_id):
                raise HTTPException(status_code=409, detail="আপনারা ইতিমধ্যে Friend।")
            existing = await connection.fetchrow("SELECT sender_id FROM public.mnfg_friend_requests WHERE pair_low=$1 AND pair_high=$2", low_id, high_id)
            if existing:
                message = "এই Account-এ Friend Request আগেই পাঠানো হয়েছে।" if existing["sender_id"] == sender_id else "এই Account আপনাকে ইতিমধ্যে Friend Request পাঠিয়েছে।"
                raise HTTPException(status_code=409, detail=message)
            was_rejected = await connection.fetchval(
                "SELECT EXISTS(SELECT 1 FROM public.mnfg_friend_request_rejections WHERE sender_id=$1 AND recipient_id=$2)",
                sender_id, recipient_id,
            )
            if was_rejected:
                raise HTTPException(status_code=409, detail="এই Account আপনার আগের Friend Request Reject করেছে।")
            inserted = await connection.execute(
                """
                INSERT INTO public.mnfg_friend_requests(sender_id, recipient_id)
                VALUES ($1, $2)
                ON CONFLICT (pair_low, pair_high) DO NOTHING
                """,
                sender_id, recipient_id,
            )
            if inserted.endswith(" 0"):
                raise HTTPException(status_code=409, detail="এই Account-এর সঙ্গে Friend Request আগেই আছে।")
    return {"sent": True, "message": "Friend Request পাঠানো হয়েছে।"}


@app.get("/friends/requests/incoming")
async def list_incoming_friend_requests(current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)]):
    async with pool.acquire() as connection:
        rows = await connection.fetch("""
            SELECT r.id, r.sender_id, r.created_at, u.raw_user_meta_data
            FROM public.mnfg_friend_requests r JOIN auth.users u ON u.id=r.sender_id
            WHERE r.recipient_id=$1 ORDER BY r.created_at DESC
        """, uuid.UUID(current.user_id))
    requests = []
    for row in rows:
        metadata = row["raw_user_meta_data"] or {}
        if isinstance(metadata, str):
            try: metadata = json.loads(metadata)
            except ValueError: metadata = {}
        requests.append({"id":str(row["id"]),"sender_id":str(row["sender_id"]),"sender_name":metadata.get("full_name") or "MNFG User","sender_photo":metadata.get("profile_photo") or "","created_at":row["created_at"].isoformat()})
    return {"requests":requests,"count":len(requests)}


@app.post("/friends/requests/{request_id}/accept")
async def accept_friend_request(request_id: uuid.UUID, current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)]):
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow("""
                SELECT id,sender_id,recipient_id FROM public.mnfg_friend_requests
                WHERE id=$1 AND recipient_id=$2 FOR UPDATE
            """, request_id, uuid.UUID(current.user_id))
            if not row:
                raise HTTPException(status_code=404, detail="Friend Request পাওয়া যায়নি বা আগেই প্রক্রিয়া হয়েছে।")
            low_id, high_id = sorted((row["sender_id"],row["recipient_id"]))
            await connection.execute("""
                INSERT INTO public.mnfg_friendships(pair_low,pair_high) VALUES ($1,$2)
                ON CONFLICT (pair_low,pair_high) DO NOTHING
            """, low_id, high_id)
            await connection.execute("DELETE FROM public.mnfg_friend_requests WHERE id=$1",request_id)
    return {"accepted":True,"message":"Friend Request Accept হয়েছে।"}


@app.delete("/friends/requests/{request_id}")
async def reject_friend_request(request_id: uuid.UUID, current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)]):
    async with pool.acquire() as connection:
        async with connection.transaction():
            row=await connection.fetchrow(
                "SELECT sender_id FROM public.mnfg_friend_requests WHERE id=$1 AND recipient_id=$2 FOR UPDATE",
                request_id, uuid.UUID(current.user_id),
            )
            if not row:
                raise HTTPException(status_code=404, detail="Friend Request পাওয়া যায়নি বা আগেই প্রক্রিয়া হয়েছে।")
            await connection.execute(
                """
                INSERT INTO public.mnfg_friend_request_rejections(sender_id,recipient_id)
                VALUES ($1,$2)
                ON CONFLICT (sender_id,recipient_id) DO NOTHING
                """,
                row["sender_id"], uuid.UUID(current.user_id),
            )
            await connection.execute("DELETE FROM public.mnfg_friend_requests WHERE id=$1", request_id)
    return {"rejected":True,"message":"Friend Request মুছে ফেলা হয়েছে।"}



# ---------------------------------------------------------------------------
# Home-only Friends APIs. These tables are intentionally separate from the
# legacy /friends and Audio /contacts flows.
# ---------------------------------------------------------------------------

@app.get("/home-friends/people")
async def list_home_friend_people(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    q: str = Query(default="", max_length=80),
):
    user_id = uuid.UUID(current.user_id)
    search = q.strip()
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT
                u.id,
                u.raw_user_meta_data,
                EXISTS(
                    SELECT 1 FROM public.mnfg_home_friendships f
                    WHERE f.pair_low = LEAST($1, u.id)
                      AND f.pair_high = GREATEST($1, u.id)
                ) AS is_friend,
                (SELECT r.id FROM public.mnfg_home_friend_requests r
                    WHERE r.sender_id = $1 AND r.recipient_id = u.id
                    LIMIT 1) AS request_id,
                EXISTS(
                    SELECT 1 FROM public.mnfg_home_friend_requests r
                    WHERE r.sender_id = $1 AND r.recipient_id = u.id
                ) AS request_sent,
                EXISTS(
                    SELECT 1 FROM public.mnfg_home_friend_requests r
                    WHERE r.sender_id = u.id AND r.recipient_id = $1
                ) AS request_received
            FROM auth.users u
            WHERE u.id <> $1
              AND COALESCE(u.raw_user_meta_data->>'full_name', '') <> ''
              AND ($2 = '' OR u.raw_user_meta_data->>'full_name' ILIKE '%' || $2 || '%')
            ORDER BY u.created_at DESC
            LIMIT 50
            """,
            user_id, search,
        )
    people = []
    for row in rows:
        metadata = row["raw_user_meta_data"] or {}
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                metadata = {}
        people.append({
            "id": str(row["id"]),
            "full_name": metadata.get("full_name") or "MNFG User",
            "profile_photo": metadata.get("profile_photo") or "",
            "is_friend": bool(row["is_friend"]),
            "request_sent": bool(row["request_sent"]),
            "request_id": str(row["request_id"]) if row["request_id"] else None,
            "request_received": bool(row["request_received"]),
        })
    return {"people": people}


@app.post("/home-friends/requests", status_code=201)
async def send_home_friend_request(
    body: FriendRequestCreateRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        recipient_id = uuid.UUID(body.recipient_user_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="সঠিক Account নির্বাচন করুন।")
    sender_id = uuid.UUID(current.user_id)
    if recipient_id == sender_id:
        raise HTTPException(status_code=422, detail="নিজেকে Friend Request পাঠানো যাবে না।")
    async with pool.acquire() as connection:
        async with connection.transaction():
            if not await connection.fetchval(
                "SELECT EXISTS(SELECT 1 FROM auth.users WHERE id=$1)", recipient_id
            ):
                raise HTTPException(status_code=404, detail="MNFG Account পাওয়া যায়নি।")
            low_id, high_id = sorted((sender_id, recipient_id))
            if await connection.fetchval(
                "SELECT EXISTS(SELECT 1 FROM public.mnfg_home_friendships WHERE pair_low=$1 AND pair_high=$2)",
                low_id, high_id,
            ):
                raise HTTPException(status_code=409, detail="আপনারা ইতিমধ্যে Home Friends।")
            existing = await connection.fetchrow(
                "SELECT sender_id FROM public.mnfg_home_friend_requests WHERE pair_low=$1 AND pair_high=$2",
                low_id, high_id,
            )
            if existing:
                message = (
                    "এই Home Account-এ Friend Request আগেই পাঠানো হয়েছে।"
                    if existing["sender_id"] == sender_id
                    else "এই Home Account আপনাকে ইতিমধ্যে Friend Request পাঠিয়েছে।"
                )
                raise HTTPException(status_code=409, detail=message)
            rejected = await connection.fetchval(
                """
                SELECT EXISTS(
                    SELECT 1 FROM public.mnfg_home_friend_request_rejections
                    WHERE sender_id=$1 AND recipient_id=$2
                )
                """,
                sender_id, recipient_id,
            )
            if rejected:
                raise HTTPException(status_code=409, detail="এই Account আপনার আগের Home Friend Request Reject করেছে।")
            inserted = await connection.execute(
                """
                INSERT INTO public.mnfg_home_friend_requests(sender_id, recipient_id)
                VALUES ($1, $2)
                ON CONFLICT (pair_low, pair_high) DO NOTHING
                """,
                sender_id, recipient_id,
            )
            if inserted.endswith(" 0"):
                raise HTTPException(status_code=409, detail="এই Home Friend Request আগেই আছে।")
    return {"sent": True, "message": "Home Friend Request পাঠানো হয়েছে।"}


@app.delete("/home-friends/requests/sent/{request_id}")
async def cancel_sent_home_friend_request(
    request_id: uuid.UUID,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow(
                """
                DELETE FROM public.mnfg_home_friend_requests
                WHERE id=$1 AND sender_id=$2
                RETURNING id
                """,
                request_id, uuid.UUID(current.user_id),
            )
            if not row:
                raise HTTPException(status_code=404, detail="আপনার পাঠানো Pending Home Friend Request পাওয়া যায়নি।")
    return {"cancelled": True, "message": "Home Friend Request বাতিল করা হয়েছে।"}


@app.get("/home-friends/requests/incoming")
async def list_home_friend_requests(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT r.id, r.sender_id, r.created_at, u.raw_user_meta_data
            FROM public.mnfg_home_friend_requests r
            JOIN auth.users u ON u.id = r.sender_id
            WHERE r.recipient_id = $1
            ORDER BY r.created_at DESC
            """,
            uuid.UUID(current.user_id),
        )
    requests = []
    for row in rows:
        metadata = row["raw_user_meta_data"] or {}
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                metadata = {}
        requests.append({
            "id": str(row["id"]),
            "sender_id": str(row["sender_id"]),
            "sender_name": metadata.get("full_name") or "MNFG User",
            "sender_photo": metadata.get("profile_photo") or "",
            "created_at": row["created_at"].isoformat(),
        })
    return {"requests": requests, "count": len(requests)}


@app.post("/home-friends/requests/{request_id}/accept")
async def accept_home_friend_request(
    request_id: uuid.UUID,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow(
                """
                SELECT id, sender_id, recipient_id
                FROM public.mnfg_home_friend_requests
                WHERE id=$1 AND recipient_id=$2
                FOR UPDATE
                """,
                request_id, uuid.UUID(current.user_id),
            )
            if not row:
                raise HTTPException(status_code=404, detail="Home Friend Request পাওয়া যায়নি বা আগেই প্রক্রিয়া হয়েছে।")
            low_id, high_id = sorted((row["sender_id"], row["recipient_id"]))
            await connection.execute(
                """
                INSERT INTO public.mnfg_home_friendships(pair_low, pair_high)
                VALUES ($1, $2)
                ON CONFLICT (pair_low, pair_high) DO NOTHING
                """,
                low_id, high_id,
            )
            await connection.execute(
                "DELETE FROM public.mnfg_home_friend_requests WHERE id=$1", request_id
            )
    return {"accepted": True, "message": "Home Friend Request Accept হয়েছে।"}


@app.delete("/home-friends/requests/{request_id}")
async def reject_home_friend_request(
    request_id: uuid.UUID,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        async with connection.transaction():
            row = await connection.fetchrow(
                """
                SELECT sender_id
                FROM public.mnfg_home_friend_requests
                WHERE id=$1 AND recipient_id=$2
                FOR UPDATE
                """,
                request_id, uuid.UUID(current.user_id),
            )
            if not row:
                raise HTTPException(status_code=404, detail="Home Friend Request পাওয়া যায়নি বা আগেই প্রক্রিয়া হয়েছে।")
            await connection.execute(
                """
                INSERT INTO public.mnfg_home_friend_request_rejections(sender_id, recipient_id)
                VALUES ($1, $2)
                ON CONFLICT (sender_id, recipient_id) DO NOTHING
                """,
                row["sender_id"], uuid.UUID(current.user_id),
            )
            await connection.execute(
                "DELETE FROM public.mnfg_home_friend_requests WHERE id=$1", request_id
            )
    return {"rejected": True, "message": "Home Friend Request Reject হয়েছে।"}


@app.get("/home-friends/list")
async def list_home_friends(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    user_id = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT
                CASE WHEN f.pair_low = $1 THEN f.pair_high ELSE f.pair_low END AS friend_id,
                u.raw_user_meta_data,
                EXISTS (
                    SELECT 1
                    FROM public.mnfg_auth_sessions s
                    WHERE s.user_id = CASE WHEN f.pair_low = $1 THEN f.pair_high ELSE f.pair_low END
                      AND s.revoked_at IS NULL
                      AND s.last_seen_at >= NOW() - INTERVAL '90 seconds'
                ) AS online
            FROM public.mnfg_home_friendships f
            JOIN auth.users u
              ON u.id = CASE WHEN f.pair_low = $1 THEN f.pair_high ELSE f.pair_low END
            WHERE f.pair_low = $1 OR f.pair_high = $1
            ORDER BY f.created_at ASC,
                     CASE WHEN f.pair_low = $1 THEN f.pair_high ELSE f.pair_low END ASC
            """,
            user_id,
        )
    friends = []
    for row in rows:
        metadata = row["raw_user_meta_data"] or {}
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                metadata = {}
        friends.append({
            "id": str(row["friend_id"]),
            "full_name": metadata.get("full_name") or "MNFG User",
            "profile_photo": metadata.get("profile_photo") or "",
            "online": bool(row["online"]),
        })
    return {"friends": friends}


@app.delete("/home-friends/{friend_id}")
async def remove_home_friend(
    friend_id: uuid.UUID,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    user_id = uuid.UUID(current.user_id)
    if friend_id == user_id:
        raise HTTPException(status_code=422, detail="নিজেকে Home Friend থেকে বাতিল করা যাবে না।")
    low_id, high_id = sorted((user_id, friend_id))
    async with pool.acquire() as connection:
        async with connection.transaction():
            deleted = await connection.fetchrow(
                """
                DELETE FROM public.mnfg_home_friendships
                WHERE pair_low=$1 AND pair_high=$2
                RETURNING pair_low
                """,
                low_id, high_id,
            )
            if not deleted:
                raise HTTPException(status_code=404, detail="এই Home Friend সম্পর্ক পাওয়া যায়নি।")
            await connection.execute(
                """
                DELETE FROM public.mnfg_home_friend_request_rejections
                WHERE (sender_id=$1 AND recipient_id=$2)
                   OR (sender_id=$2 AND recipient_id=$1)
                """,
                user_id, friend_id,
            )
    return {"removed": True, "message": "Home Friend বাতিল করা হয়েছে।"}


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

class PushKeys(BaseModel):
    p256dh: str = Field(min_length=20, max_length=512)
    auth: str = Field(min_length=8, max_length=256)


class PushSubscriptionRequest(BaseModel):
    endpoint: str = Field(min_length=20, max_length=4096)
    keys: PushKeys


async def send_web_push(
    pool: asyncpg.Pool,
    settings: Settings,
    user_id: uuid.UUID,
    payload: dict,
) -> int:
    if not (settings.vapid_public_key and settings.vapid_private_key):
        logger.error("Web Push skipped: VAPID keys are not configured.")
        return 0
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            "SELECT id, endpoint, p256dh, auth FROM public.mnfg_push_subscriptions WHERE user_id=$1",
            user_id,
        )
    delivered = 0
    if not rows:
        logger.warning("Web Push has no saved subscriptions for recipient %s", user_id)
    for row in rows:
        subscription = {
            "endpoint": row["endpoint"],
            "keys": {"p256dh": row["p256dh"], "auth": row["auth"]},
        }
        try:
            await asyncio.to_thread(
                webpush,
                subscription_info=subscription,
                data=json.dumps(payload, ensure_ascii=False),
                vapid_private_key=settings.vapid_private_key,
                vapid_claims={"sub": settings.vapid_subject},
                ttl=60 if str(payload.get("tag", "")).startswith("mnfg-call-") else 60 * 60,
            )
            delivered += 1
        except WebPushException as exc:
            response = getattr(exc, "response", None)
            if response is not None and response.status_code in (404, 410):
                async with pool.acquire() as connection:
                    await connection.execute(
                        "DELETE FROM public.mnfg_push_subscriptions WHERE id=$1",
                        row["id"],
                    )
            else:
                logger.warning("Web Push delivery failed for subscription %s", row["id"])
        except Exception:
            logger.exception("Unexpected Web Push delivery error")
    logger.info("Web Push delivery result: recipient=%s saved=%s delivered=%s tag=%s", user_id, len(rows), delivered, payload.get("tag", ""))
    return delivered


@app.get("/notifications")
async def list_central_notifications(current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)], limit: int = Query(default=100, ge=1, le=200)):
    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        rows = await connection.fetch("""
            SELECT n.id,n.notification_type,n.target_type,n.target_id,n.target_url,n.body,n.metadata,n.created_at,n.read_at,n.actor_id,
                   COALESCE(NULLIF(u.raw_user_meta_data->>'full_name',''),'MNFG User') AS actor_name,
                   NULLIF(u.raw_user_meta_data->>'profile_photo','') AS actor_photo,
                   CASE WHEN n.notification_type='home_friend_request' THEN
                       CASE
                           WHEN EXISTS (
                               SELECT 1 FROM public.mnfg_home_friendships f
                               WHERE f.pair_low=LEAST(n.actor_id,n.recipient_id)
                                 AND f.pair_high=GREATEST(n.actor_id,n.recipient_id)
                           ) THEN 'accepted'
                           WHEN EXISTS (
                               SELECT 1 FROM public.mnfg_home_friend_request_rejections r
                               WHERE r.sender_id=n.actor_id AND r.recipient_id=n.recipient_id
                           ) THEN 'rejected'
                           WHEN EXISTS (
                               SELECT 1 FROM public.mnfg_home_friend_requests r
                               WHERE r.id=n.target_id
                                 AND r.sender_id=n.actor_id
                                 AND r.recipient_id=n.recipient_id
                           ) THEN 'pending'
                           ELSE 'processed'
                       END
                   ELSE NULL END AS action_status
            FROM public.mnfg_notifications n LEFT JOIN auth.users u ON u.id=n.actor_id
            WHERE n.recipient_id=$1 ORDER BY n.created_at DESC,n.id DESC LIMIT $2
        """, uid, limit)
        unread = await connection.fetchval("SELECT COUNT(*) FROM public.mnfg_notifications WHERE recipient_id=$1 AND read_at IS NULL", uid)
    return {"notifications":[{"id":str(r["id"]),"type":r["notification_type"],"target_type":r["target_type"],"target_id":str(r["target_id"]) if r["target_id"] else None,"target_url":r["target_url"],"body":r["body"] or "","metadata":(json.loads(r["metadata"]) if isinstance(r["metadata"],str) else (r["metadata"] or {})),"created_at":r["created_at"],"read_at":r["read_at"],"actor_id":str(r["actor_id"]) if r["actor_id"] else None,"actor_name":r["actor_name"],"actor_photo":r["actor_photo"],"action_status":r["action_status"]} for r in rows],"unread_count":int(unread or 0)}


@app.post("/notifications/{notification_id}/read")
async def mark_central_notification_read(notification_id: uuid.UUID, current: Annotated[CurrentSession, Depends(get_completed_session)], pool: Annotated[asyncpg.Pool, Depends(get_pool)]):
    async with pool.acquire() as connection:
        row = await connection.fetchrow("UPDATE public.mnfg_notifications SET read_at=COALESCE(read_at,NOW()) WHERE id=$1 AND recipient_id=$2 RETURNING id,read_at", notification_id, uuid.UUID(current.user_id))
    if not row:
        raise HTTPException(status_code=404, detail="Notification পাওয়া যায়নি।")
    return {"id":str(row["id"]),"read_at":row["read_at"]}


@app.get("/notifications/push/config")
async def push_config(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    configured = bool(settings.vapid_public_key and settings.vapid_private_key)
    return {"configured": configured, "public_key": settings.vapid_public_key if configured else None}


@app.get("/notifications/push/status")
async def push_subscription_status(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    async with pool.acquire() as connection:
        count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_push_subscriptions WHERE user_id=$1",
            uuid.UUID(current.user_id),
        )
    return {"configured": bool(settings.vapid_public_key and settings.vapid_private_key),
            "saved": bool(count), "subscription_count": int(count or 0)}


@app.post("/notifications/push/subscriptions", status_code=201)
async def save_push_subscription(
    body: PushSubscriptionRequest,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    if not (settings.vapid_public_key and settings.vapid_private_key):
        raise HTTPException(status_code=503, detail="Push service এখনো সার্ভারে কনফিগার করা হয়নি।")
    async with pool.acquire() as connection:
        await connection.execute(
            """
            INSERT INTO public.mnfg_push_subscriptions(user_id, endpoint, p256dh, auth, user_agent)
            VALUES($1,$2,$3,$4,$5)
            ON CONFLICT(endpoint) DO UPDATE SET
              user_id=EXCLUDED.user_id, p256dh=EXCLUDED.p256dh,
              auth=EXCLUDED.auth, user_agent=EXCLUDED.user_agent, updated_at=now()
            """,
            uuid.UUID(current.user_id), body.endpoint, body.keys.p256dh,
            body.keys.auth, request.headers.get("user-agent", "")[:500],
        )
    return {"saved": True}


@app.delete("/notifications/push/subscriptions")
async def remove_push_subscription(
    body: PushSubscriptionRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        await connection.execute(
            "DELETE FROM public.mnfg_push_subscriptions WHERE user_id=$1 AND endpoint=$2",
            uuid.UUID(current.user_id), body.endpoint,
        )
    return {"removed": True}


# ---------------------------------------------------------------------------
# MNFG Audio: private 1:1 chat and WebRTC call signalling
# ---------------------------------------------------------------------------

class ConversationCreateRequest(BaseModel):
    other_user_id: str = Field(min_length=36, max_length=36)

class MessageCreateRequest(BaseModel):
    body: str = Field(min_length=1, max_length=5000)



class MessageTranslationRequest(BaseModel):
    target_language: str = Field(min_length=2, max_length=12)


TRANSLATION_LANGUAGES = {
    "en", "ar", "bn", "hi", "es", "fr", "de", "it", "pt", "ru", "tr", "th",
    "ja", "zh", "id", "ko", "ur", "ta", "te", "vi", "ms", "fil", "nl", "sv",
    "pl", "ml", "kn", "mr", "gu", "pa", "as", "or", "ne", "si", "dv", "fa",
    "ps", "ku", "he", "hy", "az", "ka", "km", "lo", "my", "brx", "sat", "mai",
    "yue", "dz",
}
GEMINI_TRANSLATION_MODEL = "gemini-3.5-flash-lite"
TRANSLATION_DAILY_CHARACTER_LIMIT = 4800  # Existing application-level daily translation budget.

TRANSLATION_LANGUAGE_NAMES = {
    "en": "English", "ar": "Arabic", "bn": "Bengali", "hi": "Hindi",
    "es": "Spanish", "fr": "French", "de": "German", "it": "Italian",
    "pt": "Portuguese", "ru": "Russian", "tr": "Turkish", "th": "Thai",
    "ja": "Japanese", "zh": "Chinese (Simplified)", "id": "Indonesian",
    "ko": "Korean", "ur": "Urdu", "ta": "Tamil", "te": "Telugu",
    "vi": "Vietnamese", "ms": "Malay", "fil": "Filipino", "nl": "Dutch",
    "sv": "Swedish", "pl": "Polish", "ml": "Malayalam", "kn": "Kannada",
    "mr": "Marathi", "gu": "Gujarati", "pa": "Punjabi", "as": "Assamese",
    "or": "Odia", "ne": "Nepali", "si": "Sinhala", "dv": "Dhivehi",
    "fa": "Persian", "ps": "Pashto", "ku": "Kurdish", "he": "Hebrew",
    "hy": "Armenian", "az": "Azerbaijani", "ka": "Georgian",
    "km": "Khmer", "lo": "Lao", "my": "Burmese", "brx": "Bodo",
    "sat": "Santali", "mai": "Maithili", "yue": "Cantonese",
    "dz": "Dzongkha",
}


async def translate_with_gemini(
    http: httpx.AsyncClient, value: str, target_language: str,
) -> str:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise HTTPException(
            status_code=503,
            detail="অনুবাদ সেবা এখন প্রস্তুত নয়। Render-এ GEMINI_API_KEY পরীক্ষা করুন।",
        )

    target_name = TRANSLATION_LANGUAGE_NAMES.get(target_language, target_language)
    prompt = (
        f"Translate the text below into {target_name}. "
        "Detect the source language automatically. Preserve the original meaning, "
        "tone, names, numbers, punctuation, and line breaks. Do not explain, "
        "summarize, transliterate, or add quotation marks. Return only the translation.\n\n"
        f"TEXT:\n{value}"
    )
    try:
        response = await http.post(
            f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_TRANSLATION_MODEL}:generateContent",
            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
            json={
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.1, "maxOutputTokens": 8192},
            },
            timeout=45.0,
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Gemini অনুবাদ সেবা সাময়িকভাবে পাওয়া যাচ্ছে না।")

    if response.status_code in (401, 403):
        raise HTTPException(status_code=503, detail="Gemini API Key সঠিক নয়। Render-এর GEMINI_API_KEY পরীক্ষা করুন।")
    if response.status_code == 429:
        raise HTTPException(status_code=429, detail="Gemini অনুবাদ সেবার সীমা আপাতত শেষ। পরে আবার চেষ্টা করুন।")
    if response.is_error:
        logger.warning("Gemini translation failed with status %s", response.status_code)
        raise HTTPException(status_code=502, detail="এই লেখাটি এখন অনুবাদ করা যাচ্ছে না।")

    try:
        payload = response.json()
        candidates = payload.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or []
        translated = "".join(str(part.get("text") or "") for part in parts).strip()
    except (ValueError, AttributeError, IndexError, TypeError):
        translated = ""
    if not translated or translated.casefold() == value.strip().casefold():
        raise HTTPException(status_code=502, detail="অনুবাদ পাওয়া যায়নি। আসল লেখা অপরিবর্তিত আছে।")
    return translated


def translation_text_skip_reason(value: str, target_language: str) -> str | None:
    text = value.strip()
    if not text:
        return "empty"
    if re.fullmatch(r"[\d\s.,:+\-()/]+", text):
        return "short"
    letters = [char for char in text if char.isalpha()]
    if not letters:
        return "short"
    words = re.findall(r"[^\W\d_]+", text, flags=re.UNICODE)
    if len(letters) <= 2 or (len(words) <= 1 and len(letters) <= 8):
        return "short"

    script = None
    for char in text:
        cp = ord(char)
        if 0x0980 <= cp <= 0x09FF: script = "bn"; break
        if 0x0B00 <= cp <= 0x0B7F: script = "or"; break
        if 0x0B80 <= cp <= 0x0BFF: script = "ta"; break
        if 0x0C00 <= cp <= 0x0C7F: script = "te"; break
        if 0x0C80 <= cp <= 0x0CFF: script = "kn"; break
        if 0x0D00 <= cp <= 0x0D7F: script = "ml"; break
        if 0x0E00 <= cp <= 0x0E7F: script = "th"; break
        if 0x3040 <= cp <= 0x30FF: script = "ja"; break
        if 0x4E00 <= cp <= 0x9FFF: script = "zh"; break
        if 0xAC00 <= cp <= 0xD7AF: script = "ko"; break
        if 0x0590 <= cp <= 0x05FF: script = "he"; break
        if 0x0600 <= cp <= 0x06FF: script = "arabic"; break
        if 0x0400 <= cp <= 0x04FF: script = "ru"; break
        if 0x0A00 <= cp <= 0x0A7F: script = "pa"; break
        if 0x0A80 <= cp <= 0x0AFF: script = "gu"; break
        if 0x0900 <= cp <= 0x097F: script = "devanagari"; break
        if 0x10A0 <= cp <= 0x10FF: script = "ka"; break
        if 0x0530 <= cp <= 0x058F: script = "hy"; break
        if 0x1780 <= cp <= 0x17FF: script = "km"; break
        if 0x1000 <= cp <= 0x109F: script = "my"; break
        if 0x0F00 <= cp <= 0x0FFF: script = "dz"; break
        if 0xA800 <= cp <= 0xA82F: script = "brx"; break
        if 0x1C50 <= cp <= 0x1C7F: script = "sat"; break
    same_script_groups = {
        "arabic": {"ar", "ur", "fa", "ps"},
        "devanagari": {"hi", "mr", "mai", "brx"},
        "bn": {"bn", "as"},
        "zh": {"zh", "yue"},
    }
    if script == target_language or target_language in same_script_groups.get(script, set()):
        return "same_language"
    if script:
        return None

    # Cheap Latin-script same-language guard; no network detector is needed.
    words_lower = set(re.findall(r"[a-zÀ-ÿ]+", text.casefold()))
    common = {
        "en": {"the", "and", "you", "are", "this", "that", "is", "what", "how", "hello", "please", "with", "i", "we", "they", "it", "love", "like", "am", "my", "your", "have", "do", "good", "morning", "night", "thanks", "thank", "hi"},
        "es": {"el", "la", "los", "las", "que", "de", "y", "hola", "gracias", "para", "como"},
        "fr": {"le", "la", "les", "des", "et", "est", "vous", "bonjour", "merci", "pour"},
        "de": {"der", "die", "das", "und", "ist", "ich", "nicht", "hallo", "danke", "bitte"},
        "it": {"il", "lo", "la", "gli", "che", "e", "ciao", "grazie", "per", "sono"},
        "pt": {"o", "a", "os", "as", "que", "de", "e", "olá", "obrigado", "para"},
        "nl": {"de", "het", "een", "en", "is", "niet", "hallo", "bedankt"},
        "sv": {"och", "att", "det", "är", "jag", "hej", "tack"},
        "pl": {"jest", "nie", "tak", "że", "i", "dzień", "dobry", "dziękuję"},
        "tr": {"ve", "bir", "bu", "için", "değil", "merhaba", "teşekkür"},
        "id": {"dan", "yang", "ini", "itu", "tidak", "halo", "terima", "kasih"},
        "ms": {"dan", "yang", "ini", "itu", "tidak", "selamat", "terima", "kasih"},
        "vi": {"và", "của", "là", "không", "xin", "chào", "cảm", "ơn"},
        "fil": {"ang", "ng", "mga", "at", "ito", "hindi", "salamat", "kamusta"},
    }
    if target_language in common and len(words_lower.intersection(common[target_language])) >= 2:
        return "same_language"
    return None


async def record_translation_usage(
    connection: asyncpg.Connection, user_id: uuid.UUID,
    api_requests: int = 0, api_characters: int = 0,
) -> None:
    await connection.execute("""
        INSERT INTO public.mnfg_translation_usage
            (user_id, translation_count, api_request_count, api_characters, last_translated_at)
        VALUES ($1, 1, $2, $3, NOW())
        ON CONFLICT (user_id) DO UPDATE SET
            translation_count = public.mnfg_translation_usage.translation_count + 1,
            api_request_count = public.mnfg_translation_usage.api_request_count + EXCLUDED.api_request_count,
            api_characters = public.mnfg_translation_usage.api_characters + EXCLUDED.api_characters,
            last_translated_at = NOW()
    """, user_id, api_requests, api_characters)


class CallCreateRequest(BaseModel):
    callee_id: str = Field(min_length=36, max_length=36)
    call_type: Literal["audio", "video"] = "audio"
    offer: dict

class CallUpdateRequest(BaseModel):
    status: Literal["accepted", "rejected", "ended", "missed"] | None = None
    answer: dict | None = None
    candidate: dict | None = None
    heartbeat: bool = False


async def audio_member(connection: asyncpg.Connection, conversation_id: uuid.UUID, user_id: uuid.UUID) -> bool:
    return bool(await connection.fetchval(
        "SELECT EXISTS(SELECT 1 FROM public.mnfg_conversation_members WHERE conversation_id=$1 AND user_id=$2)",
        conversation_id, user_id
    ))


@app.get("/audio/conversations")
async def audio_conversations(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    conversation_id: str | None = None,
):
    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as c:
        rows = await c.fetch("""
            SELECT v.id, v.is_group, v.title, v.updated_at,
                   u.id AS other_id,
                   u.raw_user_meta_data->>'full_name' AS other_name,
                   u.raw_user_meta_data->>'profile_photo' AS other_photo,
                   (SELECT body FROM public.mnfg_messages m WHERE m.conversation_id=v.id ORDER BY m.created_at DESC LIMIT 1) AS last_message,
                   (SELECT created_at FROM public.mnfg_messages m WHERE m.conversation_id=v.id ORDER BY m.created_at DESC LIMIT 1) AS last_message_at,
                   (SELECT id FROM public.mnfg_messages m WHERE m.conversation_id=v.id ORDER BY m.created_at DESC LIMIT 1) AS last_message_id,
                   (SELECT sender_id FROM public.mnfg_messages m WHERE m.conversation_id=v.id ORDER BY m.created_at DESC LIMIT 1) AS last_message_sender_id,
                   mine.last_read_at
            FROM public.mnfg_conversations v
            JOIN public.mnfg_conversation_members mine ON mine.conversation_id=v.id AND mine.user_id=$1
            JOIN public.mnfg_conversation_members theirs ON theirs.conversation_id=v.id AND theirs.user_id<>$1
            JOIN auth.users u ON u.id=theirs.user_id
            WHERE ($2::text IS NULL OR v.id::text=$2)
            ORDER BY COALESCE((SELECT max(m.created_at) FROM public.mnfg_messages m WHERE m.conversation_id=v.id),v.updated_at) DESC
            LIMIT 100
        """, uid, conversation_id)
    return {"conversations":[dict(x) for x in rows]}


@app.get("/audio/people")
async def audio_people(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    """Return only profile-complete MNFG members' public discovery fields."""
    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        rows = await connection.fetch("""
            SELECT id, raw_user_meta_data
            FROM auth.users
            WHERE id <> $1
            ORDER BY created_at DESC
        """, uid)
    people = []
    for row in rows:
        metadata = row["raw_user_meta_data"] or {}
        if isinstance(metadata, str):
            try:
                metadata = json.loads(metadata)
            except ValueError:
                metadata = {}
        if not account_profile_complete(metadata):
            continue
        people.append({
            "id": str(row["id"]),
            "full_name": str(metadata.get("full_name") or "MNFG User"),
            "profile_photo": str(metadata.get("profile_photo") or ""),
        })
    return {"people": people}


@app.post("/audio/conversations", status_code=201)
async def audio_create_conversation(
    body: ConversationCreateRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        other = uuid.UUID(body.other_user_id)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid contact.")
    mine = uuid.UUID(current.user_id)
    if other == mine:
        raise HTTPException(status_code=400, detail="নিজের সঙ্গে Chat শুরু করা যাবে না।")
    async with pool.acquire() as c:
        exists = await c.fetchval("SELECT EXISTS(SELECT 1 FROM auth.users WHERE id=$1)", other)
        if not exists:
            raise HTTPException(status_code=404, detail="Contact পাওয়া যায়নি।")
        # Reuse an existing direct conversation.
        existing = await c.fetchval("""
            SELECT a.conversation_id
            FROM public.mnfg_conversation_members a
            JOIN public.mnfg_conversation_members b ON b.conversation_id=a.conversation_id
            JOIN public.mnfg_conversations v ON v.id=a.conversation_id AND v.is_group=false
            WHERE a.user_id=$1 AND b.user_id=$2
            LIMIT 1
        """, mine, other)
        if existing:
            return {"conversation_id":str(existing)}
        async with c.transaction():
            cid = uuid.uuid4()
            await c.execute("INSERT INTO public.mnfg_conversations(id,created_by,is_group) VALUES($1,$2,false)",cid,mine)
            await c.executemany(
                "INSERT INTO public.mnfg_conversation_members(conversation_id,user_id) VALUES($1,$2)",
                [(cid,mine),(cid,other)]
            )
    return {"conversation_id":str(cid)}


@app.get("/audio/conversations/{conversation_id}/messages")
async def audio_get_messages(
    conversation_id: str,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
    after: str | None = None,
    message_id: str | None = None,
):
    try: cid=uuid.UUID(conversation_id)
    except ValueError: raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
    try: message_uuid=uuid.UUID(message_id) if message_id else None
    except ValueError: raise HTTPException(status_code=404,detail="Message পাওয়া যায়নি।")
    async with pool.acquire() as c:
        if not await audio_member(c,cid,uuid.UUID(current.user_id)):
            raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
        rows=await c.fetch("""
            SELECT id,sender_id,body,created_at FROM public.mnfg_messages
            WHERE conversation_id=$1 AND ($2::timestamptz IS NULL OR created_at>$2)
              AND ($3::uuid IS NULL OR id=$3)
            ORDER BY created_at ASC LIMIT 200
        """,cid,after,message_uuid)
        await c.execute("UPDATE public.mnfg_conversation_members SET last_read_at=now() WHERE conversation_id=$1 AND user_id=$2",cid,uuid.UUID(current.user_id))
        await c.execute("""
            UPDATE public.mnfg_notifications SET read_at=COALESCE(read_at,NOW())
            WHERE recipient_id=$1 AND notification_type IN ('audio_message','audio_voice')
              AND metadata->>'conversation_id'=$2 AND read_at IS NULL
        """,uuid.UUID(current.user_id),str(cid))
    messages=[]
    for row in rows:
        item=dict(row)
        if isinstance(item.get("body"),str) and item["body"].startswith("MNFG_IMAGE:"):
            item["image_url"]=await post_image_signed_url(http,settings,item["body"][11:])
            item["body"]=""
        messages.append(item)
    return {"messages":messages}




@app.get("/audio/translations/usage")
async def audio_translation_usage(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    async with pool.acquire() as connection:
        row = await connection.fetchrow("""
            SELECT translation_count, api_request_count, api_characters, last_translated_at
            FROM public.mnfg_translation_usage WHERE user_id=$1
        """, uuid.UUID(current.user_id))
    return {
        "translation_count": int(row["translation_count"]) if row else 0,
        "api_request_count": int(row["api_request_count"]) if row else 0,
        "api_characters": int(row["api_characters"]) if row else 0,
        "last_translated_at": row["last_translated_at"].isoformat() if row and row["last_translated_at"] else None,
    }


@app.post("/audio/conversations/{conversation_id}/messages/{message_id}/translate")
async def audio_translate_message(
    conversation_id: str,
    message_id: str,
    body: MessageTranslationRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    try:
        cid = uuid.UUID(conversation_id)
        mid = uuid.UUID(message_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="মেসেজ পাওয়া যায়নি।")
    target = body.target_language.strip().lower()
    if target not in TRANSLATION_LANGUAGES:
        raise HTTPException(status_code=422, detail="এই ভাষায় অনুবাদ সমর্থিত নয়।")
    uid = uuid.UUID(current.user_id)

    async with pool.acquire() as connection:
        if not await audio_member(connection, cid, uid):
            raise HTTPException(status_code=404, detail="মেসেজ পাওয়া যায়নি।")
        message = await connection.fetchrow("""
            SELECT id, sender_id, body FROM public.mnfg_messages
            WHERE id=$1 AND conversation_id=$2
        """, mid, cid)
        if not message:
            raise HTTPException(status_code=404, detail="এই মেসেজ অনুবাদ করা যাবে না।")
        original = str(message["body"] or "")
        if original.startswith("MNFG_IMAGE:"):
            raise HTTPException(status_code=422, detail="শুধু লেখা মেসেজ অনুবাদ করা যায়।")
        skip_reason = translation_text_skip_reason(original, target)
        if skip_reason == "same_language":
            return {"skipped": True, "reason": skip_reason, "message": "এই মেসেজটি ইতিমধ্যে আপনার ভাষায় লেখা।"}
        if skip_reason:
            return {"skipped": True, "reason": skip_reason, "message": "এই ছোট লেখাটি অনুবাদের প্রয়োজন নেই।"}

        normalized = re.sub(r"\s+", " ", original.strip())
        text_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        lock_key = text_hash + ":" + target
        failure_status = None
        failure_detail = None
        result_data = None

        # Transaction-scoped advisory lock works with Supavisor transaction pooling.
        # Cache lookup, quota reservation and cache insert are serialized per text/language.
        async with connection.transaction():
            await connection.execute("SELECT pg_advisory_xact_lock(hashtext($1))", lock_key)
            cached = await connection.fetchrow("""
                SELECT source_language, translated_text
                FROM public.mnfg_message_translations
                WHERE text_hash=$1 AND target_language=$2
            """, text_hash, target)
            if cached:
                await record_translation_usage(connection, uid)
                result_data = {
                    "translated_text": cached["translated_text"],
                    "source_language": cached["source_language"],
                    "target_language": target,
                    "cached": True,
                }
            else:
                total_chars = len(normalized)
                daily = await connection.fetchrow("""
                    INSERT INTO public.mnfg_translation_daily_usage
                        (usage_date, api_request_count, api_characters)
                    VALUES ((NOW() AT TIME ZONE 'UTC')::date, 1, $1)
                    ON CONFLICT (usage_date) DO UPDATE SET
                        api_request_count = public.mnfg_translation_daily_usage.api_request_count + EXCLUDED.api_request_count,
                        api_characters = public.mnfg_translation_daily_usage.api_characters + EXCLUDED.api_characters
                    WHERE public.mnfg_translation_daily_usage.api_characters + EXCLUDED.api_characters <= $2
                    RETURNING api_characters
                """, total_chars, TRANSLATION_DAILY_CHARACTER_LIMIT)
                if not daily:
                    await record_translation_usage(connection, uid)
                    failure_status = 429
                    failure_detail = "আজকের ফ্রি অনুবাদ সীমা শেষ হয়েছে। পরে আবার চেষ্টা করুন।"
                else:
                    api_failed = False
                    try:
                        translated = await translate_with_gemini(http, normalized, target)
                    except HTTPException as error:
                        failure_status = error.status_code
                        failure_detail = str(error.detail)
                        api_failed = True

                    # Keep the existing daily accounting and per-user usage record.
                    await record_translation_usage(connection, uid, 1, total_chars)
                    if not api_failed:
                        await connection.execute("""
                            INSERT INTO public.mnfg_message_translations
                                (text_hash, target_language, source_language, original_text, translated_text)
                            VALUES ($1, $2, $3, $4, $5)
                            ON CONFLICT (text_hash, target_language) DO NOTHING
                        """, text_hash, target, None, normalized, translated)
                        saved = await connection.fetchrow("""
                            SELECT source_language, translated_text
                            FROM public.mnfg_message_translations
                            WHERE text_hash=$1 AND target_language=$2
                        """, text_hash, target)
                        result_data = {
                            "translated_text": saved["translated_text"],
                            "source_language": saved["source_language"],
                            "target_language": target,
                            "cached": False,
                        }

        if failure_status:
            raise HTTPException(status_code=failure_status, detail=failure_detail)
        return result_data



VOICE_TRANSLATION_FREE_DAILY_LIMIT = 5
VOICE_TRANSLATION_PAID_DAILY_LIMIT = 100
GROQ_WHISPER_MODEL = "whisper-large-v3-turbo"


def voice_translation_plan_enabled(user_id: uuid.UUID, is_paid_in_db: bool) -> bool:
    test_ids = {
        item.strip() for item in os.getenv("VOICE_TRANSLATION_TEST_PAID_USER_IDS", "").split(",")
        if item.strip()
    }
    test_override = str(user_id) in test_ids
    paid_switch = os.getenv("VOICE_TRANSLATION_PAID_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}
    return test_override or (paid_switch and is_paid_in_db)


@app.get("/audio/voice-translations/usage")
async def audio_voice_translation_usage(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        entitlement = await connection.fetchval(
            "SELECT is_paid FROM public.mnfg_voice_translation_entitlements WHERE user_id=$1", uid
        )
        paid = voice_translation_plan_enabled(uid, bool(entitlement))
        rows = await connection.fetchval("""
            SELECT COUNT(*) FROM public.mnfg_voice_translation_usage
            WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date
        """, uid)
    limit = VOICE_TRANSLATION_PAID_DAILY_LIMIT if paid else VOICE_TRANSLATION_FREE_DAILY_LIMIT
    return {"plan_tier": "paid" if paid else "free", "daily_limit": limit, "used_today": int(rows or 0), "remaining_today": max(0, limit-int(rows or 0))}


@app.post("/audio/conversations/{conversation_id}/voice/{voice_message_id}/translate")
async def audio_translate_voice_message(
    conversation_id: str,
    voice_message_id: str,
    body: MessageTranslationRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    try:
        cid, vid = uuid.UUID(conversation_id), uuid.UUID(voice_message_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="ভয়েস মেসেজ পাওয়া যায়নি।")
    target = body.target_language.strip().lower()
    if target not in TRANSLATION_LANGUAGES:
        raise HTTPException(status_code=422, detail="এই ভাষায় অনুবাদ সমর্থিত নয়।")
    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        if not await audio_member(connection, cid, uid):
            raise HTTPException(status_code=404, detail="ভয়েস মেসেজ পাওয়া যায়নি।")
        voice = await connection.fetchrow("""
            SELECT id, sender_id, storage_path, mime_type, duration_ms
            FROM public.mnfg_voice_messages WHERE id=$1 AND conversation_id=$2
        """, vid, cid)
        if not voice:
            raise HTTPException(status_code=404, detail="ভয়েস মেসেজ পাওয়া যায়নি।")
        if int(voice["duration_ms"] or 0) > 120000:
            raise HTTPException(status_code=422, detail="২ মিনিটের বেশি লম্বা ভয়েস অনুবাদ করা যাবে না।")
        entitlement = await connection.fetchval(
            "SELECT is_paid FROM public.mnfg_voice_translation_entitlements WHERE user_id=$1", uid
        )
        paid = voice_translation_plan_enabled(uid, bool(entitlement))
        limit = VOICE_TRANSLATION_PAID_DAILY_LIMIT if paid else VOICE_TRANSLATION_FREE_DAILY_LIMIT
        cached_voice = await connection.fetchrow("""
            SELECT original_text, translated_text, source_language
            FROM public.mnfg_voice_message_translations
            WHERE voice_message_id=$1 AND target_language=$2
        """, vid, target)
        transcript = await connection.fetchval(
            "SELECT original_text FROM public.mnfg_voice_transcripts WHERE voice_message_id=$1", vid
        )
        if cached_voice:
            # Cached translations still count once per user/message/day, but repeated
            # taps and reloads for that same message do not consume extra quota.
            async with connection.transaction():
                await connection.execute(
                    "SELECT pg_advisory_xact_lock(hashtext($1))",
                    f"voice:{uid}:{datetime.now(timezone.utc).date()}",
                )
                already_counted = await connection.fetchval("""
                    SELECT EXISTS(
                        SELECT 1 FROM public.mnfg_voice_translation_usage
                        WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date
                          AND voice_message_id=$2
                    )
                """, uid, vid)
                used = await connection.fetchval("""
                    SELECT COUNT(*) FROM public.mnfg_voice_translation_usage
                    WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date
                """, uid)
                if not already_counted and int(used or 0) >= limit:
                    raise HTTPException(
                        status_code=429,
                        detail="আজকের ৫টি ফ্রি ভয়েস অনুবাদ শেষ হয়েছে। আগামীকাল আবার চেষ্টা করুন।" if not paid
                        else "আজকের ১০০টি ভয়েস অনুবাদের সীমা শেষ হয়েছে। আগামীকাল আবার চেষ্টা করুন।",
                    )
                await connection.execute("""
                    INSERT INTO public.mnfg_voice_translation_usage(user_id,usage_date,voice_message_id,plan_tier)
                    VALUES($1,(NOW() AT TIME ZONE 'UTC')::date,$2,$3)
                    ON CONFLICT DO NOTHING
                """, uid, vid, "paid" if paid else "free")
            result = {"translated_text": cached_voice["translated_text"], "cached": True}
            if paid:
                result["original_text"] = cached_voice["original_text"]
            return {**result, "plan_tier": "paid" if paid else "free"}

        # Reserve one daily voice translation before any external API request.
        async with connection.transaction():
            await connection.execute(
                "SELECT pg_advisory_xact_lock(hashtext($1))", f"voice:{uid}:{datetime.now(timezone.utc).date()}"
            )
            already_counted = await connection.fetchval("""
                SELECT EXISTS(
                    SELECT 1 FROM public.mnfg_voice_translation_usage
                    WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date
                      AND voice_message_id=$2
                )
            """, uid, vid)
            used = await connection.fetchval("""
                SELECT COUNT(*) FROM public.mnfg_voice_translation_usage
                WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date
            """, uid)
            if not already_counted and int(used or 0) >= limit:
                raise HTTPException(
                    status_code=429,
                    detail="আজকের ৫টি ফ্রি ভয়েস অনুবাদ শেষ হয়েছে। আগামীকাল আবার চেষ্টা করুন।" if not paid
                    else "আজকের ১০০টি ভয়েস অনুবাদের সীমা শেষ হয়েছে। আগামীকাল আবার চেষ্টা করুন।",
                )
            await connection.execute("""
                INSERT INTO public.mnfg_voice_translation_usage(user_id,usage_date,voice_message_id,plan_tier)
                VALUES($1,(NOW() AT TIME ZONE 'UTC')::date,$2,$3)
                ON CONFLICT DO NOTHING
            """, uid, vid, "paid" if paid else "free")

        try:
            if not transcript:
                groq_key = os.getenv("GROQ_API_KEY", "").strip()
                if not groq_key:
                    raise HTTPException(status_code=503, detail="ভয়েস থেকে লেখা তৈরি করার সেবা এখন প্রস্তুত নয়। Render-এ GROQ_API_KEY বসান।")
                try:
                    playback_url = await voice_signed_url(http, settings, voice["storage_path"])
                    audio_response = await http.get(playback_url, timeout=30.0)
                    if audio_response.is_error:
                        raise HTTPException(status_code=502, detail="ভয়েস ফাইল আনা যায়নি। আবার চেষ্টা করুন।")
                    extension = {"audio/webm":"webm","audio/ogg":"ogg","audio/mp4":"m4a","audio/mpeg":"mp3","audio/wav":"wav","audio/aac":"aac"}.get(voice["mime_type"],"webm")
                    transcription_response = await http.post(
                        "https://api.groq.com/openai/v1/audio/transcriptions",
                        headers={"Authorization": f"Bearer {groq_key}"},
                        data={"model": GROQ_WHISPER_MODEL, "response_format": "json", "temperature": "0"},
                        files={"file": (f"voice.{extension}", audio_response.content, voice["mime_type"])},
                        timeout=60.0,
                    )
                except httpx.HTTPError:
                    raise HTTPException(status_code=503, detail="ভয়েস থেকে লেখা তৈরির সেবা সাময়িকভাবে পাওয়া যাচ্ছে না।")
                if transcription_response.status_code == 401:
                    raise HTTPException(status_code=503, detail="Groq API Key সঠিক নয়। Render-এর GROQ_API_KEY পরীক্ষা করুন।")
                if transcription_response.status_code == 429:
                    raise HTTPException(status_code=429, detail="Groq-এর ফ্রি ভয়েস প্রসেসিং সীমা আপাতত শেষ। পরে আবার চেষ্টা করুন।")
                if transcription_response.is_error:
                    logger.warning("Groq transcription failed with status %s", transcription_response.status_code)
                    raise HTTPException(status_code=502, detail="ভয়েস থেকে লেখা তৈরি করা যায়নি। পরে আবার চেষ্টা করুন।")
                try:
                    payload = transcription_response.json()
                except ValueError:
                    raise HTTPException(status_code=502, detail="Groq থেকে সঠিক লেখা পাওয়া যায়নি। আবার চেষ্টা করুন।")
                transcript = str(payload.get("text") or "").strip()
                if not transcript:
                    raise HTTPException(status_code=422, detail="ভয়েসে বোঝার মতো কথা পাওয়া যায়নি।")
                async with pool.acquire() as connection:
                    await connection.execute("""
                        INSERT INTO public.mnfg_voice_transcripts(voice_message_id,conversation_id,original_text)
                        VALUES($1,$2,$3) ON CONFLICT(voice_message_id) DO NOTHING
                    """, vid, cid, transcript)
                    transcript = await connection.fetchval(
                        "SELECT original_text FROM public.mnfg_voice_transcripts WHERE voice_message_id=$1", vid
                    )

            normalized = re.sub(r"\s+", " ", transcript.strip())
            text_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            translated = None
            source_language = None
            async with pool.acquire() as connection:
                async with connection.transaction():
                    await connection.execute("SELECT pg_advisory_xact_lock(hashtext($1))", text_hash+":"+target)
                    shared = await connection.fetchrow("""
                        SELECT source_language,translated_text FROM public.mnfg_message_translations
                        WHERE text_hash=$1 AND target_language=$2
                    """, text_hash, target)
                    if shared:
                        translated, source_language = shared["translated_text"], shared["source_language"]
                    else:
                        chars = len(normalized)
                        reserved = await connection.fetchrow("""
                            INSERT INTO public.mnfg_translation_daily_usage(usage_date,api_request_count,api_characters)
                            VALUES((NOW() AT TIME ZONE 'UTC')::date,1,$1)
                            ON CONFLICT(usage_date) DO UPDATE SET
                              api_request_count=public.mnfg_translation_daily_usage.api_request_count+EXCLUDED.api_request_count,
                              api_characters=public.mnfg_translation_daily_usage.api_characters+EXCLUDED.api_characters
                            WHERE public.mnfg_translation_daily_usage.api_characters+EXCLUDED.api_characters <= $2
                            RETURNING api_characters
                        """,chars,TRANSLATION_DAILY_CHARACTER_LIMIT)
                        if not reserved:
                            raise HTTPException(status_code=429,detail="আজকের ফ্রি লেখা-অনুবাদ সেবা সীমা শেষ হয়েছে।")
                        translated = await translate_with_gemini(http, normalized, target)
                        await connection.execute("""
                            INSERT INTO public.mnfg_message_translations(text_hash,target_language,source_language,original_text,translated_text)
                            VALUES($1,$2,$3,$4,$5) ON CONFLICT(text_hash,target_language) DO NOTHING
                        """,text_hash,target,None,normalized,translated)
                        shared=await connection.fetchrow("""
                            SELECT source_language,translated_text FROM public.mnfg_message_translations
                            WHERE text_hash=$1 AND target_language=$2
                        """,text_hash,target)
                        translated,source_language=shared["translated_text"],shared["source_language"]
            async with pool.acquire() as connection:
                await connection.execute("""
                    INSERT INTO public.mnfg_voice_message_translations
                      (voice_message_id,target_language,original_text,translated_text,source_language)
                    VALUES($1,$2,$3,$4,$5) ON CONFLICT(voice_message_id,target_language) DO NOTHING
                """,vid,target,normalized,translated,source_language)
                saved=await connection.fetchrow("""
                    SELECT original_text,translated_text FROM public.mnfg_voice_message_translations
                    WHERE voice_message_id=$1 AND target_language=$2
                """,vid,target)
            result={"translated_text":saved["translated_text"],"cached":False,"plan_tier":"paid" if paid else "free"}
            if paid:
                result["original_text"]=saved["original_text"]
            return result
        except Exception:
            # Failed first attempts do not consume quota; keep an earlier successful
            # count if this user already translated the same voice into another language.
            if not already_counted:
                async with pool.acquire() as connection:
                    await connection.execute("""
                        DELETE FROM public.mnfg_voice_translation_usage
                        WHERE user_id=$1 AND usage_date=(NOW() AT TIME ZONE 'UTC')::date AND voice_message_id=$2
                    """,uid,vid)
            raise


@app.post("/audio/conversations/{conversation_id}/messages",status_code=201)
async def audio_send_message(
    conversation_id: str,
    body: MessageCreateRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try: cid=uuid.UUID(conversation_id)
    except ValueError: raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
    message=body.body.strip()
    if not message: raise HTTPException(status_code=422,detail="Message খালি রাখা যাবে না।")
    async with pool.acquire() as c:
        async with c.transaction():
            if not await audio_member(c,cid,uuid.UUID(current.user_id)):
                raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
            row=await c.fetchrow("""
                INSERT INTO public.mnfg_messages(conversation_id,sender_id,body)
                VALUES($1,$2,$3) RETURNING id,sender_id,body,created_at
            """,cid,uuid.UUID(current.user_id),message)
            await c.execute("UPDATE public.mnfg_conversations SET updated_at=now() WHERE id=$1",cid)
            recipient=await c.fetchval(
                "SELECT user_id FROM public.mnfg_conversation_members WHERE conversation_id=$1 AND user_id<>$2 LIMIT 1",
                cid, uuid.UUID(current.user_id)
            )
    if recipient:
        settings=get_settings()
        await send_web_push(
            pool, settings, recipient,
            {"title":"নতুন MNFG Message","body":"আপনার নতুন মেসেজ এসেছে।","url":"audio.html","tag":"mnfg-chat-"+str(cid)}
        )
    return {"message":dict(row)}


@app.post("/audio/conversations/{conversation_id}/image", status_code=201)
async def audio_upload_image_message(
    conversation_id: str,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    try:
        cid=uuid.UUID(conversation_id)
    except ValueError:
        raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
    mime_type=request.headers.get("content-type","").split(";",1)[0].strip().lower()
    extensions={"image/jpeg":"jpg","image/png":"png","image/webp":"webp","image/gif":"gif"}
    if mime_type not in extensions:
        raise HTTPException(status_code=415,detail="শুধু JPG, PNG, WebP বা GIF ছবি পাঠানো যাবে।")
    content=await request.body()
    if not content or len(content)>POST_IMAGE_MAX_BYTES:
        raise HTTPException(status_code=413,detail="ছবির আকার সর্বোচ্চ ৫ MB হতে পারবে।")
    uid=uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        if not await audio_member(connection,cid,uid):
            raise HTTPException(status_code=404,detail="Chat পাওয়া যায়নি।")
    storage_path=f"audio-chat/{cid}/{uid}/{uuid.uuid4()}.{extensions[mime_type]}"
    encoded_path=quote(storage_path,safe="/")
    try:
        response=await http.post(
            f"{settings.supabase_url}/storage/v1/object/{POST_IMAGES_BUCKET}/{encoded_path}",
            headers=supabase_admin_headers(
                settings,
                {"Content-Type": mime_type, "x-upsert": "false"},
            ),
            content=content,
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503,detail="ছবি Storage-এ পাঠানো যাচ্ছে না।")
    if response.is_error:
        try:
            storage_error = response.json()
            storage_reason = (
                storage_error.get("message")
                or storage_error.get("error_description")
                or storage_error.get("error")
                or response.text
            )
        except ValueError:
            storage_reason = response.text
        storage_reason = str(storage_reason or response.reason_phrase).strip()[:350]
        logger.error(
            "Audio image upload failed: Storage HTTP %s: %s",
            response.status_code,
            storage_reason,
        )
        raise HTTPException(
            status_code=502,
            detail=f"Supabase Storage error (HTTP {response.status_code}): {storage_reason or 'No error detail returned'}",
        )
    try:
        async with pool.acquire() as connection:
            async with connection.transaction():
                row=await connection.fetchrow("""
                    INSERT INTO public.mnfg_messages(conversation_id,sender_id,body)
                    VALUES($1,$2,$3) RETURNING id,sender_id,body,created_at
                """,cid,uid,"MNFG_IMAGE:"+storage_path)
                await connection.execute("UPDATE public.mnfg_conversations SET updated_at=now() WHERE id=$1",cid)
                recipient=await connection.fetchval(
                    "SELECT user_id FROM public.mnfg_conversation_members WHERE conversation_id=$1 AND user_id<>$2 LIMIT 1",cid,uid
                )
    except Exception:
        try:
            await http.delete(f"{settings.supabase_url}/storage/v1/object/{POST_IMAGES_BUCKET}/{encoded_path}",headers=supabase_admin_headers(settings))
        except httpx.HTTPError:
            logger.exception("Could not clean up orphaned audio image.")
        raise
    if recipient:
        await send_web_push(pool,settings,recipient,{"title":"নতুন MNFG Message","body":"আপনার কাছে একটি ছবি এসেছে।","url":"audio.html","tag":"mnfg-chat-"+str(cid)})
    result=dict(row)
    result["image_url"]=await post_image_signed_url(http,settings,storage_path)
    result["body"]=""
    return {"message":result}


@app.get("/audio/ice")
async def audio_ice_servers(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
):
    # A public STUN server helps discover direct network paths. Production
    # networks commonly require a TURN relay; configure AUDIO_TURN_SERVERS
    # in Render as a JSON array of RTCIceServer objects.
    servers=[{"urls":["stun:stun.l.google.com:19302"]}]
    raw=os.getenv("AUDIO_TURN_SERVERS","").strip()
    if raw:
        try:
            extra=json.loads(raw)
            if isinstance(extra,list):
                servers.extend(x for x in extra if isinstance(x,dict) and x.get("urls"))
        except ValueError:
            logger.error("AUDIO_TURN_SERVERS is not valid JSON; using STUN only.")
    return {"iceServers":servers,"turn_configured":len(servers)>1}


@app.post("/audio/calls",status_code=201)
async def audio_start_call(
    body: CallCreateRequest,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
):
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > 65536:
        logger.warning("AUDIO_CALL_CREATE_REJECTED reason=body_too_large content_length=%s", content_length)
        raise HTTPException(status_code=413, detail="কলের SDP অনুরোধ ৬৪ KB সীমা অতিক্রম করেছে।")

    stage = "validate_request"
    call = None
    try:
        try:
            callee = uuid.UUID(body.callee_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="Invalid contact.")

        caller = uuid.UUID(current.user_id)
        if callee == caller:
            raise HTTPException(status_code=400, detail="নিজেকে কল করা যাবে না।")

        stage = "database_transaction"
        async with pool.acquire() as c:
            async with c.transaction():
                lock_ids = sorted((str(caller), str(callee)))
                for lock_id in lock_ids:
                    await c.execute("SELECT pg_advisory_xact_lock(hashtext($1::text), 0)", lock_id)

                # Expire abandoned calls opportunistically before active-call checks.
                await c.execute("""
                    UPDATE public.mnfg_calls
                    SET status='missed',ended_at=COALESCE(ended_at,now()),updated_at=now()
                    WHERE status='ringing' AND created_at < now()-interval '60 seconds'
                      AND (caller_id=ANY($1::uuid[]) OR callee_id=ANY($1::uuid[]))
                """, [caller, callee])
                await c.execute("""
                    UPDATE public.mnfg_calls
                    SET status='ended',ended_at=COALESCE(ended_at,now()),updated_at=now(),
                        duration_seconds=CASE WHEN answered_at IS NOT NULL
                          THEN GREATEST(0,FLOOR(EXTRACT(EPOCH FROM (now()-answered_at)))::integer)
                          ELSE duration_seconds END
                    WHERE status='accepted' AND updated_at < now()-interval '2 minutes'
                      AND (caller_id=ANY($1::uuid[]) OR callee_id=ANY($1::uuid[]))
                """, [caller, callee])

                conversation = await c.fetchval("""
                    SELECT a.conversation_id FROM public.mnfg_conversation_members a
                    JOIN public.mnfg_conversation_members b ON b.conversation_id=a.conversation_id
                    WHERE a.user_id=$1 AND b.user_id=$2 LIMIT 1
                """, caller, callee)
                if not conversation:
                    raise HTTPException(status_code=403, detail="আগে Chat শুরু করুন।")

                retry_call = await c.fetchrow("""
                    SELECT id,status,created_at,call_type FROM public.mnfg_calls
                    WHERE caller_id=$1 AND callee_id=$2 AND status IN ('ringing','accepted')
                      AND call_type=$4 AND offer=$3::jsonb
                    ORDER BY created_at DESC LIMIT 1
                """, caller, callee, json.dumps(body.offer), body.call_type)
                if retry_call:
                    return {"call": dict(retry_call)}

                active = await c.fetchval("""
                    SELECT EXISTS(
                        SELECT 1 FROM public.mnfg_calls
                        WHERE status IN ('ringing','accepted')
                          AND (caller_id=ANY($1::uuid[]) OR callee_id=ANY($1::uuid[]))
                    )
                """, [caller, callee])
                if active:
                    raise HTTPException(status_code=409, detail="আপনার একটি Call ইতিমধ্যে চলছে।")

                stage = "insert_call"
                call = await c.fetchrow("""
                    INSERT INTO public.mnfg_calls(conversation_id,caller_id,callee_id,call_type,offer)
                    VALUES($1,$2,$3,$4,$5::jsonb) RETURNING id,status,created_at,call_type
                """, conversation, caller, callee, body.call_type, json.dumps(body.offer))

                stage = "load_caller_profile"
                caller_name = await c.fetchval(
                    "SELECT COALESCE(NULLIF(raw_user_meta_data->>'full_name',''),'MNFG User') FROM auth.users WHERE id=$1",
                    caller,
                )

        # Push is best-effort. A push/provider/subscription-query failure
        # cannot turn a committed call into an HTTP 500 response.
        stage = "push_notification"
        try:
            delivered = await send_web_push(
                pool, settings, callee,
                {
                    "title": "Incoming Video Call" if body.call_type == "video" else "Incoming Audio Call",
                    "body": f"{caller_name or 'MNFG User'} আপনাকে {'ভিডিও' if body.call_type == 'video' else 'অডিও'} কল দিচ্ছেন।",
                    "caller_name": caller_name or "MNFG User",
                    "call_id": str(call["id"]),
                    "url": "audio.html?call_id=" + str(call["id"]),
                    "tag": "mnfg-call-" + str(call["id"]),
                },
            )
            logger.info("AUDIO_CALL_PUSH_RESULT call_id=%s delivered=%s", call["id"], delivered)
        except Exception as push_error:
            logger.exception(
                "AUDIO_CALL_PUSH_NONFATAL call_id=%s error_type=%s",
                call["id"], type(push_error).__name__,
            )

        stage = "build_call_response"
        return {"call": dict(call)}

    except HTTPException:
        raise
    except Exception as exc:
        error_type = type(exc).__name__
        error_message = str(exc).replace("\n", " ").strip()[:500] or "No exception message"
        call_id = str(call["id"]) if call is not None else None
        logger.exception(
            "AUDIO_CALL_CREATE_FAILED stage=%s call_id=%s error_type=%s",
            stage, call_id or "-", error_type,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error_type": error_type,
                "message": error_message,
                "stage": stage,
                "call_id": call_id,
            },
        ) from exc


@app.get("/audio/calls")
async def audio_poll_calls(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    since: str | None = None,
):
    uid=uuid.UUID(current.user_id)
    async with pool.acquire() as c:
        # Expire unanswered and abandoned calls even when a client has stopped polling.
        await c.execute("""
            UPDATE public.mnfg_calls
            SET status='missed', ended_at=COALESCE(ended_at,now()), updated_at=now()
            WHERE status='ringing' AND created_at < now()-interval '60 seconds'
        """)
        await c.execute("""
            UPDATE public.mnfg_calls
            SET status='ended',ended_at=COALESCE(ended_at,now()),updated_at=now(),
                duration_seconds=CASE WHEN answered_at IS NOT NULL
                  THEN GREATEST(0,FLOOR(EXTRACT(EPOCH FROM (now()-answered_at)))::integer)
                  ELSE duration_seconds END
            WHERE status='accepted' AND updated_at < now()-interval '2 minutes'
        """)
        rows=await c.fetch("""
            SELECT id,conversation_id,caller_id,callee_id,status,call_type,offer,answer,
                   caller_candidate,callee_candidate,created_at,updated_at
            FROM public.mnfg_calls
            WHERE (caller_id=$1 OR callee_id=$1)
              AND updated_at>COALESCE($2::timestamptz,now()-interval '1 day')
            ORDER BY created_at DESC LIMIT 30
        """,uid,since)
    calls=[]
    for row in rows:
        item=dict(row)
        for key in ("offer","answer","caller_candidate","callee_candidate"):
            if isinstance(item.get(key),str):
                try: item[key]=json.loads(item[key])
                except ValueError: item[key]=[] if key.endswith("candidate") else None
        calls.append(item)
    return {"calls":calls}


@app.get("/audio/call-history")
async def audio_call_history(
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    uid=uuid.UUID(current.user_id)
    async with pool.acquire() as c:
        await c.execute("""
            UPDATE public.mnfg_calls
            SET status='missed', ended_at=COALESCE(ended_at,now()), updated_at=now()
            WHERE status='ringing' AND created_at < now()-interval '60 seconds'
        """)
        rows=await c.fetch("""
            SELECT mc.id, mc.conversation_id, mc.caller_id, mc.callee_id, mc.status, mc.call_type,
                   mc.created_at, mc.answered_at, mc.ended_at,
                   mc.duration_seconds,
                   COALESCE(u.raw_user_meta_data->>'full_name','MNFG User') AS other_name
            FROM public.mnfg_calls mc
            JOIN auth.users u ON u.id=CASE WHEN mc.caller_id=$1 THEN mc.callee_id ELSE mc.caller_id END
            WHERE mc.caller_id=$1 OR mc.callee_id=$1
            ORDER BY mc.created_at DESC
        """,uid)
    return {"calls":[dict(row) for row in rows]}


@app.patch("/audio/calls/{call_id}")
async def audio_update_call(
    call_id: str,
    body: CallUpdateRequest,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    stage = "validate_call_id"
    try:
        try:
            cid = uuid.UUID(call_id)
        except ValueError:
            raise HTTPException(status_code=404, detail="Call পাওয়া যায়নি।")
        uid = uuid.UUID(current.user_id)

        stage = "load_call_record"
        async with pool.acquire() as c:
            async with c.transaction():
                row = await c.fetchrow(
                    "SELECT * FROM public.mnfg_calls WHERE id=$1 FOR UPDATE", cid
                )
                if not row or uid not in (row["caller_id"], row["callee_id"]):
                    raise HTTPException(status_code=404, detail="Call পাওয়া যায়নি।")
                caller_side = uid == row["caller_id"]

                if body.status:
                    stage = "update_call_status"
                    allowed = (
                        (body.status == "accepted" and not caller_side and row["status"] == "ringing")
                        or (body.status == "rejected" and not caller_side and row["status"] == "ringing")
                        or (body.status == "missed" and caller_side and row["status"] == "ringing")
                        or (body.status == "ended" and row["status"] in ("ringing", "accepted"))
                    )
                    if not allowed:
                        raise HTTPException(status_code=409, detail="Call state পরিবর্তন করা যাচ্ছে না।")
                    await c.execute(
                        """
                        UPDATE public.mnfg_calls
                        SET status=$2,
                            ended_at=CASE WHEN $2 IN ('ended','rejected','missed') THEN COALESCE(ended_at,now()) ELSE ended_at END,
                            duration_seconds=CASE WHEN $2 IN ('ended','missed') AND answered_at IS NOT NULL
                              THEN GREATEST(0,FLOOR(EXTRACT(EPOCH FROM (now()-answered_at)))::integer)
                              ELSE duration_seconds END,
                            updated_at=now()
                        WHERE id=$1
                        """,
                        cid, body.status,
                    )

                if body.answer is not None:
                    stage = "store_call_answer"
                    if caller_side:
                        raise HTTPException(status_code=409, detail="Call answer গ্রহণ করা যাচ্ছে না।")
                    answer_json = json.dumps(body.answer, separators=(",", ":"))
                    answer_bytes = len(answer_json.encode("utf-8"))
                    if answer_bytes > 65536:
                        raise HTTPException(status_code=413, detail="Call answer ৬৪ KB-এর বেশি।")
                    if row["status"] == "ringing":
                        await c.execute(
                            """
                            UPDATE public.mnfg_calls
                            SET answer=$2::jsonb,status='accepted',
                                answered_at=COALESCE(answered_at,now()),updated_at=now()
                            WHERE id=$1
                            """,
                            cid, answer_json,
                        )
                        logger.info("Audio call answer stored call_id=%s payload_bytes=%s", cid, answer_bytes)
                    elif row["status"] == "accepted" and row["answer"] is not None:
                        existing_answer = row["answer"]
                        if isinstance(existing_answer, str):
                            try:
                                existing_answer = json.loads(existing_answer)
                            except ValueError:
                                existing_answer = None
                        if existing_answer != body.answer:
                            raise HTTPException(status_code=409, detail="এই কলের Answer আগেই সংরক্ষিত হয়েছে।")
                        logger.info("Audio call answer retry confirmed call_id=%s payload_bytes=%s", cid, answer_bytes)
                    else:
                        raise HTTPException(status_code=409, detail="Call answer গ্রহণ করা যাচ্ছে না।")

                if body.heartbeat and row["status"] == "accepted":
                    stage = "update_call_heartbeat"
                    await c.execute(
                        "UPDATE public.mnfg_calls SET updated_at=now() WHERE id=$1 AND status='accepted'",
                        cid,
                    )

                if body.candidate is not None:
                    stage = "store_ice_candidate"
                    column = "caller_candidate" if caller_side else "callee_candidate"
                    await c.execute(
                        f"UPDATE public.mnfg_calls SET {column}={column} || $2::jsonb,updated_at=now() WHERE id=$1",
                        cid, json.dumps([body.candidate]),
                    )

                stage = "build_call_response"
                updated = await c.fetchrow(
                    "SELECT id,status,answer,caller_candidate,callee_candidate,updated_at FROM public.mnfg_calls WHERE id=$1",
                    cid,
                )

        result = dict(updated)
        for key in ("answer", "caller_candidate", "callee_candidate"):
            if isinstance(result.get(key), str):
                try:
                    result[key] = json.loads(result[key])
                except ValueError:
                    result[key] = [] if key.endswith("candidate") else None
        return {"call": result}

    except HTTPException:
        raise
    except Exception as exc:
        error_type = type(exc).__name__
        error_message = str(exc).replace("\\n", " ").strip()[:500] or "No exception message"
        logger.exception(
            "AUDIO_CALL_UPDATE_FAILED stage=%s call_id=%s error_type=%s",
            stage, call_id, error_type,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error_type": error_type,
                "message": error_message,
                "stage": stage,
                "call_id": call_id,
            },
        ) from exc


# ---------------------------------------------------------------------------
# MNFG Audio: private voice-message storage and playback
# ---------------------------------------------------------------------------

VOICE_BUCKET = "mnfg-voice-messages"
VOICE_MAX_BYTES = 10 * 1024 * 1024
VOICE_ALLOWED_MIME = {"audio/webm", "audio/ogg", "audio/mp4", "audio/mpeg", "audio/wav", "audio/aac"}


async def voice_signed_url(http: httpx.AsyncClient, settings: Settings, storage_path: str) -> str:
    encoded_path = quote(storage_path, safe="/")
    try:
        response = await http.post(
            f"{settings.supabase_url}/storage/v1/object/sign/{VOICE_BUCKET}/{encoded_path}",
            headers=supabase_admin_headers(
                settings,
                {"Content-Type": "application/json"},
            ),
            json={"expiresIn": 3600},
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Voice storage is temporarily unavailable.")
    if response.is_error:
        logger.error("Voice signed URL request failed: %s", response.status_code)
        raise HTTPException(status_code=502, detail="Voice playback link could not be created.")
    data = response.json()
    signed = data.get("signedURL") or data.get("signedUrl")
    if not signed:
        raise HTTPException(status_code=502, detail="Voice playback link could not be created.")
    if signed.startswith("http://") or signed.startswith("https://"):
        return signed
    return f"{settings.supabase_url}/storage/v1{signed if signed.startswith('/') else '/' + signed}"


@app.post("/audio/conversations/{conversation_id}/voice", status_code=201)
async def audio_upload_voice_message(
    conversation_id: str,
    request: Request,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
    duration_ms: int = Query(..., ge=1, le=120000),
):
    try:
        cid = uuid.UUID(conversation_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Chat পাওয়া যায়নি।")

    mime_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if mime_type not in VOICE_ALLOWED_MIME:
        raise HTTPException(status_code=415, detail="এই Audio format সমর্থিত নয়।")
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > VOICE_MAX_BYTES:
                raise HTTPException(status_code=413, detail="Voice Message সর্বোচ্চ 10 MB হতে পারবে।")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid content length.")
    audio_bytes = await request.body()
    if not audio_bytes or len(audio_bytes) > VOICE_MAX_BYTES:
        raise HTTPException(status_code=413, detail="Voice Message সর্বোচ্চ 10 MB হতে পারবে।")

    uid = uuid.UUID(current.user_id)
    async with pool.acquire() as connection:
        if not await audio_member(connection, cid, uid):
            raise HTTPException(status_code=404, detail="Chat পাওয়া যায়নি।")

    extension = {
        "audio/webm": "webm", "audio/ogg": "ogg", "audio/mp4": "m4a",
        "audio/mpeg": "mp3", "audio/wav": "wav", "audio/aac": "aac",
    }[mime_type]
    storage_path = f"{cid}/{uid}/{uuid.uuid4()}.{extension}"
    encoded_path = quote(storage_path, safe="/")
    try:
        response = await http.post(
            f"{settings.supabase_url}/storage/v1/object/{VOICE_BUCKET}/{encoded_path}",
            headers=supabase_admin_headers(
                settings,
                {"Content-Type": mime_type, "x-upsert": "false"},
            ),
            content=audio_bytes,
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Voice storage is temporarily unavailable.")
    if response.is_error:
        logger.error("Voice upload failed: %s", response.status_code)
        raise HTTPException(status_code=502, detail="Voice Message upload failed.")

    try:
        async with pool.acquire() as connection:
            row = await connection.fetchrow("""
                INSERT INTO public.mnfg_voice_messages
                    (conversation_id,sender_id,storage_path,mime_type,duration_ms,file_size_bytes)
                VALUES ($1,$2,$3,$4,$5,$6)
                RETURNING id,conversation_id,sender_id,mime_type,duration_ms,file_size_bytes,created_at
            """, cid, uid, storage_path, mime_type, duration_ms, len(audio_bytes))
            await connection.execute(
                "UPDATE public.mnfg_conversations SET updated_at=now() WHERE id=$1", cid
            )
    except Exception:
        # Avoid leaving an unreferenced private object if metadata insertion fails.
        try:
            await http.delete(
                f"{settings.supabase_url}/storage/v1/object/{VOICE_BUCKET}/{encoded_path}",
                headers=supabase_admin_headers(settings),
            )
        except httpx.HTTPError:
            logger.exception("Could not clean up orphaned voice object.")
        raise

    result = dict(row)
    return {"voice_message": result}


@app.get("/audio/conversations/{conversation_id}/voice")
async def audio_list_voice_messages(
    conversation_id: str,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
    voice_message_id: str | None = None,
):
    try:
        cid = uuid.UUID(conversation_id)
        voice_uuid = uuid.UUID(voice_message_id) if voice_message_id else None
    except ValueError:
        raise HTTPException(status_code=404, detail="Chat বা Voice Message পাওয়া যায়নি।")
    async with pool.acquire() as connection:
        if not await audio_member(connection, cid, uuid.UUID(current.user_id)):
            raise HTTPException(status_code=404, detail="Chat পাওয়া যায়নি।")
        rows = await connection.fetch("""
            SELECT id,conversation_id,sender_id,storage_path,mime_type,
                   duration_ms,file_size_bytes,created_at
            FROM public.mnfg_voice_messages
            WHERE conversation_id=$1 AND ($2::uuid IS NULL OR id=$2)
            ORDER BY created_at ASC LIMIT 100
        """, cid, voice_uuid)
    messages = []
    for row in rows:
        item = dict(row)
        item.pop("storage_path")
        messages.append(item)
    return {"voice_messages": messages}


@app.get("/audio/conversations/{conversation_id}/voice/{voice_message_id}/playback")
async def audio_play_voice_message(
    conversation_id: str,
    voice_message_id: str,
    current: Annotated[CurrentSession, Depends(get_completed_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    try:
        cid = uuid.UUID(conversation_id)
        voice_uuid = uuid.UUID(voice_message_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Voice Message পাওয়া যায়নি।")
    async with pool.acquire() as connection:
        if not await audio_member(connection, cid, uuid.UUID(current.user_id)):
            raise HTTPException(status_code=404, detail="Voice Message পাওয়া যায়নি।")
        row = await connection.fetchrow(
            "SELECT storage_path, mime_type FROM public.mnfg_voice_messages WHERE id=$1 AND conversation_id=$2",
            voice_uuid, cid,
        )
    if not row:
        raise HTTPException(status_code=404, detail="Voice Message পাওয়া যায়নি।")
    playback_url = await voice_signed_url(http, settings, row["storage_path"])
    try:
        audio_response = await http.get(playback_url)
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Voice playback সাময়িকভাবে unavailable।")
    if audio_response.is_error:
        raise HTTPException(status_code=502, detail="Voice playback লোড করা যায়নি।")
    return Response(content=audio_response.content, media_type=row["mime_type"], headers={
        "Content-Disposition": "inline", "Cache-Control": "no-store, private, max-age=0",
        "Pragma": "no-cache", "X-Content-Type-Options": "nosniff", "Accept-Ranges": "none",
    })


# MNFG text-only posts API
# ---------------------------------------------------------------------------

@app.post("/posts/image-upload", status_code=201)
async def upload_post_image(
    request: Request,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
    if content_type != "image/webp":
        raise HTTPException(status_code=415, detail="ছবিটি WebP ফরম্যাটে পাঠাতে হবে।")

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > POST_IMAGE_MAX_BYTES:
                raise HTTPException(status_code=413, detail="ছবির আকার ৫ MB-এর বেশি।")
        except ValueError:
            raise HTTPException(status_code=400, detail="ছবির তথ্য সঠিক নয়।")

    chunks = bytearray()
    async for chunk in request.stream():
        chunks.extend(chunk)
        if len(chunks) > POST_IMAGE_MAX_BYTES:
            raise HTTPException(status_code=413, detail="ছবির আকার ৫ MB-এর বেশি।")

    image_bytes = bytes(chunks)
    if len(image_bytes) < 16 or image_bytes[:4] != b"RIFF" or image_bytes[8:12] != b"WEBP":
        raise HTTPException(status_code=415, detail="সঠিক WebP ছবি নির্বাচন করুন।")

    image_path = f"{current.user_id}/{uuid.uuid4().hex}.webp"
    storage_url = (
        f"{settings.supabase_url}/storage/v1/object/"
        f"{POST_IMAGES_BUCKET}/{quote(image_path, safe='/')}"
    )
    try:
        response = await http.post(
            storage_url,
            headers={
                **supabase_headers(settings, admin=True),
                "Content-Type": "image/webp",
                "x-upsert": "false",
            },
            content=image_bytes,
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="ছবি আপলোড করা যায়নি। আবার চেষ্টা করুন。")

    if response.is_error:
        logger.error("Post image upload failed with Storage HTTP %s", response.status_code)
        raise HTTPException(status_code=502, detail="ছবি আপলোড করা যায়নি। আবার চেষ্টা করুন।")

    return {"image_path": image_path}


@app.post("/posts", status_code=201)
async def create_post(
    body: PostCreateRequest,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    content = (body.content or "").strip()
    image_path = (body.image_path or "").strip() or None
    if not content and not image_path:
        raise HTTPException(status_code=422, detail="লেখা অথবা একটি ছবি যোগ করুন।")
    if len(content) > 5000:
        raise HTTPException(status_code=422, detail="পোস্ট সর্বোচ্চ ৫০০০ অক্ষরের হতে পারবে।")
    if image_path and not re.fullmatch(
        rf"{re.escape(current.user_id)}/[0-9a-f]{{32}}\.webp",
        image_path,
    ):
        raise HTTPException(status_code=422, detail="ছবির তথ্য সঠিক নয়।")

    image_url = (
        await post_image_signed_url(http, settings, image_path)
        if image_path else None
    )

    async with pool.acquire() as connection:
        row = await connection.fetchrow(
            """
            INSERT INTO public.mnfg_posts (user_id, content, image_path)
            VALUES ($1, $2, $3)
            RETURNING id, user_id, content, image_path, created_at
            """,
            uuid.UUID(current.user_id),
            content or None,
            image_path,
        )
        author = await connection.fetchrow(
            """
            SELECT
                COALESCE(NULLIF(raw_user_meta_data->>'full_name', ''), 'MNFG User') AS author_name,
                NULLIF(raw_user_meta_data->>'profile_photo', '') AS profile_photo
            FROM auth.users
            WHERE id = $1
            """,
            uuid.UUID(current.user_id),
        )

    return {
        "post": {
            "id": str(row["id"]),
            "user_id": str(row["user_id"]),
            "content": row["content"],
            "image_path": row["image_path"],
            "image_url": image_url,
            "created_at": row["created_at"],
            "author_name": author["author_name"] if author else "MNFG User",
            "profile_photo": author["profile_photo"] if author else None,
            "is_own": True,
        }
    }


@app.get("/posts/feed")
async def get_posts_feed(
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
    limit: int = Query(default=20, ge=1, le=50),
    offset: int = Query(default=0, ge=0),
    post_id: str | None = None,
):
    try:
        target_post_id = uuid.UUID(post_id) if post_id else None
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT
                p.id,
                p.user_id,
                p.content,
                p.image_path,
                p.created_at,
                COALESCE(NULLIF(u.raw_user_meta_data->>'full_name', ''), 'MNFG User') AS author_name,
                NULLIF(u.raw_user_meta_data->>'profile_photo', '') AS profile_photo,
                (SELECT COUNT(*) FROM public.mnfg_post_likes AS l WHERE l.post_id = p.id)::BIGINT AS like_count,
                EXISTS (
                    SELECT 1 FROM public.mnfg_post_likes AS mine
                    WHERE mine.post_id = p.id AND mine.user_id = $3
                ) AS is_liked,
                (SELECT COUNT(*) FROM public.mnfg_post_hearts AS h WHERE h.post_id = p.id)::BIGINT AS heart_count,
                EXISTS (
                    SELECT 1 FROM public.mnfg_post_hearts AS mine
                    WHERE mine.post_id = p.id AND mine.user_id = $3
                ) AS is_hearted,
                (SELECT COUNT(*) FROM public.mnfg_post_comments AS c WHERE c.post_id = p.id)::BIGINT AS comment_count
            FROM public.mnfg_posts AS p
            JOIN auth.users AS u ON u.id = p.user_id
            WHERE ($4::uuid IS NULL OR p.id = $4)
            ORDER BY p.created_at DESC, p.id DESC
            LIMIT $1 OFFSET $2
            """,
            limit + 1,
            offset,
            uuid.UUID(current.user_id),
            target_post_id,
        )

    has_more = len(rows) > limit
    posts = []
    for row in rows[:limit]:
        image_url = (
            await post_image_signed_url(http, settings, row["image_path"])
            if row["image_path"] else None
        )
        posts.append({
            "id": str(row["id"]),
            "user_id": str(row["user_id"]),
            "content": row["content"],
            "image_path": row["image_path"],
            "image_url": image_url,
            "created_at": row["created_at"],
            "author_name": row["author_name"],
            "profile_photo": row["profile_photo"],
            "is_own": str(row["user_id"]) == current.user_id,
            "like_count": int(row["like_count"]),
            "is_liked": bool(row["is_liked"]),
            "heart_count": int(row["heart_count"]),
            "is_hearted": bool(row["is_hearted"]),
            "comment_count": int(row["comment_count"]),
        })

    return {
        "posts": posts,
        "pagination": {
            "limit": limit,
            "offset": offset,
            "has_more": has_more,
            "next_offset": offset + limit if has_more else None,
        },
    }



@app.post("/posts/{post_id}/like")
async def like_post(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        exists = await connection.fetchval(
            "SELECT EXISTS(SELECT 1 FROM public.mnfg_posts WHERE id = $1)",
            post_uuid,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
        await connection.execute(
            """
            INSERT INTO public.mnfg_post_likes (post_id, user_id)
            VALUES ($1, $2)
            ON CONFLICT (post_id, user_id) DO NOTHING
            """,
            post_uuid,
            uuid.UUID(current.user_id),
        )
        like_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_likes WHERE post_id = $1",
            post_uuid,
        )

    return {"post_id": str(post_uuid), "is_liked": True, "like_count": int(like_count)}


@app.delete("/posts/{post_id}/like")
async def unlike_post(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        exists = await connection.fetchval(
            "SELECT EXISTS(SELECT 1 FROM public.mnfg_posts WHERE id = $1)",
            post_uuid,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
        await connection.execute(
            "DELETE FROM public.mnfg_post_likes WHERE post_id = $1 AND user_id = $2",
            post_uuid,
            uuid.UUID(current.user_id),
        )
        like_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_likes WHERE post_id = $1",
            post_uuid,
        )

    return {"post_id": str(post_uuid), "is_liked": False, "like_count": int(like_count)}


@app.post("/posts/{post_id}/heart")
async def heart_post(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        exists = await connection.fetchval(
            "SELECT EXISTS(SELECT 1 FROM public.mnfg_posts WHERE id = $1)",
            post_uuid,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
        await connection.execute(
            """
            INSERT INTO public.mnfg_post_hearts (post_id, user_id)
            VALUES ($1, $2)
            ON CONFLICT (post_id, user_id) DO NOTHING
            """,
            post_uuid,
            uuid.UUID(current.user_id),
        )
        heart_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_hearts WHERE post_id = $1",
            post_uuid,
        )

    return {"post_id": str(post_uuid), "is_hearted": True, "heart_count": int(heart_count)}


@app.delete("/posts/{post_id}/heart")
async def unheart_post(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        exists = await connection.fetchval(
            "SELECT EXISTS(SELECT 1 FROM public.mnfg_posts WHERE id = $1)",
            post_uuid,
        )
        if not exists:
            raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
        await connection.execute(
            "DELETE FROM public.mnfg_post_hearts WHERE post_id = $1 AND user_id = $2",
            post_uuid,
            uuid.UUID(current.user_id),
        )
        heart_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_hearts WHERE post_id = $1",
            post_uuid,
        )

    return {"post_id": str(post_uuid), "is_hearted": False, "heart_count": int(heart_count)}


@app.get("/posts/{post_id}/comments")
async def get_post_comments(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        rows = await connection.fetch(
            """
            SELECT
                c.id,
                c.content,
                c.created_at,
                COALESCE(NULLIF(u.raw_user_meta_data->>'full_name', ''), 'MNFG User') AS author_name,
                NULLIF(u.raw_user_meta_data->>'profile_photo', '') AS profile_photo,
                (c.user_id = $2) AS is_own
            FROM public.mnfg_post_comments AS c
            JOIN auth.users AS u ON u.id = c.user_id
            WHERE c.post_id = $1
            ORDER BY c.created_at ASC, c.id ASC
            """,
            post_uuid,
            uuid.UUID(current.user_id),
        )

    return {
        "post_id": str(post_uuid),
        "comments": [
            {
                "id": str(row["id"]),
                "content": row["content"],
                "created_at": row["created_at"],
                "author_name": row["author_name"],
                "profile_photo": row["profile_photo"],
                "is_own": bool(row["is_own"]),
            }
            for row in rows
        ],
    }


@app.post("/posts/{post_id}/comments", status_code=201)
async def create_post_comment(
    post_id: str,
    body: PostCommentCreateRequest,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    if not body.content.strip():
        raise HTTPException(status_code=422, detail="কমেন্ট লিখুন।")
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        row = await connection.fetchrow(
            """
            INSERT INTO public.mnfg_post_comments (post_id, user_id, content)
            SELECT p.id, $2, $3
            FROM public.mnfg_posts AS p
            WHERE p.id = $1
            RETURNING id, content, created_at
            """,
            post_uuid,
            uuid.UUID(current.user_id),
            body.content,
        )
        if not row:
            raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")
        author = await connection.fetchrow(
            """
            SELECT
                COALESCE(NULLIF(raw_user_meta_data->>'full_name', ''), 'MNFG User') AS author_name,
                NULLIF(raw_user_meta_data->>'profile_photo', '') AS profile_photo
            FROM auth.users
            WHERE id = $1
            """,
            uuid.UUID(current.user_id),
        )
        comment_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_comments WHERE post_id = $1",
            post_uuid,
        )

    return {
        "comment": {
            "id": str(row["id"]),
            "content": row["content"],
            "created_at": row["created_at"],
            "author_name": author["author_name"] if author else "MNFG User",
            "profile_photo": author["profile_photo"] if author else None,
            "is_own": True,
        },
        "comment_count": int(comment_count),
    }


@app.delete("/posts/{post_id}/comments/{comment_id}")
async def delete_post_comment(
    post_id: str,
    comment_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
):
    try:
        post_uuid = uuid.UUID(post_id)
        comment_uuid = uuid.UUID(comment_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="কমেন্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        deleted = await connection.fetchrow(
            """
            DELETE FROM public.mnfg_post_comments
            WHERE id = $1 AND post_id = $2 AND user_id = $3
            RETURNING id
            """,
            comment_uuid,
            post_uuid,
            uuid.UUID(current.user_id),
        )
        if not deleted:
            raise HTTPException(status_code=404, detail="নিজের কমেন্ট পাওয়া যায়নি।")
        comment_count = await connection.fetchval(
            "SELECT COUNT(*) FROM public.mnfg_post_comments WHERE post_id = $1",
            post_uuid,
        )

    return {
        "post_id": str(post_uuid),
        "comment_id": str(comment_uuid),
        "comment_count": int(comment_count),
    }


@app.delete("/posts/{post_id}")
async def delete_post(
    post_id: str,
    current: Annotated[CurrentSession, Depends(get_current_session)],
    pool: Annotated[asyncpg.Pool, Depends(get_pool)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    http: Annotated[httpx.AsyncClient, Depends(get_http)],
):
    try:
        post_uuid = uuid.UUID(post_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    async with pool.acquire() as connection:
        deleted = await connection.fetchrow(
            """
            DELETE FROM public.mnfg_posts
            WHERE id = $1 AND user_id = $2
            RETURNING id, image_path
            """,
            post_uuid,
            uuid.UUID(current.user_id),
        )

    if not deleted:
        raise HTTPException(status_code=404, detail="পোস্ট পাওয়া যায়নি।")

    if deleted["image_path"]:
        storage_url = (
            f"{settings.supabase_url}/storage/v1/object/"
            f"{POST_IMAGES_BUCKET}/{quote(deleted['image_path'], safe='/')}"
        )
        try:
            storage_response = await http.delete(
                storage_url,
                headers=supabase_headers(settings, admin=True),
            )
            if storage_response.is_error:
                logger.warning("Deleted post image cleanup failed with Storage HTTP %s", storage_response.status_code)
        except httpx.HTTPError:
            logger.warning("Deleted post image cleanup request failed")

    return {"deleted": True, "post_id": str(deleted["id"])}


class AudioRequestDiagnosticsMiddleware:
    """Log audio preflights and responses without recording cookies or bodies."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or not scope.get("path", "").startswith("/audio/"):
            await self.app(scope, receive, send)
            return

        headers = {key.decode("latin1").lower(): value.decode("latin1") for key, value in scope.get("headers", [])}
        method = scope.get("method", "?")
        path = scope.get("path", "?")
        origin = headers.get("origin", "-")
        content_length = headers.get("content-length", "-")
        logger.info("AUDIO_HTTP_IN method=%s path=%s origin=%s content_length=%s", method, path, origin, content_length)

        async def send_with_diagnostics(message):
            if message.get("type") == "http.response.start":
                response_headers = {key.decode("latin1").lower(): value.decode("latin1") for key, value in message.get("headers", [])}
                logger.info(
                    "AUDIO_HTTP_OUT method=%s path=%s status=%s allow_origin=%s allow_methods=%s allow_headers=%s",
                    method, path, message.get("status"),
                    response_headers.get("access-control-allow-origin", "-"),
                    response_headers.get("access-control-allow-methods", "-"),
                    response_headers.get("access-control-allow-headers", "-"),
                )
            await send(message)

        response_started = False

        async def tracked_send(message):
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send_with_diagnostics(message)

        try:
            await self.app(scope, receive, tracked_send)
        except Exception as exc:
            logger.exception(
                "AUDIO_HTTP_EXCEPTION method=%s path=%s origin=%s error_type=%s",
                method, path, origin, type(exc).__name__,
            )
            # Last-resort response for exceptions thrown by an outer ASGI
            # middleware before it has started an HTTP response.
            if not response_started:
                error_type = type(exc).__name__
                message = str(exc).replace("\\n", " ").strip()[:500] or "No exception message"
                payload = json.dumps({
                    "detail": {
                        "error_type": error_type,
                        "message": message,
                        "stage": "asgi_middleware",
                        "path": path,
                    }
                }).encode("utf-8")
                response_headers = [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ]
                if origin in cors_origins:
                    response_headers.extend([
                        (b"access-control-allow-origin", origin.encode("latin1")),
                        (b"access-control-allow-credentials", b"true"),
                        (b"vary", b"Origin"),
                    ])
                await send({"type": "http.response.start", "status": 500, "headers": response_headers})
                await send({"type": "http.response.body", "body": payload})
                return
            raise


# Wrap the entire FastAPI app: CORSMiddleware must be outside Starlette's
# ServerErrorMiddleware to add CORS headers to unhandled 500 responses.
_fastapi_app = app
app = AudioRequestDiagnosticsMiddleware(CORSMiddleware(
    _fastapi_app,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
))
