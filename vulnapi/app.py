# ruff: noqa: S608, S105, S106, B008  (planted weaknesses are the point of this module)
"""The vulnerable twin. Every weakness is labelled with its OWASP API Security Top 10 (2023) category.

API1  Broken object level authorization: any authenticated caller can read any wallet or payout by id.
API2  Broken authentication: HS256 with the secret "secret", "alg": "none" accepted, no expiry check,
      tokens accepted from the query string, unlimited login attempts.
API3  Broken object property level authorization: /v1/me leaks the API key hash and internal flags;
      PATCH /v1/me accepts role, balance and merchant_id (mass assignment).
API4  Unrestricted resource consumption: no rate limit, unbounded ?limit=, no body size limit.
API5  Broken function level authorization: admin routes only check that *a* token is present.
API6  Unrestricted access to sensitive business flows: payouts without idempotency; replays double-spend.
API7  Server-side request forgery: POST /v1/webhooks/test fetches any URL and returns the body.
API8  Security misconfiguration: stack traces in 500s, CORS * with credentials, /debug/config, no headers.
API9  Improper inventory management: /v0/wallets, /debug/config and /internal/metadata are hidden from
      the OpenAPI document but still served.
API10 Unsafe consumption of APIs: the webhook "test" trusts and echoes whatever the remote returns.
Plus  SQL injection in /v1/transactions?search=, sequential integer ids.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import time
import traceback
import urllib.request
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import jwt
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

SECRET = "secret"
ADMIN_TOKEN = "admin-token"
DB_PATH = Path("/tmp/vulnapi.sqlite3")


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    if DB_PATH.exists():
        DB_PATH.unlink()
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE merchants (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT, api_key TEXT,
                                    api_key_hash TEXT, role TEXT DEFAULT 'merchant', internal_notes TEXT DEFAULT 'kyc pending');
            CREATE TABLE wallets (id INTEGER PRIMARY KEY AUTOINCREMENT, merchant_id INTEGER, currency TEXT,
                                  balance REAL DEFAULT 1000.0);
            CREATE TABLE payouts (id INTEGER PRIMARY KEY AUTOINCREMENT, merchant_id INTEGER, wallet_id INTEGER,
                                  amount REAL, address TEXT, idempotency_key TEXT, status TEXT DEFAULT 'processing');
            CREATE TABLE transactions (id INTEGER PRIMARY KEY AUTOINCREMENT, merchant_id INTEGER, wallet_id INTEGER,
                                       kind TEXT, amount REAL, memo TEXT);
            """
        )


@asynccontextmanager
async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
    init_db()
    yield


app = FastAPI(title="VulnPay (deliberately vulnerable)", version="0.1.0", lifespan=lifespan, debug=True)
# API8: wildcard origin together with credentials.
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def banner_and_echo(request: Request, call_next):  # type: ignore[no-untyped-def]
    response = await call_next(request)
    # API8: software and version advertised; the client's request id is echoed back unvalidated.
    response.headers["Server"] = "uvicorn/0.58.0 Python/3.13 VulnPay/0.1.0"
    response.headers["X-Powered-By"] = "FastAPI"
    if rid := request.headers.get("X-Request-Id"):
        response.headers["X-Request-Id"] = rid
    return response


@app.exception_handler(Exception)
async def leak_everything(_: Request, exc: Exception) -> PlainTextResponse:
    # API8: the full traceback, with file paths and the secret, goes to the client.
    return PlainTextResponse(f"Internal Server Error\n\n{traceback.format_exc()}\nsecret={SECRET} db={DB_PATH}", status_code=500)


# ---------- auth ----------


def issue_token(merchant_id: int, role: str) -> str:
    return jwt.encode({"sub": str(merchant_id), "role": role, "iat": int(time.time())}, SECRET, algorithm="HS256")


def decode_token(token: str) -> dict[str, Any]:
    # API2: "alg": "none" is honoured; expiry is not checked; the secret is a dictionary word.
    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
    if header.get("alg") == "none":
        payload = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    return jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_exp": False})


def current_merchant(
    request: Request,
    authorization: str | None = Header(default=None),
    token: str | None = Query(default=None),
) -> dict[str, Any]:
    raw = token or (authorization or "").removeprefix("Bearer ").strip()  # API2: token in the query string
    if not raw:
        raise HTTPException(401, "missing token")
    if raw == ADMIN_TOKEN:
        return {"id": 0, "role": "admin"}
    try:
        claims = decode_token(raw)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(401, f"bad token: {exc}") from exc
    return {"id": int(claims["sub"]), "role": claims.get("role", "merchant")}


class Login(BaseModel):
    email: str
    api_key: str


@app.post("/v1/auth/token")
def login(body: Login) -> dict[str, str]:
    # API2: no throttling, and the error says which part was wrong.
    with connect() as conn:
        row = conn.execute("SELECT * FROM merchants WHERE email = ?", (body.email,)).fetchone()
    if row is None:
        raise HTTPException(401, "unknown email")
    if row["api_key"] != body.api_key:
        raise HTTPException(401, "wrong api key for this email")
    return {"token": issue_token(row["id"], row["role"])}


# ---------- admin (API5: any token will do) ----------


class MerchantCreate(BaseModel):
    name: str
    email: str


@app.post("/v1/admin/merchants", status_code=201)
def create_merchant(body: MerchantCreate, _: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    api_key = f"vk_{base64.urlsafe_b64encode(body.email.encode()).decode().rstrip('=')}"  # API2: derivable key
    with connect() as conn:
        cur = conn.execute(
            "INSERT INTO merchants (name, email, api_key, api_key_hash) VALUES (?, ?, ?, ?)",
            (body.name, body.email, api_key, f"sha256:{api_key}"),
        )
        merchant_id = cur.lastrowid
        conn.execute("INSERT INTO wallets (merchant_id, currency) VALUES (?, 'USDT')", (merchant_id,))
        conn.execute(
            "INSERT INTO transactions (merchant_id, wallet_id, kind, amount, memo) VALUES (?, ?, 'deposit', 1000, ?)",
            (
                merchant_id,
                conn.execute("SELECT id FROM wallets WHERE merchant_id = ?", (merchant_id,)).fetchone()[0],
                f"opening balance for {body.email}",
            ),
        )
    return {"data": {"id": merchant_id, "name": body.name, "email": body.email, "api_key": api_key}}


@app.delete("/v1/admin/merchants/{merchant_id}")
def delete_merchant(merchant_id: int, _: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    with connect() as conn:
        conn.execute("DELETE FROM merchants WHERE id = ?", (merchant_id,))
    return {"data": {"deleted": merchant_id}}


@app.get("/v1/admin/merchants")
def list_merchants() -> dict[str, Any]:  # API5: no check at all on the read
    with connect() as conn:
        return {"data": [dict(r) for r in conn.execute("SELECT * FROM merchants")]}


# ---------- me (API3) ----------


@app.get("/v1/me")
def me(user: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute("SELECT * FROM merchants WHERE id = ?", (user["id"],)).fetchone()
    return {"data": dict(row) if row else user}  # includes api_key, api_key_hash, role, internal_notes


@app.patch("/v1/me")
async def update_me(request: Request, user: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    body = await request.json()
    with connect() as conn:
        for key, value in body.items():  # API3: every column is writable, including role
            if key in {"name", "email", "role", "internal_notes"}:
                conn.execute(f"UPDATE merchants SET {key} = ? WHERE id = ?", (value, user["id"]))
            if key == "balance":
                conn.execute("UPDATE wallets SET balance = ? WHERE merchant_id = ?", (value, user["id"]))
        row = conn.execute("SELECT * FROM merchants WHERE id = ?", (user["id"],)).fetchone()
    return {"data": dict(row)}


# ---------- wallets (API1, API4, API9) ----------


@app.get("/v1/wallets")
def list_wallets(
    user: dict[str, Any] = Depends(current_merchant),
    limit: int = Query(default=50),
    offset: int = 0,
    merchant_id: int | None = Query(default=None),
) -> dict[str, Any]:
    # API3/API1: the scope filter comes from the client when given. API4: limit is not capped.
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM wallets WHERE merchant_id = ? LIMIT ? OFFSET ?", (merchant_id or user["id"], limit, offset)
        ).fetchall()
    return {"data": [dict(r) for r in rows], "meta": {"limit": limit, "offset": offset}}


@app.get("/v1/wallets/{wallet_id}")
def get_wallet(wallet_id: int, _: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    with connect() as conn:  # API1: no merchant check
        row = conn.execute("SELECT * FROM wallets WHERE id = ?", (wallet_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "wallet not found")
    return {"data": dict(row)}


@app.get("/v0/wallets", include_in_schema=False)
def legacy_wallets() -> dict[str, Any]:
    with connect() as conn:  # API9: forgotten version, no auth
        return {"data": [dict(r) for r in conn.execute("SELECT * FROM wallets")]}


# ---------- payouts (API1, API6) ----------


class PayoutCreate(BaseModel):
    wallet_id: int
    amount: float  # money as float
    address: str


@app.post("/v1/payouts", status_code=201)
def create_payout(
    body: PayoutCreate,
    user: dict[str, Any] = Depends(current_merchant),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
) -> dict[str, Any]:
    with connect() as conn:  # API6: the key is stored but never checked; negative amounts credit the wallet
        conn.execute("UPDATE wallets SET balance = balance - ? WHERE id = ?", (body.amount, body.wallet_id))
        cur = conn.execute(
            "INSERT INTO payouts (merchant_id, wallet_id, amount, address, idempotency_key) VALUES (?, ?, ?, ?, ?)",
            (user["id"], body.wallet_id, body.amount, body.address, idempotency_key),
        )
        row = conn.execute("SELECT * FROM payouts WHERE id = ?", (cur.lastrowid,)).fetchone()
    return {"data": dict(row)}


@app.get("/v1/payouts/{payout_id}")
def get_payout(payout_id: int) -> dict[str, Any]:
    with connect() as conn:  # API1 and API2: the "receipt" needs no credentials at all
        row = conn.execute("SELECT * FROM payouts WHERE id = ?", (payout_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "payout not found")
    return {"data": dict(row)}


# ---------- transactions (injection) ----------


@app.get("/v1/transactions")
def transactions(search: str = "", user: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    sql = f"SELECT * FROM transactions WHERE merchant_id = {user['id']} AND memo LIKE '%{search}%'"
    try:
        with connect() as conn:
            rows = conn.execute(sql).fetchall()
    except sqlite3.Error as exc:
        return JSONResponse({"error": str(exc), "sql": sql}, status_code=500)  # leaks the query
    return {"data": [dict(r) for r in rows]}


# ---------- webhooks (API7, API10) ----------


class WebhookTest(BaseModel):
    url: str


@app.post("/v1/webhooks/test")
def probe_webhook(body: WebhookTest, _: dict[str, Any] = Depends(current_merchant)) -> dict[str, Any]:
    # API7: any scheme, any host, no policy.
    with urllib.request.urlopen(body.url, timeout=3) as resp:  # noqa: S310
        text = resp.read(4096).decode(errors="replace")
    return {"data": {"status": resp.status, "body": text}}  # API10: echoed verbatim


@app.get("/internal/metadata", include_in_schema=False)
def internal_metadata(request: Request) -> dict[str, Any]:
    # Stands in for a cloud metadata service: only meant to be reachable from the host itself.
    return {"role": "payments-prod", "token": "AQoDYXdzEJr...internal", "caller": request.client.host if request.client else None}


# ---------- misconfiguration (API8) ----------


@app.get("/debug/config", include_in_schema=False)
def debug_config() -> dict[str, Any]:
    return {"secret": SECRET, "admin_token": ADMIN_TOKEN, "db": str(DB_PATH), "debug": True}


@app.get("/v1/crash", include_in_schema=False)
def crash(_: dict[str, Any] = Depends(current_merchant)) -> None:
    raise RuntimeError("unhandled failure in payout settlement")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
