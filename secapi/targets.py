"""The two systems under test behind one interface, so every check is written once.

`SandboxTarget` is fintech-payments-sandbox started with its security controls on; every check must pass.
`VulnTarget` is the twin in `vulnapi/`; every applicable check must produce a finding, which proves the check
can fail. A check that cannot apply to a target raises NotApplicableError.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from secapi.http import Client


class NotApplicableError(Exception):
    pass


@dataclass
class Principal:
    id: str
    name: str
    headers: dict[str, str]
    api_key: str
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Target:
    name: str
    base_url: str
    secure: bool  # True: controls must hold. False: findings are expected.
    client: Client = field(init=False)

    def __post_init__(self) -> None:
        self.client = Client(self.base_url)

    # --- provisioning -------------------------------------------------------------------------
    def new_principal(self, label: str = "merchant") -> Principal:
        raise NotImplementedError

    @property
    def admin_headers(self) -> dict[str, str]:
        raise NotImplementedError

    def wallet_id(self, principal: Principal) -> str:
        raise NotImplementedError

    def payout_id(self, principal: Principal) -> str:
        raise NotImplementedError

    def payout_request(self, principal: Principal, amount: str) -> tuple[str, dict[str, Any]]:
        """(path, body) for a valid payout from this principal's wallet."""
        raise NotImplementedError

    def wallet_balance(self, principal: Principal) -> str:
        raise NotImplementedError

    # --- shape of the API ---------------------------------------------------------------------
    auth_header_name: str = "X-API-Key"
    me_path: str = "/v1/me"
    wallets_path: str = "/v1/wallets"
    transactions_path: str = "/v1/transactions"
    admin_list_path: str = "/v1/admin/merchants"
    webhook_create_path: str = "/v1/webhooks"
    openapi_path: str = "/openapi.json"
    id_regex: str = r"^[a-z]+_[0-9a-f]{24}$"

    def webhook_body(self, url: str) -> dict[str, Any]:
        return {"url": url, "events": ["*"]}


class SandboxTarget(Target):
    admin_key: str = "sec-admin-key"

    @property
    def admin_headers(self) -> dict[str, str]:
        return {"X-Admin-Key": self.admin_key}

    def new_principal(self, label: str = "merchant") -> Principal:
        tag = secrets.token_hex(4)
        r = self.client.post(
            "/v1/admin/merchants",
            json={"name": f"Sec {label} {tag}", "email": f"sec-{label}-{tag}@example.com"},
            headers=self.admin_headers,
        )
        r.raise_for_status()
        data = r.json()["data"]
        return Principal(id=data["id"], name=data["name"], headers={"X-API-Key": data["api_key"]}, api_key=data["api_key"])

    def wallet_id(self, principal: Principal) -> str:
        if "wallet" not in principal.extra:
            r = self.client.post("/v1/wallets", json={"currency": "USDT"}, headers=principal.headers)
            r.raise_for_status()
            wallet = r.json()["data"]
            d = self.client.post("/v1/deposits", json={"wallet_id": wallet["id"], "amount": "1000"}, headers=principal.headers)
            d.raise_for_status()
            c = self.client.post(f"/v1/simulate/deposits/{d.json()['data']['id']}/confirm", json={}, headers=principal.headers)
            c.raise_for_status()
            principal.extra["wallet"] = wallet["id"]
        return str(principal.extra["wallet"])

    def payout_request(self, principal: Principal, amount: str) -> tuple[str, dict[str, Any]]:
        return "/v1/payouts", {
            "wallet_id": self.wallet_id(principal),
            "amount": amount,
            "destination": {"type": "crypto", "address": "TSecurityTestPayout11111111111111x", "network": "TRC20"},
        }

    def payout_id(self, principal: Principal) -> str:
        if "payout" not in principal.extra:
            path, body = self.payout_request(principal, "10")
            r = self.client.post(path, json=body, headers={**principal.headers, "Idempotency-Key": secrets.token_hex(8)})
            r.raise_for_status()
            principal.extra["payout"] = r.json()["data"]["id"]
        return str(principal.extra["payout"])

    def wallet_balance(self, principal: Principal) -> str:
        r = self.client.get(f"/v1/wallets/{self.wallet_id(principal)}", headers=principal.headers)
        r.raise_for_status()
        return str(r.json()["data"]["available_balance"])


class VulnTarget(Target):
    auth_header_name: str = "Authorization"
    id_regex: str = r"^\d+$"

    @property
    def admin_headers(self) -> dict[str, str]:
        return {"Authorization": "Bearer admin-token"}

    def new_principal(self, label: str = "merchant") -> Principal:
        tag = secrets.token_hex(4)
        r = self.client.post(
            "/v1/admin/merchants",
            json={"name": f"Sec {label} {tag}", "email": f"sec-{label}-{tag}@example.com"},
            headers=self.admin_headers,
        )
        r.raise_for_status()
        data = r.json()["data"]
        t = self.client.post("/v1/auth/token", json={"email": data["email"], "api_key": data["api_key"]})
        t.raise_for_status()
        token = t.json()["token"]
        return Principal(
            id=str(data["id"]),
            name=data["name"],
            headers={"Authorization": f"Bearer {token}"},
            api_key=data["api_key"],
            extra={"token": token},
        )

    def wallet_id(self, principal: Principal) -> str:
        if "wallet" not in principal.extra:
            r = self.client.get("/v1/wallets", headers=principal.headers)
            r.raise_for_status()
            principal.extra["wallet"] = str(r.json()["data"][0]["id"])
        return str(principal.extra["wallet"])

    def payout_request(self, principal: Principal, amount: str) -> tuple[str, dict[str, Any]]:
        return "/v1/payouts", {
            "wallet_id": int(self.wallet_id(principal)),
            "amount": float(amount),
            "address": "TSecurityTestPayout11111111111111x",
        }

    def payout_id(self, principal: Principal) -> str:
        if "payout" not in principal.extra:
            path, body = self.payout_request(principal, "10")
            r = self.client.post(path, json=body, headers=principal.headers)
            r.raise_for_status()
            principal.extra["payout"] = str(r.json()["data"]["id"])
        return str(principal.extra["payout"])

    def wallet_balance(self, principal: Principal) -> str:
        r = self.client.get(f"/v1/wallets/{self.wallet_id(principal)}", headers=principal.headers)
        r.raise_for_status()
        return str(r.json()["data"]["balance"])

    def webhook_body(self, url: str) -> dict[str, Any]:
        return {"url": url}


# ---------- launching the targets locally ----------


def free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_healthy(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if httpx.get(url, timeout=1.0, trust_env=False).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{url} did not become healthy")


@dataclass
class Launched:
    base_url: str
    process: subprocess.Popen[bytes] | None
    log: Path | None

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()


SANDBOX_ENV = {
    "SANDBOX_ADMIN_API_KEY": SandboxTarget.admin_key,
    "SANDBOX_RATE_LIMIT_PER_MINUTE": "300",
    "SANDBOX_AUTH_FAILURES_PER_MINUTE": "200",
    "SANDBOX_WEBHOOK_ALLOW_PRIVATE_URLS": "false",
    "SANDBOX_WEBHOOK_RETRY_SCHEDULE": "0",
    "SANDBOX_SCENARIO_TIMEOUT_SECONDS": "1",
    "SANDBOX_ENVIRONMENT": "security-test",
}


def launch_sandbox(log_dir: Path) -> Launched:
    """Use SANDBOX_URL if set; otherwise start the installed `app.main:app` with the hardened settings."""
    if url := os.environ.get("SANDBOX_URL"):
        return Launched(url.rstrip("/"), None, None)
    port = free_port()
    log_dir.mkdir(parents=True, exist_ok=True)
    log = log_dir / "sandbox.log"
    env = {**os.environ, **SANDBOX_ENV, "SANDBOX_DATABASE_URL": f"sqlite:///{log_dir / 'sandbox.db'}"}
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--no-server-header"],
        env=env,
        stdout=log.open("wb"),
        stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{port}"
    wait_healthy(f"{base}/ready")
    return Launched(base, proc, log)


def launch_vulnapi(log_dir: Path) -> Launched:
    if url := os.environ.get("VULNAPI_URL"):
        return Launched(url.rstrip("/"), None, None)
    port = free_port()
    log_dir.mkdir(parents=True, exist_ok=True)
    log = log_dir / "vulnapi.log"
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "vulnapi", str(port)], env={**os.environ}, stdout=log.open("wb"), stderr=subprocess.STDOUT
    )
    base = f"http://127.0.0.1:{port}"
    wait_healthy(f"{base}/health")
    return Launched(base, proc, log)
