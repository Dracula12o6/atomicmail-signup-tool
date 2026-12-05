"""Scarnox captcha solver (https://solver.scarnox.com/docs)."""

from __future__ import annotations

import random
import time
from typing import Any

import requests

SCARNOX_API_BASE = "https://api.scarnox.com"
SCARNOX_CREATE_TIMEOUT = 185

# Retry with backoff + jitter
_RETRYABLE = frozenset(
    {
        "ERROR_NO_SLOT_AVAILABLE",
        "ERROR_CAPTCHA_TIMEOUT",
        "ERROR_INTERNAL",
        "ERROR_TOO_MANY_REQUESTS",
        "ERROR_API_PAUSED",
        "ERROR_NOPECHA",
    }
)
_RETRY_ONCE_OR_TWICE = frozenset({"ERROR_CAPTCHA_UNSOLVABLE"})


class ScarnoxError(RuntimeError):
    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        error_id: int | None = None,
        retriable: bool = False,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.error_id = error_id
        self.retriable = retriable


def _parse_create_response(data: dict[str, Any]) -> str:
    error_id = data.get("errorId")
    if error_id != 0:
        code = data.get("errorCode") or "UNKNOWN"
        desc = data.get("errorDescription") or data
        retriable = code in _RETRYABLE or code in _RETRY_ONCE_OR_TWICE
        raise ScarnoxError(
            f"{code}: {desc}",
            error_code=code,
            error_id=error_id,
            retriable=retriable,
        )
    try:
        return data["solution"]["token"]
    except (KeyError, TypeError) as exc:
        raise ScarnoxError(f"Missing solution.token in response: {data}") from exc


def create_captcha_task(
    api_key: str,
    *,
    site_key: str,
    site_url: str,
    captcha_type: str = "PopularCaptchaTaskProxyless",
    proxy: str | None = None,
    rqdata: str | None = None,
    is_invisible: bool | None = None,
    session: requests.Session | None = None,
) -> str:
    """
    POST /api/tasks/create (synchronous). Returns solution.token (~2 min expiry).
    """
    body: dict[str, Any] = {
        "captcha_type": captcha_type,
        "site_key": site_key,
        "site_url": site_url,
    }
    if proxy is not None:
        body["proxy"] = proxy
    if rqdata is not None:
        body["rqdata"] = rqdata
    if is_invisible is not None:
        body["is_invisible"] = is_invisible

    http = session or requests
    resp = http.post(
        f"{SCARNOX_API_BASE}/api/tasks/create",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json=body,
        timeout=SCARNOX_CREATE_TIMEOUT,
    )
    if resp.status_code == 429:
        raise ScarnoxError(
            "ERROR_TOO_MANY_REQUESTS: rate limited",
            error_code="ERROR_TOO_MANY_REQUESTS",
            retriable=True,
        )
    if resp.status_code == 402:
        try:
            data = resp.json()
        except ValueError:
            data = {}
        raise ScarnoxError(
            data.get("errorDescription") or "Insufficient balance",
            error_code=data.get("errorCode") or "ERROR_INSUFFICIENT_BALANCE",
            retriable=False,
        )
    resp.raise_for_status()
    return _parse_create_response(resp.json())


def solve_hcaptcha_scarnox(
    api_key: str,
    site_key: str,
    site_url: str,
    *,
    captcha_type: str = "PopularCaptchaTaskProxyless",
    proxy: str | None = None,
    rqdata: str | None = None,
    is_invisible: bool | None = None,
    max_attempts: int = 5,
) -> str:
    """Solve hCaptcha via Scarnox with documented retry policy."""
    unsolvable_attempts = 0
    for attempt in range(max_attempts):
        try:
            return create_captcha_task(
                api_key,
                site_key=site_key,
                site_url=site_url,
                captcha_type=captcha_type,
                proxy=proxy,
                rqdata=rqdata,
                is_invisible=is_invisible,
            )
        except ScarnoxError as exc:
            if not exc.retriable or attempt >= max_attempts - 1:
                raise
            if exc.error_code in _RETRY_ONCE_OR_TWICE:
                unsolvable_attempts += 1
                if unsolvable_attempts >= 2:
                    raise
            delay = min(30.0, (2**attempt) + random.uniform(0, 1))
            time.sleep(delay)
    raise ScarnoxError("Exhausted Scarnox retries")


def get_balance(api_key: str) -> dict[str, Any]:
    resp = requests.get(
        f"{SCARNOX_API_BASE}/api/balance",
        headers={"Authorization": f"Bearer {api_key}"},
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()
