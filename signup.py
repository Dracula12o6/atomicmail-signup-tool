#!/usr/bin/env python3
from __future__ import annotations

import getpass
import json
import os
import random
import string
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent


def _load_local_env() -> None:
    env_path = ROOT / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_local_env()

import requests  # noqa: E402

from client import (  # noqa: E402
    HCAPTCHA_SITE_KEY_SIGNUP,
    AtomicClient,
    AtomicMailError,
    ChallengeRequired,
    RecollectRequired,
    build_full_name,
    build_wallet_from_mnemonic,
    generate_mnemonic,
    solve_pow_challenge,
)
from proxy_utils import load_proxy_list, normalize_proxy_url  # noqa: E402
from scarnox import ScarnoxError, solve_hcaptcha_scarnox  # noqa: E402

# ------------------------- pretty console -------------------------

def _enable_ansi() -> None:
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)) == 0:
            return
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
    except Exception:
        pass


_enable_ansi()

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def log_info(msg: str) -> None:
    print(f"{_c('90', ts())} {_c('36', 'INFO')}  {msg}")


def log_ok(msg: str) -> None:
    print(f"{_c('90', ts())} {_c('32', ' OK ')}  {msg}")


def log_warn(msg: str) -> None:
    print(f"{_c('90', ts())} {_c('33', 'WARN')}  {msg}")


def log_err(msg: str) -> None:
    print(f"{_c('90', ts())} {_c('31', 'ERR ')}  {msg}")


def log_step(msg: str) -> None:
    print(f"{_c('90', ts())} {_c('35', 'STEP')}  {msg}")


def banner() -> None:
    line = _c("36", "=" * 60)
    title = _c("1;36", "  AtomicMail Signup Tool")
    print(line)
    print(title)
    print(_c("90", "  Create AtomicMail accounts | Scarnox captcha | proxy support"))
    print(line)


# ------------------------- helpers -------------------------

FIRSTS = [
    "alex", "jordan", "morgan", "taylor", "casey", "riley", "avery", "quinn", "parker", "hayden",
    "drew", "cameron", "jamie", "skyler", "reese", "rowan", "finley", "emerson", "sage", "dakota",
    "charlie", "elliot", "harper", "kendall", "logan", "micah", "noel", "peyton", "river", "spencer",
]
LASTS = [
    "miller", "carter", "bennett", "brooks", "reed", "coleman", "foster", "hayes", "price", "sullivan",
    "ward", "cooper", "bell", "murphy", "bailey", "kelly", "ross", "howard", "wood", "jenkins",
    "barnes", "powell", "long", "patterson", "hughes", "flores", "butler", "simmons", "diaz", "myers",
]


def rand_digits(n: int = 4) -> str:
    return "".join(random.choice(string.digits) for _ in range(n))


def random_identity() -> tuple[str, str, str]:
    first = random.choice(FIRSTS)
    last = random.choice(LASTS)
    username = f"{first}.{last}{rand_digits(4)}"
    return first.capitalize(), last.capitalize(), username


def random_password(length: int = 14) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    # ensure mix
    pwd = [
        random.choice(string.ascii_lowercase),
        random.choice(string.ascii_uppercase),
        random.choice(string.digits),
        random.choice("!@#$%^&*"),
    ]
    pwd += [random.choice(alphabet) for _ in range(max(0, length - len(pwd)))]
    random.shuffle(pwd)
    return "".join(pwd)


def proxy_label(proxy_url: str) -> str:
    parsed = urlparse(proxy_url)
    host = parsed.hostname or "?"
    port = parsed.port or ""
    return f"{host}:{port}" if port else host


def resolve_scarnox_task_type(configured: str, proxy: str | None) -> str:
    if not proxy:
        return configured or "PopularCaptchaTaskProxyless"
    if configured and not configured.endswith("Proxyless"):
        return configured
    base = (configured or "PopularCaptchaTaskProxyless").removesuffix("Proxyless")
    return base or "PopularCaptchaTask"


def normalize_username(u: str) -> str:
    u = u.strip().lower()
    if "@" in u:
        u = u.split("@", 1)[0]
    allowed = "abcdefghijklmnopqrstuvwxyz0123456789._-"
    u = "".join(ch for ch in u if ch in allowed)
    return u.strip(".-_")


def ask(prompt: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    try:
        value = input(f"{_c('1;37', prompt)}{suffix}: ").strip()
    except EOFError:
        value = ""
    if not value and default is not None:
        return default
    return value


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    val = ask(f"{prompt} ({hint})", "y" if default else "n").lower()
    return val in {"y", "yes", "1", "true"}


# ------------------------- core signup -------------------------

@dataclass
class AccountResult:
    email: str
    password: str
    mnemonic: str
    user_id: str | None = None


def solve_challenge(
    challenge: dict[str, Any],
    *,
    scarnox_key: str,
    scarnox_type: str,
    site_url: str,
    proxy: str | None,
) -> str:
    ctype = str(challenge.get("type") or "").lower()
    params = challenge.get("params") or {}
    if ctype == "captcha":
        site_key = params.get("sitekey") or params.get("siteKey") or HCAPTCHA_SITE_KEY_SIGNUP
        log_step(f"Solving hCaptcha via Scarnox ({scarnox_type})...")
        token = solve_hcaptcha_scarnox(
            scarnox_key,
            site_key,
            site_url,
            captcha_type=scarnox_type,
            proxy=proxy,
            is_invisible=False,
        )
        if not token:
            raise AtomicMailError("Scarnox returned empty captcha token")
        return token
    if ctype == "pow":
        log_step(f"Solving POW challenge (difficulty={params.get('difficulty')})...")
        return solve_pow_challenge(params)
    raise AtomicMailError(f"Unsupported challenge type: {ctype!r}")


def create_one_account(
    *,
    scarnox_key: str,
    proxy: str | None,
    scarnox_captcha_type: str,
    scarnox_site_url: str,
) -> AccountResult:
    first, last, username = random_identity()
    password = random_password()
    name = build_full_name(first, last) or username
    email_addr = f"{username}@atomicmail.io"

    log_info(f"Identity: {_c('1', email_addr)} ({name})")

    client = AtomicClient(proxy=proxy)
    mnemonic = generate_mnemonic()
    wallet = build_wallet_from_mnemonic(mnemonic, password)

    scarnox_type = resolve_scarnox_task_type(scarnox_captcha_type, proxy)

    log_step("Collecting identity token...")
    identity = client.identity_collect()

    def do_register(challenge: dict[str, Any] | None = None):
        return client.register(
            identity=identity,
            name=name,
            username=username,
            hashed_password=wallet["hashed_password"],
            encrypted_seed_phrase=wallet["encrypted_seed_phrase"],
            xpub=wallet["xpub"],
            public_key=wallet["public_key"],
            challenge=challenge,
        )

    resp = None
    last_challenge_err = None
    for attempt in range(4):
        try:
            ch_payload = None
            if last_challenge_err is not None:
                ch = last_challenge_err.challenge
                sol = solve_challenge(
                    ch,
                    scarnox_key=scarnox_key,
                    scarnox_type=scarnox_type,
                    site_url=scarnox_site_url,
                    proxy=proxy,
                )
                ch_payload = {
                    "challenge_id": ch.get("challenge_id") or ch.get("id"),
                    "challenge_type": ch.get("type"),
                    "challenge_solution": sol,
                }
            log_step("Registering account..." if ch_payload is None else "Retrying registration with challenge solution...")
            resp = do_register(ch_payload)
            last_challenge_err = None
            break
        except ChallengeRequired as e:
            last_challenge_err = e
            ctype = str((e.challenge or {}).get("type"))
            if attempt == 3:
                raise AtomicMailError(f"Challenge loop exhausted (last type: {ctype})") from e
            log_warn(f"Challenge required: {ctype} (attempt {attempt + 1}/4)")
            continue
        except RecollectRequired:
            if attempt == 3:
                raise AtomicMailError("Identity recollect loop exhausted")
            log_warn("Identity recollect required, refreshing token...")
            identity = client.identity_collect()
            last_challenge_err = None
            continue

    if resp is None:
        raise AtomicMailError("Registration failed: empty response")

    # extract user id
    user_id = None
    if isinstance(resp, dict):
        results = resp.get("results") if isinstance(resp.get("results"), dict) else {}
        user_id = results.get("id") or resp.get("userId") or resp.get("id")

    return AccountResult(email=email_addr, password=password, mnemonic=mnemonic, user_id=user_id)


# ------------------------- persistence -------------------------

def append_account(out_login: Path, out_full: Path, acc: AccountResult) -> None:
    out_login.parent.mkdir(parents=True, exist_ok=True)
    out_full.parent.mkdir(parents=True, exist_ok=True)
    with out_login.open("a", encoding="utf-8") as f:
        f.write(f"{acc.email}:{acc.password}\n")
    with out_full.open("a", encoding="utf-8") as f:
        f.write(f"{acc.email}:{acc.password}:{acc.mnemonic}\n")


# ------------------------- main -------------------------

def prompt_config() -> dict[str, Any]:
    banner()
    print()

    # count
    while True:
        raw = ask("How many accounts to create", "1")
        try:
            count = int(raw)
            if count < 1 or count > 500:
                raise ValueError()
            break
        except ValueError:
            log_err("Enter a valid number (1-500).")

    # scarnox key
    env_key = os.environ.get("SCARNOX_KEY", "").strip()
    if env_key:
        masked = env_key[:6] + "..." + env_key[-4:] if len(env_key) > 12 else "***"
        log_info(f"Scarnox key loaded from environment: {masked}")
        use_env = ask_yes_no("Use this Scarnox key?", True)
        scarnox_key = env_key if use_env else ask("Enter Scarnox API key")
    else:
        scarnox_key = ask("Enter Scarnox API key (or set SCARNOX_KEY in .env)")
    if not scarnox_key:
        raise SystemExit("Scarnox key is required.")

    # proxies
    proxy_file = ROOT / "proxies.txt"
    proxies = load_proxy_list(proxy_file)
    use_proxies = False
    if proxies:
        log_info(f"Found {len(proxies)} proxies in {proxy_file.name}")
        use_proxies = ask_yes_no("Use proxies from proxies.txt?", False)
    else:
        log_info("No proxies found in proxies.txt (running direct).")

    # output
    out_login = ROOT / "accounts.txt"
    out_full = ROOT / "accounts_full.txt"
    log_info(f"Output: {out_login.name} (email:pass) + {out_full.name} (email:pass:seed)")
    print()

    return {
        "count": count,
        "scarnox_key": scarnox_key.strip(),
        "use_proxies": use_proxies,
        "proxies": proxies,
        "scarnox_captcha_type": os.environ.get("SCARNOX_CAPTCHA_TYPE", "PopularCaptchaTaskProxyless"),
        "scarnox_site_url": os.environ.get("SCARNOX_SITE_URL", "https://atomicmail.io/app/auth/sign-up"),
        "out_login": out_login,
        "out_full": out_full,
    }


def main() -> int:
    try:
        cfg = prompt_config()
    except KeyboardInterrupt:
        print()
        log_warn("Cancelled.")
        return 130

    count = cfg["count"]
    proxies: list[str] = cfg["proxies"] if cfg["use_proxies"] else []
    proxy_pool = proxies[:]  # rotate copy

    created = 0
    failed = 0
    started = time.time()

    for i in range(1, count + 1):
        print(_c("90", "-" * 60))
        log_info(f"Account {i}/{count}")
        proxy = None
        if proxy_pool:
            proxy = proxy_pool[(i - 1) % len(proxy_pool)]
            log_info(f"Proxy: {proxy_label(proxy)}")

        attempt = 0
        max_attempts = 2 if not proxy_pool else min(3, len(proxy_pool))
        success = False
        last_err: Exception | None = None

        while attempt < max_attempts and not success:
            attempt += 1
            try:
                acc = create_one_account(
                    scarnox_key=cfg["scarnox_key"],
                    proxy=proxy,
                    scarnox_captcha_type=cfg["scarnox_captcha_type"],
                    scarnox_site_url=cfg["scarnox_site_url"],
                )
                append_account(cfg["out_login"], cfg["out_full"], acc)
                created += 1
                success = True
                log_ok(f"Created: {_c('1;32', acc.email)}")
                log_info(f"Saved -> {cfg['out_login'].name} + {cfg['out_full'].name}")
            except KeyboardInterrupt:
                print()
                log_warn("Interrupted by user.")
                break
            except (AtomicMailError, ScarnoxError, requests.RequestException, ValueError) as e:
                last_err = e
                log_err(f"Attempt {attempt}/{max_attempts} failed: {e}")
                if proxy_pool and attempt < max_attempts:
                    # rotate to next proxy
                    proxy = proxy_pool[(i - 1 + attempt) % len(proxy_pool)]
                    log_warn(f"Retrying with next proxy: {proxy_label(proxy)}")
                    time.sleep(1)
                else:
                    break
            except Exception as e:
                last_err = e
                log_err(f"Unexpected error: {type(e).__name__}: {e}")
                break

        if not success:
            failed += 1
            log_err(f"Account {i}/{count} failed: {last_err}")

        if i < count:
            time.sleep(1)

    elapsed = time.time() - started
    print(_c("36", "=" * 60))
    log_info(f"Done. Created: {_c('32', str(created))}/{count} | Failed: {_c('31' if failed else '90', str(failed))} | Time: {elapsed:.1f}s")
    log_info(f"Login file: {cfg['out_login']}")
    log_info(f"Full file:  {cfg['out_full']}")
    print(_c("36", "=" * 60))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print()
        print("Cancelled.")
        raise SystemExit(130)
