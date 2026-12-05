from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import random
import secrets
import string
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from bip_utils import Bip39MnemonicGenerator, Bip39MnemonicValidator, Bip39SeedGenerator, Bip39WordsNum
from bip_utils import Bip32Slip10Secp256k1, Bip44, Bip44Changes, Bip44Coins


APP_VERSION = "2.1.5"
IDENTITY_BASE_URL = os.environ.get("ATOMIC_IDENTITY_BASE_URL", "https://identity.atomicmail.io").rstrip("/")
SERVER_BASE_URL = os.environ.get("ATOMIC_API_BASE_URL", "https://api.atomicmail.io").rstrip("/")
HCAPTCHA_SITE_KEY_SIGNUP = "5f9e718a-9fee-4a3c-bae4-f12a3a9eb446"


class AtomicMailError(RuntimeError):
    pass


class ChallengeRequired(AtomicMailError):
    def __init__(self, challenge: dict[str, Any]):
        super().__init__("ChallengeRequired")
        self.challenge = challenge


class RecollectRequired(AtomicMailError):
    pass


def _leading_zero_bits(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8
            continue
        # count leading zeros in this byte
        for i in range(7, -1, -1):
            if b & (1 << i):
                return n + (7 - i)
        return n
    return n


def solve_pow_challenge(params: dict[str, Any], timeout_s: float = 30.0) -> str:
    alg = params.get("alg")
    seed = params.get("seed")
    difficulty = params.get("difficulty")
    if alg != "sha256" or not isinstance(seed, str) or not isinstance(difficulty, (int, float)):
        raise AtomicMailError(f"unsupported pow params: {params}")
    difficulty = int(difficulty)
    prefix = f"{seed}:".encode("utf-8")
    deadline = time.time() + timeout_s
    nonce = 0
    while True:
        if nonce % 100000 == 0 and time.time() > deadline:
            raise AtomicMailError("pow solve timeout")
        h = hashlib.sha256(prefix + str(nonce).encode("utf-8")).digest()
        if _leading_zero_bits(h) >= difficulty:
            return str(nonce)
        nonce += 1


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"


def _derive_key(password: str) -> str:
    # CryptoJS.PBKDF2(password, salt, {keySize:8(32 bytes), iterations:1000}) default SHA1
    salt = "$2a$10$JzSTdNqu7nMuftuXETTGBe".encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt, 1000, dklen=32)
    return dk.hex()


def _encrypt_aes256cbc(plaintext: str, key_hex: str) -> str:
    # key is Utf8.parse(keyHex.slice(0,32)) => 32 chars of hex string as utf8 bytes
    key = key_hex[:32].encode("utf-8")
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    ct = cipher.encrypt(pad(plaintext.encode("utf-8"), AES.block_size))
    return iv.hex() + ":" + ct.hex()


def _hash_sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def generate_mnemonic() -> str:
    # 12 words
    return Bip39MnemonicGenerator().FromWordsNumber(Bip39WordsNum.WORDS_NUM_12).ToStr()


def build_wallet_from_mnemonic(mnemonic: str, password: str) -> dict[str, str]:
    seed = Bip39SeedGenerator(mnemonic).Generate("")  # no passphrase
    acct = Bip44.FromSeed(seed, Bip44Coins.ETHEREUM).Purpose().Coin().Account(0).Change(Bip44Changes.CHAIN_EXT).AddressIndex(0)
    xpub = acct.PublicKey().ToExtended()
    node2 = Bip32Slip10Secp256k1.FromExtendedKey(xpub)
    child0 = node2.ChildKey(0)
    public_key = "0x" + child0.PublicKey().RawCompressed().ToHex()
    derived_key = _derive_key(password)
    encrypted_seed_phrase = _encrypt_aes256cbc(mnemonic, derived_key)
    hashed_password = _hash_sha256(password)
    return {
        "mnemonic": mnemonic,
        "encrypted_seed_phrase": encrypted_seed_phrase,
        "hashed_password": hashed_password,
        "xpub": xpub,
        "public_key": public_key,
    }


def build_full_name(first: str, last: str) -> str:
    return (first.strip() + ((" " + last.strip()) if last.strip() else "")).strip()


def _random_visitor_id() -> str:
    return secrets.token_hex(16)


def _device_id() -> str:
    return str(uuid.uuid4())


def _platform() -> str:
    return "web"


@dataclass
class IdentityResult:
    context_token: str
    client_id: str


class AtomicClient:
    def __init__(self, proxy: str | None = None):
        self.proxy = proxy
        self.s = requests.Session()
        if proxy:
            self.s.proxies.update({"http": proxy, "https": proxy})
        self.s.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Origin": "https://atomicmail.io",
            "Referer": "https://atomicmail.io/app/auth/sign-up",
        })
        self._client_id: str | None = None

    def identity_collect(self) -> IdentityResult:
        body: dict[str, Any] = {
            "app_version": APP_VERSION,
            "client_time": _utc_now_iso(),
            "visitor_id": _random_visitor_id(),
            "screen": {"width": 1920, "height": 1080},
            "locale": {
                "timezone": "UTC",
                "date_time_locale": "en-US",
                "languages": ["en-US", "en"],
            },
        }
        headers = {"Content-Type": "application/json"}
        if self._client_id:
            headers["x-client-id"] = self._client_id
        r = requests.post(
            f"{IDENTITY_BASE_URL}/v1/collect",
            headers=headers,
            json=body,
            timeout=30,
            proxies=self.s.proxies or None,
        )
        if r.status_code == 429:
            raise AtomicMailError("identity collect rate limited (429)")
        r.raise_for_status()
        data = r.json()
        tok = data.get("token")
        cid = data.get("client_id")
        if not tok or not cid:
            raise AtomicMailError(f"identity collect bad response: {data}")
        self._client_id = cid
        return IdentityResult(context_token=tok, client_id=cid)

    def _identity_headers(self, identity: IdentityResult, challenge: dict[str, Any] | None = None) -> dict[str, str]:
        h = {
            "x-context-token": identity.context_token,
            "x-client-id": identity.client_id,
        }
        if challenge:
            h["x-challenge-id"] = str(challenge.get("challenge_id", ""))
            h["x-challenge-type"] = str(challenge.get("challenge_type", ""))
            h["x-challenge-solution"] = str(challenge.get("challenge_solution", ""))
        return h

    def check_username(self, username: str) -> Any:
        url = f"{SERVER_BASE_URL}/v1/auth/sign-up/check"
        r = self.s.post(url, json={"username": username}, timeout=30)
        r.raise_for_status()
        return r.json()

    def register(
        self,
        *,
        identity: IdentityResult,
        name: str,
        username: str,
        hashed_password: str,
        encrypted_seed_phrase: str,
        xpub: str,
        public_key: str,
        challenge: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{SERVER_BASE_URL}/v1/auth/sign-up"
        body = {
            "name": name,
            "password": hashed_password,
            "username": username,
            "encryptedSeedPhrase": encrypted_seed_phrase,
            "xpub": xpub,
            "publicKey": public_key,
            "platform": _platform(),
            "deviceId": _device_id(),
        }
        headers = self._identity_headers(identity, challenge)
        headers["Content-Type"] = "application/json"
        r = self.s.post(url, json=body, headers=headers, timeout=60)
        if r.status_code == 412:
            try:
                data = r.json()
            except Exception:
                data = {}
            err = (data.get("error") or data.get("code") or "").lower()
            if "recollect" in err or (data.get("data") or {}).get("error") == "Recollect":
                raise RecollectRequired("identity recollect required")
            ch = (data.get("data") or {}).get("challenge") or data.get("challenge")
            if ch:
                raise ChallengeRequired(ch)
            raise AtomicMailError(f"412 without challenge payload: {r.text[:500]}")
        if r.status_code >= 400:
            raise AtomicMailError(f"register failed {r.status_code}: {r.text[:1000]}")
        return r.json()
