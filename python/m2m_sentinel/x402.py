"""
M2M Sentinel — Autonomous Headless x402 Python Signer Client.

Handles HTTP 402 Payment Required challenges by signing EIP-712 / EIP-3009
transfer authorizations for Base USDC without browser wallet dependencies.

Every field that decides where money goes (network, asset, recipient, scheme,
amount, validity window) is checked against local constants before anything
is signed. A missing or malformed field is a refusal, never a default.
"""

import json
import base64
import time
import os
import re
import urllib.request
import urllib.error
import urllib.parse
from decimal import Decimal

BASE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_CHAIN_ID = 8453
BASE_NETWORK = "eip155:8453"

EXPECTED_PAYOUT_RECIPIENT = "0x6d6c398390cfb88f1cd42715b84906a0bd6652aa"
DEFAULT_MAX_PRICE_USD = 0.05  # 5 cents maximum per autonomous request
DEFAULT_BASE_URL = "https://api.m2msentinel.com"
EIP712_TOKEN_NAME = "USD Coin"
EIP712_TOKEN_VERSION = "2"

# Bounds for a challenge-supplied authorization window. A hostile or buggy
# server must not obtain a long-lived authorization it can settle later.
MIN_TIMEOUT_SECONDS = 1
MAX_TIMEOUT_SECONDS = 300
DEFAULT_TIMEOUT_SECONDS = 120

_V2_SCHEMES = frozenset(["exact"])
_LEGACY_SCHEMES = frozenset(["exact", "eip3009"])
_LEGACY_NETWORKS = frozenset([BASE_NETWORK, "base", "base-mainnet"])
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_LOOPBACK_HOSTS = frozenset(["localhost", "127.0.0.1", "::1"])


def _policy_error(message):
    return ValueError(f"[x402 Security Policy] {message}")


def _is_address(value):
    return isinstance(value, str) and bool(_ADDRESS_RE.match(value))


def _parse_timeout_seconds(value):
    if value is None:
        return None
    if isinstance(value, bool):
        parsed = None
    elif isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        parsed = None
    if parsed is None or parsed < MIN_TIMEOUT_SECONDS or parsed > MAX_TIMEOUT_SECONDS:
        raise _policy_error(
            f"Refusing to sign: maxTimeoutSeconds ({value!r}) must be an integer between "
            f"{MIN_TIMEOUT_SECONDS} and {MAX_TIMEOUT_SECONDS}."
        )
    return parsed


def _without_none(mapping):
    """Drop optional keys whose value is None so they are omitted, not null."""
    return {key: value for key, value in mapping.items() if value is not None}


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """urllib follows redirects by default; automatic payment never does."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code,
            f"[x402] Refusing to follow an HTTP {code} redirect during automatic payment.",
            headers, fp,
        )


class X402SignerClient:
    """Headless x402 payment client for autonomous Python agents on Base."""

    def __init__(self, private_key=None, base_url=DEFAULT_BASE_URL, timeout=30, max_price_usd=DEFAULT_MAX_PRICE_USD):
        self.private_key = private_key or os.getenv("M2M_AGENT_WALLET_KEY")
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = timeout
        self.max_price_usd = float(max_price_usd)
        # Decimal avoids float truncation (e.g. 0.29 * 1e6 == 289999.99...).
        self.max_amount_units = int(Decimal(str(max_price_usd)) * 1_000_000)
        self.expected_recipient = EXPECTED_PAYOUT_RECIPIENT
        self._opener = urllib.request.build_opener(_RefuseRedirects())

    def _parse_challenge(self, header_value, body=None):
        if header_value:
            try:
                return json.loads(header_value)
            except Exception:
                try:
                    normalized = header_value.replace("-", "+").replace("_", "/")
                    padded = normalized + "=" * (-len(normalized) % 4)
                    return json.loads(base64.b64decode(padded).decode("utf-8"))
                except Exception:
                    pass
        if isinstance(body, dict):
            # Return the whole PaymentRequired, not accepts[0]: the signer needs
            # `resource` and must echo the chosen offer back as `accepted`.
            if isinstance(body.get("accepts"), list) and len(body["accepts"]) > 0:
                return body
            if isinstance(body.get("paymentRequired"), dict):
                return body["paymentRequired"]
        return None

    def _evaluate_challenge(self, challenge):
        """Validate the challenge; return (is_v2, offer, amount_units, timeout_seconds)."""
        if not isinstance(challenge, dict):
            raise _policy_error("Refusing to sign: the payment challenge must be an object.")
        # x402 v2 nests the offer under `accepts` and is identified by its presence.
        accepts = challenge.get("accepts")
        is_v2 = isinstance(accepts, list) and len(accepts) > 0
        offer = accepts[0] if is_v2 else challenge
        if not isinstance(offer, dict):
            raise _policy_error("Refusing to sign: the payment offer must be an object.")

        scheme = offer.get("scheme")
        if not isinstance(scheme, str) or scheme not in (_V2_SCHEMES if is_v2 else _LEGACY_SCHEMES):
            raise _policy_error(f"Refusing to sign for unsupported or missing scheme: {scheme!r}.")

        if is_v2:
            if offer.get("network") != BASE_NETWORK:
                raise _policy_error(
                    f"Refusing to sign on unverified network chainId: {offer.get('network')!r}. "
                    "Autonomous signer strictly requires Base Mainnet (8453)."
                )
        else:
            network = offer.get("network")
            chain_id = offer.get("chainId")
            if network is None and chain_id is None:
                raise _policy_error(
                    "Refusing to sign on unverified network chainId: the challenge names no network. "
                    "Autonomous signer strictly requires Base Mainnet (8453)."
                )
            if network is not None and network not in _LEGACY_NETWORKS:
                raise _policy_error(
                    f"Refusing to sign on unverified network chainId: {network!r}. "
                    "Autonomous signer strictly requires Base Mainnet (8453)."
                )
            if chain_id is not None and str(chain_id).strip() != str(BASE_CHAIN_ID):
                raise _policy_error(
                    f"Refusing to sign on unverified network chainId: {chain_id!r}. "
                    "Autonomous signer strictly requires Base Mainnet (8453)."
                )

        # v2 carries the token address in `asset`; the legacy shape carries a
        # symbol there and the address in `assetContract`.
        asset = offer.get("asset") if is_v2 else offer.get("assetContract", offer.get("asset"))
        if not _is_address(asset):
            raise _policy_error("Refusing to sign for unapproved asset: the challenge asset contract is missing or malformed.")
        if asset.lower() != BASE_USDC_CONTRACT.lower():
            raise _policy_error(
                f"Refusing to sign for unapproved asset: {asset}. "
                f"Autonomous signer strictly requires Base USDC ({BASE_USDC_CONTRACT})."
            )

        pay_to = offer.get("payTo") if is_v2 else offer.get("payTo", offer.get("recipient"))
        if not _is_address(pay_to):
            raise _policy_error("Refusing to sign: the challenge recipient (payTo) is missing or malformed.")
        if pay_to.lower() != EXPECTED_PAYOUT_RECIPIENT.lower():
            raise _policy_error(
                f"Refusing to sign for unexpected recipient: {pay_to}. "
                f"Autonomous signer strictly requires {EXPECTED_PAYOUT_RECIPIENT}."
            )

        extra = offer.get("extra")
        if extra is not None and not isinstance(extra, dict):
            raise _policy_error("Refusing to sign: the challenge extra field is malformed.")
        extra = extra or {}
        token_name = extra.get("name", offer.get("tokenName"))
        token_version = extra.get("version", offer.get("tokenVersion"))
        if token_name is not None and token_name != EIP712_TOKEN_NAME:
            raise _policy_error(f"Refusing to sign for unexpected tokenName: {token_name}. Expected {EIP712_TOKEN_NAME}.")
        if token_version is not None and str(token_version) != EIP712_TOKEN_VERSION:
            raise _policy_error(f"Refusing to sign for unexpected tokenVersion: {token_version}. Expected {EIP712_TOKEN_VERSION}.")

        # Never invent a price. A guessed amount produces an authorization the
        # server refuses, which is indistinguishable from a rejected payment.
        raw_amount = None
        for key in ("amount", "maxAmountRequired", "amountUnits"):
            if offer.get(key) is not None:
                raw_amount = offer.get(key)
                break
        requested_amount_units = None
        if isinstance(raw_amount, int) and not isinstance(raw_amount, bool) and raw_amount > 0:
            requested_amount_units = str(raw_amount)
        elif isinstance(raw_amount, str) and raw_amount.strip().isdigit():
            requested_amount_units = raw_amount.strip()
        if not requested_amount_units or int(requested_amount_units) <= 0:
            raise ValueError("[x402] The challenge carried no readable amount. Refusing to guess a price.")
        if int(requested_amount_units) > self.max_amount_units:
            raise _policy_error(
                f"Requested amount ({requested_amount_units} units) exceeds local client authorized price ceiling "
                f"({self.max_amount_units} units / ${self.max_price_usd})."
            )

        timeout_seconds = _parse_timeout_seconds(offer.get("maxTimeoutSeconds"))
        if timeout_seconds is None:
            timeout_seconds = DEFAULT_TIMEOUT_SECONDS if is_v2 else MAX_TIMEOUT_SECONDS
        return is_v2, offer, requested_amount_units, timeout_seconds

    def sign_authorization(self, challenge=None):
        if not self.private_key:
            raise ValueError("Signer private key is required to sign x402 payment authorization")

        if challenge is None:
            challenge = {}

        # 1. IMMUTABLE LOCAL SECURITY CONSTANTS (Never challenge-controlled)
        chain_id = BASE_CHAIN_ID
        token_contract = BASE_USDC_CONTRACT
        pay_to = EXPECTED_PAYOUT_RECIPIENT

        # 2. STRICT CHALLENGE INTEGRITY AND PRICE CEILING CHECKS (before any import
        # of the signing backend, so a refusal never depends on it being installed)
        is_v2, offer, amount_units, timeout_seconds = self._evaluate_challenge(challenge)

        now = int(time.time())
        valid_after = 0 if is_v2 else now - 60
        valid_before = now + timeout_seconds
        nonce = "0x" + os.urandom(32).hex()

        try:
            from eth_account import Account
            from eth_account.messages import encode_typed_data
        except ImportError:
            raise RuntimeError("eth-account is required for local EIP-712 signing: pip install eth-account")

        account = Account.from_key(self.private_key)
        from_address = account.address

        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "TransferWithAuthorization": [
                    {"name": "from", "type": "address"},
                    {"name": "to", "type": "address"},
                    {"name": "value", "type": "uint256"},
                    {"name": "validAfter", "type": "uint256"},
                    {"name": "validBefore", "type": "uint256"},
                    {"name": "nonce", "type": "bytes32"},
                ],
            },
            "primaryType": "TransferWithAuthorization",
            "domain": {
                "name": EIP712_TOKEN_NAME,
                "version": EIP712_TOKEN_VERSION,
                "chainId": chain_id,
                "verifyingContract": token_contract,
            },
            "message": {
                "from": from_address,
                "to": pay_to,
                "value": int(amount_units),
                "validAfter": valid_after,
                "validBefore": valid_before,
                "nonce": bytes.fromhex(nonce[2:]),
            },
        }

        signable = encode_typed_data(full_message=typed_data)
        signed = Account.sign_message(signable, private_key=self.private_key)

        v = int(signed.v)
        if v in (0, 1):
            v += 27
        r_hex = "0x" + format(int(signed.r), "064x")
        s_hex = "0x" + format(int(signed.s), "064x")
        signature_hex = r_hex + s_hex[2:] + format(v, "02x")

        if is_v2:
            # The canonical v2 envelope. Omitting `accepted` does not read
            # as "no payment": it crashes the server's offer matcher, which
            # then answers 402 with an opaque body. There is deliberately no
            # top-level scheme/network in v2 -- both live inside `accepted`.
            # `resource` and `extensions` are echoed back only when the server
            # sent them; serializing them as null breaks strict matchers.
            return _without_none({
                "x402Version": 2,
                "resource": challenge.get("resource"),
                "accepted": offer,
                # The CDP Bazaar indexes a resource from the bazaar extension
                # carried by the settlement, so advertised extensions are echoed.
                "extensions": challenge.get("extensions"),
                "payload": {
                    "authorization": {
                        "from": from_address,
                        "to": pay_to,
                        "value": amount_units,
                        "validAfter": str(valid_after),
                        "validBefore": str(valid_before),
                        "nonce": nonce,
                    },
                    "signature": signature_hex,
                },
            })

        # Legacy flat envelope, for servers that do not advertise `accepts`.
        return {
            "x402Version": 2,
            "scheme": "eip3009",
            "network": BASE_NETWORK,
            "token": token_contract,
            "authorization": {
                "from": from_address,
                "to": pay_to,
                "value": amount_units,
                "validAfter": valid_after,
                "validBefore": valid_before,
                "nonce": nonce,
                "v": v,
                "r": r_hex,
                "s": s_hex,
                "signature": signature_hex,
            },
        }

    def _resolve_url(self, path):
        """Refuse any target outside the configured base_url origin."""
        base = urllib.parse.urlsplit(self.base_url)
        host = (base.hostname or "").lower()
        if base.scheme not in ("http", "https") or not host or base.username or base.password:
            raise _policy_error("The configured base_url must be an absolute HTTP(S) URL without credentials.")
        if base.scheme != "https" and host not in _LOOPBACK_HOSTS:
            raise _policy_error("Automatic payment requires an HTTPS base_url (plaintext HTTP is allowed only for loopback tests).")
        if not isinstance(path, str) or not path:
            raise ValueError("A request path is required")
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", path):
            url = path
        elif path.startswith("//"):
            # Protocol-relative targets inherit the base scheme, as in a browser,
            # and are then origin-checked like any absolute URL.
            url = f"{base.scheme}:{path}"
        else:
            url = f"{self.base_url}/{path.lstrip('/')}"
        target = urllib.parse.urlsplit(url)

        def origin(parts):
            default_port = 443 if parts.scheme == "https" else 80
            try:
                port = parts.port
            except ValueError:
                return None
            return (parts.scheme.lower(), (parts.hostname or "").lower(), port or default_port)

        target_origin = origin(target)
        if target_origin is None or target_origin != origin(base) or target.username or target.password:
            raise _policy_error(
                f"Refusing to request {target.scheme}://{target.netloc}: automatic payment is limited "
                f"to the configured base_url origin {base.scheme}://{base.netloc}."
            )
        return url

    def _read_response(self, resp):
        raw = resp.read().decode("utf-8")
        try:
            return {"status": resp.status, "data": json.loads(raw)}
        except Exception:
            return {"status": resp.status, "text": raw}

    def fetch_with_auto_payment(self, path, method="GET", headers=None, body=None):
        url = self._resolve_url(path)
        req_headers = {"Accept": "application/json", "User-Agent": "M2M-Sentinel-Python-Signer/1.2.9"}
        if headers:
            req_headers.update(headers)

        data = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
            # A JSON body is always labelled as JSON so the server parses it.
            if not isinstance(body, str) or not any(k.lower() == "content-type" for k in req_headers):
                for key in [k for k in req_headers if k.lower() == "content-type"]:
                    del req_headers[key]
                req_headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)

        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return self._read_response(resp)
        except urllib.error.HTTPError as err:
            if err.code != 402:
                raise

            challenge_header = err.headers.get("PAYMENT-REQUIRED") or err.headers.get("x402-payment-required")
            try:
                body_json = json.loads(err.read().decode("utf-8"))
            except Exception:
                body_json = None

            challenge = self._parse_challenge(challenge_header, body_json)
            if not challenge:
                raise ValueError("Could not extract x402 payment challenge from HTTP 402 response")

            payment_payload = self.sign_authorization(challenge)
            payment_b64 = base64.b64encode(json.dumps(payment_payload).encode("utf-8")).decode("utf-8")

            for key in [k for k in req_headers if k.lower() == "payment-signature"]:
                del req_headers[key]
            req_headers["PAYMENT-SIGNATURE"] = payment_b64
            retry_req = urllib.request.Request(url, data=data, headers=req_headers, method=method)

            with self._opener.open(retry_req, timeout=self.timeout) as resp:
                return self._read_response(resp)
