"""HMAC-SHA256 for the lab and Ed25519 for production proposal signatures."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from soc_common.canonical import canonical_json


class SignatureError(ValueError):
    pass


def _decode_key(value: str) -> bytes:
    if value.startswith("-----BEGIN"):
        return value.encode("utf-8")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError:
        return value.encode("utf-8")


class ProposalSigner:
    def __init__(self, algorithm: str, key: str, kid: str = "lab-v1") -> None:
        self.algorithm = algorithm
        self.kid = kid
        if algorithm == "hmac-sha256":
            secret = _decode_key(key)
            if len(secret) < 32:
                raise ValueError("SOC_SIGNING_KEY must contain at least 32 random bytes")
            self._hmac_key = secret
            self._private_key = None
            self._public_key = None
        elif algorithm == "ed25519":
            raw = _decode_key(key)
            self._private_key = serialization.load_pem_private_key(raw, password=None)
            if not isinstance(self._private_key, Ed25519PrivateKey):
                raise ValueError("signing private key must be Ed25519")
            self._public_key = self._private_key.public_key()
            self._hmac_key = None
        else:
            raise ValueError("unsupported signing algorithm")

    @classmethod
    def from_env(cls) -> "ProposalSigner":
        private = os.getenv("SOC_SIGNING_PRIVATE_KEY")
        if private:
            return cls("ed25519", private, os.getenv("SOC_SIGNING_KID", "ed25519-v1"))
        key = os.getenv("SOC_SIGNING_KEY", "")
        return cls("hmac-sha256", key, os.getenv("SOC_SIGNING_KID", "lab-v1"))

    def sign(self, value: object) -> str:
        payload = canonical_json(value)
        if self.algorithm == "hmac-sha256":
            assert self._hmac_key is not None
            digest = hmac.new(self._hmac_key, payload, hashlib.sha256).digest()
        else:
            assert self._private_key is not None
            digest = self._private_key.sign(payload)
        return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    def verify(self, value: object, signature: str, kid: str) -> bool:
        if not hmac.compare_digest(kid, self.kid):
            return False
        payload = canonical_json(value)
        try:
            supplied = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            if self.algorithm == "hmac-sha256":
                assert self._hmac_key is not None
                expected = hmac.new(self._hmac_key, payload, hashlib.sha256).digest()
                return hmac.compare_digest(supplied, expected)
            assert self._public_key is not None
            self._public_key.verify(supplied, payload)
            return True
        except (ValueError, InvalidSignature):
            return False


class ProposalVerifier:
    """Executor-side verifier; Ed25519 mode needs only the pinned public key."""

    def __init__(self, algorithm: str, key: str, kid: str = "lab-v1") -> None:
        self.algorithm = algorithm
        self.kid = kid
        if algorithm == "hmac-sha256":
            secret = _decode_key(key)
            if len(secret) < 32:
                raise ValueError("SOC_SIGNING_KEY must contain at least 32 random bytes")
            self._hmac_key = secret
            self._public_key = None
        elif algorithm == "ed25519":
            raw = _decode_key(key)
            self._public_key = serialization.load_pem_public_key(raw)
            if not isinstance(self._public_key, Ed25519PublicKey):
                raise ValueError("verification key must be Ed25519")
            self._hmac_key = None
        else:
            raise ValueError("unsupported signing algorithm")

    @classmethod
    def from_env(cls) -> "ProposalVerifier":
        public = os.getenv("SOC_SIGNING_PUBLIC_KEY")
        if public:
            return cls("ed25519", public, os.getenv("SOC_SIGNING_KID", "ed25519-v1"))
        return cls("hmac-sha256", os.getenv("SOC_SIGNING_KEY", ""), os.getenv("SOC_SIGNING_KID", "lab-v1"))

    def verify(self, value: object, signature: str, kid: str) -> bool:
        if not hmac.compare_digest(kid, self.kid):
            return False
        payload = canonical_json(value)
        try:
            supplied = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
            if self.algorithm == "hmac-sha256":
                assert self._hmac_key is not None
                expected = hmac.new(self._hmac_key, payload, hashlib.sha256).digest()
                return hmac.compare_digest(supplied, expected)
            assert self._public_key is not None
            self._public_key.verify(supplied, payload)
            return True
        except (ValueError, InvalidSignature):
            return False
