"""Protection of the device access token at rest.

Scheme selection (see :func:`default_protector`):

* Windows: DPAPI (``CryptProtectData``) with the *local machine* flag, so the SYSTEM
  service and Administrators' tooling can decrypt it while the key never lives in this code
  base. The data directory ACL (SYSTEM/Administrators only) remains the access gate.
* Elsewhere, when ``OPENGUARD_STORAGE_KEY`` is set: AES-256-GCM (requires the optional
  ``cryptography`` package). The key is derived from the environment secret; it is never stored.
* Elsewhere without a key: a clearly labelled *plain* scheme. This exists only so the project
  runs on development machines; it provides no confidentiality and logs a warning.

Stored values are self-describing (``ogkp1$<scheme>$<base64>``) so a legacy plaintext token
can be recognised and migrated transparently.
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import secrets
from typing import Protocol

logger = logging.getLogger(__name__)

PREFIX = "ogkp1"
_SEPARATOR = "$"
_DPAPI_ENTROPY = b"OpenGuardKids/agent_credentials/v1"
_AAD = b"ogk-agent-credentials-v1"


class CredentialProtectionError(RuntimeError):
    """The stored credential could not be protected or unprotected."""


class CredentialProtector(Protocol):
    scheme: str

    def protect(self, plaintext: bytes) -> bytes: ...

    def unprotect(self, blob: bytes) -> bytes: ...


class PlaintextProtector:
    """Development-only scheme: base64 only, no confidentiality."""

    scheme = "plain"

    def protect(self, plaintext: bytes) -> bytes:
        return plaintext

    def unprotect(self, blob: bytes) -> bytes:
        return blob


class AesGcmProtector:
    """AES-256-GCM with a key derived from a high-entropy environment secret."""

    scheme = "aesgcm"

    def __init__(self, secret: str) -> None:
        if len(secret) < 32:
            raise CredentialProtectionError("OPENGUARD_STORAGE_KEY must contain at least 32 characters")
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:  # pragma: no cover - depends on optional package
            raise CredentialProtectionError(
                "AES-GCM storage encryption requires the optional 'cryptography' package"
            ) from exc
        self._aead = AESGCM(hashlib.sha256(secret.encode("utf-8")).digest())

    def protect(self, plaintext: bytes) -> bytes:
        nonce = secrets.token_bytes(12)
        return nonce + self._aead.encrypt(nonce, plaintext, _AAD)

    def unprotect(self, blob: bytes) -> bytes:
        if len(blob) < 12 + 16:
            raise CredentialProtectionError("encrypted credential is truncated")
        try:
            return self._aead.decrypt(blob[:12], blob[12:], _AAD)
        except Exception as exc:  # cryptography raises InvalidTag, which has no useful detail
            raise CredentialProtectionError(
                "credential could not be decrypted (wrong OPENGUARD_STORAGE_KEY or tampered data)"
            ) from exc


class DpapiProtector:
    """Windows DPAPI, machine scope. Only constructible on Windows."""

    scheme = "dpapi"
    _UI_FORBIDDEN = 0x1
    _LOCAL_MACHINE = 0x4

    def __init__(self) -> None:
        if os.name != "nt":
            raise CredentialProtectionError("DPAPI is only available on Windows")

    def _call(self, function: str, data: bytes) -> bytes:
        import ctypes
        from ctypes import wintypes

        class DataBlob(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        operation = getattr(crypt32, function)
        operation.restype = wintypes.BOOL
        if function == "CryptProtectData":
            operation.argtypes = [ctypes.POINTER(DataBlob), wintypes.LPCWSTR, ctypes.POINTER(DataBlob),
                                  ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob)]
        else:
            operation.argtypes = [ctypes.POINTER(DataBlob), ctypes.c_void_p, ctypes.POINTER(DataBlob),
                                  ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(DataBlob)]

        data_buffer = ctypes.create_string_buffer(data, len(data))
        entropy_buffer = ctypes.create_string_buffer(_DPAPI_ENTROPY, len(_DPAPI_ENTROPY))
        source = DataBlob(len(data), ctypes.cast(data_buffer, ctypes.POINTER(ctypes.c_char)))
        entropy = DataBlob(len(_DPAPI_ENTROPY), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_char)))
        result = DataBlob()
        flags = self._UI_FORBIDDEN | self._LOCAL_MACHINE
        if function == "CryptProtectData":
            ok = operation(ctypes.byref(source), "OpenGuard agent credential", ctypes.byref(entropy),
                           None, None, flags, ctypes.byref(result))
        else:
            ok = operation(ctypes.byref(source), None, ctypes.byref(entropy),
                           None, None, flags, ctypes.byref(result))
        if not ok:
            raise CredentialProtectionError(f"{function} failed with Windows error {ctypes.get_last_error()}")
        try:
            return ctypes.string_at(result.pbData, result.cbData)
        finally:
            kernel32.LocalFree(ctypes.cast(result.pbData, ctypes.c_void_p))

    def protect(self, plaintext: bytes) -> bytes:
        return self._call("CryptProtectData", plaintext)

    def unprotect(self, blob: bytes) -> bytes:
        return self._call("CryptUnprotectData", blob)


_warned_plaintext = False


def default_protector() -> CredentialProtector:
    global _warned_plaintext
    if os.name == "nt":
        return DpapiProtector()
    secret = os.getenv("OPENGUARD_STORAGE_KEY")
    if secret:
        return AesGcmProtector(secret)
    if not _warned_plaintext:
        logger.warning("No credential protection available (non-Windows, OPENGUARD_STORAGE_KEY unset): "
                       "agent token is stored without encryption. Development use only.")
        _warned_plaintext = True
    return PlaintextProtector()


def protect_text(value: str, protector: CredentialProtector) -> str:
    blob = protector.protect(value.encode("utf-8"))
    return _SEPARATOR.join((PREFIX, protector.scheme, base64.b64encode(blob).decode("ascii")))


def is_protected(value: str) -> bool:
    return value.startswith(PREFIX + _SEPARATOR)


def unprotect_text(value: str, protector: CredentialProtector) -> tuple[str, bool]:
    """Return ``(plaintext, needs_migration)``.

    A value without the ``ogkp1$`` prefix is a legacy plaintext token and is returned as-is with
    ``needs_migration=True``. A protected value written by a different scheme than the active
    protector is rejected rather than guessed at.
    """
    if not is_protected(value):
        return value, True
    try:
        _, scheme, encoded = value.split(_SEPARATOR, 2)
        blob = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise CredentialProtectionError("stored credential has an invalid encoding") from exc
    if scheme != protector.scheme:
        raise CredentialProtectionError(
            f"stored credential uses scheme '{scheme}' but the active scheme is '{protector.scheme}'"
        )
    return protector.unprotect(blob).decode("utf-8"), False
