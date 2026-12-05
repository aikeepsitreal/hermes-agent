"""JWT signing-algorithm selection.

Hermes still defaults to RS256. Operators can set
``security.jwt_signing_algorithm`` in config.yaml to another asymmetric
algorithm the installed PyJWT build actually implements. The default is
unchanged, so existing tokens and identity providers keep verifying.

ML-DSA (FIPS 204) is intentionally rejected until PyJWT grows an algorithm
id for it. See ``docs/PQ-NOTES.md`` for the migration steps and for every
RS256/ES256/SHA-1/MD5 site that an outside API still requires.

This module does not mint GitHub App, Nous Portal, or NAS cron-fire tokens.
Those issuers fix the algorithm; routing them through this knob would make
api.github.com or the portal reject a valid install.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Optional, Sequence

logger = logging.getLogger(__name__)

# Historical default. Do not change it: every current verifier and the
# GitHub App mint path assume RS256 unless an operator opts in.
DEFAULT_JWT_SIGNING_ALGORITHM = "RS256"

# Asymmetric algorithms PyJWT can sign and verify with the ``crypto`` extra.
# HMAC (HS*) is excluded on purpose: accepting it on a JWKS verification
# path is the classic algorithm-confusion footgun. ``none`` is excluded.
# ML-DSA is absent because PyJWT has no registered id for it yet.
SUPPORTED_JWT_SIGNING_ALGORITHMS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES256K",
        "ES384",
        "ES512",
        "ES521",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
    }
)

_warned_unsupported: set[str] = set()


def _configured_algorithm() -> str:
    """Read ``security.jwt_signing_algorithm`` from the active profile.

    Failures (missing config, import cycle, unreadable file) return ""
    so callers fall back to RS256 and keep working.
    """
    try:
        from hermes_cli.config import load_config_readonly

        security = load_config_readonly().get("security") or {}
    except Exception:
        return ""
    if not isinstance(security, dict):
        return ""
    value = security.get("jwt_signing_algorithm", "")
    return value if isinstance(value, str) else ""


def _library_supports(algorithm: str) -> bool:
    """True when this process's PyJWT registers ``algorithm``.

    A name in :data:`SUPPORTED_JWT_SIGNING_ALGORITHMS` that this install
    cannot actually use must not be forwarded to ``jwt.decode`` — an
    unknown algorithm fails the whole verification call.
    """
    try:
        from jwt.algorithms import get_default_algorithms

        return algorithm in get_default_algorithms()
    except Exception:
        return algorithm == DEFAULT_JWT_SIGNING_ALGORITHM


def _raw_algorithm(config: Optional[Mapping[str, Any]]) -> str:
    if config is None:
        return _configured_algorithm()
    security = config.get("security") if isinstance(config, Mapping) else None
    if not isinstance(security, Mapping):
        return ""
    value = security.get("jwt_signing_algorithm", "")
    return value if isinstance(value, str) else ""


def resolve_jwt_signing_algorithm(
    config: Optional[Mapping[str, Any]] = None,
) -> str:
    """Return the signing algorithm to use, or RS256 when unset or unusable.

    ``config`` is the full config mapping (tests pass a stub). ``None``
    reads the on-disk config. Comparison is case-insensitive. An explicit
    ML-DSA name, ``none``, an HMAC name, or anything PyJWT does not
    implement logs once and returns RS256.
    """
    raw = _raw_algorithm(config).strip()
    if not raw:
        return DEFAULT_JWT_SIGNING_ALGORITHM
    chosen = raw.upper()
    if chosen == DEFAULT_JWT_SIGNING_ALGORITHM:
        return DEFAULT_JWT_SIGNING_ALGORITHM
    if chosen not in SUPPORTED_JWT_SIGNING_ALGORITHMS or not _library_supports(chosen):
        if chosen not in _warned_unsupported:
            _warned_unsupported.add(chosen)
            logger.warning(
                "security.jwt_signing_algorithm=%r is not usable with the "
                "installed JWT library; keeping %s. See docs/PQ-NOTES.md.",
                raw,
                DEFAULT_JWT_SIGNING_ALGORITHM,
            )
        return DEFAULT_JWT_SIGNING_ALGORITHM
    return chosen


def extend_allowed_algorithms(
    defaults: Sequence[str],
    config: Optional[Mapping[str, Any]] = None,
) -> list[str]:
    """Return ``defaults`` plus the configured algorithm when it is new.

    The default config value is RS256. Every current allowlist already
    contains RS256, so this returns the same algorithms in the same order
    until an operator selects another supported algorithm (for example
    PS256). HMAC names never get appended.
    """
    allowed = [alg for alg in defaults if isinstance(alg, str) and alg]
    chosen = resolve_jwt_signing_algorithm(config)
    if chosen in allowed:
        return allowed
    if chosen.startswith("HS") or chosen == "NONE":
        return allowed
    allowed.append(chosen)
    return allowed
