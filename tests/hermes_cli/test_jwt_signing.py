"""security.jwt_signing_algorithm stays RS256 unless the operator opts in.

The default must match the historical verifiers. An unknown name, an HMAC
name, or an algorithm this PyJWT build cannot implement falls back to
RS256 so a typo cannot lock every login out.
"""

from __future__ import annotations

import hashlib

from hermes_cli.jwt_signing import (
    DEFAULT_JWT_SIGNING_ALGORITHM,
    extend_allowed_algorithms,
    resolve_jwt_signing_algorithm,
)

_OIDC_DEFAULTS = ("RS256", "ES256", "RS384", "RS512", "ES384", "ES512")


def test_unset_config_keeps_rs256():
    assert resolve_jwt_signing_algorithm({}) == DEFAULT_JWT_SIGNING_ALGORITHM
    assert resolve_jwt_signing_algorithm({"security": {}}) == "RS256"
    assert resolve_jwt_signing_algorithm({"security": {"jwt_signing_algorithm": "  "}}) == "RS256"


def test_case_insensitive_supported_override():
    cfg = {"security": {"jwt_signing_algorithm": "es256"}}
    assert resolve_jwt_signing_algorithm(cfg) == "ES256"


def test_pq_hmac_and_unknown_names_fall_back_to_rs256():
    for name in ("ML-DSA-65", "ML-DSA-44", "none", "HS256", "not-an-alg"):
        cfg = {"security": {"jwt_signing_algorithm": name}}
        assert resolve_jwt_signing_algorithm(cfg) == "RS256", name


def test_library_without_the_algorithm_falls_back(monkeypatch):
    monkeypatch.setattr(
        "hermes_cli.jwt_signing._library_supports",
        lambda algorithm: algorithm == "RS256",
    )
    cfg = {"security": {"jwt_signing_algorithm": "ES256"}}
    assert resolve_jwt_signing_algorithm(cfg) == "RS256"


def test_default_allowlist_is_unchanged():
    assert extend_allowed_algorithms(_OIDC_DEFAULTS, {}) == list(_OIDC_DEFAULTS)
    cfg = {"security": {"jwt_signing_algorithm": "RS256"}}
    assert extend_allowed_algorithms(_OIDC_DEFAULTS, cfg) == list(_OIDC_DEFAULTS)


def test_opt_in_algorithm_is_appended_once():
    cfg = {"security": {"jwt_signing_algorithm": "PS256"}}
    assert extend_allowed_algorithms(_OIDC_DEFAULTS, cfg) == [
        *_OIDC_DEFAULTS,
        "PS256",
    ]
    # ES256 is already in the historical set — do not duplicate it.
    es = {"security": {"jwt_signing_algorithm": "ES256"}}
    assert extend_allowed_algorithms(_OIDC_DEFAULTS, es) == list(_OIDC_DEFAULTS)


def test_reads_on_disk_config_when_no_mapping_is_passed(monkeypatch):
    monkeypatch.setattr(
        "hermes_cli.jwt_signing._configured_algorithm",
        lambda: "PS384",
    )
    assert resolve_jwt_signing_algorithm() == "PS384"


def test_self_hosted_default_allowlist_matches_historical_set(monkeypatch):
    """An empty profile must still accept exactly the OIDC algorithms it did."""
    monkeypatch.setattr(
        "hermes_cli.jwt_signing._configured_algorithm",
        lambda: "",
    )
    from plugins.dashboard_auth.self_hosted import (
        _ALLOWED_ID_TOKEN_ALGS,
        _id_token_algorithms,
    )

    assert _id_token_algorithms() == list(_ALLOWED_ID_TOKEN_ALGS)


def test_hub_cache_digest_is_sha256_of_the_material():
    from tools.skills_hub import _ephemeral_cache_digest

    material = "https://example.test/skills/index.json|10"
    assert _ephemeral_cache_digest(material) == hashlib.sha256(
        material.encode("utf-8")
    ).hexdigest()
    assert _ephemeral_cache_digest(material) != hashlib.md5(
        material.encode("utf-8")
    ).hexdigest()
