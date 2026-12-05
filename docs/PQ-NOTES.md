# Post-quantum notes

Inventory of RS256, ES256, SHA-1, and MD5 in this tree, what moved to
SHA-256, and what has to stay. Line numbers are the production (or test)
sites after this change.

ML-DSA (FIPS 204, also called Dilithium) is the replacement for RSA and
ECDSA signatures in JWTs. **PyJWT 2.13, the version this repo pins, has
no ML-DSA algorithm id.** `cryptography` 50 can do ML-DSA as a raw
signature primitive, but PyJWT will not sign or verify a JWT with it
until the library registers an `alg` value (the JOSE / COSE names in
circulation are `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`). Do not
hand-roll a JWT around `cryptography`'s ML-DSA API.

## Configurable signing algorithm

`security.jwt_signing_algorithm` in `config.yaml` (default **`RS256`**).

- Defined in `hermes_cli/config_defaults.py` (the `security` section) and
  resolved by `hermes_cli/jwt_signing.py`.
- Unset, blank, `none`, any HMAC name (`HS256` / `HS384` / `HS512`), any
  ML-DSA name, and any algorithm this process's PyJWT cannot implement
  all resolve back to `RS256`. A bad value cannot make verification start
  rejecting the tokens it accepts today.
- The self-hosted OIDC provider
  (`plugins/dashboard_auth/self_hosted/__init__.py`,
  `_id_token_algorithms()` / the `jwt.decode` call) keeps its historical
  allowlist (`RS256`, `ES256`, `RS384`, `RS512`, `ES384`, `ES512`) and
  **appends** the configured algorithm only when that algorithm is new
  and supported. With the default, the allowlist is unchanged.
- HMAC stays off that allowlist. A shared-secret algorithm on a JWKS
  verification path is the JWT algorithm-confusion bug the provider
  already refuses.

Accepted opt-in names, when the installed PyJWT registers them:
`RS384`, `RS512`, `ES256`, `ES256K`, `ES384`, `ES512`, `ES521`, `PS256`,
`PS384`, `PS512`, `EdDSA`.

### Path to ML-DSA

1. Wait until PyJWT registers an ML-DSA `alg` (and a JWK / PEM loader for
   an ML-DSA key). Confirm with
   `jwt.algorithms.get_default_algorithms()` in the pinned release.
2. Add that exact `alg` string to `SUPPORTED_JWT_SIGNING_ALGORITHMS` in
   `hermes_cli/jwt_signing.py`. Until it is in that set, config values
   are ignored and RS256 stays in force.
3. Set `security.jwt_signing_algorithm` to that name. Self-hosted OIDC
   ID-token verification will then accept it **in addition to** the
   current allowlist. Issuers that still sign RS256 keep working.
4. Minting our own ML-DSA JWTs still needs a key type PyJWT can sign
   with. Do that in `hermes_cli/jwt_signing.py`, not in each call site.
5. Do **not** point the three external mint/verify sites below at this
   knob. They fail closed against a fixed issuer algorithm.

Out of scope until those libraries and the issuers move: GitHub App
installation JWTs, Nous Portal access tokens, NAS cron-fire JWTs.

## Left as-is: required by an external API

These comments in the source say the same thing. Changing the digest or
the `alg` makes the remote service reject the request.

| Site | Lines | Why it stays |
| --- | --- | --- |
| GitHub App installation JWT, RS256 | `tools/skills_hub.py` `jwt.encode` (~465) | GitHub Apps accept only RS256. `security.jwt_signing_algorithm` deliberately does not apply. |
| Nous Portal access-token verify, RS256 | `plugins/dashboard_auth/nous/__init__.py` `algorithms=["RS256"]` (~452) | Portal mints RS256 and publishes an RSA JWKS. |
| Self-hosted OIDC ID-token allowlist, RS256/ES256 family | `plugins/dashboard_auth/self_hosted/__init__.py` `_ALLOWED_ID_TOKEN_ALGS` (~117) and `jwt.decode` (~639) | OIDC default plus the algorithms current IdPs (Keycloak, Zitadel, Authentik, …) sign with. The config knob can append a supported algorithm; it does not remove these. |
| NAS cron-fire JWT verify, RS256/RS384/RS512/ES256/ES384 | `plugins/cron_providers/chronos/verify.py` (~131) | NAS signs with those classical algorithms. The agent does not hold the signing key. |
| WeCom callback `msg_signature`, SHA1 | `plugins/platforms/wecom/wecom_crypto.py` `_sha1_signature` (~69) | WeCom/WeChat Work callback crypto. SHA1 of the sorted token, timestamp, nonce, and ciphertext. |
| Twilio `X-Twilio-Signature`, HMAC-SHA1 | `plugins/platforms/sms/adapter.py` (~283) | Twilio's request signature. Documented HMAC-SHA1. |
| WeCom media upload init `md5` field, MD5 | `plugins/platforms/wecom/adapter.py` (~1249) | The upload-init command requires MD5 of the file bytes. |
| WeChat iLink `rawfilemd5`, MD5 | `gateway/platforms/weixin.py` (~2161) | `getUploadUrl` requires MD5 of the plaintext. The CDN checks it. |
| Yuanbao / Tencent COS file UUID, MD5 | `gateway/platforms/yuanbao_media.py` `md5_hex` (~115), called from `gateway/platforms/yuanbao.py` (~3816) | The upload object id is the MD5 of the bytes. |
| Tencent COS request signature, HMAC-SHA1 and SHA1 | `gateway/platforms/yuanbao_media.py` `_cos_sign` (~317, ~339, ~351) | `q-sign-algorithm=sha1`. Both the HMAC and the hash of the HTTP string are part of that scheme. |
| QQ Bot chunked upload, MD5 + SHA1 + `md5_10m` | `gateway/platforms/qqbot/chunked_upload.py` part MD5 (~370), `_compute_file_hashes` (~567–569) | `upload_prepare` / `upload_part_finish` require those three digests, including MD5 of the first 10,002,432 bytes. |

### Test fixtures that mirror those external algorithms

Left unchanged so the tests still build the token or MAC the production
verifier checks.

- `tests/plugins/test_chronos_verify.py` `_mint` RS256 (~37)
- `tests/plugins/dashboard_auth/test_nous_provider.py` JWK `alg` (~69) and `jwt.encode` RS256 (~116)
- `tests/plugins/dashboard_auth/test_self_hosted_provider.py` JWK `alg` (~78) and `jwt.encode` RS256 (~128)
- `tests/gateway/test_sms.py` Twilio HMAC-SHA1 reference (~214)

Fake JWT headers used only to exercise parsers (not a signature):

- `tests/agent/test_auxiliary_client.py` (~538, ~563, ~872, ~915)
- `tests/agent/test_codex_cloudflare_headers.py` (~42)
- `tests/hermes_cli/test_auth_commands.py` (~22)
- `tests/hermes_cli/test_codex_cli_model_picker.py` (~24)

## Left as-is: stored data depends on the digest

| Site | Lines | Why it stays |
| --- | --- | --- |
| Bundled-skill origin hash, MD5 | `tools/skills_sync.py` `_dir_hash` (~266) | `~/.hermes/skills/.bundled_manifest` stores this digest and compares it to the user copy. A new algorithm would make every bundled skill look user-modified, and updates would be skipped. Move it only with a manifest version that rewrites existing lines. |
| Git commit ids | `tools/checkpoint_manager.py` (~150–153) | Git chooses SHA-1 (40 hex) or SHA-256 (64 hex). We only check that the string is hex. |

`_content_hash` in `tools/skills_sync.py` already prefers the SHA-256
helper in `tools/skills_guard.py` and falls back to `_dir_hash` only when
that import fails. The fallback has to stay MD5 for the reason above.

## Moved to SHA-256 (internal, not a stored checksum)

These were ids, cache-file names, or in-pass fingerprints. Nothing on
disk is keyed by the old digest, or the stored value is the resulting
id string (not recomputed on read). Truncation lengths are unchanged
where a name or id had a fixed width.

| Site | Was | Now |
| --- | --- | --- |
| Skills hub index-cache filenames | MD5 | `tools/skills_hub.py` `_ephemeral_cache_digest` (~3630), used at ~1386, ~1671, ~1898, ~2396, ~2522. A stale MD5-named cache file misses and expires. |
| MCP config revision | SHA-1, 12 hex | `tui_gateway/server.py` `_compute_mcp_rev` (~12147). Recomputed by both sides each poll. |
| Dashboard action-log names | SHA-1, 8 hex | `hermes_cli/web_server.py` (~12652, ~13624). Process-local names. |
| Context-compressor tool-result dedup | MD5, 12 hex | `agent/context_compressor.py` (~3212). One pass, not written into the session. |
| Weixin content dedup key | MD5 | `gateway/platforms/weixin.py` (~1455). In-memory TTL only. The WeChat `rawfilemd5` field above is separate and still MD5. |
| Microsoft Graph fallback message id | SHA-1, prefix `sha1:` | `gateway/platforms/msgraph_webhook.py` (~392), prefix `sha256:`. Used only when Graph sends no receipt id. |
| Responses API fallback `fc_` id | SHA-1, 24 hex | `agent/codex_responses_adapter.py` (~336). The stored value is the `fc_` string; later turns return that string and do not re-hash. Existing sessions are not rewritten. |
| Unbroker subject id | SHA-1 of 8 random bytes, 10 hex | `optional-skills/security/unbroker/scripts/dossier.py` (~27). The dossier stores the id. The digest is not derived from the name and is not recomputed. |

## Already SHA-256, or not a digest we compute

Not changed. Listed so a later pass does not "find" them as gaps.

- Dashboard password sessions (`plugins/dashboard_auth/basic/__init__.py`)
  and the gateway relay token (`gateway/relay/auth.py`) are HMAC-SHA256.
  The relay bytes must match the connector's TypeScript. Session tokens
  already in cookies are verified with SHA-256; switching the MAC would
  log every dashboard user out.
- OIDC PKCE `S256` is SHA-256 of the verifier. The OAuth spec requires
  that hash. See `plugins/dashboard_auth/self_hosted/__init__.py` and
  `plugins/memory/honcho/oauth_flow.py`.
- `plugins/security-guidance/patterns.py` (~209) is warning text about
  Node's old MD5-based `createCipher` KDF. It does not hash anything.
- `tools/checkpoint_manager.py` accepts git's own object ids (above).

## What this does not claim

RS256 and ES256 are not broken today for the key sizes we use. This
change does not remove them from any external verifier, and it does not
enable ML-DSA. It removes MD5 and SHA-1 from internal names and cache
keys where a stored manifest or an outside API does not depend on the
old digest, and it leaves a config switch that stays on RS256 until
PyJWT can do otherwise.
