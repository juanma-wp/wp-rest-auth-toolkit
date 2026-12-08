# Changelog

All notable changes to `wp-rest-auth/auth-toolkit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

CI follow-up after the `v1.0.1` tag. Runtime behavior is unchanged, and the tag stays on `4dec5de`.

- Drop the `version` field from `composer.json` so `composer validate --strict` passes. The git tag is the package version.
- Plugin Check: readme `Tested up to` is 7.1, the generated plugin header version matches stable tag `1.0.1`, and the non-WordPress `parse_url()` fallback is marked for the sniffer.

## 1.2.0 - Unreleased

Not tagged. `RefreshTokenManager` can list and invalidate active refresh sessions. Existing store, validate, and revoke methods are unchanged. Callers still choose the token type (`jwt` or `oauth2`) in the constructor, so an OAuth manager does not see JWT rows.

### Added

- `listActive()` returns a page of active sessions (not revoked, not expired) for one user or for every user. The rows include id, user, created time, expiry, IP, and user agent. There is no last-used column.
- `findById()` reads one session, including revoked and expired rows.
- `revokeActiveById()` sets `is_revoked` on one active row and returns true only when that row changed. An optional user id keeps the update from touching another user's session.

## 1.1.0 - 2026-12-08

### Added

- `WPRestAuth\AuthToolkit\Http\BearerToken` reads a Bearer token and applies a plugin's authenticator only when that plugin claims the token. Any other token leaves the incoming `rest_authentication_errors` value unchanged.
- `WPRestAuth\AuthToolkit\JWT\JwtStructure::peek()` reads a JWT header and payload without checking the signature or the expiry, so a plugin can tell its own tokens from someone else's before it verifies them.

## 1.0.1 - 2026-12-07

This tag is the first git tag for the package. The library code is commit `747fcb0` (`composer.json` already declared `1.0.1`). This changelog is the only file added on top of that commit.

### Changed

- `WPRestAuth\AuthToolkit\Token\RefreshTokenManager::__construct()` takes three arguments: table name, secret, and token type (`'jwt'` or `'oauth2'`). The cache group and cache TTL parameters were removed in `e5af37e` ("Refactor RefreshTokenManager to remove cache group parameter"). Callers that still pass those extra arguments raise `ArgumentCountError` on PHP 7.4 and newer.
