# Changelog

All notable changes to `wp-rest-auth/auth-toolkit` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

## 1.3.0 - 2026-12-08

Security fixes for REST CORS and refresh-cookie defaults. `composer.json` still has no `version` field; the git tag is the package version. This changelog records 1.3.0, and no tag is created here.

### Security

- `Cors` is the REST CORS authority when a plugin enables it. `rest_send_cors_headers` is removed from `rest_pre_serve_request` (priority 10) on `rest_api_init`, and again at priority 0 of `rest_pre_serve_request`, so WordPress no longer reflects an arbitrary `Origin` with `Access-Control-Allow-Credentials: true`.
- Headers are sent only for an allowlisted origin. A missing or disallowed `Origin` gets no `Access-Control-Allow-Origin` and no `Access-Control-Allow-Credentials`. `Vary: Origin` is sent whenever an `Origin` header is present.
- An empty allowlist denies cross-origin requests. Same-origin requests do not need these headers and keep working.
- A bare `*` entry is ignored. It is not reflected, and it is never combined with credentials. `_doing_it_wrong()` reports it (since 1.3.0). The settings field shows the same warning.
- A `*` in a host matches exactly one DNS label. `https://*.example.com` matches `https://app.example.com` and does not match `https://a.b.example.com`, `https://evilexample.com`, `https://example.com.evil.net`, or `https://a.example.com@evil`. Each `*` is one label. Scheme and port must match exactly. Comparison is case-insensitive and ignores one trailing slash. The match is an anchored regular expression with dots escaped.
- `SameSite=None` is never returned without `Secure`, including on localhost. On HTTPS, `Secure` is turned on. On plain HTTP, `SameSite` is lowered to `Lax`. `Cookie::set()` applies the same pair after the `wp_rest_auth_cookie_samesite` filter.
- Same-site for `SameSite` is the scheme plus the registrable domain. Ports are not part of the site, so `http://localhost:5173` and `http://localhost:8884` stay `Lax`. `SameSite=None` is selected only for a cross-site request that is also HTTPS.
- `wp_get_environment_type()` defaults to `production` when `WP_ENVIRONMENT_TYPE` is unset, which skipped the host check. An explicit constant or environment variable still wins (`local` is development). Otherwise the host is used, with the port removed, so `localhost:8884` is development. `WP_DEBUG` still selects development.

### Changed

- `Cors::getFromWordPressOption()` no longer returns a bare `*` entry. The method signature is unchanged.
- `Cors::originIsAllowed()` reports whether one Origin is on the allowlist, using the same rules as `handleRequest()`.
- `CookieConfig::pairSameSiteSecure()` is the shared browser check used by configuration and `Cookie::set()`.

CI follow-up that was already on `main` after the `v1.0.1` tag:

- Drop the `version` field from `composer.json` so `composer validate --strict` passes. The git tag is the package version.
- Plugin Check: readme `Tested up to` is 7.1, the generated plugin header version matches stable tag `1.3.0`, and the non-WordPress `parse_url()` fallback is marked for the sniffer.

## 1.2.0 - 2026-12-08

`RefreshTokenManager` can list and invalidate active refresh sessions. Existing store, validate, and revoke methods are unchanged. Callers still choose the token type (`jwt` or `oauth2`) in the constructor, so an OAuth manager does not see JWT rows.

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
