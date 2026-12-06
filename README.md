![Laravel Rust Scanner Guard Traefik](banners/laravel-rust-scanner-guard-traefik.png)

# Laravel Rust Scanner Guard Traefik

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-traefik?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-traefik/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-traefik/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-traefik/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-traefik?style=flat-square)](LICENSE.md)

Traefik integration for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Hands your bans and `ip_blocklist` to Traefik as a deny-IP middleware, so Traefik rejects banned scanners before they reach any app behind it. One app's bans can protect every router that uses the middleware.

Traefik has no built-in IP *deny* middleware (only `ipAllowList`), so this uses the [denyip](https://plugins.traefik.io/plugins/62947363ffc0cd18356a97d1/deny-ip-plugin) plugin. The list reaches Traefik as a file (recommended) or through an HTTP endpoint that Traefik polls.

```json
{"http":{"middlewares":{"scanner-guard":{"plugin":{"denyip":{"ipDenyList":["185.177.72.0/24","203.0.113.7"]}}}}}}
```

Rust port of [jeffersongoncalves/laravel-scanner-guard-traefik](https://github.com/jeffersongoncalves/laravel-scanner-guard-traefik). Same output, same env vars; the file sink is added on its own when `SCANNER_GUARD_TRAEFIK_FILE` is set.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }
laravel-rust-scanner-guard-traefik = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-traefik" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);
        providers.add(laravel_rust_scanner_guard_traefik::ScannerGuardTraefikServiceProvider);
    })
```

## Traefik setup: file provider (recommended)

With the HTTP provider, Traefik holds the list only in memory. If the app is down, or the token no longer matches, the poll fails and Traefik drops `scanner-guard@http`; every router that uses it stops serving. The file provider avoids that: the app writes the list to a file in a directory shared with Traefik, and when the app is down the file stays where it is. No token is needed.

```dotenv
SCANNER_GUARD_TRAEFIK_FILE=/traefik-dynamic/scanner-guard.yml
```

With the file set, the provider adds the sink: every ban, unban and blocklist change rewrites the file within seconds, and the per-minute sync drops expired bans. To write it once by hand, for example at boot before the first ban:

```bash
cargo run -- scanner-guard:traefik-write
```

The file is rewritten only when the list changes, through a temp file renamed over it, so Traefik never reads a half-written file. A failed write leaves the old file and marks only this sink as failed.

```yaml
# Traefik: mount the directory, not the single file (a rename breaks single-file bind mounts)
command:
  - "--experimental.plugins.denyip.modulename=github.com/kevtainer/denyip"
  - "--experimental.plugins.denyip.version=v1.0.0"
  - "--providers.file.directory=/traefik-dynamic"
  - "--providers.file.watch=true"
volumes:
  - traefik-dynamic:/traefik-dynamic:ro
# App: the same volume, writable, at the SCANNER_GUARD_TRAEFIK_FILE directory
```

Traefik allows only one file provider: if you already have one, write into its directory. Then attach `scanner-guard@file` to your routers, after checking the middleware shows up in the dashboard.

## Traefik setup: HTTP provider

```dotenv
SCANNER_GUARD_TRAEFIK_ENABLED=true
SCANNER_GUARD_TRAEFIK_TOKEN=a-long-random-token
```

This registers `GET /scanner-guard/traefik` (no middleware group: no session, no CSRF), which answers `403` unless the request sends `Authorization: Bearer <token>`. The response carries raw IPs: keep the token secret.

**Order matters.** A router that references a middleware Traefik can't build stops serving. Declare the plugin and the provider, restart Traefik, check `scanner-guard@http` is healthy, and only then attach it.

```yaml
experimental:
  plugins:
    denyip:
      moduleName: github.com/kevtainer/denyip
      version: v1.0.0

providers:
  http:
    # Reach the app directly over the Docker network, not through a Traefik router.
    endpoint: http://my-app-container/scanner-guard/traefik
    pollInterval: 30s
    headers:
      Authorization: Bearer a-long-random-token
```

Each poll reads the active bans (one query), so keep `pollInterval` at tens of seconds rather than Traefik's 5s default.

### Behind Cloudflare (or any proxy)

denyip checks the connection's address **and every entry** of `X-Forwarded-For`. Traefik only keeps incoming forwarded headers from `entryPoints.<name>.forwardedHeaders.trustedIPs`, so list your CDN's ranges there; otherwise the plugin only sees the edge IP and blocks nothing. A client spoofing `X-Forwarded-For` with a banned IP can only block itself.

### Why the list is never empty

denyip refuses to load with an empty list, or with one invalid entry, and that takes the routers using it down. Entries come validated from scanner-guard, and with nothing banned the list holds `192.0.2.1` (TEST-NET-1, RFC 5737), never a real client.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SCANNER_GUARD_TRAEFIK_ENABLED` | `false` | Register the endpoint |
| `SCANNER_GUARD_TRAEFIK_PATH` | `scanner-guard/traefik` | Endpoint path |
| `SCANNER_GUARD_TRAEFIK_TOKEN` | — | Required; no token = always `403` |
| `SCANNER_GUARD_TRAEFIK_FILE` | — | File provider file; set = the sink is added |
| `SCANNER_GUARD_TRAEFIK_MIDDLEWARE` | `scanner-guard` | Referenced as `scanner-guard@file` or `@http` |
| `SCANNER_GUARD_TRAEFIK_PLUGIN` | `denyip` | Key under `experimental.plugins` |
| `SCANNER_GUARD_TRAEFIK_LIST_KEY` | `ipDenyList` | The plugin's IP list option |

## Testing

```bash
cargo test
```

On Windows the endpoint test needs Linux (sqlite paths): run it in Docker.

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
