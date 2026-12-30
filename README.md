# tsweb

[![PkgGoDev](https://pkg.go.dev/badge/mod/github.com/thorsphere/tsweb)](https://pkg.go.dev/mod/github.com/thorsphere/tsweb)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/thorsphere/tsweb)
![GitHub release (latest by date)](https://img.shields.io/github/v/release/thorsphere/tsweb)
![GitHub Top Language](https://img.shields.io/github/languages/top/thorsphere/tsweb)
[![CodeFactor](https://www.codefactor.io/repository/github/thorsphere/tsweb/badge)](https://www.codefactor.io/repository/github/thorsphere/tsweb)
![OSS Lifecycle](https://img.shields.io/osslifecycle/thorsphere/tsweb)

---

Reusable, security-hardened HTTP building blocks and shared web UI assets for OIDC-protected thorsphere Cloud Run web frontends. Intentionally free of application-specific domain logic.

---

## Features

- **Baseline security headers:** `SetSecurityHeaders` and `SetDocumentHeaders` apply `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin` (documents), `Strict-Transport-Security`, and strict `Content-Security-Policy` headers.
- **Same-origin CSRF protection:** `IsSameOriginRequest` and `RequireSameOrigin` validate browser `Sec-Fetch-Site` Fetch Metadata and `Origin` headers against either `r.Host` or an explicit `AllowedOrigins` allowlist. Validation fails closed when requests are `nil`, lack both headers, or carry duplicate, empty, or malformed headers.
- **Web shell registration:** `Register` validates all configuration and reads all embedded and caller-supplied assets before mutating the `http.ServeMux`, so errors leave the router unchanged.
- **OIDC lifecycle routes:** Mounts login (`GET`), callback (`GET`), and logout (`POST`) handlers from [`tsoidc`](https://github.com/thorsphere/tsoidc) and wraps non-public static assets with session enforcement redirecting unauthenticated requests to login.
- **Unauthenticated health probe:** Mounts `lpsrv.HealthHandler()` on `/web/healthz` by default (prefixed so Google's frontend does not intercept `/healthz`).
- **Shared embedded UI assets:** Bundles a base stylesheet (`/assets/tsweb.css` inside `@layer tsweb` with light/dark CSS custom properties), a default SVG favicon (`/assets/favicon.svg`), and an HTML-escaped signed-out landing page (`/signed-out`). Apps may override the stylesheet or favicon by registering a custom `Asset` at the configured path.
- **Immutable static asset serving:** `StaticBytesHandler` defensively copies response bytes, infers MIME types from file extensions when omitted (falling back to `application/octet-stream`), and applies `DefaultPublicCacheControl` for public assets or `no-store` for private assets.
- **Safe redirect helper:** `RedirectToLogin` returns a non-cacheable `302 Found` handler and rejects non-root-relative, protocol-relative (`//...`), whitespace, or backslash-containing paths to prevent open redirects.

---

## Getting started

### Requirements

- Go meeting the minimum version in [`go.mod`](go.mod) (`go 1.27.5`).
- Direct module dependencies: `github.com/thorsphere/lpsrv`, `github.com/thorsphere/tserr`, and `github.com/thorsphere/tsoidc`.

### Install

```sh
go get github.com/thorsphere/tsweb
```

### Usage

Register the web shell on an `http.ServeMux` alongside an initialized `*tsoidc.Authenticator`, and protect state-changing browser API endpoints with `RequireSameOrigin`:

```go
package main

import (
	"embed"
	"log"
	"net/http"

	"github.com/thorsphere/tsoidc"
	"github.com/thorsphere/tsweb"
)

//go:embed web/*
var webAssets embed.FS

func main() {
	auth, err := tsoidc.NewAuthenticator(tsoidc.Config{
		IssuerURL:     "https://id.example.com",
		ClientID:      "my-app",
		ClientSecret:  "replace-with-secret",
		RedirectURL:   "https://app.example.com/auth/callback",
		SessionSecret: "replace-with-base64-secret",
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	err = tsweb.Register(mux, tsweb.Config{
		AppName: "My App",
		Auth:    auth,
		Assets: []tsweb.Asset{
			{
				Route:       "/{$}",
				FS:          webAssets,
				File:        "web/index.html",
				ContentType: "text/html; charset=utf-8",
				Public:      false,
			},
			{
				Route:  "/assets/app.js",
				FS:     webAssets,
				File:   "web/app.js",
				Public: true,
			},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	apiHandler, err := tsweb.RequireSameOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), tsweb.SameOriginConfig{
		AllowedOrigins: []string{"https://app.example.com"},
		RequireHTTPS:   true,
	})
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("POST /api/action", apiHandler)

	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

---

## Configuration

### `Config`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `AppName` | `string` | `"thorsphere"` | Display name rendered (HTML-escaped) on the signed-out page. |
| `Auth` | `*tsoidc.Authenticator` | *(required)* | Initialized OIDC authenticator used for auth routes and private asset protection. |
| `HealthPath` | `string` | `DefaultHealthPath` (`"/web/healthz"`) | Unauthenticated `GET` liveness probe route. |
| `LoginPath` | `string` | `DefaultLoginPath` (`"/auth/login"`) | `GET` route initiating the OIDC authorization code flow. |
| `CallbackPath` | `string` | `DefaultCallbackPath` (`"/auth/callback"`) | `GET` route handling the OIDC authorization code callback. |
| `LogoutPath` | `string` | `DefaultLogoutPath` (`"/auth/logout"`) | `POST` route terminating the local session cookie. |
| `SignedOutPath` | `string` | `DefaultSignedOutPath` (`"/signed-out"`) | `GET` route serving the shared signed-out landing page. |
| `CSSPath` | `string` | `SharedCSSPath` (`"/assets/tsweb.css"`) | `GET` route serving the shared base stylesheet. |
| `FaviconPath` | `string` | `SharedFaviconPath` (`"/assets/favicon.svg"`) | `GET` route serving the default SVG favicon. |
| `CSP` | `string` | `DefaultCSP` | `Content-Security-Policy` applied to document and asset responses. |
| `Assets` | `[]Asset` | `nil` | App-specific static assets; assets mounted at `CSSPath` or `FaviconPath` override the embedded defaults. |

All route paths must be root-relative (starting with a single `/`, not `//`) and free of embedded whitespace or backslashes.

### `Asset`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `Route` | `string` | *(required)* | `http.ServeMux` path pattern (e.g. `"/{$}"` or `"/assets/app.js"`). |
| `FS` | `fs.FS` | *(required)* | Source filesystem containing `File`. |
| `File` | `string` | *(required)* | File path inside `FS`. |
| `ContentType` | `string` | Inferred from extension, else `"application/octet-stream"` | HTTP `Content-Type` header sent with the file. |
| `CacheControl` | `string` | `DefaultPublicCacheControl` if `Public`, else `"no-store"` | HTTP `Cache-Control` header sent with the file. |
| `Public` | `bool` | `false` | When `true`, serves the asset without an OIDC session. |

### `SameOriginConfig`

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `AllowedOrigins` | `[]string` | `nil` (match `r.Host`) | Explicit bare `http://` or `https://` origins (`scheme://host[:port]`) trusted instead of `r.Host`. |
| `RequireHTTPS` | `bool` | `false` | When `true`, rejects `http` `Origin` headers and `http` allowlist entries even when `r.TLS == nil`. |

### Defaults

| Constant | Value |
| --- | --- |
| `DefaultHealthPath` | `"/web/healthz"` |
| `DefaultLoginPath` | `"/auth/login"` |
| `DefaultCallbackPath` | `"/auth/callback"` |
| `DefaultLogoutPath` | `"/auth/logout"` |
| `DefaultSignedOutPath` | `"/signed-out"` |
| `SharedCSSPath` | `"/assets/tsweb.css"` |
| `SharedFaviconPath` | `"/assets/favicon.svg"` |
| `DefaultPublicCacheControl` | `"public, max-age=300"` |
| `DefaultCSP` | `"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"` |
| `DefaultHSTS` | `"max-age=63072000; includeSubDomains"` |

---

## API reference

### Security helpers (`security.go`)

- `SetSecurityHeaders(w http.ResponseWriter)` — Applies baseline non-cacheable, anti-sniffing, anti-framing, referrer-suppressing, CORP, and HSTS headers. No-op when `w` is `nil`.
- `SetDocumentHeaders(w http.ResponseWriter, csp string)` — Calls `SetSecurityHeaders`, sets `Cross-Origin-Opener-Policy: same-origin`, and applies `csp` (falling back to `DefaultCSP` when blank). No-op when `w` is `nil`.
- `IsSameOriginRequest(r *http.Request, cfg SameOriginConfig) bool` — Reports whether `r` satisfies same-origin Fetch Metadata and `Origin` checks against `cfg`.
- `RequireSameOrigin(next http.Handler, cfg SameOriginConfig) (http.Handler, error)` — Validates `next` and `cfg` at construction time, then returns middleware that applies `SetSecurityHeaders` and responds `403 Forbidden` when a request fails same-origin validation.

### Web shell and static assets (`shell.go`)

- `Register(mux *http.ServeMux, cfg Config) error` — Validates configuration, renders the signed-out page, loads all assets, and mounts health, OIDC, shared UI, and caller-supplied routes onto `mux`.
- `RedirectToLogin(loginPath string) (http.HandlerFunc, error)` — Returns a non-cacheable `302 Found` redirect handler targeting `loginPath` (defaulting to `DefaultLoginPath`).
- `StaticBytesHandler(contentType string, data []byte, csp, cacheControl string) http.Handler` — Returns an immutable handler serving a defensive copy of `data` with document security headers and `cacheControl` (defaulting to `"no-store"`).

### Shared stylesheet (`assets/tsweb.css`)

The bundled stylesheet wraps all rules in `@layer tsweb` so downstream stylesheets can override rules cleanly without specificity conflicts. It defines light/dark CSS custom properties (`--ts-bg`, `--ts-surface`, `--ts-border`, `--ts-text`, `--ts-muted`, `--ts-accent`, `--ts-accent-hover`, `--ts-accent-text`) and reusable `ts-*` classes (`.ts-topbar`, `.ts-brand`, `.ts-badge`, `.ts-container`, `.ts-signed-out`, `.ts-card`, `.ts-row`, `.ts-actions`, `.ts-response-header`, `.ts-btn-primary`, `.ts-btn-secondary`, `.ts-status`, `.ts-output`, `.ts-hidden`).

---

## Known limitations

- **Browser metadata required for CSRF checks:** `IsSameOriginRequest` and `RequireSameOrigin` fail closed when neither `Sec-Fetch-Site` nor `Origin` is present, so non-browser clients that omit both headers receive `403 Forbidden`.
- **Startup-time asset loading:** `Register` reads all embedded and caller-supplied assets into memory before registering routes. Updating asset files requires restarting the server or registering on a new `http.ServeMux`.
- **No built-in session or provider implementation:** `Register` requires an initialized `*tsoidc.Authenticator` and delegates OIDC login, callback, logout, and session enforcement entirely to `tsoidc`.
- **Single-origin root-relative routes only:** Route and asset paths must start with a single `/` and cannot be full URLs or protocol-relative paths.

---

## Documentation & Resources

- [Go Package Documentation](https://pkg.go.dev/github.com/thorsphere/tsweb): Complete API reference
- [Open Source Insights](https://deps.dev/go/github.com%2Fthorsphere%2Ftsweb): Dependency analysis

---

## Contributing and security

- Read the [contribution policy](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md) before contributing.
- Follow the [security policy](SECURITY.md) to report vulnerabilities privately.

---

## ⚖️ License & Commercial Usage

Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)

This project is publicly available under the [PolyForm Noncommercial License 1.0.0](LICENSE.md) (`PolyForm-Noncommercial-1.0.0`). That license permits noncommercial purposes and certain uses by qualifying organizations. If your intended use is not permitted by the public license, contact thorsphere for a separate license.

### 💼 Commercial Licensing & Inquiries

To purchase a commercial license or discuss custom terms, please reach out directly:

- 📩 **Contact:** business at thorsphere dot com
- 💬 **Response Time:** Usually within a couple of business days.

*Please include your company name and a brief overview of your use case so I can provide the right licensing details.*
