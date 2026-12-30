// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsweb

// Import packages
import (
	"bytes"         // Import bytes to buffer rendered HTML templates.
	"embed"         // Import embed to bundle shared thorsphere web assets.
	"html/template" // Import html/template for safe HTML rendering of the signed-out page.
	"io/fs"         // Import fs to read static files from caller and embedded filesystems.
	"mime"          // Import mime to infer Content-Type headers from asset file extensions.
	"net/http"      // Import net/http for ServeMux route registration.
	"path"          // Import path to extract file extensions from slash-separated fs.FS paths.
	"strings"       // Import strings to normalize configuration values.

	"github.com/thorsphere/lpsrv"  // Import lpsrv for HealthHandler.
	"github.com/thorsphere/tserr"  // Import tserr for structured errors.
	"github.com/thorsphere/tsoidc" // Import tsoidc for OIDC authentication middleware and routes.
)

// Default route paths used by thorsphere OIDC web frontends.
const (
	// DefaultHealthPath is the unauthenticated liveness route (prefixed so Google's frontend does not intercept /healthz).
	DefaultHealthPath = "/web/healthz"
	// DefaultLoginPath initiates the OIDC authorization code flow.
	DefaultLoginPath = "/auth/login"
	// DefaultCallbackPath handles the OIDC authorization code callback.
	DefaultCallbackPath = "/auth/callback"
	// DefaultLogoutPath terminates the local session cookie.
	DefaultLogoutPath = "/auth/logout"
	// DefaultSignedOutPath renders the unauthenticated signed-out landing page.
	DefaultSignedOutPath = "/signed-out"
	// SharedCSSPath is the URL path for the shared thorsphere base stylesheet.
	SharedCSSPath = "/assets/tsweb.css"
	// SharedFaviconPath is the URL path for the default thorsphere SVG favicon.
	SharedFaviconPath = "/assets/favicon.svg"
	// DefaultPublicCacheControl is the Cache-Control header applied to public static assets when unspecified.
	DefaultPublicCacheControl = "public, max-age=300"
)

// sharedAssets holds the reusable CSS, favicon, and signed-out page template.
//
//go:embed assets/*
var sharedAssets embed.FS

// Asset describes one static file mounted on a web frontend ServeMux.
type Asset struct {
	Route        string // The ServeMux path pattern (e.g. "/{$}" or "/assets/app.js").
	FS           fs.FS  // The filesystem containing File.
	File         string // The file path inside FS.
	ContentType  string // The HTTP Content-Type header sent with the file.
	CacheControl string // Optional Cache-Control header; defaults to DefaultPublicCacheControl for public assets and "no-store" for private assets.
	Public       bool   // Whether the asset is accessible without an OIDC session.
}

// Config configures the reusable thorsphere web shell registered on a ServeMux.
type Config struct {
	AppName       string                // The display name shown on the signed-out page (e.g. "Crawl4AI Playground").
	Auth          *tsoidc.Authenticator // The initialized OIDC authenticator.
	HealthPath    string                // Optional override for DefaultHealthPath.
	LoginPath     string                // Optional override for DefaultLoginPath.
	CallbackPath  string                // Optional override for DefaultCallbackPath.
	LogoutPath    string                // Optional override for DefaultLogoutPath.
	SignedOutPath string                // Optional override for DefaultSignedOutPath.
	CSSPath       string                // Optional override for SharedCSSPath.
	FaviconPath   string                // Optional override for SharedFaviconPath.
	CSP           string                // Optional override for DefaultCSP.
	Assets        []Asset               // App-specific static assets (index.html, app.js, optional overrides).
}

// signedOutData holds template variables for the shared signed-out page.
type signedOutData struct {
	AppName     string // Display name of the application.
	LoginPath   string // OIDC login path for the "Sign in" button.
	CSSPath     string // Stylesheet URL path linked by the signed-out page.
	FaviconPath string // Favicon URL path linked by the signed-out page.
}

// Register mounts the shared thorsphere web shell onto mux:
//   - unauthenticated health probe
//   - OIDC login, callback, and logout routes
//   - shared base stylesheet (/assets/tsweb.css), default favicon, and signed-out page
//   - all caller-supplied app-specific Assets (protected by OIDC session unless Public is true)
//
// Register validates all configuration and reads all embedded and caller-supplied
// assets before registering any route on mux, so a returned error leaves mux unchanged.
func Register(mux *http.ServeMux, cfg Config) error {
	// Require a non-nil router.
	if mux == nil {
		return tserr.Empty("ServeMux")
	}
	// Require an initialized OIDC authenticator so private assets fail closed.
	if cfg.Auth == nil {
		return tserr.Empty("OIDC authenticator")
	}
	// Resolve route defaults.
	healthPath := defaultString(cfg.HealthPath, DefaultHealthPath)
	loginPath := defaultString(cfg.LoginPath, DefaultLoginPath)
	callbackPath := defaultString(cfg.CallbackPath, DefaultCallbackPath)
	logoutPath := defaultString(cfg.LogoutPath, DefaultLogoutPath)
	signedOutPath := defaultString(cfg.SignedOutPath, DefaultSignedOutPath)
	cssPath := defaultString(cfg.CSSPath, SharedCSSPath)
	faviconPath := defaultString(cfg.FaviconPath, SharedFaviconPath)
	appName := defaultString(cfg.AppName, "thorsphere")

	// Validate resolved route paths before registering handlers so ServeMux cannot panic
	// and login redirects cannot become open redirects.
	for _, entry := range []struct {
		name string // Descriptive field name for error context.
		path string // Resolved route path to validate.
	}{
		{name: "health path", path: healthPath},
		{name: "login path", path: loginPath},
		{name: "callback path", path: callbackPath},
		{name: "logout path", path: logoutPath},
		{name: "signed-out path", path: signedOutPath},
		{name: "css path", path: cssPath},
		{name: "favicon path", path: faviconPath},
	} {
		// Return an error if the route path is invalid.
		if err := validateRoutePath(entry.name, entry.path); err != nil {
			return err
		}
	}

	// Render the shared signed-out page before mutating mux.
	signedOutHTML, err := renderSignedOutPage(signedOutData{
		AppName:     appName,
		LoginPath:   loginPath,
		CSSPath:     cssPath,
		FaviconPath: faviconPath,
	})
	if err != nil {
		return err
	}

	// Prepare and validate caller-supplied assets before mutating mux.
	prepared := make([]preparedAsset, 0, len(cfg.Assets)+2)
	// Track whether the caller provides a custom CSS or favicon override.
	hasCustomCSS := false
	hasCustomFavicon := false
	for _, asset := range cfg.Assets {
		// Load and validate each caller-supplied asset.
		pa, err := prepareAsset(asset)
		if err != nil {
			return err
		}
		// Detect custom CSS overrides using the normalized route.
		if pa.route == cssPath {
			hasCustomCSS = true
		}
		// Detect custom favicon overrides using the normalized route.
		if pa.route == faviconPath {
			hasCustomFavicon = true
		}
		// Append the prepared asset to the registration list.
		prepared = append(prepared, pa)
	}

	// Prepare the shared base stylesheet when the app did not supply its own.
	if !hasCustomCSS {
		cssAsset, err := prepareAsset(Asset{
			Route:        cssPath,
			FS:           sharedAssets,
			File:         "assets/tsweb.css",
			ContentType:  "text/css; charset=utf-8",
			CacheControl: DefaultPublicCacheControl,
			Public:       true,
		})
		if err != nil {
			return err
		}
		prepared = append(prepared, cssAsset)
	}

	// Prepare the default thorsphere favicon when the app did not supply its own.
	if !hasCustomFavicon {
		faviconAsset, err := prepareAsset(Asset{
			Route:        faviconPath,
			FS:           sharedAssets,
			File:         "assets/favicon.svg",
			ContentType:  "image/svg+xml",
			CacheControl: DefaultPublicCacheControl,
			Public:       true,
		})
		if err != nil {
			return err
		}
		prepared = append(prepared, faviconAsset)
	}

	// Build the validated redirect callback for unauthenticated browser navigations.
	redirect, err := RedirectToLogin(loginPath)
	if err != nil {
		return err
	}

	// Register the unauthenticated Cloud Run liveness probe.
	mux.Handle("GET "+healthPath, lpsrv.HealthHandler())
	// Register the OIDC authentication lifecycle routes.
	mux.HandleFunc("GET "+loginPath, cfg.Auth.HandleLogin)
	mux.HandleFunc("GET "+callbackPath, cfg.Auth.HandleCallback)
	mux.HandleFunc("POST "+logoutPath, cfg.Auth.HandleLogout)
	// Register the shared signed-out page.
	mux.Handle("GET "+signedOutPath, StaticBytesHandler("text/html; charset=utf-8", signedOutHTML, cfg.CSP, "no-store"))

	// Register all validated static assets.
	for _, pa := range prepared {
		// Build the immutable static response handler.
		h := StaticBytesHandler(pa.contentType, pa.data, cfg.CSP, pa.cacheControl)
		// Register directly when public, or wrap with OIDC session enforcement.
		if pa.public {
			mux.Handle("GET "+pa.route, h)
		} else {
			mux.Handle("GET "+pa.route, cfg.Auth.RequireSession(h, redirect))
		}
	}
	// Return no error to indicate all shell and app routes are mounted.
	return nil
}

// RedirectToLogin returns an http.HandlerFunc that issues a non-cacheable 302
// redirect to loginPath. It returns an error if loginPath is not a valid
// root-relative route path.
func RedirectToLogin(loginPath string) (http.HandlerFunc, error) {
	// Resolve the target login path once.
	target := defaultString(loginPath, DefaultLoginPath)
	// Reject non-root-relative or malformed redirect targets.
	if err := validateRoutePath("login path", target); err != nil {
		return nil, err
	}
	// Return the redirect handler and nil error.
	return func(w http.ResponseWriter, r *http.Request) {
		// Prevent caching of authentication redirects.
		w.Header().Set("Cache-Control", "no-store")
		// Redirect the browser to start OIDC login.
		http.Redirect(w, r, target, http.StatusFound)
	}, nil
}

// StaticBytesHandler returns an immutable http.Handler serving data with
// contentType, strict document security headers, and cacheControl (defaulting
// to "no-store" when blank).
func StaticBytesHandler(contentType string, data []byte, csp, cacheControl string) http.Handler {
	// Defensively copy data so callers cannot mutate the served bytes.
	body := append([]byte(nil), data...)
	// Normalize contentType so blank values fall back to a safe binary type.
	ct := defaultString(contentType, "application/octet-stream")
	// Normalize cacheControl so blank values fail closed to non-cacheable.
	cc := defaultString(cacheControl, "no-store")
	// Return the static response handler.
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Apply strict security and CSP headers.
		SetDocumentHeaders(w, csp)
		w.Header().Set("Cache-Control", cc)
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// preparedAsset holds validated metadata and bytes for a static asset ready to mount.
type preparedAsset struct {
	route        string // The normalized ServeMux path pattern.
	contentType  string // The HTTP Content-Type header value.
	cacheControl string // The HTTP Cache-Control header value.
	data         []byte // The asset bytes read from its source filesystem.
	public       bool   // Whether the asset is served without an OIDC session.
}

// prepareAsset validates asset and reads its bytes from asset.FS.
func prepareAsset(asset Asset) (preparedAsset, error) {
	// Trim the route before validating and registering.
	route := strings.TrimSpace(asset.Route)
	// Validate required asset fields.
	if route == "" {
		return preparedAsset{}, tserr.Empty("asset route")
	}
	// Reject routes that are not single-origin absolute paths.
	if err := validateRoutePath("asset route", route); err != nil {
		return preparedAsset{}, err
	}
	if asset.FS == nil {
		return preparedAsset{}, tserr.Empty("asset filesystem")
	}
	// Trim the file path before validating and reading.
	file := strings.TrimSpace(asset.File)
	if file == "" {
		return preparedAsset{}, tserr.Empty("asset file")
	}
	// Read the asset bytes at startup so missing files fail fast.
	data, err := fs.ReadFile(asset.FS, file)
	if err != nil {
		return preparedAsset{}, tserr.Op(&tserr.OpArgs{Op: "read asset", Fn: file, Err: err})
	}
	// Resolve content type, inferring from the file extension when omitted.
	contentType := strings.TrimSpace(asset.ContentType)
	if contentType == "" {
		// Infer MIME type from the asset filename extension.
		contentType = mime.TypeByExtension(path.Ext(file))
	}
	// Fall back to a safe binary type when inference yields no match.
	contentType = defaultString(contentType, "application/octet-stream")
	// Resolve cache policy, allowing public assets to be cached while private assets stay no-store.
	defaultCC := "no-store"
	if asset.Public {
		defaultCC = DefaultPublicCacheControl
	}
	cacheControl := defaultString(asset.CacheControl, defaultCC)
	// Return the validated asset ready for registration.
	return preparedAsset{
		route:        route,
		contentType:  contentType,
		cacheControl: cacheControl,
		data:         data,
		public:       asset.Public,
	}, nil
}

// validateRoutePath returns an error if path is not a root-relative route path
// starting with a single "/" and free of embedded whitespace.
func validateRoutePath(name, path string) error {
	// Reject paths that do not start with "/" or start with "//" (protocol-relative open redirect).
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: name, Detail: "must start with a single '/'"})
	}
	// Reject embedded whitespace or backslashes that could break ServeMux pattern parsing or redirects.
	if strings.ContainsAny(path, " \t\r\n\\") {
		return tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: name, Detail: "must not contain whitespace or backslashes"})
	}
	// Return no error when the route path is valid.
	return nil
}

// renderSignedOutPage executes the embedded signed-out HTML template with data.
func renderSignedOutPage(data signedOutData) ([]byte, error) {
	// Read the embedded signed-out HTML template.
	raw, err := fs.ReadFile(sharedAssets, "assets/signed-out.html")
	if err != nil {
		return nil, tserr.Op(&tserr.OpArgs{Op: "read signed-out template", Fn: "assets/signed-out.html", Err: err})
	}
	// Parse the HTML template.
	tmpl, err := template.New("signed-out").Parse(string(raw))
	if err != nil {
		return nil, tserr.Op(&tserr.OpArgs{Op: "parse signed-out template", Fn: "assets/signed-out.html", Err: err})
	}
	// Execute the template into an in-memory buffer.
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, tserr.Op(&tserr.OpArgs{Op: "render signed-out template", Fn: "assets/signed-out.html", Err: err})
	}
	return buf.Bytes(), nil
}

// defaultString returns trimmed val, or fallback when val is blank.
func defaultString(val, fallback string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback
	}
	return trimmed
}
