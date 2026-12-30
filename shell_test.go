// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsweb_test

// Import packages
import (
	"crypto/tls"        // Import crypto/tls to simulate TLS requests in unit tests.
	"net/http"          // Import net/http for HTTP constants and request builders.
	"net/http/httptest" // Import httptest for in-memory HTTP handler tests.
	"strings"           // Import strings to verify rendered HTML content.
	"testing"           // Import testing for unit tests.
	"testing/fstest"    // Import testing/fstest for in-memory caller asset filesystems.

	"github.com/thorsphere/tserr"  // Import tserr for test assertions.
	"github.com/thorsphere/tsoidc" // Import tsoidc to build a test Authenticator.
	"github.com/thorsphere/tsweb"  // Import the package under test.
)

// newTestAuth constructs a valid tsoidc.Authenticator without performing network I/O.
func newTestAuth(t *testing.T) *tsoidc.Authenticator {
	t.Helper()
	auth, err := tsoidc.NewAuthenticator(tsoidc.Config{
		IssuerURL:     "https://id.example.com",
		ClientID:      "test-web",
		ClientSecret:  "test-secret",
		RedirectURL:   "https://app.example.com/auth/callback",
		SessionSecret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "NewAuthenticator", Err: err}))
	}
	return auth
}

// TestIsSameOriginRequest verifies browser CSRF metadata, Origin, TLS, and allowlist checks.
func TestIsSameOriginRequest(t *testing.T) {
	tests := []struct {
		name       string                 // Test case label.
		nilReq     bool                   // Whether to pass a nil request.
		tls        bool                   // Whether to simulate an incoming TLS connection.
		host       string                 // Request Host header.
		fetchSites []string               // Sec-Fetch-Site header values.
		origins    []string               // Origin header values.
		cfg        tsweb.SameOriginConfig // Same-origin policy configuration.
		want       bool                   // Expected same-origin verdict.
	}{
		{name: "nil request fails closed", nilReq: true, want: false},
		{name: "no headers fails closed", host: "crawl.example.com", want: false},
		{name: "cross-site rejected", host: "crawl.example.com", fetchSites: []string{"cross-site"}, origins: []string{"https://evil.example.com"}, want: false},
		{name: "same-site rejected", host: "crawl.example.com", fetchSites: []string{"same-site"}, origins: []string{"https://crawl.example.com"}, want: false},
		{name: "duplicate Sec-Fetch-Site rejected", host: "crawl.example.com", fetchSites: []string{"same-origin", "cross-site"}, want: false},
		{name: "duplicate Origin rejected", host: "crawl.example.com", origins: []string{"https://crawl.example.com", "https://evil.example.com"}, want: false},
		{name: "empty Origin header rejected", host: "crawl.example.com", origins: []string{""}, want: false},
		{name: "empty Host rejected with Origin", host: "", origins: []string{"https://crawl.example.com"}, want: false},
		{name: "opaque Origin rejected", host: "crawl.example.com", origins: []string{"https:crawl.example.com"}, want: false},
		{name: "null Origin without Fetch Metadata rejected", host: "crawl.example.com", origins: []string{"null"}, want: false},
		{name: "mismatched origin rejected", host: "crawl.example.com", fetchSites: []string{"same-origin"}, origins: []string{"https://other.example.com"}, want: false},
		{name: "same-origin matching origin allowed", host: "crawl.example.com", fetchSites: []string{"same-origin"}, origins: []string{"https://crawl.example.com"}, want: true},
		{name: "uppercase same-origin and scheme allowed", host: "crawl.example.com", fetchSites: []string{"SAME-ORIGIN"}, origins: []string{"HTTPS://CRAWL.EXAMPLE.COM"}, want: true},
		{name: "same-origin null origin allowed", host: "crawl.example.com", fetchSites: []string{"same-origin"}, origins: []string{"null"}, want: true},
		{name: "matching origin without fetch metadata allowed", host: "crawl.example.com", origins: []string{"https://crawl.example.com"}, want: true},
		{name: "empty Sec-Fetch-Site with matching origin rejected", host: "crawl.example.com", fetchSites: []string{""}, origins: []string{"https://crawl.example.com"}, want: false},
		{name: "http origin rejected on TLS request", tls: true, host: "crawl.example.com", origins: []string{"http://crawl.example.com"}, want: false},
		{name: "http origin rejected when RequireHTTPS is true", host: "crawl.example.com", origins: []string{"http://crawl.example.com"}, cfg: tsweb.SameOriginConfig{RequireHTTPS: true}, want: false},
		{name: "https origin allowed when RequireHTTPS is true", host: "crawl.example.com", origins: []string{"https://crawl.example.com"}, cfg: tsweb.SameOriginConfig{RequireHTTPS: true}, want: true},
		{name: "allowed origin matches despite proxy host rewrite", host: "internal.run.app", origins: []string{"https://crawl.example.com"}, cfg: tsweb.SameOriginConfig{AllowedOrigins: []string{"https://crawl.example.com"}, RequireHTTPS: true}, want: true},
		{name: "origin not in allowlist rejected even if matching host", host: "internal.run.app", origins: []string{"https://internal.run.app"}, cfg: tsweb.SameOriginConfig{AllowedOrigins: []string{"https://crawl.example.com"}, RequireHTTPS: true}, want: false},
		{name: "invalid allowed origin fails closed", host: "crawl.example.com", origins: []string{"https://crawl.example.com"}, cfg: tsweb.SameOriginConfig{AllowedOrigins: []string{"not-an-origin"}}, want: false},
		{name: "http allowed origin rejected when RequireHTTPS is true", host: "crawl.example.com", origins: []string{"https://crawl.example.com"}, cfg: tsweb.SameOriginConfig{AllowedOrigins: []string{"http://crawl.example.com"}, RequireHTTPS: true}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			if !tc.nilReq {
				req = httptest.NewRequest(http.MethodPost, "/ui/api/test", nil)
				req.Host = tc.host
				if tc.tls {
					req.TLS = &tls.ConnectionState{}
				}
				for _, fs := range tc.fetchSites {
					req.Header.Add("Sec-Fetch-Site", fs)
				}
				for _, o := range tc.origins {
					req.Header.Add("Origin", o)
				}
			}
			if got := tsweb.IsSameOriginRequest(req, tc.cfg); got != tc.want {
				t.Errorf("IsSameOriginRequest = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestRegisterShell verifies shared routes, security headers, signed-out rendering, and app asset mounting.
func TestRegisterShell(t *testing.T) {
	appFS := fstest.MapFS{
		"index.html": {Data: []byte("<html><body>app</body></html>")},
	}
	mux := http.NewServeMux()
	err := tsweb.Register(mux, tsweb.Config{
		AppName: "Demo App",
		Auth:    newTestAuth(t),
		Assets: []tsweb.Asset{
			{Route: "/{$}", FS: appFS, File: "index.html", ContentType: "text/html; charset=utf-8", Public: false},
		},
	})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "Register", Err: err}))
	}

	// Verify shared public routes.
	for _, path := range []string{tsweb.DefaultHealthPath, tsweb.SharedCSSPath, tsweb.SharedFaviconPath, tsweb.DefaultSignedOutPath} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want %d", path, rec.Code, http.StatusOK)
		}
	}

	// Verify signed-out page renders the configured AppName, default asset paths, and CSP header.
	signedOutRec := httptest.NewRecorder()
	mux.ServeHTTP(signedOutRec, httptest.NewRequest(http.MethodGet, tsweb.DefaultSignedOutPath, nil))
	soBody := signedOutRec.Body.String()
	if !strings.Contains(soBody, "Demo App") {
		t.Errorf("signed-out page missing AppName; body=%q", soBody)
	}
	if !strings.Contains(soBody, `href="`+tsweb.SharedCSSPath+`"`) {
		t.Errorf("signed-out page missing default CSSPath; body=%q", soBody)
	}
	if !strings.Contains(soBody, `href="`+tsweb.SharedFaviconPath+`"`) {
		t.Errorf("signed-out page missing default FaviconPath; body=%q", soBody)
	}
	if !strings.Contains(soBody, `class="ts-btn-primary"`) {
		t.Errorf("signed-out page missing prefixed class ts-btn-primary; body=%q", soBody)
	}
	if cc := signedOutRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "signed-out Cache-Control", Actual: cc, Want: "no-store"}))
	}
	if csp := signedOutRec.Header().Get("Content-Security-Policy"); csp != tsweb.DefaultCSP {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Content-Security-Policy", Actual: csp, Want: tsweb.DefaultCSP}))
	}
	if hsts := signedOutRec.Header().Get("Strict-Transport-Security"); hsts != tsweb.DefaultHSTS {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Strict-Transport-Security", Actual: hsts, Want: tsweb.DefaultHSTS}))
	}
	if coop := signedOutRec.Header().Get("Cross-Origin-Opener-Policy"); coop != "same-origin" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cross-Origin-Opener-Policy", Actual: coop, Want: "same-origin"}))
	}
	if corp := signedOutRec.Header().Get("Cross-Origin-Resource-Policy"); corp != "same-origin" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cross-Origin-Resource-Policy", Actual: corp, Want: "same-origin"}))
	}

	// Verify shared public CSS and favicon use DefaultPublicCacheControl.
	for _, assetPath := range []string{tsweb.SharedCSSPath, tsweb.SharedFaviconPath} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, assetPath, nil))
		if cc := rec.Header().Get("Cache-Control"); cc != tsweb.DefaultPublicCacheControl {
			t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: assetPath + " Cache-Control", Actual: cc, Want: tsweb.DefaultPublicCacheControl}))
		}
	}

	// Verify protected app asset redirects unauthenticated browsers to login.
	rootRec := httptest.NewRecorder()
	mux.ServeHTTP(rootRec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rootRec.Code != http.StatusFound {
		t.Errorf("GET / status = %d, want %d", rootRec.Code, http.StatusFound)
	}
	if loc := rootRec.Header().Get("Location"); loc != tsweb.DefaultLoginPath {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Location", Actual: loc, Want: tsweb.DefaultLoginPath}))
	}
}

// TestRegisterValidation verifies Register rejects invalid configs and leaves mux unchanged.
func TestRegisterValidation(t *testing.T) {
	// Prepare a valid authenticator and in-memory asset FS for test cases.
	auth := newTestAuth(t)
	validFS := fstest.MapFS{"app.js": {Data: []byte("console.log('ok')")}}

	// Define table-driven validation failure cases.
	tests := []struct {
		name   string       // Test case label.
		nilMux bool         // Whether to pass a nil ServeMux.
		cfg    tsweb.Config // Configuration to pass to Register.
	}{
		{
			name:   "nil ServeMux",
			nilMux: true,
			cfg:    tsweb.Config{Auth: auth},
		},
		{
			name: "nil Auth",
			cfg:  tsweb.Config{},
		},
		{
			name: "protocol-relative login path",
			cfg:  tsweb.Config{Auth: auth, LoginPath: "//evil.example.com/login"},
		},
		{
			name: "relative health path",
			cfg:  tsweb.Config{Auth: auth, HealthPath: "healthz"},
		},
		{
			name: "whitespace in callback path",
			cfg:  tsweb.Config{Auth: auth, CallbackPath: "/auth/call back"},
		},
		{
			name: "backslash in logout path",
			cfg:  tsweb.Config{Auth: auth, LogoutPath: `/auth\logout`},
		},
		{
			name: "protocol-relative css path",
			cfg:  tsweb.Config{Auth: auth, CSSPath: "//cdn.example.com/tsweb.css"},
		},
		{
			name: "relative favicon path",
			cfg:  tsweb.Config{Auth: auth, FaviconPath: "favicon.svg"},
		},
		{
			name: "empty asset route",
			cfg: tsweb.Config{
				Auth:   auth,
				Assets: []tsweb.Asset{{Route: "  ", FS: validFS, File: "app.js"}},
			},
		},
		{
			name: "relative asset route",
			cfg: tsweb.Config{
				Auth:   auth,
				Assets: []tsweb.Asset{{Route: "assets/app.js", FS: validFS, File: "app.js"}},
			},
		},
		{
			name: "nil asset FS",
			cfg: tsweb.Config{
				Auth:   auth,
				Assets: []tsweb.Asset{{Route: "/assets/app.js", File: "app.js"}},
			},
		},
		{
			name: "empty asset file",
			cfg: tsweb.Config{
				Auth:   auth,
				Assets: []tsweb.Asset{{Route: "/assets/app.js", FS: validFS, File: " "}},
			},
		},
		{
			name: "missing asset file",
			cfg: tsweb.Config{
				Auth:   auth,
				Assets: []tsweb.Asset{{Route: "/assets/missing.js", FS: validFS, File: "missing.js"}},
			},
		},
	}

	// Execute each validation case.
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Select nil or fresh ServeMux.
			var mux *http.ServeMux
			if !tc.nilMux {
				mux = http.NewServeMux()
			}
			// Call Register and assert an error is returned.
			err := tsweb.Register(mux, tc.cfg)
			if err == nil {
				t.Fatal(tserr.NilFailed("Register"))
			}
			// Confirm a non-nil mux was not partially mutated.
			if mux != nil {
				rec := httptest.NewRecorder()
				mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tsweb.DefaultHealthPath, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("GET %s status = %d, want %d (mux should be unchanged)", tsweb.DefaultHealthPath, rec.Code, http.StatusNotFound)
				}
			}
		})
	}
}

// TestRegisterCustomFaviconAndRoutes verifies custom route overrides, favicon replacement, and XSS escaping.
func TestRegisterCustomFaviconAndRoutes(t *testing.T) {
	// Prepare a custom SVG favicon, custom CSS, public script asset, and extensionless binary asset.
	customSVG := "<svg><text>custom</text></svg>"
	customCSS := ".ts-card { border-width: 2px; }"
	appFS := fstest.MapFS{
		"favicon.svg": {Data: []byte(customSVG)},
		"custom.css":  {Data: []byte(customCSS)},
		"app.js":      {Data: []byte("console.log('hi')")},
		"blob":        {Data: []byte("binary")},
	}
	// Register shell with custom routes, custom CSS/favicon paths, custom CSP, and HTML-special AppName.
	customCSP := "default-src 'self'"
	customCSSPath := "/sub/assets/tsweb.css"
	customFaviconPath := "/sub/assets/favicon.svg"
	mux := http.NewServeMux()
	err := tsweb.Register(mux, tsweb.Config{
		AppName:       `Demo <script>alert(1)</script>`,
		Auth:          newTestAuth(t),
		HealthPath:    "/custom/healthz",
		LoginPath:     "/custom/login",
		CallbackPath:  "/custom/callback",
		LogoutPath:    "/custom/logout",
		SignedOutPath: "/custom/signed-out",
		CSSPath:       customCSSPath,
		FaviconPath:   customFaviconPath,
		CSP:           customCSP,
		Assets: []tsweb.Asset{
			{Route: " " + customFaviconPath + " ", FS: appFS, File: "favicon.svg", ContentType: "image/svg+xml", Public: true},
			{Route: customCSSPath, FS: appFS, File: "custom.css", ContentType: "text/css; charset=utf-8", CacheControl: "public, max-age=3600", Public: true},
			{Route: "/assets/app.js", FS: appFS, File: "app.js", Public: true},
			{Route: "/assets/blob", FS: appFS, File: "blob", Public: true},
		},
	})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "Register", Err: err}))
	}

	// Verify custom health route responds 200.
	healthRec := httptest.NewRecorder()
	mux.ServeHTTP(healthRec, httptest.NewRequest(http.MethodGet, "/custom/healthz", nil))
	if healthRec.Code != http.StatusOK {
		t.Errorf("GET /custom/healthz status = %d, want %d", healthRec.Code, http.StatusOK)
	}

	// Verify health route does not accept POST.
	healthPostRec := httptest.NewRecorder()
	mux.ServeHTTP(healthPostRec, httptest.NewRequest(http.MethodPost, "/custom/healthz", nil))
	if healthPostRec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /custom/healthz status = %d, want %d", healthPostRec.Code, http.StatusMethodNotAllowed)
	}

	// Verify custom favicon overrides the embedded default even with surrounding whitespace.
	favRec := httptest.NewRecorder()
	mux.ServeHTTP(favRec, httptest.NewRequest(http.MethodGet, customFaviconPath, nil))
	if favRec.Code != http.StatusOK {
		t.Errorf("GET %s status = %d, want %d", customFaviconPath, favRec.Code, http.StatusOK)
	}
	if favRec.Body.String() != customSVG {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "favicon body", Actual: favRec.Body.String(), Want: customSVG}))
	}

	// Verify custom CSS override and explicit Cache-Control header.
	cssRec := httptest.NewRecorder()
	mux.ServeHTTP(cssRec, httptest.NewRequest(http.MethodGet, customCSSPath, nil))
	if cssRec.Code != http.StatusOK {
		t.Errorf("GET %s status = %d, want %d", customCSSPath, cssRec.Code, http.StatusOK)
	}
	if cssRec.Body.String() != customCSS {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "css body", Actual: cssRec.Body.String(), Want: customCSS}))
	}
	if cc := cssRec.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "css Cache-Control", Actual: cc, Want: "public, max-age=3600"}))
	}

	// Verify blank ContentType infers JavaScript MIME type from the .js extension.
	jsRec := httptest.NewRecorder()
	mux.ServeHTTP(jsRec, httptest.NewRequest(http.MethodGet, "/assets/app.js", nil))
	if ct := jsRec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("GET /assets/app.js Content-Type = %q, want javascript MIME type", ct)
	}

	// Verify blank ContentType without a known extension falls back to application/octet-stream.
	blobRec := httptest.NewRecorder()
	mux.ServeHTTP(blobRec, httptest.NewRequest(http.MethodGet, "/assets/blob", nil))
	if ct := blobRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Content-Type", Actual: ct, Want: "application/octet-stream"}))
	}

	// Verify signed-out page escapes AppName, uses custom LoginPath/CSSPath/FaviconPath, and sends custom CSP.
	soRec := httptest.NewRecorder()
	mux.ServeHTTP(soRec, httptest.NewRequest(http.MethodGet, "/custom/signed-out", nil))
	if soRec.Header().Get("Content-Security-Policy") != customCSP {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Content-Security-Policy", Actual: soRec.Header().Get("Content-Security-Policy"), Want: customCSP}))
	}
	body := soRec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Errorf("signed-out page did not escape AppName; body=%q", body)
	}
	if !strings.Contains(body, `href="/custom/login"`) {
		t.Errorf("signed-out page missing custom login link; body=%q", body)
	}
	if !strings.Contains(body, `href="`+customCSSPath+`"`) {
		t.Errorf("signed-out page missing custom CSS path; body=%q", body)
	}
	if !strings.Contains(body, `href="`+customFaviconPath+`"`) {
		t.Errorf("signed-out page missing custom favicon path; body=%q", body)
	}
}

// TestRedirectToLogin verifies redirect target validation, default fallback, and no-store caching header.
func TestRedirectToLogin(t *testing.T) {
	tests := []struct {
		name      string // Test case label.
		loginPath string // Configured login path.
		wantLoc   string // Expected Location header.
		wantErr   bool   // Whether RedirectToLogin should return an error.
	}{
		{name: "blank defaults to DefaultLoginPath", loginPath: "  ", wantLoc: tsweb.DefaultLoginPath},
		{name: "custom path preserved", loginPath: "/signin", wantLoc: "/signin"},
		{name: "protocol-relative rejected", loginPath: "//evil.example.com", wantErr: true},
		{name: "relative path rejected", loginPath: "signin", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			handler, err := tsweb.RedirectToLogin(tc.loginPath)
			if tc.wantErr {
				if err == nil {
					t.Fatal(tserr.NilFailed("RedirectToLogin"))
				}
				return
			}
			if err != nil {
				t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "RedirectToLogin", Err: err}))
			}
			rec := httptest.NewRecorder()
			handler(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusFound {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusFound)
			}
			if loc := rec.Header().Get("Location"); loc != tc.wantLoc {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Location", Actual: loc, Want: tc.wantLoc}))
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: cc, Want: "no-store"}))
			}
		})
	}
}

// TestStaticBytesHandlerImmutability verifies served bytes cannot be mutated by the caller and Cache-Control defaults safely.
func TestStaticBytesHandlerImmutability(t *testing.T) {
	// Construct handler and mutate the original slice afterwards.
	src := []byte("original")
	h := tsweb.StaticBytesHandler("text/plain; charset=utf-8", src, "", "")
	src[0] = 'X'

	// Verify response still serves the original content and baseline headers.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rec.Body.String() != "original" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "body", Actual: rec.Body.String(), Want: "original"}))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "X-Content-Type-Options", Actual: rec.Header().Get("X-Content-Type-Options"), Want: "nosniff"}))
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: cc, Want: "no-store"}))
	}
}

// TestRequireSameOrigin verifies middleware validation, security headers, and CSRF enforcement.
func TestRequireSameOrigin(t *testing.T) {
	// Wrap a simple 200 handler.
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Nil next handler must return a construction error.
	if _, err := tsweb.RequireSameOrigin(nil, tsweb.SameOriginConfig{}); err == nil {
		t.Fatal(tserr.NilFailed("RequireSameOrigin(nil)"))
	}

	// Invalid AllowedOrigins must return a construction error.
	if _, err := tsweb.RequireSameOrigin(okHandler, tsweb.SameOriginConfig{AllowedOrigins: []string{"https://app.example.com/path"}}); err == nil {
		t.Fatal(tserr.NilFailed("RequireSameOrigin(invalid origin)"))
	}

	// HTTP AllowedOrigins must fail when RequireHTTPS is true.
	if _, err := tsweb.RequireSameOrigin(okHandler, tsweb.SameOriginConfig{AllowedOrigins: []string{"http://app.example.com"}, RequireHTTPS: true}); err == nil {
		t.Fatal(tserr.NilFailed("RequireSameOrigin(http with RequireHTTPS)"))
	}

	// Build valid middleware with an explicit HTTPS allowlist.
	h, err := tsweb.RequireSameOrigin(okHandler, tsweb.SameOriginConfig{
		AllowedOrigins: []string{"https://app.example.com"},
		RequireHTTPS:   true,
	})
	if err != nil {
		t.Fatal(tserr.NilExpected(&tserr.NilExpectedArgs{Op: "RequireSameOrigin", Err: err}))
	}

	// Cross-site request should return 403 with baseline security headers.
	crossReq := httptest.NewRequest(http.MethodPost, "/api", nil)
	crossReq.Host = "app.example.com"
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossRec := httptest.NewRecorder()
	h.ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Errorf("cross-site status = %d, want %d", crossRec.Code, http.StatusForbidden)
	}
	if cc := crossRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cache-Control", Actual: cc, Want: "no-store"}))
	}
	if hsts := crossRec.Header().Get("Strict-Transport-Security"); hsts != tsweb.DefaultHSTS {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Strict-Transport-Security", Actual: hsts, Want: tsweb.DefaultHSTS}))
	}
	if corp := crossRec.Header().Get("Cross-Origin-Resource-Policy"); corp != "same-origin" {
		t.Error(tserr.EqualStr(&tserr.EqualStrArgs{Var: "Cross-Origin-Resource-Policy", Actual: corp, Want: "same-origin"}))
	}

	// Same-origin request matching the allowlist should pass through to the wrapped handler.
	sameReq := httptest.NewRequest(http.MethodPost, "/api", nil)
	sameReq.Host = "internal.run.app"
	sameReq.Header.Set("Sec-Fetch-Site", "same-origin")
	sameReq.Header.Set("Origin", "https://app.example.com")
	sameRec := httptest.NewRecorder()
	h.ServeHTTP(sameRec, sameReq)
	if sameRec.Code != http.StatusOK {
		t.Errorf("same-origin status = %d, want %d", sameRec.Code, http.StatusOK)
	}
}

// TestSecurityHeadersNilWriter verifies header helpers safely ignore nil ResponseWriters.
func TestSecurityHeadersNilWriter(t *testing.T) {
	tsweb.SetSecurityHeaders(nil)
	tsweb.SetDocumentHeaders(nil, "")
}
