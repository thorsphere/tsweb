// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsweb

// Import packages
import (
	"net/http" // Import net/http for HTTP header and request primitives.
	"net/url"  // Import net/url to parse and validate Origin headers.
	"strings"  // Import strings for case-insensitive host and token checks.

	"github.com/thorsphere/tserr" // Import tserr for structured validation errors.
)

// Default security header constants applied to responses.
const (
	// DefaultCSP is the strict Content-Security-Policy applied to HTML and static assets.
	DefaultCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	// DefaultHSTS enforces HTTPS for two years across the host and subdomains.
	DefaultHSTS = "max-age=63072000; includeSubDomains"
)

// SameOriginConfig configures same-origin request validation for browser CSRF protection.
// When AllowedOrigins is empty, Origin headers are matched against r.Host.
type SameOriginConfig struct {
	AllowedOrigins []string // Explicit trusted origins (scheme://host[:port]) used instead of r.Host when non-empty.
	RequireHTTPS   bool     // When true, rejects http Origin values even when the request arrived without TLS.
}

// SetSecurityHeaders applies baseline non-cacheable, anti-sniffing, anti-framing,
// referrer-suppressing, CORP, and HSTS headers to w. It is a no-op when w is nil.
func SetSecurityHeaders(w http.ResponseWriter) {
	// Return early when w is nil to avoid a panic.
	if w == nil {
		return
	}
	// Prevent caching of authenticated pages, assets, and API responses.
	w.Header().Set("Cache-Control", "no-store")
	// Prevent browsers from MIME-sniffing response payloads.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Disallow embedding in iframes.
	w.Header().Set("X-Frame-Options", "DENY")
	// Suppress Referer headers on outbound navigations and subrequests.
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Restrict cross-origin reads of responses to the same origin.
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	// Enforce HTTPS for subsequent browser requests on HTTPS origins.
	w.Header().Set("Strict-Transport-Security", DefaultHSTS)
}

// SetDocumentHeaders applies SetSecurityHeaders plus Cross-Origin-Opener-Policy
// and a strict Content-Security-Policy. It is a no-op when w is nil.
func SetDocumentHeaders(w http.ResponseWriter, csp string) {
	// Return early when w is nil to avoid a panic.
	if w == nil {
		return
	}
	// Apply baseline security headers first.
	SetSecurityHeaders(w)
	// Isolate the browsing context group to prevent cross-origin window leaks.
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	// Fall back to DefaultCSP when the caller leaves csp blank.
	policy := strings.TrimSpace(csp)
	if policy == "" {
		policy = DefaultCSP
	}
	// Enforce the Content-Security-Policy header.
	w.Header().Set("Content-Security-Policy", policy)
}

// IsSameOriginRequest reports whether r carries same-origin Fetch Metadata or
// a valid Origin header permitted by cfg. It fails closed when r is nil, when
// neither header is present, or when duplicate or malformed headers appear.
func IsSameOriginRequest(r *http.Request, cfg SameOriginConfig) bool {
	// Build a normalized allowlist from cfg.AllowedOrigins if configured.
	var allowed map[string]struct{}
	if len(cfg.AllowedOrigins) > 0 {
		// Reject the request if any configured origin is invalid.
		var err error
		allowed, err = parseAllowedOrigins(cfg.AllowedOrigins, cfg.RequireHTTPS)
		if err != nil {
			return false
		}
	}
	// Evaluate the request against the normalized allowlist.
	return isSameOriginRequest(r, allowed, cfg.RequireHTTPS)
}

// RequireSameOrigin validates next and cfg, then returns middleware that responds
// with 403 Forbidden when a request fails same-origin validation.
func RequireSameOrigin(next http.Handler, cfg SameOriginConfig) (http.Handler, error) {
	// Require a non-nil downstream handler at construction time.
	if next == nil {
		return nil, tserr.Empty("handler")
	}
	// Pre-validate and normalize explicit trusted origins once.
	allowed, err := parseAllowedOrigins(cfg.AllowedOrigins, cfg.RequireHTTPS)
	if err != nil {
		return nil, err
	}
	// Return the CSRF-enforcing middleware handler.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Set baseline security headers on every response.
		SetSecurityHeaders(w)
		// Reject cross-site or metadata-less requests before touching the body.
		if !isSameOriginRequest(r, allowed, cfg.RequireHTTPS) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}
		// Forward the verified same-origin request to next.
		next.ServeHTTP(w, r)
	}), nil
}

// isSameOriginRequest reports whether r satisfies Fetch Metadata and Origin
// checks against the pre-normalized allowed origin set and HTTPS requirement.
func isSameOriginRequest(r *http.Request, allowed map[string]struct{}, requireHTTPS bool) bool {
	// Fail closed when the request is nil.
	if r == nil {
		return false
	}
	// Read all browser CSRF protection header values so duplicates cannot bypass checks.
	fetchSites := r.Header.Values("Sec-Fetch-Site")
	origins := r.Header.Values("Origin")
	// Fail closed when neither Fetch Metadata nor Origin is present.
	if len(fetchSites) == 0 && len(origins) == 0 {
		return false
	}
	// Track whether Fetch Metadata explicitly confirmed same-origin.
	fetchSite := ""
	if len(fetchSites) > 0 {
		// Reject duplicate Sec-Fetch-Site headers as ambiguous.
		if len(fetchSites) != 1 {
			return false
		}
		// Normalize Sec-Fetch-Site casing and surrounding whitespace.
		fetchSite = strings.ToLower(strings.TrimSpace(fetchSites[0]))
		// Reject requests not explicitly marked same-origin by Fetch Metadata.
		if fetchSite != "same-origin" {
			return false
		}
	}
	// Validate Origin when present.
	if len(origins) > 0 {
		// Reject duplicate Origin headers as ambiguous.
		if len(origins) != 1 {
			return false
		}
		// Normalize surrounding whitespace around the Origin value.
		rawOrigin := strings.TrimSpace(origins[0])
		// Reject empty Origin header values.
		if rawOrigin == "" {
			return false
		}
		// Allow Origin: null only when Fetch Metadata confirms same-origin (Firefox under no-referrer).
		if !(fetchSite == "same-origin" && strings.EqualFold(rawOrigin, "null")) {
			// Parse and validate the bare Origin header without echoing untrusted input.
			normalized, scheme, host, err := parseOrigin(rawOrigin)
			if err != nil {
				return false
			}
			// Reject http origins when HTTPS is required or the connection arrived over TLS.
			if (requireHTTPS || r.TLS != nil) && scheme != "https" {
				return false
			}
			// Match against explicit AllowedOrigins when configured, otherwise r.Host.
			if len(allowed) > 0 {
				if _, ok := allowed[normalized]; !ok {
					return false
				}
			} else {
				// Require a non-empty Host header before matching Origin against it.
				if strings.TrimSpace(r.Host) == "" || !strings.EqualFold(host, r.Host) {
					return false
				}
			}
		}
	}
	// Allow the verified same-origin request.
	return true
}

// parseAllowedOrigins validates and normalizes origins into a lookup set.
// It returns an error without echoing origin values if any entry is invalid.
func parseAllowedOrigins(origins []string, requireHTTPS bool) (map[string]struct{}, error) {
	// Return a nil map when no explicit origins are configured.
	if len(origins) == 0 {
		return nil, nil
	}
	// Allocate the normalized origin lookup set.
	allowed := make(map[string]struct{}, len(origins))
	for _, raw := range origins {
		// Parse and validate each configured origin.
		normalized, scheme, _, err := parseOrigin(raw)
		if err != nil {
			return nil, err
		}
		// Reject http entries when RequireHTTPS is enabled.
		if requireHTTPS && scheme != "https" {
			return nil, tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: "allowed origin", Detail: "must use https when RequireHTTPS is true"})
		}
		// Record the normalized origin.
		allowed[normalized] = struct{}{}
	}
	// Return the validated origin set.
	return allowed, nil
}

// parseOrigin parses raw as a bare http or https origin and returns its
// normalized "scheme://host" string, lowercase scheme, and host.
func parseOrigin(raw string) (normalized, scheme, host string, err error) {
	// Trim surrounding whitespace before parsing.
	trimmed := strings.TrimSpace(raw)
	// Parse the origin URL without echoing raw input in errors.
	u, parseErr := url.Parse(trimmed)
	if parseErr != nil {
		return "", "", "", tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: "origin", Detail: "must be a valid http or https origin"})
	}
	// Normalize scheme to lowercase for consistent checks.
	scheme = strings.ToLower(u.Scheme)
	// Require a bare http or https origin with no userinfo, path, query, fragment, or opaque part.
	if (scheme != "https" && scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", "", "", tserr.InvalidFormat(&tserr.InvalidFormatArgs{F: "origin", Detail: "must be a bare http or https origin"})
	}
	// Normalize host to lowercase for deterministic map lookups.
	host = strings.ToLower(u.Host)
	// Return the canonical origin tuple.
	return scheme + "://" + host, scheme, host, nil
}
