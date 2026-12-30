// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

package tsweb

// Import packages
import (
	"net/http" // Import net/http for HTTP response writer and header primitives.
	"strings"  // Import strings to trim caller-supplied Content-Security-Policy values.

	"github.com/thorsphere/lpsrv" // Import lpsrv for baseline HTTP security response headers.
)

// DefaultCSP is the strict Content-Security-Policy applied to HTML documents and static assets.
const DefaultCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// SetDocumentHeaders applies lpsrv.SetSecurityHeaders plus Cross-Origin-Opener-Policy
// and a strict Content-Security-Policy (defaulting to DefaultCSP when csp is blank).
// It is a no-op when w is nil.
func SetDocumentHeaders(w http.ResponseWriter, csp string) {
	// Return early when w is nil to avoid a panic.
	if w == nil {
		return
	}
	// Apply baseline security headers via lpsrv.
	lpsrv.SetSecurityHeaders(w)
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
