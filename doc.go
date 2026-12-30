// Required Notice: Copyright (c) 2026 thorsphere (https://thorsphere.com)
//
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Use is governed by the PolyForm Noncommercial License 1.0.0 that can be
// found in the LICENSE.md file. Any use not permitted by the license requires a separate license.

// Package tsweb provides reusable, security-hardened HTTP building blocks and
// shared web UI assets for OIDC-protected thorsphere Cloud Run web frontends.
// It is intentionally free of application-specific domain logic.
//
// Security helpers apply baseline response headers (SetSecurityHeaders,
// SetDocumentHeaders, DefaultCSP, DefaultHSTS) and enforce browser same-origin
// checks using Fetch Metadata and Origin headers (SameOriginConfig,
// IsSameOriginRequest, RequireSameOrigin).
//
// Shell registration (Register, Config, Asset) validates configuration and
// loads assets before mutating the ServeMux, mounting an unauthenticated health
// probe, OIDC login/callback/logout routes via tsoidc, shared embedded UI
// assets (base stylesheet, default favicon, and signed-out page), and
// caller-supplied static assets served through StaticBytesHandler.
package tsweb
