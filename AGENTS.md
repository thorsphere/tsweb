# Engineering & AI Collaboration Guidelines

## Architecture and scope

`tsweb` is a small, domain-agnostic package providing reusable,
security-hardened HTTP building blocks and shared embedded web UI assets for
OIDC-protected thorsphere Cloud Run web frontends. It is a reusable toolkit
package, not an application or framework.

| File | Responsibility |
| --- | --- |
| [`doc.go`](doc.go) | Package-level Go documentation overview. |
| [`security.go`](security.go) | Baseline response security and document headers (`SetSecurityHeaders`, `SetDocumentHeaders`, `DefaultCSP`, `DefaultHSTS`) and same-origin CSRF validation (`SameOriginConfig`, `IsSameOriginRequest`, `RequireSameOrigin`). |
| [`shell.go`](shell.go) | Web shell registration (`Register`, `Config`, `Asset`), safe login redirect helper (`RedirectToLogin`), immutable static byte handler (`StaticBytesHandler`), and embedded asset loading. |
| [`assets/tsweb.css`](assets/tsweb.css) | Bundled base stylesheet wrapped in `@layer tsweb` with light/dark CSS custom properties and `ts-*` utility classes. |
| [`assets/signed-out.html`](assets/signed-out.html) | Bundled HTML template for the shared signed-out landing page. |
| [`assets/favicon.svg`](assets/favicon.svg) | Bundled default SVG favicon. |
| [`shell_test.go`](shell_test.go) | External unit tests in `package tsweb_test`. |

- Prefer the Go standard library and existing thorsphere packages (`lpsrv`,
  `tserr`, `tsoidc`); do not add third-party routers, OIDC SDKs, or frameworks.
  Use `tslog` only if structured logging is introduced.
- Keep domain logic, provider-specific SDKs, storage drivers, and
  application-specific environment variables in downstream services. Do not
  add local persistence or mutable cross-request global state (aside from
  package-level test seams).
- Keep shared CSS rules inside `@layer tsweb` and prefix class names with
  `ts-` so downstream apps can override styles without specificity conflicts.

## Security invariants

- **Secret and error redaction:** Never include environment values, secrets,
  URLs, untrusted `Origin` values, authorization codes, tokens, or raw response
  bodies in returned errors or `tslog` warnings.
- **Fail-closed same-origin validation:** `IsSameOriginRequest` and
  `RequireSameOrigin` must reject `nil` requests, missing `Sec-Fetch-Site` and
  `Origin` headers, duplicate/empty/malformed headers, non-`same-origin` Fetch
  Metadata values, and `http` origins when `RequireHTTPS` is `true` or
  `r.TLS != nil`. `Origin: null` is permitted only when `Sec-Fetch-Site` is
  explicitly `same-origin`.
- **Open-redirect and route safety:** Route paths and `RedirectToLogin` targets
  must start with a single `/` (rejecting protocol-relative `//...` paths) and
  must not contain embedded whitespace or backslashes.
- **Atomic shell registration:** `Register` must validate all configuration,
  render the signed-out template, and read all embedded and caller-supplied
  assets before registering any route on `mux`, leaving `mux` unchanged on
  error.
- **Defensive static serving and HTML escaping:** `StaticBytesHandler` copies
  caller-supplied byte slices and defaults blank `Content-Type` to
  `application/octet-stream` and blank `Cache-Control` to `no-store`. Render
  the signed-out page with `html/template` so `AppName` and paths are escaped.
- **Strict baseline headers:** Document and asset responses must carry the
  headers set by `SetSecurityHeaders` / `SetDocumentHeaders` (defaulting CSP
  to `DefaultCSP` and HSTS to `DefaultHSTS`).

## Quality and coding style

- **Errors:** Check every returned error and do not panic. Use the appropriate
  `tserr` constructor and wrap errors with context where appropriate.
- **Formatting and logging:** Format Go code with `gofmt`. If structured
  logging is added, use `tslog` for JSON logging to stdout compatible with
  Google Cloud Logging.
- **File header:** Start every `.go` file with the thorsphere copyright notice
  and `SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0`. Follow the
  header in existing source files (such as [`shell.go`](shell.go) or
  [`security.go`](security.go)), including its reference to
  [`LICENSE.md`](LICENSE.md).
- **Imports:** Precede the import block with `// Import packages` and annotate
  every import inline, e.g. `"strings" // Import the strings package for string manipulation.`
- **Comments:** Doc comment on every declaration, functions (exported
  and unexported), types, and package-level vars/consts. Narrate defensive
  steps inline: `// If the token is blank, return an error.`,
  `// Return no error to indicate success.`
- **Atomic lines:** Comment every code line that carries behavior of its
  own (a call, assignment, branch, or return). Scaffolding lines (braces,
  bare closures) may go without; const-block members each carry their own
  trailing comment.
- **Structs:** Doc comment above every struct declaration, and a purpose
  comment appended to every field line, e.g.
  `ReadTimeout time.Duration // The maximum duration for reading the entire request body.`
- **Consts, vars, and types:** Doc comments open with a complete sentence
  naming the symbol. A type's doc comment states what each instance
  represents or provides; document the zero value's meaning when it is
  not obvious. Grouped consts or vars carry one doc comment for the
  group plus a short end-of-line comment per member; ungrouped
  declarations carry a full doc comment. Typed constants may lean on the
  type's doc comment instead of a group comment. Vars follow the const
  conventions.
- **Function doc comments:** Begin with the function name and state the
  contract, not the implementation: what the function returns, or — for
  functions called for side effects — what it does. Refer to named
  parameters and results directly by name, without backquotes. Name
  results in the signature only when the comment must distinguish
  multiple results; otherwise omit them. Use idiomatic openers:
  "returns" for value-plus-error functions, "reports whether" for
  booleans. A comment that merely restates the function name or narrates
  implementation steps does not satisfy this rule — narration belongs on
  the atomic lines inside the body.
- **Tests:** Add table-driven unit tests for every new feature or package
  function in the external test package `tsweb_test`. Use `tserr.NilFailed`,
  `tserr.NilExpected`, and `tserr.Empty` as appropriate for error assertions;
  use `tserr.EqualStr` for string mismatches and `t.Errorf` for composite values.
  Use in-memory filesystems (`testing/fstest.MapFS`) and `httptest` recorders;
  unit tests must not open real network sockets, depend on external binaries,
  or call remote services.
  If unexported functions or package-level test seams are added later, bridge
  them via `export_test.go` using `Set<Name>` helpers and register their
  restore functions with `t.Cleanup`. Tests that mutate a global seam or call
  `t.Setenv` must not use `t.Parallel()`.

## Validation

Use a Go toolchain that meets the minimum in [`go.mod`](go.mod). For Go changes,
run the relevant checks:

- Build: `go build ./...`
- Test and measure coverage against the >85% target: `go test -cover ./...`
- Vet: `go vet ./...`
- Format: `gofmt -l .` (must produce no output)

## Changes, commits, and review

- Preserve exported signatures and observable behavior by default. In reviews,
  recommend a breaking change only when the benefit justifies the migration
  cost. Label it clearly, explain why, and give consumers migration steps.
- Update affected definitions, tests, fixtures, Go documentation, and
  [`README.md`](README.md) together when behavior or public API changes.
- Commits in this repository follow strict Conventional Commits:
  `<type>(<scope>)[!]: <imperative description>` with a header ≤72 characters,
  a mandatory parenthesized scope, a description of at least 3 characters,
  a body wrapped at 72 characters explaining what changed and why, and a
  `BREAKING CHANGE:` footer when consumers must adapt.
- When a format or contract is defined in multiple places, update all of them
  in the same commit.
- AI-generated code requires human review, hardening, and an optimization pass
  before submission. This is the internal review process; external feedback
  and contributions are governed by [`CONTRIBUTING.md`](CONTRIBUTING.md).
