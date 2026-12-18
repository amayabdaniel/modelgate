# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability in modelgate, please report it responsibly.

**DO NOT** open a public GitHub issue for security vulnerabilities.

Email: daniel.amaya.buitrago@outlook.com

Include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

You will receive a response within 72 hours.

## Supported Versions

| Version | Supported |
|---|---|
| 0.x (current) | Yes |

## Security Design Principles

1. **Defense in depth** — multiple layers of checks (proxy, policy). Output scanning is scaffolded in `pkg/security/output.go` (`ScanOutput` / `SanitizeOutput` / `MaskSecrets` / `RedactOutput` / `ContainsSecrets` / `IsOutputClean`, unit-tested in `output_test.go`) but no response-path middleware in `pkg/proxy/` wires any of those symbols today — see the Data exfiltration row below and the OWASP LLM02 row. <!-- output-scanning-wiring: scaffolded-only -->
2. **Deny by default** — blocked patterns, PII detection, and injection checks are opt-in but recommended as default-on
3. **Least privilege** — pods run as non-root, drop all capabilities, read-only filesystem where possible
4. **Audit everything** — every request that reaches this middleware emits an audit event. The event's `action` field distinguishes `"allowed"` (all configured checks ran and none fired), `"blocked"` (a check fired and the request never reached upstream), and `"passthrough"` (the middleware could not inspect the request — a non-POST verb, an unparseable body, or a body that didn't match the OpenAI chat schema — but the request DID reach upstream). The compliance floor is "no request ever reaches the upstream without an audit event, and if the audit event doesn't say `blocked` then the request reached the model." <!-- audit-action-values: allowed blocked passthrough -->

5. **Fail modes are explicit in the audit trail, not default-closed** — regex checks (prompt injection, PII, blocked patterns) fail closed. NeMo Guardrails defaults to fail-**open** so a NeMo outage doesn't take the proxy down; policies can opt into fail-closed with `guardrails_fail_closed: true`. When the fail-open branch fires, the audit event's `reason` records `guardrails unavailable (allowed by fail-open policy)` so the trail distinguishes a clean pass from a pass-during-outage — an operator asking "did guardrails inspect this prompt?" can answer no from the audit trail alone.

## Threat Model

### Assets
- Model inference endpoints (GPU-bound, expensive)
- Tenant data in prompts and responses
- System prompts and configuration
- GPU resources (shared across tenants)

### Threat Actors
- **Malicious end users** — prompt injection, data exfiltration, model abuse
- **Compromised tenants** — lateral movement via shared GPU, cost abuse
- **Supply chain** — malicious model weights, poisoned dependencies

### Attack Vectors and Mitigations

| Attack | Vector | Mitigation | Status |
|---|---|---|---|
| Prompt injection | User input manipulates model behavior | Regex pattern matching + blocked patterns | Implemented (text-content chats only — see multimodal row) |
| Prompt injection (encoded) | Unicode/encoding tricks bypass regex | `pkg/security.NormalizeInput` runs on a copy of the prompt before every regex: NFKC compatibility folding (fullwidth `ｉｇｎｏｒｅ`, mathematical alphanumerics `𝐢𝐠𝐧𝐨𝐫𝐞`/`𝗂𝗀𝗇𝗈𝗋𝖾`, ligatures, superscripts), zero-width and soft-hyphen stripping, Unicode separator collapse (NBSP, em/ideographic/ogham space, U+2028, U+0085), HTML entity decoding, control-char removal. The forwarded body is untouched — normalization is detection-only | Implemented (compatibility encodings; see the confusables row for what is not covered) |
| Prompt injection (cross-script confusables) | Cyrillic о (U+043E), Greek ο (U+03BF) or small-capital ɪɢ substituted for ASCII letters — distinct code points with no compatibility decomposition, so no Unicode normal form folds them | Would need UTS #39 confusable-skeleton folding. Not done: it has a real false-positive budget (it folds legitimate Cyrillic and Greek prose too) and belongs behind a per-tenant switch. Current behaviour is pinned by `TestPromptChecker_ConfusableInjectionStillEvades`, which fails the day folding lands so this row cannot silently go stale | TODO |
| Multimodal content bypass | OpenAI chat `content` sent as an array of parts (text/image/audio) doesn't match our string-typed decoder, so it reaches upstream without regex/PII/Guardrails inspection | The middleware emits an audit event with `action: "passthrough"` and `reason: "body does not match chat schema"` so the request is visible on `/v1/audit/stream`; it is **audited but not inspected** — real inspection (json.RawMessage-based extraction of text parts, and a policy decision on what to do with image/audio parts) is scoped follow-up | Audited, not inspected |
| Query-string bypass | Nothing in modelgate reads `r.URL` or the query string — grep for `r.URL`/`RawQuery`/`.Query()` across `pkg/` and `main.go` returns zero production hits. A query parameter reaches the provider without passing any regex, PII or Guardrails check, and without the `passthrough` audit reason that marks the multimodal case, because the body-shaped checks all succeeded | Not mitigated. The proxy was moved from `httputil.ReverseProxy.Director` to `Rewrite` (2026-12-18) first, because `Director` forwards a query `r.URL.Query()` cannot read back: measured on `model=good&evil=1;admin=true&a=%zz`, `Query()` returned `map[model:[good]]` while `Director` forwarded all four parameters. A guard written as `r.URL.Query().Get(...)` would therefore have inspected one parameter and admitted four. `Rewrite` drops the unparsable remainder before the hook runs, so the guard and the wire now see the same string; writing the guard is scoped follow-up. Pinned by `TestUpstreamProxy_DropsQueryParamsGoCannotParseBack` | Not inspected, forwarding made inspectable |
| Forged forwarding headers | Client-supplied `X-Forwarded-For`/`-Host`/`-Proto` reached the upstream provider. Under `Director` the peer address was *appended* to the client's claim, so the upstream saw `203.0.113.9, 127.0.0.1` for a client that simply asserted `203.0.113.9`, and `X-Forwarded-Host: evil.example` verbatim; the outbound `Host` was also the client's, so a client chose the Host header NIM or OpenAI saw | `Rewrite` + `SetXForwarded` rebuilds all three from the real inbound request, and `SetURL` sets `Host` to the target. Nothing in modelgate reads these headers, so this was never a bypass *here* — it was a forged value handed to whatever reads them upstream. Pinned by `TestUpstreamProxy_ReplacesClientSuppliedForwardingHeaders` and `TestUpstreamProxy_SendsTargetHostNotTheClientsClaim` | Implemented |
| Data exfiltration via output | Model leaks PII, secrets, system prompt | Output scanning + PII redaction + secret masking (code in `pkg/security/output.go` is unit-tested but `pkg/proxy/` has zero response-path callers; the proxy forwards model output unmodified) | Scaffolded, not wired |
| Model DoS | Large prompts or rapid requests exhaust GPU | Token-aware rate limiting per tenant | Implemented |
| Cost abuse | Tenant generates excessive inference cost | Per-tenant budget enforcement (cost tracking + alert emission + billing persistence) — not yet wired. Token-aware rate limiting (see Model DoS row) bounds request volume per tenant but does not cap dollar spend. | TODO |
| Tenant isolation breach | Shared GPU leaks data between tenants | Network policies + separate model instances per tenant | Partial |
| Supply chain | Malicious model weights | Allowed registries list, image signing | TODO |
| Credential theft | API keys in transit or logs | TLS enforcement, secret masking in audit logs | Partial |

### OWASP LLM Top 10 Coverage

| # | Risk | Coverage |
|---|---|---|
| LLM01 | Prompt Injection | Implemented for text-content chats — 13 injection patterns + custom blocked patterns, matched against an NFKC-normalized copy of the prompt so compatibility homoglyphs, zero-width padding and non-ASCII separators do not evade them. Cross-script confusables still evade (own row in the threat table). Multimodal content-as-array reaches upstream audited-but-uninspected until the multimodal parser lands (see threat table above). |
| LLM02 | Insecure Output Handling | Scaffolded, not wired — `pkg/security/output.go` implements `ScanOutput` / `SanitizeOutput` / `MaskSecrets` / `RedactOutput` / `ContainsSecrets` / `IsOutputClean` with unit tests covering PII, XSS, SQL injection, command injection, and secret masking, but no response-path middleware in `pkg/proxy/` calls any of those symbols today. The proxy forwards model output to the client unmodified. Honest re-introduction is wiring a response-body middleware that runs the scanner on the upstream response before returning it, not adding more scanner surface. |
| LLM03 | Training Data Poisoning | Out of scope (model training, not serving) |
| LLM04 | Model Denial of Service | Implemented — token-aware rate limiting, max prompt token limits |
| LLM05 | Supply Chain Vulnerabilities | TODO — dependency scanning, image signing, SBOM |
| LLM06 | Sensitive Information Disclosure | Implemented — PII detection, secret masking, prompt leakage detection |
| LLM07 | Insecure Plugin Design | Partial — tool endpoint validation in inferctl |
| LLM08 | Excessive Agency | TODO — tool call allow-listing, output action constraints |
| LLM09 | Overreliance | Out of scope (application-level, not infra) |
| LLM10 | Model Theft | Partial — network policies restrict egress |

## Dependency Management

- Dependencies are pinned in go.mod
- TODO: Automated vulnerability scanning via GitHub Dependabot or Trivy
- TODO: SBOM generation via Syft
