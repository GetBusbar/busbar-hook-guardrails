# busbar-hook-guardrails

Busbar's packaged guardrails: deterministic checks for personal data, secrets, prompt injection, agent
safety and content, run on the exact bytes a Busbar 1.6.0 `send` or `output` hook sees. No ML and no LLM
judge: every guardrail is a pattern, a checksum, a parser or a list. Apache-2.0.

- **45 guardrails**, **359 detection rules** (220 from Gitleaks v8.30.1), **7 packs**.
- **Monitor** runs as a tap (a copy after release; counts only). **Enforce** runs as a gate (inline; mask,
  strip or block; fails closed).
- Formats: OpenAI Chat and Responses, Anthropic Messages, Gemini, Bedrock Converse and event streams,
  Cohere, MCP, A2A and plain text, plain and streamed.

Design: [`docs/GUARDRAILS.md`](docs/GUARDRAILS.md) (catalogue, packaging, guarantees) and
[`docs/DESIGN.md`](docs/DESIGN.md) (the 1.6.0 hook modifications this runs on).

## Layout

| Path | What |
|---|---|
| `hook-guardrails/src/engine.rs` | `Guardrails::open(settings)` and `Guardrails::screen(input)`: abstain, rewrite(x′), reject or fail |
| `hook-guardrails/src/adapters/` | Wire format → text streams mapped back to wire bytes (one file per format) |
| `hook-guardrails/src/framing.rs` | SSE, JSON-array and AWS event-stream resync across windows; event-stream frame rebuild |
| `hook-guardrails/src/compile.rs`, `scan.rs` | One keyword automaton + one pattern set per instance; validators, allowlists and context on candidates only |
| `hook-guardrails/src/settings.rs` | The resolution chain: operator > pack > default; variant > glob > family > guardrail > prefix; `action_by_kind` |
| `hook-guardrails/src/rewrite.rs` | Masks and strips as wire edits (placeholders are JSON-safe ASCII; base64 parts re-encoded) |
| `hook-guardrails/src/validators/` | Checksums and structure checks, one file per family, each with test vectors |
| `hook-guardrails/src/modules/` | Detectors a regex can't express (SSRF, shell, SQL, path, schema, hidden Unicode…) |
| `hook-guardrails/definitions/<id>/` | `def.yaml` (the guardrail) and `fixtures.yaml` (its tests) |
| `hook-guardrails/packs/` | Outcome-named presets with what each does not cover |
| `hook-guardrails/third_party/` | Gitleaks config (MIT) and the keyword starter list (CC-BY-4.0); see `NOTICE` |
| `hook-guardrails-plugin/` | The droppable `kind: hook` cdylib; maps the 1.6.0 hook ABI onto `screen` |

## Configure

An instance's settings (Console writes them):

```json
{
  "pack": "payment-cards",
  "default_mode": "monitor",
  "rules": {
    "pii.payment-card": { "mode": "enforce", "action": "mask" },
    "secrets.*": { "action": "block", "action_by_kind": { "tool_result": "mask" } },
    "secrets.gitleaks/aws-*": { "action": "block" },
    "@cloud": { "mode": "enforce" }
  },
  "opaque": "pass",
  "signed_finding": "log",
  "split_finding": "count",
  "default_region": ["US"],
  "refuse_logprobs": false,
  "params": { "leak.canary": { "canaries": ["c4n4ry-7f3a9e21"] } }
}
```

A guardrail runs when a key names it (directly, by variant, glob, `@family` or `category.*`) or the pack
does. Guardrails that take your own lists, patterns or limits report nothing until `params` sets them.

## Guardrails

| Id | Title |
|---|---|
| `agent.path` | Path traversal and sensitive paths in tool arguments |
| `agent.shell` | Dangerous shell commands in tool arguments |
| `agent.sql` | Destructive or exfiltrating SQL in tool arguments |
| `agent.ssrf` | Server-side request forgery in tool arguments |
| `agent.tool-acl` | Tool allow/deny list |
| `content.code` | Source code in text |
| `content.custom-regex` | Operator custom patterns |
| `content.json-schema` | Structured output matches a schema |
| `content.keywords` | Keyword lists |
| `content.params-limit` | Request parameter limits |
| `content.refusal` | Model refusals |
| `content.script` | Active web content (scripts and event handlers) |
| `content.size` | Request size limits |
| `content.tool-args-schema` | Tool-call arguments match a schema |
| `exfil.markdown` | Markdown and HTML exfiltration |
| `injection.encoded-payload` | Encoded prompt-injection payloads |
| `injection.hidden-text` | Hidden text and invisible characters |
| `injection.prompt-override` | Prompt override and jailbreak phrases |
| `injection.tool-description` | Tool poisoning in MCP tool descriptions |
| `injection.tool-result` | Prompt injection in tool results |
| `leak.canary` | System prompt leak (canary strings) |
| `pii.apac` | APAC national identifiers |
| `pii.bank` | Bank identifiers (IBAN, ABA routing, SWIFT/BIC) |
| `pii.ca-sin` | Canadian Social Insurance Numbers (SIN) |
| `pii.card-aux` | Card security code, expiry and magnetic-stripe track data |
| `pii.dob` | Date of birth |
| `pii.email` | Email addresses |
| `pii.eu` | EU national identifiers (DE, FR, ES, IT, NL) |
| `pii.in` | Indian identifiers (Aadhaar, GSTIN, PAN) |
| `pii.ip` | IP addresses |
| `pii.latam` | Latin American tax and population IDs (BR CPF, BR CNPJ, MX CURP, MX RFC) |
| `pii.passport-mrz` | Passport and ID machine-readable zones (ICAO 9303) |
| `pii.passport` | Passport numbers (per country) |
| `pii.payment-card` | Payment card numbers (PAN) |
| `pii.phone` | Phone numbers |
| `pii.uk` | UK identifiers (NHS number, National Insurance number) |
| `pii.us-health` | US healthcare identifiers (NPI, DEA number, MBI) |
| `pii.us-ssn` | US Social Security numbers and ITINs |
| `secrets.db-uri` | Database connection strings with passwords |
| `secrets.entropy` | Generic API keys and high-entropy secrets |
| `secrets.gitleaks` | Secrets (Gitleaks rules) |
| `secrets.jwt-bearer` | JWTs, bearer tokens and credentials in URLs |
| `secrets.private-key` | Private keys (PEM, OpenSSH, PGP) |
| `url.domains` | URL domain allow and deny lists |
| `url.exfil-shape` | URLs shaped to carry data out |

Packs: `payment-cards`, `health-identifiers`, `eu-national-ids`, `india-identifiers`, `owasp-llm-top-10`,
`coding-agents`, `agent-safety`.

## Adding a guardrail

One directory: `hook-guardrails/definitions/<id>/def.yaml` (schema: `src/def.rs`) and `fixtures.yaml`
(format: `src/testkit.rs`). Fake secrets in fixtures carry the `{-}` split marker
(`AKIA{-}…`), which the test kit removes before scanning, so repository secret scanners never see a whole
token. If a regex isn't enough, add `src/validators/<family>.rs` (exporting
`VALIDATORS`) or `src/modules/<name>.rs` (exporting `NAME` and `open`). `build.rs` picks files up; there is
no shared list to edit.

## Tests

| Test | What it proves |
|---|---|
| `tests/definitions.rs` | Every definition compiles alone in both directions, every pack opens, every fixture case finds exactly what it expects |
| `src/validators/*`, `src/modules/*` unit tests | Checksums against published vectors; module behaviour and settings validation |
| `tests/engine.rs` | End to end: masking, values split across SSE events, holdback deferral, taps never change traffic, history block → mask, logprobs refusal, fail closed |
| `tests/adapter_*.rs`, inline adapter tests | Each wire format's text, kinds, history, signed scope and streams |
| `src/framing.rs` tests | CRC-32 check value, event-stream frame rebuild, JSON-array resync |
| `tests/false_positives.rs` | No guardrail changes traffic more than once per MB on a deterministic benign corpus; `GUARDRAILS_CORPUS=<dir>` adds a real one |
| `tests/gitleaks_parity.rs` | With `GITLEAKS_BIN` set, the real Gitleaks binary agrees with every `secrets.gitleaks` fixture |
| `benches/screen.rs` | Clean-text throughput and per-window latency (targets: ≥ 500 MB/s, p99 < 1 ms per 16 KiB window) |
| `hook-guardrails/fuzz/` | `cargo +nightly fuzz run json_walk|adapters|screen`: no panics, segments in bounds, rewrites keep JSON valid |

## Building

No local builds: `cargo fmt` only, push, and let CI build, lint, test and bench.
