# busbar-hook-guardrails

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-hook-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

Busbar's packaged guardrails: deterministic checks for personal data, secrets, prompt injection, agent
safety and content, run on the exact wire bytes a Busbar 1.6.0 `send` or `output` hook sees. A `kind: hook`
plugin named `busbar-hook-guardrails` (config alias `guardrails`), **not linked into the default Busbar 1.6.0
binary**: it is installed as a signed plugin tarball in `plugins.dir`.

No ML and no LLM judge: every guardrail is a pattern, a checksum, a parser or a list.

- **45 guardrails**, **360 detection rules** (220 from Gitleaks v8.30.1), **7 packs**.
- A variant that resolves to `enforce` mode with an enforcing action (`block`) for at least one span kind runs
  in the **gate** (`POINT_ROUTE` at `STAGE_SEND` / `STAGE_OUTPUT`: inline; answers `ABSTAIN` or `REJECT`, or
  fails the call so core applies the binding's `on_error`). Every other active variant (`monitor` mode, or
  `enforce` mode with only `log` / `alert` actions) runs in the **tap** (`POINT_NOTIFY`: a copy, counts only,
  never changes traffic).
- **1.6.0 is detect + block / shadow-audit only.** The plugin never emits `VERB_REWRITE`: no live masking or
  stripping. Operator `mask` / `strip` actions are refused at open; pack and definition `mask` / `strip`
  defaults enforce as `block` at a gate and are shadow-audited at a tap.
- Formats: OpenAI Chat and Responses, Anthropic Messages, Gemini, Bedrock Converse and event streams,
  Cohere, MCP, A2A and plain text, plain and streamed.

Design: [`docs/GUARDRAILS.md`](docs/GUARDRAILS.md) (catalogue, packaging, guarantees) and
[`docs/DESIGN.md`](docs/DESIGN.md) (the 1.6.0 hook model this runs on).

## Install and enable (Busbar 1.6.0)

The plugin ships as a signed `.tar.gz` carrying the `cdylib` built from `hook-guardrails-plugin/` with the
`dropped-in` feature, which exports the single `busbar_plugin` symbol. Drop it into `plugins.dir` and enable
dropped-in plugins:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar 1.6.0 verifies first-party tarballs automatically: the P-256 plugin root keys embedded in the binary
verify a signed keys document, which authorizes the P-256 plugin release signer, whose signed release manifest
must cover the plugin artefact for your target. Nothing else needs configuring. `busbar --list-plugins`
inventories the plugins directory from its manifests (it loads no plugin code); validate a config with
`busbar --validate`.
See [plugins](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) for loading plugins (its
signing examples predate the P-256 chain) and
[verifying releases](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) for the plugin
root keys, keys document and release manifest.

## Configure

Declare instances in the top-level `hooks:` map with `module: guardrails`, then attach them by bare name
under `pools.<pool>.hooks:` (or `pools.hooks:` for every pool). Bind **gates** as `kind: gate` with one phase,
`prompt: ro` (this plugin never rewrites, so `rw` gains nothing), `on_error: reject` and a `timeout_ms`; bind
**taps** as `kind: tap` with one phase, `prompt: ro` and `timeout_ms` ≤ 1500 ([`docs/DESIGN.md`](docs/DESIGN.md)
§2.6). State these explicitly: Busbar's config parser defaults an omitted `timeout_ms` to 5000 ms, and a send
gate bound `prompt: ro` without `on_error` fails **open**.

```yaml
plugins:
  enabled: true
  dir: plugins

hooks:
  guardrails-send:              # enforce: inline gate on upstream-bound bytes
    module: guardrails
    kind: gate
    phase: send
    prompt: ro
    on_error: reject
    timeout_ms: 1000
    settings:
      pack: payment-cards
      default_mode: enforce
      rules:
        "secrets.*": { mode: enforce, action: block }
        "secrets.gitleaks/aws-*": { action: block }
  guardrails-audit:             # monitor: shadow-audit tap on responses
    module: guardrails
    kind: tap
    phase: output
    prompt: ro
    timeout_ms: 1500
    settings:
      default_mode: monitor
      rules:
        "pii.*": { action: alert }
        "@cloud": {}
        "leak.canary": {}       # params alone does not enable a guardrail
      default_region: [US]
      params:
        leak.canary: { canaries: ["c4n4ry-7f3a9e21"] }

pools:
  main:
    hooks: [guardrails-send, guardrails-audit]
```

A guardrail runs when a key names it (directly, by variant, glob, `@family` or `category.*`) or the pack does;
a `params` entry alone enables nothing. Empty settings open and run nothing. Module parameters are optional
where the module has built-in checks (`agent.path` finds traversal and sensitive paths without `roots`).
Explicitly enabling `leak.canary`, `content.custom-regex`, `content.size`, or `content.tool-args-schema`
in `rules` (`<id>`, `<id>/<variant>`, or `<id>/<prefix>*`) without `params` fails configuration at open
(`R_CONFIG`). Rules disabled with `action: off` need no parameters. When selected only through a `pack`
or a broad selector (`category.*`, `@family`), these guardrails stay inactive until configured.
Other parameterised modules without built-in rules (such as
`content.json-schema`, `agent.tool-acl`, `content.keywords`, `content.params-limit`, and `url.domains`) open
without `params` and remain inactive until configured.

### Settings

The settings document is parsed strictly (`hook-guardrails/src/settings.rs`, schema
[`hook-guardrails/settings.schema.json`](hook-guardrails/settings.schema.json)). Every error is reported at
open as `R_CONFIG`, never on traffic.

| Key | Type | Default | Notes |
|---|---|---|---|
| `pack` | string | none | One of `agent-safety`, `coding-agents`, `eu-national-ids`, `health-identifiers`, `india-identifiers`, `owasp-llm-top-10`, `payment-cards`. Unknown pack is refused. A matching operator key that sets a value beats the pack's (see Resolution for `protected` variants). |
| `default_mode` | `monitor` \| `enforce` | pack's, else `monitor` | Mode for enabled variants that no applicable operator or pack key gives a `mode`. |
| `rules` | map of key → rule | `{}` | Keys: `<id>`, `<id>/<variant>`, `<id>/<prefix>*`, `@family`, `<id>/@family`, `<category>.*`. A key that names no guardrail, variant or family is refused. |
| `rules.<key>.mode` | `monitor` \| `enforce` | resolved | |
| `rules.<key>.action` | `off` \| `log` \| `alert` \| `block` | definition default | `mask` / `strip` are refused in 1.6.0. |
| `rules.<key>.action_by_kind` | map of span kind → action | `{}` | Kinds: `system`, `user`, `assistant`, `reasoning`, `tool_call`, `tool_args`, `tool_result`, `tool_description`, `agent_message`, `transcript`, `url`. Beats `action` on the same key; an earlier (more specific) key that sets either still wins. A kind the definition does not list stays off unless an operator key opts it in here. |
| `rules.<key>.threshold` | number | definition's | Must be in `0..=1`. |
| `opaque` | `pass` \| `reject` | `pass` | Parts no detector can read (images, PDFs, audio): pass and count as `binary`, or a gate refuses. With `reject`, a gate also fails closed on a JSON document continued from an earlier window, which includes any continued past the 16 KiB `PRIOR_TAIL`. |
| `signed_finding` | `log` \| `block` | `log` | An enforcing finding inside a signed span. `log`: no special handling (a `block` action still blocks). `block`: a gate refuses it as a signed-span finding (unless `block_scope: new` already logged it as send history). |
| `split_finding` | `count` \| `block` | `count` | An enforcing finding that straddles already-released bytes. `count`: count `split_unmasked` (a `block` action still blocks). `block`: a gate refuses it as split (unless `block_scope: new` already logged it as send history). |
| `block_scope` | `new` \| `all` | `new` | `new`: on send, `block` findings in history spans are logged instead of blocking; output is unaffected. `all`: history blocks too. |
| `count` | `new` | `new` | Accepted only with its one implemented value; history findings exempted by `block_scope: new` are still counted. |
| `default_region` | array of strings | `[]` | ISO 3166-1 alpha-2 regions whose national phone formats are recognised. |
| `refuse_logprobs` | boolean | `false` | At a gate: refuse send requests that ask for logprobs, and output that carries logprobs or tap-only streams. When `true`, a gate also fails closed on a JSON document continued from an earlier window, which includes any continued past the 16 KiB `PRIOR_TAIL`. |
| `params` | map of guardrail id → JSON value | `{}` | Module parameters (lists, schemas, canaries, limits, pins). A key naming no guardrail, or a guardrail without a module, is refused. Values are validated by the module only when one of its variants is compiled (named by a key or the pack); otherwise they are accepted unchecked. Does not enable the guardrail. |

Unknown top-level keys are refused (`unknown key`). `mask_style`, `allowlist_ref`, `lists_ref`, `schemas_ref`
and `custom` are documented in the design but refused as `not supported yet`.

**Resolution.** Matching keys are tried operator layer first, then the pack's, then the definition default;
inside a layer, variant > glob > family in one guardrail (`<id>/@family`) > family (`@family`) > guardrail >
prefix (longer globs and prefixes first). The first key that sets a value wins; per span kind, a key's
`action_by_kind` entry beats its own `action`. A `protected` variant (for example
`secrets.private-key/header`) limits broader keys: a broader `mode: monitor` is skipped, so the next key that
sets a mode applies (an exact operator or pack key, or a broader `mode: enforce`), else `default_mode`, which
may itself be `monitor`. A broader key's `threshold` above the definition's is skipped too. The first broader
key that sets an action wins only if it is `off` or at least as strong as the definition default; a weaker one
falls back to the definition default, not to a later pack key. So a broad `action: off` still disables a
protected variant.

## Behavior

| Call | Role | Answer |
|---|---|---|
| `POINT_ROUTE`, `S_STAGE = STAGE_SEND` | send gate | `ABSTAIN`, `REJECT` or a call failure |
| `POINT_ROUTE`, `S_STAGE = STAGE_OUTPUT` | output gate (uses `PRIOR_TAIL`, `S_RELEASE_LEN`, `S_FINAL`) | `ABSTAIN`, `REJECT` or a call failure |
| `POINT_NOTIFY`, `STAGE_SEND` / `STAGE_OUTPUT` | tap | `ABSTAIN`, plus metrics |
| any other point or stage | — | `ABSTAIN` |

The ABI view is parsed before any dispatch, so a malformed view fails the call at every point and stage,
taps and unrelated points included.

- **Fails closed.** A gate lent no content (bind it with `prompt: ro`), a module error, an exhausted module
  budget, a rule that needs whole delivery, a passed `S_DEADLINE_MS` or content that is not the stated format
  fails the call, and core applies the binding's `on_error`. Limits: the deadline is checked before each
  stream, variant regex and whole-call module, so a parseable call with neither streams nor whole-call modules to
  run abstains even after its deadline; and a blocking finding returns `REJECT` before a recorded budget failure is reported. A gate with no
  active guardrail abstains without parsing unless `refuse_logprobs` is set, in which case it still parses to
  check for logprobs. A textual format no adapter handles is a `REJECT` (`the content format is not screened`); a
  non-textual one counts as opaque. A redaction request at a gate is turned into a `REJECT`.
- **Reject text** names the guardrail (`guardrails: blocked by <id>`, `… found in a signed span`,
  `… split across windows`), says the format is not screened, a part is opaque, or logprobs are refused, or
  reads `guardrails: blocked by policy (redaction is disabled in 1.6.0)`. It never carries a `BUSBAR-` error
  code.
- **Wire format** comes from `S_WIRE_FORMAT`, falling back to `S_CONTENT_TYPE`.
- **Failover.** On `S_RESEND` calls, counts are not emitted again.
- **Tool-description pinning** (`injection.tool-description`) uses the host's SHA-256 digest service.
- Everything is compiled at open, for every role and direction, so the first request never pays for it.

### Metrics

Counters declared by the plugin:

| Metric | Labels |
|---|---|
| `guardrail_detected_total` | `guardrail`, `direction` |
| `guardrail_blocked_total` | `guardrail`, `direction` |
| `guardrail_logged_total` | `guardrail`, `direction` |
| `guardrail_alerted_total` | `guardrail`, `direction` |
| `guardrail_would_block_total` | `guardrail`, `direction` |
| `guardrail_would_alert_total` | `guardrail`, `direction` |
| `guardrail_unscreened_total` | `reason`, `direction` |

`direction` is `send` or `output`. `reason` is one of `binary`, `unknown_format`, `deadline`, `module_error`,
`budget_exhausted`, `needs_whole`, `short_tail`, `split_unmasked`, `signed`, `degraded`.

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

Packs (`hook-guardrails/packs/`): `payment-cards`, `health-identifiers`, `eu-national-ids`,
`india-identifiers`, `owasp-llm-top-10`, `coding-agents`, `agent-safety`. Each states what it does not cover.

## Layout

| Path | What |
|---|---|
| `hook-guardrails/src/engine.rs` | `Guardrails::open(settings)` and `Guardrails::screen(input)` |
| `hook-guardrails/src/adapters/` | Wire format → text streams mapped back to wire bytes (one file per format) |
| `hook-guardrails/src/framing.rs` | SSE, JSON-array and AWS event-stream resync across windows |
| `hook-guardrails/src/compile.rs`, `scan.rs` | One keyword automaton + one pattern set per role/direction compilation (each omitted when empty); validators, allowlists and context on candidates only |
| `hook-guardrails/src/settings.rs` | Settings parsing and the resolution chain (operator > pack > default; `action_by_kind`) |
| `hook-guardrails/src/validators/` | Checksums and structure checks, one file per family, each with test vectors |
| `hook-guardrails/src/modules/` | Detectors a regex can't express (SSRF, shell, SQL, path, schema, hidden Unicode…) |
| `hook-guardrails/definitions/<id>/` | `def.yaml` (the guardrail) and `fixtures.yaml` (its tests) |
| `hook-guardrails/packs/` | Outcome-named presets |
| `hook-guardrails/third_party/` | Gitleaks config (MIT) and the keyword starter list (CC-BY-4.0); see [`NOTICE`](NOTICE) |
| `hook-guardrails-plugin/` | The `kind: hook` cdylib; maps Hook ABI revision 2 onto `screen` (`src/door.rs`) |

## Adding a guardrail

One directory: `hook-guardrails/definitions/<id>/def.yaml` (schema: `src/def.rs`) and `fixtures.yaml`
(format: `src/testkit.rs`). Fake secrets in fixtures carry the `{-}` split marker (`AKIA{-}…`), which the test
kit removes before scanning, so repository secret scanners never see a whole token. If a regex isn't enough,
add `src/validators/<family>.rs` (exporting `VALIDATORS`) or `src/modules/<name>.rs` (exporting `NAME` and
`open`). `build.rs` picks files up; there is no shared list to edit.

## Tests and conformance

| Test | What it proves |
|---|---|
| `tests/definitions.rs` | Every definition compiles alone in both directions, every pack opens, every fixture case finds exactly what it expects, and this README's counts match the catalogue |
| `tests/settings_schema.rs` | The schema lists every pack; actions are `off`, `log`, `alert`, `block`; `mask` / `strip` are refused at open |
| `src/validators/*`, `src/modules/*` unit tests | Checksums against published vectors; module behaviour and settings validation |
| `tests/engine.rs` | End to end: values split across SSE events, holdback deferral, taps never change traffic, history handling, logprobs refusal, fail closed |
| `tests/adapter_*.rs`, inline adapter tests | Each wire format's text, kinds, history, signed scope and streams |
| `src/framing.rs` tests | CRC-32 check value, event-stream frame rebuild, JSON-array resync |
| `tests/false_positives.rs` | On a deterministic benign corpus, no guardrail has more than one finding that would enforce per MB (counted at the scanner, not through traffic decisions); `GUARDRAILS_CORPUS=<dir>` adds a real one |
| `tests/gitleaks_parity.rs` | With `GITLEAKS_BIN` set, the real Gitleaks binary agrees with every `secrets.gitleaks` fixture, ignoring its `generic-api-key` hits (covered here by `secrets.entropy`) |
| `hook-guardrails-plugin/src/door_tests.rs` | `mask` / `strip` refused; gates block and never rewrite; taps always abstain; unrelated points abstain; `S_RESEND` suppresses duplicate counts; fail and reject answers carry counts (taps and unrelated points are tested through the pure `decide` function with a valid call, not a malformed ABI view) |
| `testing/conformance/cases.toml` | Busbar plugin conformance: hook suite on `ROUTE` and `NOTIFY`; unknown keys, unknown packs, `mask` and malformed settings refused with `R_CONFIG` |
| `benches/screen.rs` | Clean-text throughput and per-window latency (targets: ≥ 500 MB/s, p99 < 1 ms per 16 KiB window) |
| `hook-guardrails/fuzz/` | `json_walk`, `adapters`, `screen` targets: no panics, segments in bounds; `screen` checks JSON validity only on a rewrite, which 1.6.0 never emits |

## Security

- **Fail closed.** Declare `on_error: reject` on gates (Busbar otherwise fails a `prompt: ro` send gate open);
  module, budget, deadline and malformed-format failures fail the call rather than passing it unscreened, within
  the limits under [Behavior](#behavior) (a blocking finding rejects first; a call with neither streams nor
  whole-call modules to run abstains). Taps never change traffic.
- **Read-only.** Every call runs under an `ro` grant; 1.6.0 never rewrites traffic.
- **Strict settings.** Misspelt or unsupported keys fail at open. `params` values are validated only for
  guardrails that run, and a `params` entry alone does not turn a guardrail on.
- **No `unsafe`.** Both crates `forbid(unsafe_code)`.
- **Signed distribution.** Tarballs are verified through Busbar's embedded P-256 plugin root keys, which sign
  the keys document that authorizes the plugin release signer; see
  [verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for third-party material.
