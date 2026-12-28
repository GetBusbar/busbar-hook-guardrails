# busbar-hook-guardrails

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-hook-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

Busbar's packaged guardrails: deterministic checks for personal data, secrets, prompt injection, agent
safety and content, run on the exact wire bytes a Busbar `send` or `output` hook sees across every plane
(`transport <-> hook <-> plane <-> hook <-> transport`). A `kind: hook` plugin named `busbar-hook-guardrails`
(config alias `guardrails`), **linked into the default Busbar binary** (`dist/default/Cargo.toml`) and also
packaged as a signed plugin tarball for `plugins.dir`.

No ML and no LLM judge: every guardrail is a pattern, a checksum, a parser or a list.

- **45 guardrails**, **360 detection rules** (220 from Gitleaks v8.30.1), **7 packs**.
- **Two hook roles (`tap` vs `gate`):**
  - **`tap` (default):** off-path audit observer (`POINT_NOTIFY` at `STAGE_SEND` / `STAGE_OUTPUT`). Always emits
    `ABSTAIN` and counts findings (`guardrail_detected_total`, `guardrail_audited_total`,
    `guardrail_would_mask_total`, `guardrail_would_strip_total`, `guardrail_would_block_total`). Never delays,
    rewrites, or blocks traffic.
  - **`gate`:** inline enforcement (`POINT_ROUTE` at `STAGE_SEND` / `STAGE_OUTPUT`, fail-closed `on_error: reject`
    by default). Executes each rule's action (`audit`, `mask`, `strip`, or `block`).
- **Four clear actions** (plus `off` to disable):
  - `audit` — detect and record metrics without altering or blocking traffic.
  - `mask` — replace matched bytes inline with the guardrail's placeholder or partial mask (`VERB_REWRITE`, requires `prompt: rw`).
  - `strip` — remove matched bytes inline (`VERB_REWRITE`, requires `prompt: rw`).
  - `block` — refuse the request or response (`VERB_REJECT`).
- **Plane-independent:** consumes engine-supplied metadata hints (`plane`, `S_MESSAGE_KIND`, `S_WIRE_FORMAT`,
  `S_CONTENT_TYPE`). Built-in adapters cover OpenAI Chat and Responses, Anthropic Messages, Gemini, Bedrock
  Converse and event streams, Cohere, MCP, A2A, Decisions, AG-UI, Realtime JSON text frames, and plain text
  (plain and streamed). Binary frames (`S_MESSAGE_KIND = BINARY`, or an unknown format with a known binary
  MIME type) follow `opaque` (`pass` default | `reject`), and every other unknown format follows
  `unsupported_format` (`reject` default | `pass` | `text`).

Design: [`docs/GUARDRAILS.md`](docs/GUARDRAILS.md) (catalogue, packaging, guarantees) and
[`docs/DESIGN.md`](docs/DESIGN.md) (the hook model this runs on).

## Install and enable

The plugin ships as a signed `.tar.gz` carrying the `cdylib` built from `hook-guardrails-plugin/` with the
`dropped-in` feature, which exports the single `busbar_plugin` symbol. Drop it into `plugins.dir` and enable
dropped-in plugins:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies first-party tarballs automatically via its embedded P-256 plugin root keys and signed release
manifest. `busbar --list-plugins` inventories the plugins directory from its manifests (it loads no plugin
code); validate a config with `busbar --validate`.

## Configure

Declare instances in the top-level `hooks:` map with `module: guardrails`, then attach them by bare name
under any plane's `hooks:` list (or `global: true`).

- Bind **taps** with `kind: tap` (the default) and `prompt: ro` for audit-only observation.
- Bind **gates** with `kind: gate` (`on_error: reject` by default), `prompt: ro` for `block`/`audit` rules,
  or `prompt: rw` when any rule uses `mask` or `strip`.

```yaml
plugins:
  enabled: true
  dir: plugins

hooks:
  guardrails-send:              # inline gate: mask PII, block secrets on outbound traffic
    module: guardrails
    kind: gate
    phase: [send, output]
    prompt: rw
    on_error: reject
    timeout_ms: 1000
    settings:
      pack: payment-cards
      rules:
        "pii.payment-card": { action: mask }
        "injection.hidden-text": { action: strip }
        "secrets.*": { action: block }
  guardrails-audit:             # default kind: tap — audit-only observer
    module: guardrails
    kind: tap
    phase: [send, output]
    prompt: ro
    timeout_ms: 1500
    settings:
      rules:
        "pii.*": { action: audit }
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
a `params` entry alone enables nothing. Empty settings open and run nothing. Explicitly enabling `leak.canary`,
`content.custom-regex`, `content.size`, or `content.tool-args-schema` in `rules` (`<id>`, `<id>/<variant>`, or
`<id>/<prefix>*`) without `params` fails configuration at open (`R_CONFIG`). Rules disabled with `action: off`
need no parameters. When selected only through a `pack` or a broad selector (`category.*`, `@family`), these
guardrails stay inactive until configured.

### Settings

The settings document is parsed strictly (`hook-guardrails/src/settings.rs`, schema
[`hook-guardrails/settings.schema.json`](hook-guardrails/settings.schema.json)). Every error is reported at
open as `R_CONFIG`, never on traffic.

| Key | Type | Default | Notes |
|---|---|---|---|
| `pack` | string | none | One of `agent-safety`, `coding-agents`, `eu-national-ids`, `health-identifiers`, `india-identifiers`, `owasp-llm-top-10`, `payment-cards`. Unknown pack is refused. |
| `rules` | map of key -> rule | `{}` | Keys: `<id>`, `<id>/<variant>`, `<id>/<prefix>*`, `@family`, `<id>/@family`, `<category>.*`. Unknown keys are refused. |
| `rules.<key>.action` | `off` \| `audit` \| `mask` \| `strip` \| `block` | definition default | On a `tap`, every active action audits without altering or blocking traffic. On a `gate`, `mask` and `strip` require `prompt: rw`. |
| `rules.<key>.action_by_kind` | map of span kind -> action | `{}` | Kinds: `system`, `user`, `assistant`, `reasoning`, `tool_call`, `tool_args`, `tool_result`, `tool_description`, `agent_message`, `transcript`, `url`. Beats `action` on the same key. |
| `rules.<key>.threshold` | number | definition's | Must be in `0..=1`. |
| `opaque` | `pass` \| `reject` | `pass` | Binary frames (`S_MESSAGE_KIND = BINARY`) and non-textual parts (images, PDFs, audio): pass and count as `binary`, or a gate refuses, also in a direction no rule applies to. |
| `unsupported_format` | `reject` \| `pass` \| `text` | `reject` | Unknown textual wire formats / future planes without a dedicated adapter: `reject` (fail closed), `pass` (count `unknown_format` and abstain), or `text` (screen the bytes as plain text; an edit that would break a JSON body fails the call). |
| `signed_finding` | `audit` \| `block` | `audit` | Enforcing finding inside a signed span (never edited): `audit` (`block` still blocks; `mask`/`strip` audit without editing) or `block` (refuse as signed). |
| `split_finding` | `count` \| `block` | `count` | Enforcing match straddling already-released bytes: `count` (count `split_unmasked` and act on the part not yet released) or `block` (reject with split reason). |
| `block_scope` | `new` \| `all` | `new` | `new`: on send, `block` findings in history spans are audited instead of blocking. `all`: history blocks too. |
| `count` | `new` | `new` | Accepted only with its one implemented value; history findings exempted by `block_scope: new` still record detected and audited counts. |
| `default_region` | array of strings | `[]` | ISO 3166-1 alpha-2 regions whose national phone formats are recognised. |
| `refuse_logprobs` | boolean | `false` | At a gate: refuse send requests that ask for logprobs, and output that carries logprobs. |
| `params` | map of guardrail id -> JSON value | `{}` | Module parameters (lists, schemas, canaries, limits, pins). Does not enable the guardrail. |

Unknown top-level keys are refused (`unknown key`). `mask_style`, `allowlist_ref`, `lists_ref`, `schemas_ref`
and `custom` are refused as `not supported yet`.

## Behavior

| Call | Role | Answer |
|---|---|---|
| `POINT_ROUTE`, `S_STAGE = STAGE_SEND` | send gate | `ABSTAIN`, `REWRITE` (under `GRANT_RW`), `REJECT`, or call failure |
| `POINT_ROUTE`, `S_STAGE = STAGE_OUTPUT` | output gate (`PRIOR_TAIL`, `S_RELEASE_LEN`, `S_FINAL`) | `ABSTAIN`, `REWRITE` (under `GRANT_RW`), `REJECT`, or call failure |
| `POINT_NOTIFY`, `STAGE_SEND` / `STAGE_OUTPUT` | tap | `ABSTAIN`, plus metrics |
| any other point or stage | — | `ABSTAIN` |

- **Fails closed on gates.** Missing content, insufficient grant (`mask`/`strip` under `prompt: ro`), module
  errors, exhausted budgets of a guardrail that enforces (one that only audits is counted), rules requiring whole
  delivery, expired `S_DEADLINE_MS`, or malformed wire bytes fail the call so core applies `on_error` (default
  `reject` for gates). The failure text names the guardrail at fault when there is one.
- **Windows.** A continued JSON body, or the rest of a streamed event that is longer than the released bytes core
  lends back, can't be parsed: a gate reads it as text with its escapes decoded and counts `degraded` (and
  `short_tail` for the event). It fails the call when a rule needs structure there (tool calls, `opaque: reject`,
  `refuse_logprobs`) or when an edit would leave invalid JSON.
- **Wire format & engine metadata.** Reads `S_WIRE_FORMAT`, `S_CONTENT_TYPE`, `S_MESSAGE_KIND`, `S_PATH` /
  `S_HEAD_PATH`, and the engine-supplied `plane` `P_FIELD`.
- **Failover.** On `S_RESEND` calls, counts are not emitted again.
- **Tool-description pinning** (`injection.tool-description`) uses the host's FIPS SHA-256 digest service with
  constant-time digest comparison.

### Metrics

Counters declared by the plugin:

| Metric | Labels |
|---|---|
| `guardrail_detected_total` | `guardrail`, `direction` |
| `guardrail_audited_total` | `guardrail`, `direction` |
| `guardrail_masked_total` | `guardrail`, `direction` |
| `guardrail_stripped_total` | `guardrail`, `direction` |
| `guardrail_blocked_total` | `guardrail`, `direction` |
| `guardrail_would_mask_total` | `guardrail`, `direction` |
| `guardrail_would_strip_total` | `guardrail`, `direction` |
| `guardrail_would_block_total` | `guardrail`, `direction` |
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
`india-identifiers`, `owasp-llm-top-10`, `coding-agents`, `agent-safety`.

## Security

- **Fail closed on gates.** Gates fail closed (`on_error: reject` by default); missing content, missing `rw`
  grant for `mask`/`strip`, module/budget/deadline errors, and malformed wire bytes fail the call rather than
  passing unscreened. Taps never change or block traffic.
- **Constant-time pin verification.** `injection.tool-description` compares host FIPS SHA-256 digests in
  constant time.
- **No `unsafe`.** Both crates `forbid(unsafe_code)`.
- **Signed distribution.** Tarballs are verified through Busbar's embedded P-256 plugin root keys.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for third-party material.
