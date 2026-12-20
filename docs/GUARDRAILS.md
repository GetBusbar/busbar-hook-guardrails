# Busbar guardrails: catalogue and packaging (v12, aligned to DESIGN v12, 2026-12-01)

Audit history:
- Round 1: 4 blockers, 16 major.
- Round 2: 2 blockers, 14 major.
- Round 3: 0 blockers, 9 major, 12 minor.
- Round 4: 1 blocker, 9 major, 13 minor.
- Round 5: 0 blockers, 7 major, 12 minor.
- Round 6: 0 blockers, 8 major, 16 minor.
- Round 7: 0 blockers, 10 major, 16 minor. Design-level findings fixed in v8; implementation-level ones are in §11a.
- Narrow verification (v11, covering precedence, packs and secrets): 1 blocker (logprobs could defeat an output `block`) and 3 design-level majors (`short_tail` under `split_finding`; broader keys weakening the private-key header; India IN PAN). All are fixed in v12. These final fixes are not yet re-audited.
- Verification audit (v10): 1 blocker (the Coding agents per-kind map overrode the private-key header variant, so a streamed key was half-masked). Fixed in v11. Implementation-level findings are O17–O27.
- Verification audit (v9): 1 blocker (the holdback deferral contradicted DESIGN and could be bypassed by a later gate) and 1 design-level major (per-kind actions). Both are fixed in v10.
- Final classified audit (v8): 2 blockers (a stale mixed-mode §1.1; a logprobs bypass) and 4 design-level majors (window defaults; Gemini signed output in packs; Coding agents blocking tool results; the private-key header default). All are fixed in v9. Stop rule (owner): no blockers and no design-level majors.

Built on **DESIGN.md**, the 1.6.0 hook modifications. The facts this draft relies on:
- Guardrails are gates at `send` (upstream-bound bytes) and `output` (caller-bound bytes).
- They see wire bytes plus facts: `S_WIRE_FORMAT`, path, method, `S_CONTENT_TYPE`, `S_DEADLINE_MS`, `S_FINAL`, `S_RESEND`, `S_GRANT`, `S_RELEASE_LEN` and `PRIOR_TAIL`.
- They answer `abstain`, `rewrite(x′)` or `reject`.
- **Monitor runs as taps** (a copy after release, never in the path, isolated from gates). **Enforce runs as gates** (inline, fail closed). Gates hold only variants that enforce block, mask or strip.
- A unit has one output window, and any `whole` gate makes the unit `whole`. Gates hold back 8 KiB of each 16 KiB window. Taps use a copy-side tap window.
- Nothing carries state from `send` to `output`, or across units.

## 0. Principles

1. **Deterministic only.** Guardrails use patterns, checksums, lists and parsers. There's no ML and no LLM judge in Busbar. Detection that needs ML comes only from Tier B connectors to external vendors.
2. **Every guarantee is stated.** For each guardrail: what it catches, in which direction, and what's guaranteed under streaming (§5).
3. **Monitor first.**
   - New instances start in monitor.
   - Heuristic and format-only detectors default to `log`.
   - Enforcement comes from the operator or from a pack.
4. **Stateless and honest.** Anything that would need memory across units is either operator-configured or not offered.

## 1. Packaging

**Tier A is one hook plugin, `busbar-guardrails`.** It's licensed Apache-2.0, like the engine. It contains:
- the engine;
- normalisation;
- the validator library;
- the detector modules;
- the definitions, embedded in the cdylib and covered by the plugin signature.

**Tier B is one plugin per vendor.**

| | 60 hooks | 1 engine + definitions |
|---|---|---|
| Calls per send point | One per guardrail, in sequence | 1 |
| Parsing, copies, audit amendments | Per hook | Once |
| Overlapping masks | Placeholders trip other detectors | Resolved together, one edit |
| Artifacts | 60 | 1 |
| One agent per guardrail | Yes | Still yes: a definition plus corpus, plus a module where one is needed |

Tier B stays separate for four reasons:
- each vendor is its own SKU;
- each has its own credentials;
- failures stay isolated to that vendor's gate;
- network latency stays out of the in-process scan.

Console and the website list each guardrail separately.

### 1.1 Instances, grants and failures

**Instances: split per variant (DESIGN §2.0, C2, D13).**
- **Gates carry only enforcing variants.** A scope's **send and output gates** (`on_error: reject`, fail closed) hold only the variants that **enforce `block`, `mask` or `strip`**.
- **Taps carry everything else.** Monitor-mode guardrails, plus variants whose action is `log` or `alert`, go into the same scope's **send and output taps** (`ro`, ≤ 1500 ms). Taps see a copy after release and never affect traffic.
- **A gate exists only while at least one variant enforces, or while the scope needs the logprobs check** (§2: any windowed output gate that enforces on the scope requires a send gate carrying it). Removing the last reason moves the scope to tap-only, which is make-before-break (DESIGN C4).
- **Moving a variant between tap and gate takes two PUTs.** Promoting: gate first, then tap. Demoting: tap first, then gate. That way the variant is never unscreened in between.
- **Heavy modules** may be split into an extra gate instance with its own deadline. Overlapping masks across those instances are then resolved sequentially.
- **How the plugin knows its role.** It reads the call point (`POINT_NOTIFY` means tap) and `S_GRANT`, not its settings. Core ignores tap verdicts and fails a gate's `rewrite` under `ro`.

**Grant (gates only).**
- **Send gate:** `prompt: rw` when any guardrail in it enforces `mask` or `strip`, **or enforces `block` on a maskable guardrail** (PII, secrets, URL, keywords, custom regex). Those blocks need `rw` because a block in history is downgraded to a mask (§2). Blocks on guardrails that can't mask (`agent.tool-acl`, `content.size`, `content.params-limit`) don't need `rw`.
- **Output gate:** `prompt: rw` only for `mask` or `strip`. A block needs no rewrite, and `rw` would strip `content-length` and `etag` (DESIGN E7).
- Otherwise `prompt: ro`.

**Mode switches.**
- Switching a scope between monitor and enforce changes the hook kind (tap ↔ gate), and a grant change is also immutable. Both are **make-before-break** (DESIGN C4).
- **Moving a variant between monitor and enforce** means moving it between the scope's tap and its gate. If both instances exist and the gate's grant doesn't change, that's one settings PUT on each. Creating or removing an instance, or changing a gate's grant (for example enabling mask on an `ro` gate), is make-before-break (DESIGN C4).

**Everything an enforce gate can refuse.** Taps never refuse; in the same conditions they drop their copy and count it.
1. A guardrail verdict (`block`; or `mask` on signed content when `signed_finding: block`, §2).
2. Content in a format with no adapter (§2), and opaque parts when `opaque: reject` (§2).
3. **Every core reason in DESIGN §2.6's table.** For a gate, each of these fails closed:
   - `encoded` (including caller-compressed request bodies, D12) and `partial`;
   - `budget` and `ceiling`, including x′ grown past `max_out` by placeholders or base64 re-encoding;
   - `pool`, `route` and `selection`;
   - `timeout`, at any point. Some modules (JSON Schema, the SQL parser) can't be interrupted;
   - `failed`, which includes a malformed answer and a `rewrite` under `ro`;
   - `unconfirmed` and `quarantined`.
4. **The plugin's own fail-closed causes**:
   - a deadline overrun;
   - an enforce-mode module error;
   - a malformed or truncated body in an adapted format;
   - compressed gRPC frames;
   - a request for logprobs while a windowed output gate enforces on the scope (§2);
   - under `split_finding: block`, a `short_tail` on an enforcing variant (the value couldn't be seen whole) (§2).
5. **Tier B**:
   - vendor errors, timeouts and authentication failures;
   - per-connector FETCH concurrency failing fast;
   - the call cap (§7).
6. **Session effects**:
   - a headless 502 at the head wait under `whole` (DESIGN 2.1);
   - an S5 or S6 halt ends the session.
7. **Plane refusals under the gated-unit flag** (DESIGN §2.1):
   - MCP refuses `subscriptions/listen`, progress streaming and legacy-SSE mailbox delivery (`plane-tools/src/listen_flow.rs:98-100`, `session.rs:953-960,2194-2196`);
   - streaming refuses SDP/WebRTC;
   - a2a renders refusals on streaming operations as `unsupported_operation` (DESIGN O4).
8. **Route refusals** (DESIGN D11 and E19):
   - routes the instance can reach where gates never run are refused at mount. These are signed, selected-resource, media, public and unverified-unbilled routes;
   - **media and line routes count every gate on the seat**, member-set gates included, and are refused at mount. Line routes are served only by `--stdio`, so MCP `--stdio` is refused on a gated seat. Scoped attachments do **not** avoid this;
   - optional-auth requests without a credential are refused per request.

   Known side effect: an enforce instance attached globally, or to the a2a section or instance, refuses `/a2a/push` and signed-webhook routes. Member-set and pool attachments don't, because those routes start no walk (DESIGN E19).

**Console preview.** Before a change takes effect, Console shows:
- every condition above that could fire for the scope;
- which routes would be refused;
- which per-plane endpoints have no adapter;
- which opaque parts would be refused;
- which scopes would lose streaming because of `whole`.

Scoped attachments are recommended.

**Module isolation.**
- Every detector module runs inside `catch_unwind`, with errors captured per module.
- **In a tap:** a module failure is counted (`guardrail_unscreened_total{reason="module_error"}`) and the tap carries on.
- **In a gate:** every variant enforces, so a module failure fails the call, and the gate fails closed.
- The test kit asserts both with an injected panic.

**Deadline and scanning.**
1. **One pass.** A gate scans only its enforcing variants. A tap scans all of its variants.
2. Each span is scanned once, as a whole, with `regex-automata` over an `Input` range covering the whole span, so anchors and look-around see no false boundaries.
   - The deadline is checked between streams, variants and modules, not inside a module.
   - Every pattern has a bounded `maximum_len()`. Unbounded patterns are refused, and repeats are capped at compile time; for example `[\s\S-]{64,}?` becomes `{64,8192}` and `\s*` becomes `\s{0,64}`. The caps are recorded as parity differences (W0g).
   - `line`-target allowlists match against the containing line within the span.
3. **If the deadline arrives:**
   - **a gate returns an error, not a reject.** It fails closed, and audit records the call as *failed*, never as a policy `Veto`.
   - **a tap stops** and counts `deadline`.

**Working memory.** This is bounded and counted in the sizing formula.
- Spans are decoded and normalised **one at a time**.
- Offset maps are **sparse**: they record only where normalisation changed the text.
- Per-call working memory is bounded at about **2× the largest span plus the findings**, not 4–8× the whole body.
- The sizing guidance adds this per-call figure × the offload-lane concurrency to DESIGN's `hook_held_bytes` formula.
- W0f includes a memory test on a 32 MiB body.

**Execution and timing.** Gates run on the engine's dedicated offload lane for send and output gates (DESIGN E9).
- `busbar-guardrails` declares `D_CEILING = 750 ms`. The watchdog's hard limit is max(20 × ceiling, 2 s), which is 15 s.
- **Throughput target:** at least **50 MB/s of scanned text** on the CI runner. This includes both passes, normalisation, JSON decoding and tail rescans. W0f measures it; until then it's a target.
- **Default `timeout_ms`** is set **after W0f measures** throughput: `max_content_bytes ÷ measured MB/s` × 2, plus the DESIGN budget wait (up to half the deadline).
  - The provisional defaults are **1 s for output instances (8 MiB)** and **4 s for send instances (32 MiB)**.
  - The W0f sizing table publishes per-node MB/s. Console reads it, warns when `max_content_bytes ÷ MB/s` exceeds half the deadline, and caps `timeout_ms` at **1500 ms** for taps and **10 s** for gates.
- **`max_content_bytes`:** send instances use DESIGN's default, the body cap. Output instances use 8 MiB.

### 1.2 FIPS

- **The constraint.** The FIPS image refuses dropped-in plugins (`busbar-engine-fips` README, "Dropped-in plugins are refused"). The FIPS pipeline builds the engine's `dist/default` manifest, and anything in that manifest also ships in every standard binary (`busbar/dist/default/Cargo.toml:1-4`).
- **Tier A on FIPS** therefore needs a FIPS-specific manifest addition, which `ci/` doesn't support today.
  - **Not offered in 1.6.0.**
  - Work unit **WF**, FIPS linkage (1.6.x), will cover four things:
    - a FIPS manifest patch;
    - the crypto-graph guard;
    - an **engine change** to allow compiled-in hook modules with `plugins.enabled: false` (today a hook module needs `plugins.enabled: true` and a tarball, `docs/configuration.md:1413-1417`);
    - a FIPS smoke test that registers send and output instances.
  - Once WF lands, Tier A on FIPS is versioned with the engine. Definition updates then reach FIPS only through engine releases.
- **Tier B on FIPS** is a policy decision, not an ABI gap.
  - The host already provides TLS, FETCH and HMAC (`busbar-plugin-sdk/src/typed/conn.rs:1-3`, `need.rs:41-44,75`, `host.rs:130-144`).
  - It is not offered while dropped-in plugins are refused.
- Tier A does no cryptography of its own. Tool-description pinning (§4.3) uses the **host digest facade** (`host.rs:130`, SHA-256).

## 2. Engine pipeline

```
wire bytes ─► format adapter ─► spans (kind, position, raw text, read-only structural facts)
           ─► normalised view (NFKC, default-ignorables dropped, digits folded to ASCII; offset map to raw)
           ─► scan (gate: enforcing variants; tap: all): Aho-Corasick keyword prefilter ─► RegexSet prefilter ─► find ─► validators ─► context
                    ─► detector modules (get raw + normalised views, both offset-mapped)
           ─► resolve ─► verdict ─► metrics
```

**Span kinds:**
- `system`, `user`, `assistant`;
- `reasoning` (thinking or reasoning blocks);
- `tool_call` (a model tool call in a response);
- `tool_args` (sent upstream, e.g. MCP `tools/call`);
- `tool_result`;
- `tool_description`;
- `agent_message`;
- `transcript`;
- `url`.

**Every span can carry a `signed` flag.** It's set from each format's **signed scope**, which the adapter infers from the block type, not from seeing a signature:
- **Anthropic:** `thinking` and `redacted_thinking` blocks. In streams the signature arrives last (`signature_delta`), so the block type decides.
- **Gemini:** **any part that carries `thoughtSignature`**, including text and `functionCall` parts (`busbar-plane-llm plane-models/src/codec/gemini/mod.rs:256`). On a `functionCall` part this also covers its tool arguments.
- **OpenAI:** reasoning items with `encrypted_content`.
- **Bedrock Converse:** `reasoningContent.reasoningText` with a `signature`, and `redactedContent` (`busbar-plane-llm plane-models/dialects/bedrock.toml:74`). **Bedrock invoke** with Anthropic uses the Anthropic rules. InvokeModelWithResponseStream chunks are read-only (never edited): Anthropic and Nova (Converse-shaped) events are screened and counted, and chunks of other model families are counted opaque, so `opaque: reject` refuses them.
- **Gemini text parts in streams:** the thought signature can arrive on a later, empty part. So all model text after a thought part in the same turn is treated as signed.
- **One source of truth:** the signed scope is a per-dialect table generated from the plane dialect TOMLs (W0 SDK adapters).

**Response-side kinds for MCP and A2A** are recognised by **result shape**, because JSON-RPC responses carry no method and the gate has no request to correlate with:
- `result.tools[]`, `resources/list` and `prompts/list` descriptions are `tool_description`;
- a `result.tools[]` array of `{name, description, inputSchema}` is `tool_description`;
- `result.content[]` and **`result.structuredContent`** are `tool_result`. A value masked in `content[]` is also masked in `structuredContent`; if it can't be, the gate refuses.
- `resources/read` `result.contents[]` (text; base64 blobs follow the base64 rules) and `prompts/get` `result.messages[]` are `tool_result`.
- **Client→server MCP messages at send:** elicitation answers, sampling results, and `inputResponses` on retried calls are `user` spans.
- **Relayed `inputRequests` (MRTR).** The MCP plane relays an upstream `InputRequiredResult` to the caller with `inputRequests` verbatim (`plane-tools/src/ask.rs:1259-1268`). Their text fields are `agent_message` spans at output: `result.inputRequests[*].params`, the elicitation `message`, and the sampling `messages` and `systemPrompt`.
- Other server-initiated requests arrive on side channels, which MCP refuses on gated units (§1.1 item 7).
- A2A message and artifact shapes are `agent_message`.

**The plane is inferred from the format.** The SDK retired `S_PLANE` ("a hook knows no plane", `SDK/kinds/hook.rs` RETIRED_VALUES).

**Structural facts.** Read-only: tool name, `max_tokens`, `n`, `model`, and the request's tool definitions.

**Raw and normalised views.** Matching runs on the normalised view, so zero-width and fullwidth evasions fail. `injection.hidden-text` reads the raw view.

**Which spans each action applies to.**

| Action | Spans |
|---|---|
| `mask`, `strip` | **Every span, every time, except signed spans.** Re-sent history is masked again, because the client keeps the originals. The test kit checks this: mask on turn 1, resend turn 1 as history, assert it's masked. |
| `block` | **New spans only.** A block finding in **history** is **masked** instead. Otherwise a secret that entered the history (say an agent read `.env`) would refuse every later request forever. The test kit covers this. |
| Counting, and choosing spans for Tier B | **New spans** (`count`, default `new`) |

**Signed spans are never edited.** Editing them invalidates the signature, and the caller's next turn is then rejected upstream.
- The setting **`signed_finding: log | block`** decides what happens to a finding in a **new** signed span. The default is **`log`**, and packs keep it at `log`.
  - With `block`, a mask- or strip-level finding in new signed output **blocks**, and a prefix may already have been released.
  - With `log`, it is only counted.
- In history, findings in signed spans are always only logged.
- **Stated gap:** PII in signed spans (thinking, and Gemini parts or tool calls that carry signatures) isn't masked.
- Fixtures cover Anthropic, Gemini (text and `functionCall` parts) and OpenAI.

**Duplicated-text fields: logprobs and citations.**
- **Logprobs.** OpenAI chat `logprobs`/`top_logprobs`, Gemini `responseLogprobs` → `logprobsResult`, and Cohere `logprobs` repeat the output text **token by token**, as token strings plus `bytes` integer arrays (busbar-plane-llm `dialects/openai_chat.toml:43-44`, `gemini.toml:18-19,101`, `cohere.toml:23,78`).
  - Masking them would be a structural edit, which DESIGN §5 forbids.
  - **Rule:** when any **windowed** output gate on the scope (Tier A or Tier B) enforces **any** action (`block`, `mask` or `strip`), the **send gate refuses requests that ask for logprobs**. Logprobs shrink the visible text per window to a few characters, so a block could never see a secret whole. A `whole` output gate that enforces only `block` is exempt, because it sees the whole answer. It uses the same mechanism as `content.params-limit`, and Console previews it. The logprobs field list is **generated from every dialect row with `prim = "logprobs"`**, including OpenAI Responses `top_logprobs` and logprobs requested through `include` (`openai_responses.toml:28`). Each line of a batch JSONL upload is checked.
  - Without such a guardrail, logprobs pass, and an output tap counts findings in the token strings.
- **Citations and annotations.** Anthropic citation `cited_text`, Responses `annotations` text, and Gemini grounding snippets are plain text strings. Adapters treat them as `assistant` spans and mask them like any other text.

**Gap: "new" is decided by the client.**
- History is supplied by the caller. A payload placed in a fabricated earlier turn is never blocked (it's downgraded to a mask) and never counted.
- For guardrails that can't mask, this is a **bypass**: injection, keywords and agent heuristics on request history. It's stated per guardrail in §5 and in the packs.
- Operators who accept refusals on history can set `block_scope: all`. (`count: all` is not implemented yet: the settings parser refuses it at open, see §6.)

**"New" per adapter family:**

| Family | New spans |
|---|---|
| Chat-style LLM | The latest user turn, plus tool results after the last assistant turn |
| Responses API | Input items after the last output item |
| MCP | The whole `tools/call` or `tools/list` exchange (no history) |
| A2A | The submitted message parts |
| Embeddings, batch, decisions, realtime messages | The whole content |
| Response side | Everything |

**Formats.** The adapter list is in DESIGN §5. Screening covers:
- embeddings;
- batch JSONL;
- multipart text parts (`multipart/form-data`, for Files API uploads);
- **base64 `text/*` parts**, which are **decoded and screened**. Examples are Anthropic `document` `text/plain` and OpenAI file inputs whose media type is text. Masking re-encodes them.

Other opaque parts, such as images, audio, PDFs and binary files, follow **`opaque: pass | reject`**:
- The default is **`pass`**: the part is counted as `binary`.
- With `reject`, opaque parts are refused by gates. Taps only count.
- Console's preview shows the setting (owner decision G7).

Content in a format **with no adapter** is rejected when the plugin runs **as a gate**. **As a tap**, it is counted as `unknown_format`. Console's preview lists each plane's endpoints that have no adapter, for example the image and audio JSON endpoints. **`count_tokens` uses the Anthropic messages adapter**, since its body has the same Messages shape (Claude Code calls it constantly).

**Window edges (gates): hold back the tail** (DESIGN v11 §2.2).
- Gates use **16 KiB windows with an 8 KiB holdback** (`output_holdback_bytes`). Core keeps the last 8 KiB of x′ unreleased, and those bytes lead the next window.
- A value whose wire bytes straddle a window boundary is **seen whole and maskable** if it fits in the holdback. In streamed SSE that is about **40–120 text characters** (§5), which covers PANs, IBANs, emails and JWT headers. Longer keys (OpenAI `sk-proj` about 164 characters, Anthropic about 108, GitHub fine-grained 93) can exceed it when streamed.
- Longer values (long JWTs, PEM bodies, long URLs) can still split. They are detected through `PRIOR_TAIL` but not masked. `secrets.private-key`'s header variant blocks them instead.
- This is a fixed byte holdback. WSO2 instead holds the assembled text until a placeholder can't be completing, which a stateless gate can't do.
- **Acting and counting rule** (the same in DESIGN §2.2 and §5).
  - **Act on every complete finding in the content, the holdback included.** `S_RELEASE_LEN` never limits block, mask or strip.
  - The **only** deferral: a gate defers a match that **reaches the end of the content** in a non-final window only when it **starts in the held-back tail** (at or after `S_RELEASE_LEN`), because only there may it be truncated. A match that starts earlier is released by this call, so it is acted on now. A deferred match isn't acted on yet, and the holdback carries it whole into the next window.
  - **A finding is counted when it is acted on.** A masked value can't be found again, so each value is counted once.
  - **Remaining case.** A **later** gate on the same unit grows the tail by more than (8 KiB − value length), which moves an unfinished match into the released part. Console orders `busbar-guardrails` gates **last** in their unit's chain, so no later gate can move the boundary. A guardrails gate placed earlier by an operator is flagged as a warning.
  - A value longer than the holdback that splits and can't be fully masked is counted as `guardrail_unscreened_total{reason="split_unmasked"}`. With `split_finding: block` (optional), the gate blocks instead. **It also blocks on `short_tail` for enforcing variants**, which is when the tail is too short to see a value whole. So a long secret written through a streamed tool call fails closed instead of going out uncounted.
  - `signed_finding` governs signed spans, and wins over `split_finding` there.
- The test kit covers values split across 2 and 3 windows, and a later gate that grows the tail.

**Taps (monitor).**
- **Units.** Taps see a **copy-side tap window**: `tap_window_bytes` (4 KiB) or `tap_window_ms` (250 ms) of released bytes, or one call per `Msg` at FIN. They also get `PRIOR_TAIL`, `S_FINAL` and `S_DEADLINE_MS`.
- **Counting.** A tap counts a finding when it **ends after the `PRIOR_TAIL` boundary**. There's no holdback, so a value split across tap windows is seen whole in the next window via `PRIOR_TAIL`, and is counted there once.
- **Taps never mask or block.** They emit `would_*` for monitor-mode variants, and `logged` or `alerted` for enforce-mode variants whose action is `log` or `alert`. Those variants run only in taps.
- **Taps may double-count a split value:** a truncated prefix match in one window, then the whole value in the next. Like gates, taps **defer a match that reaches the end of a non-final tap window**, and count it once the whole value is seen.
**Regex safety.** All of it is deterministic:
- `regex-automata` / `regex::bytes`, which accept ASCII negated classes such as `[\s\S-]` and `[^\w-]`;
- `size_limit` and `dfa_size_limit` set;
- ASCII `(?-u:\b)` with `[0-9]`, after normalisation;
- at most 20 patterns per custom definition;
- empty-matching and unbounded-maximum patterns are refused, and repeats are capped (§1.1);
- Gitleaks rules compile with **ASCII classes**: `(?-u:\w)`, `(?-u:\d)`, and `(?-u:\s)` without `\v`, as in Go.

## 3. Definition schema

```yaml
id: pii.payment-card              # key syntax: <id> | <id>/<variant> | <id>/<glob>* | <prefix>.*   (ids ≤ 64 bytes)
version: 3
title: Payment card numbers (PAN)
applies_to:
  directions: [send, output]
  kinds: [user, assistant, tool_result, agent_message, transcript]
variants:
  - id: pan
    class: checksum                # checksum | format | context | list | module
    pattern: '(?-u:\b)(?:[0-9][ -]?){12,18}[0-9](?-u:\b)'
    validators: [luhn, pan_prefix_length]
    keywords: []                   # Gitleaks keywords (prefilter)
    stopwords: []                  # Gitleaks stopwords
    allowlist: []                  # Gitleaks per-rule allowlist: {regexes, stopwords, regex_target: secret|match|line (default secret), condition: or|and}
    secret_group: 0
    context: { words: [card, visa, mastercard, amex, cc, cvv, expiry], window: 48 }
    confidence: { base: 0.85, with_context: 0.98 }   # PAN: Luhn + network prefix + length = strong
    default_action: mask           # per variant; format/context-class variants default to log
threshold: 0.8
rank: 90
mask: { placeholder: '[CARD]', partial: { keep_last: 4, fill: '*' } }
guarantee: see §5
corpus: corpus/pii.payment-card/
```

**Resolution (mode-aware).**
1. Drop findings below their threshold.
2. Rank the rest by final confidence (validator class plus specific context), then by `rank`. The winner labels the overlap.
3. **The enforcing action is the strongest action among overlapping enforce-mode findings**, applied over the union of their spans. The order is `block` > `strip` > `mask` > `alert` > `log`. `off` takes a variant out of scanning entirely.
4. Monitor-mode findings never contribute an enforcing action. They are counted only, as `would_*`.

**Confidence follows how strong the check is.** A single check digit (Luhn, mod-11, Verhoeff, ABA) passes about 1 in 10 random numbers.
- IDs of **12 characters or fewer that rely on one check digit or check character** need a **context word**: their `base` confidence is set below the threshold. They are SIN, NPI, ABA, BSN, TFN, My Number, NHS, Aadhaar, DE Steuer-ID, AU Medicare, ES DNI/NIE, SG NRIC/FIN, DEA, and the 12-character company form of MX RFC.
- Structural rules are added where they exist. For example, Aadhaar's first digit is 2–9, and NHS numbers are 10 digits starting 3–9.
- PAN qualifies **without context** only when Luhn, a known network prefix and a valid length all agree.

**Per-kind actions.** Any key level can also set **`action_by_kind`**, a map from span kind to action. For example:

```yaml
secrets.gitleaks: { action: block, action_by_kind: { tool_result: mask, tool_args: mask, tool_call: mask } }
```

- Inside one layer, `action_by_kind[kind]` wins over `action` at the same layer.
- Across layers, the normal chain applies. A **more specific layer's plain `action` overrides a less specific layer's `action_by_kind`**. For example, an operator's `secrets.gitleaks: {action: block}` overrides the pack's per-kind masks for that guardrail. Console warns when that happens.
- Console shows per-kind actions in the guardrail editor.
- **The private-key header is protected.** Keys broader than `secrets.private-key/header` itself (guardrail, category prefix, pack guardrail-level) may only **strengthen** it or set it `off`. They can never turn its output `block` into `mask` or `log`. Weakening it needs the exact key `secrets.private-key/header`, and Console warns when that is set. Otherwise a broad mask could hide the `BEGIN` line of a streamed key while the body goes out.
- **Inside the pack layer,** the same specificity order applies (variant > glob > family > guardrail > prefix). **Settings other than mode and action** (`split_finding`, `signed_finding`, `default_region`) resolve as operator > pack > default. `default_region` is a list.

**One resolution chain for both `mode` and `action`.** The first layer that sets a value wins:
1. Operator key for the variant.
2. Operator key for the guardrail.
3. Operator key for the category prefix (the most specific prefix first).
4. **Pack layer:** the selected pack's settings. When a pack is upgraded with the plugin it changes only this layer; operator keys always win.
5. The definition default (`default_action`; `mode` falls back to `default_mode`).

**Gitleaks addressing.**
- Variants are named `secrets.gitleaks/<rule-id>`, for example `secrets.gitleaks/aws-access-token`.
- **Families** are a **curated map** from each Gitleaks rule to one of 8 families: `cloud`, `scm`, `registry`, `ai`, `saas`, `payments`, `comms`, `other`. The map is part of the import (W0g). Families are addressed as `secrets.gitleaks/@<family>`, for example `secrets.gitleaks/@cloud`, and they are the metric label for their rules. Rule-id globs (`secrets.gitleaks/aws-*`) can also be used for addressing; they are never used as metric labels.
- **Precedence:** exact variant, then the longest-literal-prefix glob, then `@family`, then the guardrail key, then the category prefix, then the pack layer, then the default.
- A single rule can be disabled with `{ action: off }`, the equivalent of Bifrost's `disabled_rules`.

**Operator definitions** go under `custom:`. At most 20 are allowed.

### 3.1 Validators

Every validator has parameters and official test vectors.

**Checksum class.** These can raise a finding to checksum-level confidence.

| Validator | Used by |
|---|---|
| `luhn` | PAN; CA SIN; NPI (80840) |
| `iban_mod97` | IBAN, plus the per-country lengths in the SWIFT IBAN registry |
| `aba_371` | ABA |
| `verhoeff` | Aadhaar |
| `mod36_gstin` | GSTIN |
| `weighted_mod11{weights,map}` | NHS; NL BSN; JP My Number; AU TFN; MX RFC; BR CPF and CNPJ (including alphanumeric CNPJ, ASCII − 48) |
| `iso7064_mod11_10` | DE Steuer-ID |
| `nir_key97` | FR NIR |
| `mod23_letter` | ES DNI/NIE |
| `cf_check_char` | IT CF |
| `weighted_mod10` | AU Medicare |
| `nric_letter` | SG NRIC/FIN, including the M-series |
| `curp_check` | MX CURP |
| `dea_check` | DEA |
| `icao_mrz{td1,td2,td3}` | MRZ (7-3-1) |
| `track_data` | Magnetic-stripe track 1 and 2: sentinels, field separators, and a Luhn-checked PAN |

**Format rules (format class).** These don't validate a checksum. They only exclude impossible values.

| Rule | What it checks |
|---|---|
| `ssn_ranges` | SSN area, group and serial exclusions |
| `itin_ranges` | ITIN: the 9xx area with group digits 50–65, 70–88, 90–92 or 94–99 |
| `pan_prefix_length` | Prefix and length for card networks that publish their ranges, with the source recorded in NOTICE |
| `date_plausible` | A real calendar date |
| `ip{v4,v6,public,private}` | IP addresses |
| `entropy{min_bits}` | Randomness |

**Format-only and context-weighted variants.** These **default to `log`**: MBI, NINO, IN PAN, SWIFT/BIC, passport numbers outside MRZ, CVV, expiry, DOB, email, phone, IP, SSN and ITIN. **DOB always requires a context word**, packs included. Phone numbers in national format need a **`default_region`** setting (default none, so only E.164 numbers are found). **CVV always requires a context word**, including in packs.

**Phone detection.** Busbar uses its own matcher with compact embedded numbering rules in
`modules/pii_phone.rs` (no libphonenumber dependency). E.164 (`+`-prefixed) candidates are validated against
assigned country calling codes and an 8–15 digit total length, plus embedded region rules (significant-number
length, leading digits, and region-specific checks) for 14 regions (`US`, `CA`, `GB`, `DE`, `FR`, `ES`, `IT`,
`NL`, `IN`, `AU`, `SG`, `JP`, `BR`, `MX`). National-format numbers (without `+`) are matched only for regions
listed in `default_region` using those embedded trunk-prefix, length, and leading-digit rules, and require a
nearby context word when written without separators.

## 4. Catalogue (Tier A)

Columns:
- **Dir** is the direction, given per plane where it differs: LLM / MCP / A2A.
- **Kind** is D (definition), L (list) or M (module).
- **Default** is the default action for each variant. Packs raise these defaults to enforce where it's appropriate.

### 4.1 Sensitive data (`pii.*`)

| ID | Variants (default action) | Dir | Kind |
|---|---|---|---|
| pii.payment-card | PAN (mask) | send, output | D |
| pii.card-aux | CVV (log; context word always required), expiry (log), track data (mask; checksum class via `track_data`) | send, output | D |
| pii.us-ssn | SSN (log), ITIN (log) | send, output | D |
| pii.bank | IBAN (mask), ABA (mask), SWIFT/BIC (log) | send, output | D |
| pii.email | email (log) | send, output | D |
| pii.phone | E.164 and national formats (log) | send, output | D |
| pii.ip | IPv4, IPv6 (log) | send, output | D |
| pii.dob | DOB (log) | send, output | D |
| pii.passport-mrz | TD1, TD2, TD3 (mask) | send, output | D |
| pii.passport | per-country formats (log) | send, output | D |
| pii.uk | NHS (mask), NINO (log) | send, output | D |
| pii.eu | DE, FR, ES, IT, NL (mask) | send, output | D |
| pii.in | Aadhaar (mask), GSTIN (mask), PAN (log) | send, output | D |
| pii.apac | AU TFN, AU Medicare, SG NRIC/FIN, JP My Number (mask) | send, output | D |
| pii.latam | BR CPF, BR CNPJ, MX CURP, MX RFC (mask) | send, output | D |
| pii.ca-sin | SIN (mask) | send, output | D |
| pii.us-health | NPI (mask), DEA (mask), MBI (log) | send, output | D |

- **PII skips `tool_call` and `tool_args` by default.** Masking a model's `send_email(to=…)` breaks the task.
- **On MCP, almost all upstream content is `tool_args`.** So by default PII has **no coverage on MCP `send`**: only tool results at `output`. Operators opt in per guardrail, and Console shows this per plane.
- **Reversible tokenization is a stated gap.** WSO2 restores masked values in streamed and non-streamed responses for its listed formats.

### 4.2 Secrets (`secrets.*`)

| ID | Variants | Dir | Kind | Default |
|---|---|---|---|---|
| secrets.gitleaks | Gitleaks v8.30.1 default rules (MIT). Of its 222, **221 are kept**: 220 here, and `generic-api-key` in `secrets.entropy`. `pkcs12-file` is path-only and is dropped. `generic-api-key` moves to `secrets.entropy`. Four rules depend on a path as well as a regex (`freemius-secret-key`, `hashicorp-tf-password`, `kubernetes-secret-yaml`, `nuget-config-password`); they are kept regex-only and **default to `log`**, because dropping the path widens their matches. Rules are grouped into families. | send, output | D | block, except those four (log) |
| secrets.private-key | PEM, SSH and PGP private keys (full key: block in both directions). A **streaming-safe `header` variant** matches the `-----BEGIN … PRIVATE KEY-----` line alone: **`block` at output** (a model emitting a key header is emitting a key) and **`log` at send** (documentation and fixtures often contain headers). | send, output | D | block (header: block at output, log at send) |
| secrets.jwt-bearer | JWTs, bearer tokens, credentials in URLs | send, output | D | mask |
| secrets.db-uri | Connection strings with passwords | send, output | D | block (key-value variant: log, context-gated) |
| secrets.entropy | `generic-api-key`, using Gitleaks' own entropy threshold of 3.5 and its keywords, plus high-entropy strings with context | send, output | D | log |

**Import fidelity (W0g).** The import must:
- **Global `[allowlist]`.** Bring over its stopwords and its **13 regexes**, and drop its path entries. The regexes include `(?i)^true|false|null$`, the `${VAR}`, `%VAR%` and `{{ }}` placeholders, `^/Users/…` and `^/(bin|etc…)/` paths, and repeated-character fillers (`a+…`).
  - **Parity note:** that alternation is only partly anchored, so a secret starting with "true", containing "false" or ending with "null" is allowlisted. Gitleaks behaves the same way, and the import keeps it for parity.
- **Per-rule allowlists.** Bring them over with `regexTarget` (`secret` by default, otherwise `match` or `line`) and `condition = "AND"`.
  - The one `AND` allowlist that pairs paths with line regexes (`gitleaks.toml:2113-2123`) can never match once paths are dropped. It is treated as never matching, which is stricter than Gitleaks, and recorded as a parity note.
- **Regex dialect.** Compile with `regex::bytes` and ASCII classes (Go's `\s` excludes `\v`), and cap repeats (§1.1).
- **Parity.** Run per-rule tests against the Gitleaks binary, using the test cases in `cmd/generate/config/rules/*.go`. Known differences are recorded: repeat caps, and the path rules.

**Example-key allowlist.** Built from the Gitleaks allowlists plus vendors' published documentation examples.

### 4.3 Prompt and agent security (`injection.*`, `leak.*`, `exfil.*`, `agent.*`)

| ID | Dir (LLM / MCP / A2A) | Kind | Default |
|---|---|---|---|
| injection.prompt-override | send (user) / — / send (agent_message) | M | log |
| injection.hidden-text | send, output | M | **Strips** U+202A–202E and the tag block, except valid emoji tag sequences. **Logs** isolates, directional-mark runs, zero-width runs and variation-selector runs; a single ZWJ and homoglyphs are not reported. |
| injection.encoded-payload | send | M | log |
| injection.tool-result | send (tool_result) / output (tool_result) / output (agent_message) | M | log |
| injection.tool-description | — / output (tool_description) / — | M | **Heuristics:** log, windowed. **Pinning:** compares a host-digest SHA-256 of each canonical tool definition JSON (`name`, `description`, `inputSchema`, etc.) keyed by tool name with **operator-configured** hashes. Pinning **requires a complete unit (`whole`)** (on monitor taps it runs only when a single final window with empty `PRIOR_TAIL` delivers the complete unit; otherwise skipped and counted as `needs_whole`; §5). |
| leak.canary | output | L | block. The operator puts canary tokens (secret references) in their system prompt. |
| exfil.markdown | output (assistant) | M | log |
| agent.tool-acl | output (tool_call) / send (tool_args) / — | L | block. Checked when a tool is called. `tools/list` isn't filtered, because that would be a structural edit. |
| agent.ssrf | output (tool_call) / send (tool_args) / — | M | block. Literal targets only, with normalisation. Doesn't handle DNS rebinding. |
| agent.shell, agent.sql, agent.path | output (tool_call) / send (tool_args) / — | M | log |

**Bypass through client-supplied history (§2).**
- Content in a fabricated earlier turn is never blocked or counted on these guardrails, except `leak.canary` and `agent.*` at output, which see model output only.
- Operators can set `block_scope: all` to close this.

### 4.4 Structure, content and URLs (`content.*`, `url.*`)

| ID | Dir | Kind | Default |
|---|---|---|---|
| content.json-schema | output. The operator's schema is keyed by instance or path. **Requires a complete unit (`whole`)** (runs on monitor taps only when a single final window with empty `PRIOR_TAIL` delivers the complete unit; otherwise skipped and counted as `needs_whole`; §5). | M | block |
| content.tool-args-schema | output (LLM tool_call) / send (MCP). The operator supplies a schema per tool. At output it **requires a complete unit (`whole`)** (runs on monitor taps only when a single final window with empty `PRIOR_TAIL` delivers the complete unit; otherwise skipped and counted as `needs_whole`; §5). At send it runs in any mode. | M | block |
| content.custom-regex | send, output | D | (operator) |
| content.keywords | send, output. Operator lists, plus an optional toxicity starter list. It must be under a permissive licence (CC0 or CC-BY, attributed in NOTICE); CC-BY-SA and NC licences are excluded. | L | (operator) |
| content.script | send, output | M | log |
| content.code | send, output | M | log |
| content.size | send | M | block |
| content.params-limit | send. Can only reject. | M | block |
| content.refusal | output. Refusal phrasing is checked in the **first 400 characters** of the assistant text (streamed: the start of the response). | M | log |
| url.domains | send, output | L | log until the lists are set |
| url.exfil-shape | output | M | log |

**Tier A total:** 45 guardrails (17 / 5 / 12 / 11) and 18 modules. Counts are generated from the catalogue.

## 5. Guarantees under streaming

**Overlap.**
- `PRIOR_TAIL` holds the last `output_overlap_bytes` of wire bytes released in the unit, across windows and forced cuts (DESIGN v8). Guardrails set this to 16384.
- Wire bytes include framing, so how much **decoded text** 16 KiB carries depends heavily on the format.
- **The SDK computes that coverage on every call.** If it's shorter than needed **and a keyword or prefilter hit reaches back into the tail**, the guardrail counts `unscreened{reason="short_tail"}` for that window.

**Typical coverage, which is conditional and not guaranteed.** These are estimates; W0e replaces them with figures measured from recorded fixtures.

| Format and conditions | Text in 16 KiB of tail |
|---|---|
| OpenAI chat SSE, no `logprobs` | about 65–200 characters |
| OpenAI chat SSE **with `logprobs`/`top_logprobs`** (up to 20 alternatives with byte arrays per token) | **about 7–10 characters** |
| OpenAI tool-argument deltas (escaped twice) | about 50 characters |
| Anthropic SSE | about 100 characters |
| Gemini SSE (metadata repeated in every chunk) | about 50–100 characters |
| Bedrock invoke event stream (base64, headers, `p` padding) | about 50 characters |
| Non-streamed JSON | about 16k characters of ASCII. **CJK** text is 3 bytes per character, or 6 when `\u`-escaped, so about 2.7k–5.4k characters. |

**Scanning cost.** Overlap is rescanned on every window. At default settings, rescanning ranges from about **4× to 16×** the released bytes at 60 tokens per second or more. With 250 ms cuts the scanned rate is about 100 KB/s **per active stream**, whatever the token rate, so slow streams reach more than 40×. Size per active stream (W0f). With a 16 KiB `PRIOR_TAIL` and an 8 KiB holdback, a 1.6 KB time-cut window (Anthropic at about 60 tokens per second) rescans about 25.6 KB. The W0f throughput target includes this.

**Window edges.** See §2. Gates hold back 8 KiB, so a split value of about 25–120 streamed characters (25–50 on Gemini, Bedrock and tool-argument deltas) is detected and blocked before release. In 1.6.0, operator `mask` and `strip` actions are refused at open, enforcing `mask`/`strip` defaults are converted to `block`, and no rewritten content is ever emitted; findings straddling already-released bytes count `split_unmasked` (or refuse under `split_finding: block`). Taps see split values whole through `PRIOR_TAIL` and count them once.

**Guarantees per guardrail.** `whole` is always bounded: up to `max_content_bytes` (8 MiB at output), and only between the forced cuts caused by follow exchanges and upgrade commits.

| Guardrail(s) | Monitor (tap) | Enforce gate, windowed | Enforce gate, `whole` |
|---|---|---|---|
| pii.\*, secrets.jwt-bearer, secrets.gitleaks, secrets.db-uri, secrets.entropy, url.\*, content.keywords, content.custom-regex, leak.canary, injection.tool-result, injection.hidden-text, exfil.markdown | Counted (`would_*`) per tap window. Split values are seen through `PRIOR_TAIL`. | **Block only (1.6.0):** operator `mask` and `strip` actions are refused and enforcing `mask`/`strip` defaults become `block` (no content is rewritten). Values within the 8 KiB holdback (about 25–120 streamed characters; 25–50 on Gemini, Bedrock and tool-argument deltas) are stopped before release; longer split values end the stream though a prefix may already be released (counted as `split_unmasked`, or refused under `split_finding: block`). | Full blocking (no live rewriting in 1.6.0), up to `max_content_bytes` and between forced cuts |
| secrets.private-key | Counted | The header variant blocks at output at the `BEGIN` line (its default); part of the key may already be released. If an operator sets the header variant to `log`, a streamed full key is detected but not stopped. | Full |
| agent.\* | Counted, for arguments within the tail coverage | Arguments within the holdback: about 25 characters for OpenAI tool deltas (escaped twice), more on other formats. Longer ones need `whole`. | Full |
| content.script, content.code | Counted, approximate | Per window, approximate | Full |
| content.json-schema, content.tool-args-schema (output), injection.tool-description pinning | Runs when a single final window with empty `PRIOR_TAIL` delivers the complete unit; otherwise skipped and counted as `needs_whole` | Fails closed (`needs_whole`) on partial or continued windows; validates on a single final window with empty `PRIOR_TAIL` | Full |
| content.refusal | The first 400 characters of the assistant text (streamed: the start of the response) | Same | Full |
| Tier B at output | Not offered: no bounded cost per tap window, and a 1500 ms cap against sequential vendor calls | Not offered | Enforce only |

**Stated gaps:**
- Base64 `text/*` documents **are** decoded and screened (§2). **Opaque** parts (images, audio, PDFs, binary files) aren't screened; `opaque` decides whether they pass (default) or are refused.
- Signed reasoning is not masked (§2).

**Rules that follow:**
- `whole` applies to the **unit**: any `whole` gate makes the unit `whole`. So enabling a guardrail that needs `whole` stops streaming for every unit in that scope. Console states this before the change is applied.
- Attach those guardrails at a narrower scope, for example one MCP server or one pool.
- On monitor taps, guardrails that need `whole` run only when a single final window with an empty `PRIOR_TAIL` delivers the complete unit; ineligible (incomplete or continued) windows are skipped and counted as `needs_whole`. For guaranteed coverage on streamed responses, enable them in enforce mode with `whole` at a narrow scope.
- The test kit:
  - asserts "no released value" only under `whole`;
  - covers values split across 2 and 3 windows;
  - includes fixtures for `logprobs` and CJK text.

## 6. Settings and metrics

```yaml
rules:
  pii.payment-card: { mode: enforce }
  pii.bank/iban: { action: block }
  secrets.gitleaks/generic-x: { action: off }
  injection.*: { mode: monitor }
pack: payment-cards                # pack layer (§3 precedence)
default_mode: monitor
count: new                         # only `new` is implemented; `all` is refused at open
block_scope: new                   # new | all
mask_style: placeholder            # not implemented yet (refused at open); masking style is per definition
allowlist_ref: <D_REF_PATH secret reference>   # not implemented yet (refused at open)
lists_ref: { url.domains: <ref>, content.keywords: <ref>, leak.canary: <ref> }   # not implemented yet
schemas_ref: { content.json-schema: <ref>, content.tool-args-schema: <ref>, injection.tool-description: <ref> }   # not implemented yet
custom: [ ...at most 20... ]   # not implemented yet
```

**Settings budget.**
- Inline settings must fit in 64 KiB and 256 top-level keys (`busbar-core-admin/src/v1/service.rs:804-831`).
- **References** are declared at `D_REF_PATH` positions, where core passes the resolved plaintext to the plugin. (`D_SECRET_PATH` positions pass handles instead, `plugin-loader/src/chains.rs:1286`.)
  - They're resolved cold at open (`binder.rs:855-920`).
  - Values must be UTF-8 and are added to the instance's scrub set.
  - Size limits come from the secret store: AWS Secrets Manager and GCP Secret Manager allow 64 KiB, Azure Key Vault 25 KiB.
  - Lists are newline-separated. Schemas and hashes are JSON.
  - A rotated value takes effect when the hook is reopened.

**Metrics.**
- Ten counters, each labelled `{guardrail}`:
  - `guardrail_detected_total` (every finding counted, whatever its action);
  - `guardrail_masked_total`, `guardrail_blocked_total`, `guardrail_stripped_total`;
  - `guardrail_would_block_total`, `guardrail_would_mask_total`, `guardrail_would_strip_total`, `guardrail_would_alert_total`;
  - `guardrail_logged_total`, `guardrail_alerted_total`.
- Each counter has at most about **73** label sets: 45 built-in, 8 curated secrets families, and at most 20 custom. Guardrail ids are at most 64 bytes.
- Plus `guardrail_unscreened_total{reason}`, where `reason` is `binary`, `unknown_format`, `deadline`, `module_error`, `needs_whole`, `short_tail`, `split_unmasked`, `signed` (a finding in a signed span left unedited; it carries the guardrail) or `degraded` (a window that started mid-document, scanned as raw text). Variants whose action is `log` count in `guardrail_logged_total` whatever their mode, so there is no `would_log`.
- That's about **730 series per instance** (10 × 73), plus the unscreened series. DESIGN C5a sizes Console ingest from this figure.

**Console prerequisite (DESIGN C5a, hard).** Labelled series must be kept. Today the Console agent:
- keeps only `MAX_HOOK_METRICS = 64` entries per hook;
- keeps only the first sample per metric name;
- handles at most `MAX_ITEMS = 64` hooks per pass (`console-engine-agent telemetry/state.rs:352-360`).

Frames are already split at 256 samples / 56 KiB (`state.rs:503-545`), so frame size isn't the limit. Server ingest capacity must also be sized. Without this fix, Console shows one arbitrary value per metric.

## 7. Tier B: Enterprise connectors (one plugin each)

| Plugin | Dir | Mask | Span source (units) | Max per call |
|---|---|---|---|---|
| bedrock | send, output | yes. Assessment `match` strings are mapped back by occurrence, so **repeated text is over-masked**. `content[]` goes in one call. | match strings, no offsets | AWS quota |
| azure-content-safety | send, output | no | severity | 10k chars |
| azure-language-pii | send, output | yes | offsets, with `stringIndexType=Utf16CodeUnit` | 5,120 chars per document, 5 documents per request |
| model-armor | send, output | yes (SDP templates) | findings | GCP quota |
| gcp-dlp | send, output | yes (de-identify) | byte or code-point offsets | 0.5 MB |
| comprehend-pii | send, output | yes | character offsets | 100 KB; English and Spanish only |
| presidio | send, output | yes | code points | operator's |
| lakera | send, output | yes for PII, profanity and regex, with `payload: true` | locations | Lakera limit |
| openai-moderation | send, output | no | categories | OpenAI limit |
| web-risk | send, output | no | URL verdicts | GCP quota |

**Calls are sequential, and capped per gate call.**
- A plugin step's FETCH needs run **in order**, and the first failure marks the rest SKIPPED (`busbar-plugin-sdk/src/host_side/driver.rs:1006-1047`; `need.rs:701-703`). There's no concurrency.
- Content is chunked at the vendor's maximum, with a 256-character overlap, using vendor batching where available (Azure: 5 documents per request).
- **Call cap per gate call:** default 8, configurable per connector. The hook has no unit id, so the cap can't be per unit.
- Beyond the cap, the gate's own `on_error` applies.
- **Latency.** A call costs the sum of its sequential vendor round trips. As a **tap** (1500 ms cap), more than one or two calls usually times out and the copy is dropped (`timeout`), with no effect on traffic. As a **gate**, the full chunk sequence counts against the gate deadline. This is stated per connector.

**Masking at `send`.**
- With action `mask`, every text span goes to the vendor, because nothing is remembered between units.
- So cost per turn **grows with the length of the conversation**: the whole history is sent each turn.
- **In enforce mode, a conversation is refused once its text exceeds the call cap × the vendor's maximum per call.** Example: Azure Language, 8 calls × 5 documents × 5,120 characters ≈ 205k characters. Console previews this limit.
- A deterministic Tier A pre-mask (for example `pii.email`, `pii.phone`) can run first, so values it has already masked don't need vendor detection again.
- Log, alert and block actions send only new spans.

**Timeouts.** Tier B gates above 2 s must declare `D_CEILING` ≥ timeout ÷ 20, or the bind check refuses them.

**Block at `send`.** It checks new spans only. The history-to-mask downgrade doesn't apply, because a block-only connector has an `ro` grant.

**At `output`.**
- Tier B runs **only in enforce mode with `whole`**: each unit is one gate call, chunked within the cap. Content beyond the cap refuses. Examples: Azure Content Safety holds about 80k characters (8 × 10k); Web Risk checks one URL per lookup. Console previews this.
- **Windowed or monitor Tier B at output isn't offered.** At 4 KiB or 250 ms windows it would mean about 4 vendor calls per second per stream per connector. Each would add latency to every window, with cost that can't be bounded.

**Shared connector framework (W0i).** Authentication (SigV4 via host HMAC; GCP service-account JWT via `SIGN_RS256`; token caching, where a token refresh is one more sequential FETCH and counts against the call cap), chunking, offset conversion (UTF-16 to code points to bytes), batching, caps and error mapping are built once and shared by all 10 connectors.

**Connections.** Calls use the `on_io` path and host FETCH, with a per-connector concurrency limit sized to host FETCH. Over that limit, the call fails fast and the gate's `on_error` applies.

**Dropped:** the LLM judge, Llama Guard and Prompt Guard. **On demand:** NeMo, Granite, CrowdStrike, Noma, Singulr.

## 8. Packs

Packs are versioned data in the plugin. Console selects **one pack per scope**; the pack spans that scope's tap and gate instances. To combine packs, use further scopes or operator keys; combine packs by attaching more instances, or by adding operator keys. A pack sets the pack layer (§3), and it selects by variant. Coding agents also keeps the four path-dependent Gitleaks rules at `log`.

| Pack | Mode | Actions set | Does not cover |
|---|---|---|---|
| PCI PAN starter | enforce | pii.payment-card (mask); pii.card-aux/track (mask); pii.card-aux/cvv (mask, context required); pii.bank/iban (mask); secrets.gitleaks (block, **except the four path-dependent rules, which stay `log`**), secrets.private-key (full key: block; header variant: block at output, log at send), secrets.db-uri (block); secrets.jwt-bearer (mask). **Not** secrets.entropy. | **Gemini output after a thought part (signed scope, §2): counted, not masked.** **PII skips tool calls and tool arguments by default, so there is no coverage on MCP send or LLM tool calls.** Cardholder names; PIN blocks; non-text channels; opaque parts (images, PDFs) unless `opaque: reject`. Output masking is guaranteed only under `whole`. A block may already have released a prefix. |
| HIPAA identifiers starter | enforce (pii.ip: monitor) | pii.us-ssn/ssn and pii.us-ssn/ssn-bare (context required), pii.dob (context required), pii.us-health/mbi, pii.email, pii.phone (mask, `default_region: US`); pii.ip (log) | **Gemini output after a thought part (signed scope): counted, not masked.** **There is no default coverage of tool calls or tool arguments.** Names; geographic subdivisions and ZIP; date elements other than DOB; ages over 89; fax; medical record numbers; health plan numbers other than MBI; account numbers; certificate and licence numbers; vehicle and device IDs; URLs; biometrics; photos; other unique IDs. NPI and DEA are excluded (provider identifiers). Output masking only under `whole`. |
| EU identifiers starter | enforce | pii.eu (Steuer-ID, NIR, DNI/NIE, CF, BSN; context-required variants as in §3), pii.bank/iban, pii.email, pii.phone (mask, `default_region: [DE, FR, ES, IT, NL]`) | **Gemini output after a thought part: counted, not masked.** **There is no default coverage of tool calls or tool arguments.** Names, addresses, other countries. Output only under `whole`. |
| India DPDP starter | enforce | pii.in/aadhaar (context required), pii.in/gstin (mask), pii.in/pan (mask, context required); pii.email, pii.phone (mask, `default_region: [IN]`) | **Gemini output after a thought part: counted, not masked.** **There is no default coverage of tool calls or tool arguments.** Names, addresses, IN PAN without context |
| OWASP LLM Top 10 (2025) | **monitor** (the operator promotes) | **LLM01 (partial, no semantic detection):** injection.*. **LLM02:** pii.*, secrets.* except entropy. **LLM05:** exfil.markdown. **LLM06:** agent.*. **LLM07:** leak.canary. **LLM10:** content.size, content.params-limit. **content.json-schema, content.tool-args-schema (output) and injection.tool-description pinning require a complete unit (`whole`)** (on monitor taps they run only when a single final window with empty `PRIOR_TAIL` delivers the complete unit, and otherwise skip and count `needs_whole`; enable them in enforce mode with `whole` for guaranteed coverage on streamed responses; §5). | LLM03, LLM04, LLM08, LLM09. Semantic LLM01 needs Tier B. The fabricated-history bypass. |
| Coding agents | enforce for secrets and SSRF; monitor for the rest | `secrets.gitleaks`, `secrets.db-uri`, `secrets.jwt-bearer` and the **full-key** variant `secrets.private-key/full` with `action: block` and **`action_by_kind: {tool_result: mask, tool_args: mask, tool_call: mask, assistant: mask, reasoning: mask, tool_description: mask, agent_message: mask, transcript: mask, url: mask}`**, plus **`split_finding: block`** on output kinds. The **header variant `secrets.private-key/header` is not overridden**: it keeps block at output and log at send. So a private key in output is **always refused** (every kind, streamed or not): at its `BEGIN` line, with a prefix possibly released. It is never half-masked. An agent that reads `.env` keeps working. Blocks happen only on new `user` spans (caller `system` is history, O12); history is masked; agent.ssrf (block); agent.shell, agent.path, injection.tool-result (log); injection.tool-description heuristics (log). **Not** secrets.entropy. | **A streamed private key in output is refused, not masked. A streamed Gitleaks secret longer than the holdback is blocked (`split_finding: block`).** **Signed spans** (Gemini `functionCall` arguments with `thoughtSignature`, Anthropic thinking): counted, not masked. A blocked user turn still refuses the request until the user changes it. Semantic injection; DNS rebinding; obfuscated shell; long streamed arguments without `whole`; tool-description pinning (needs enforce and `whole`); the fabricated-history bypass |
| Agent safety | monitor | agent.*, injection.tool-result, injection.tool-description heuristics, injection.hidden-text, url.domains | Secrets and PII (use other packs); semantic injection; DNS rebinding; obfuscated shell; long streamed arguments without `whole`; tool-description pinning; signed spans; URL reputation (needs Tier B) |

## 9. Build plan

**Foundations, built before the guardrail agents start:**

| Unit | Delivers |
|---|---|
| W0a | Engine pipeline: one pass per role (gates: enforcing variants only; taps: everything); chunk overlap from `maximum_len`; deadline; holdback-aware counting (`S_RELEASE_LEN`) and tap counting via `PRIOR_TAIL`; count each value once. Raw and normalised views with offset maps. Module isolation, resolver (pack layer, variant globs), metrics. |
| W0b | Validators with official test vectors. Confidence graded by check strength. |
| W0c | Definition registry: one directory per guardrail. The collision corpus is generated from it. |
| W0d | Settings JSON Schema. Tests for the settings budget and for secret-reference size. |
| W0e | Test kit: resend-masking; block-in-history; signed reasoning; injected module panic; split values across 2 and 3 windows; `logprobs` and CJK fixtures; streaming vs `whole`; nested escapes; structural invariance; evasions. |
| W0f | Benign corpus: about 50 MB of permissively licensed code and logs plus synthetic chat. The false-positive budget is at most 1 per MB per guardrail, measured against a **labelled** corpus, so real emails and IPs that are true positives for log-default variants don't count against it. **Throughput target: at least 50 MB/s, including tail rescans.** Publish a sizing table. |
| W0g | Gitleaks import: counts, allowlists (with parity notes), `regexTarget` and `condition`, `regex::bytes` with ASCII classes, repeat caps, parity tests against the Go test cases. Packs data. |
| W0h | Licences and NOTICE: Gitleaks (MIT); libphonenumber metadata (Apache-2.0); card prefixes (ISO/IEC 7812 major-industry identifiers plus networks' own published documentation, no Wikipedia); toxicity list (CC0 or CC-BY only); corpora. |
| W0i | Tier B connector framework: chunking, offset conversion, batching, call caps, error mapping. |
| SDK adapters | One per format family, including multipart, with recorded fixtures. They mark signed spans by the per-dialect signed-scope table (§2), decode base64 `text/*` parts, and skip opaque parts. |

**Then:**
- 45 guardrail agents and 10 connector agents.
- **WF** (FIPS linkage, including the engine change for compiled-in hooks) in 1.6.x.
- Live vendor tests run nightly and are opt-in.
- **Agent briefs:** no local builds. Run fmt only, push, and let CI build, lint and test.
- **Requires** DESIGN.md 1.6.0.

## 10. Competitive position (checked against the repos, 2026-12-01)

| | Bifrost | WSO2 API Platform | Busbar |
|---|---|---|---|
| Built-in guardrail licensing | All Enterprise | OSS | Tier A OSS |
| PII | Regex template; no checksums documented | 3 regexes, off by default; JSONPath default `$.messages[-1].content` | 17 guardrails, checksum-validated and normalised, across all adapted formats. Tool calls and arguments are opt-in. |
| Secrets | Gitleaks v8.30.1 (222) | — | Gitleaks (221 of 222) plus private key (streaming-safe header), JWT, DB URI, entropy |
| Injection and agent safety | Vendors; LLM-judge Prompt Guardrails; regex and secrets before and after MCP calls | Regex; semantic guard (ML); MCP ACL and tool schema; URL; JSON Schema; word, sentence and length; vendors | Deterministic: tool-call screening at output, operator-pinned descriptions, SSRF, shell, SQL, path, hidden Unicode |
| Compressed bodies | — | Decompresses gzip, br, zstd and deflate, then screens | Not screened; gates refuse, taps drop (DESIGN D12) |
| Streaming | Buffers segments; holds the stream when a rule can block | Restores masked values in streams (listed formats) | Gates: 8 KiB holdback stops (blocks; no live masking in 1.6.0) split values up to about 25–120 streamed characters (25–50 on Gemini, Bedrock and tool-argument deltas); `whole` for strict. Taps: counting only. |
| Monitor mode | Output only | Yes, on `typesafe-jev-*` policies (`mode: monitor`) | Per guardrail |
| ML or LLM judge | Yes | Yes | No, deliberately |
| Reversible masking | Three modes, including `runtime_reversible`. Originals can be revealed only in Bifrost logs. | Yes (streamed and non-streamed, listed formats) | Gap |
| Vendors | About 13 | About 6 | 10 |

## 11. Owner decisions

- **G1. FIPS.** **Tier A and Tier B are not on FIPS in 1.6.0.** WF links Tier A into FIPS in 1.6.x.
- **G2. Tier B at output.** **Enforce with `whole` only.** Taps aren't offered at output: there is no bounded cost per tap window, and the 1500 ms cap conflicts with sequential vendor calls.
- **G3. Custom definitions limit.** **20.**
- **G4. Format-only, context and single-check variants.** These **need context or default to `log`**. Packs enforce them.
- **G5. `block` on history.** **Logged instead of blocking by default in 1.6.0** (design target: downgraded to mask; no live rewriting in 1.6.0). `block_scope: all` is opt-in.
- **G7. Opaque parts** (images, audio, PDFs, binary files). **`opaque: pass` by default, counted as `binary`.** `reject` is opt-in for strict DLP.
- **G6. Guardrails that need `whole`.** **They require a complete unit (single final window with empty `PRIOR_TAIL`, or `whole`).** On monitor taps and windowed gates, partial or continued windows cannot run them: monitor taps skip and count `needs_whole`, while enforce gates fail closed with `needs_whole` (§5). For guaranteed coverage on streamed responses, run them in an enforce gate with `whole`.

## 11a. Open issues for the build (implementation-level)

These are settled in implementation, each with a red-then-green test in CI. None of them changes the design.

**Signed scope and pinning**
- **O1.** Gemini thought-signature timing. Validate the conservative rule "model text after a thought part is signed" against recorded Gemini fixtures, and relax it only if the evidence supports that.
- **O2.** Tool-description pinning hashes the **canonical JSON of the whole tool** (`title`, `annotations`, and the `inputSchema` property descriptions), not just `description`.

**Validators and detection**
- **O3.** (Moved to §4.2 as a decision: the header variant blocks at output and logs at send.)

**Defaults and settings**
- **O4.** Settings omit four keys that W0d must add to the schema: `opaque`, `signed_finding`, `default_region`, and the per-connector call cap.
- **O5.** Pack semantics for guardrails a pack doesn't name. Default: they stay at the definition default under `default_mode`. Selecting an enforce pack on a tap-only scope creates gates through C4.
- **O6.** Timeout defaults are set per kind. Taps: 1500 ms. Gates: from W0f measurements. The budget-wait formula is not circular: the wait takes at most half the deadline, and the scan gets the rest.

**Metrics**
- **O7.** `guardrail_unscreened_total` gets a `guardrail` label **only for `short_tail`, `needs_whole` and `split_unmasked`**, as separate metrics, to stay under 256 label sets.

**Mapping, licences and performance**
- **O8.** In the OWASP mapping, LLM05 also lists `content.script`, `content.code`, `agent.sql`, `agent.shell` and `url.exfil-shape`.
- **O9.** W0h adds the Unicode confusables data (Unicode License v3).
- **O10.** The throughput denominator is **released bytes**; rescans count toward cost. An Aho-Corasick keyword prefilter in front of the `RegexSet` is required.

**Citations**
- **O11.** Correct the `MAX_ITEMS` citation to `console-engine-agent/src/telemetry/state.rs:20`.

**Added after the final audit:**
- **O16.** The private-key header's default depends on direction (block at output, log at send). The W0d schema adds a per-direction `default_action`, or the header is split into two direction-scoped variants.
- **O17. Logprobs generator.** Build the list from dialect rows with `prim = "logprobs"` **plus a code-level list**: Responses `include: ["message.output_text.logprobs"]`, handled in code (`openai_responses/mod.rs:334`, `reader.rs:832-836`, `writer.rs:804-810`). The test kit checks each dialect writer.
- **O18. Batch output files.** When an output mask or strip is enforced, the output gate also refuses adapted content that carries logprobs fields, such as a batch JSONL output file.
- **O19. Deferral at flushes.** Defer an end-reaching match **only when `S_RELEASE_LEN` < content length** (a holdback follows) **and the match starts at or after `S_RELEASE_LEN`**; one that starts earlier is acted on now. At forced and ceiling cuts there's nothing to defer to, so act. `S_RELEASE_LEN` is normative for this.
- **O20. Tap boundary.** Taps count findings that end **at or after** the `PRIOR_TAIL` boundary. The double-count sentence in §2 is superseded.
- **O21. Gemini signed scope, stateless.** When the thought part is outside `PRIOR_TAIL`, the text is treated as **signed** unless per-chunk metadata shows no thinking (for example `usageMetadata.thoughtsTokenCount`). Add a fixture with a long thought part.
- **O22. Gemini JSON-array streams.** Resync on element boundaries using `PRIOR_TAIL`. Only a fragment that can't be resynced fails closed.
- **O23. A variant that enforces for some kinds and only logs for others** belongs in the gate, which counts its log kinds inline.
- **O24. Two guardrails gates on one unit.** The heavy-module split instance is ordered first. Placeholder growth from an earlier guardrails gate is bounded and small.
- **O25. Holdback recounts.** Findings left unedited in the holdback (signed spans under `signed_finding: log`, and `split_unmasked`) are counted only when they end before `S_RELEASE_LEN`, or at `S_FINAL`. "Counted when acted on" applies to output windows; history masks at send follow `count`.
- **O26. W0d schema.** Add `split_finding` and `action_by_kind` to §6 and to the schema.
- **O27. Editorial.** Remove the repeated pack-combining sentence in §8, and order the audit history newest-first.
- **O12.** The caller-supplied `system` prompt counts as history, not "new". For guardrails that can't mask, it's covered by the fabricated-history bypass (§2); `block_scope: all` closes it.
- **O13.** Holdback has no idle flush, so during server-side tool or reasoning pauses the last 8 KiB (about 40 tokens) waits. This is documented. An idle flush that releases the holdback unscreened would be unsafe, so none is added.
- **O14.** Monitor taps on realtime voice see audio only, because transcription is enabled only by the gated-unit flag (DESIGN O5). This is a stated gap.
- **O15.** §11 lists G7 before G6; reorder them.

## 11b. Owner decisions (2026-12-01)

1. **Opaque parts** (images, PDFs, audio, binary files) default to `opaque: pass`. They're counted as `binary`, and an admin can set `reject` per scope.
2. **The private-key header blocks at output** by default. False refusals on PEM fixtures are accepted. Only the exact `secrets.private-key/header` key can weaken it.
3. **Reversible masking needs a new hooks design: the round-trip hook.**
   - One hook instance lives for the whole exchange. It masks at send, keeps its placeholder map in memory (or another bounded store) for that exchange, and restores the real values at output.
   - This changes DESIGN principle 4 ("stateless"), so it's a separate design. It isn't in 1.6.0 scope.
   - Until then, reversible masking is a stated gap.
4. **FIPS.** Tier B on FIPS ships as **custom builds later**. Some FIPS customers want connectors built in and some don't.
   - The FIPS image never loads dropped-in plugins.
   - Connectors are compiled in per customer build, use host FETCH for TLS, and use host crypto for signing.
   - AWS SigV4 has to move off `ring` first.
   - Tier A is built into the FIPS image.
5. **Packs get outcome names, not regulation names.** For example: "Payment cards", "Health identifiers", "EU national IDs", "India identifiers", "Coding agents", "Agent safety", "OWASP LLM Top 10" (the OWASP name refers to a taxonomy, not compliance). The docs map packs to regulations, each with a "does not cover" list. §8's row names are renamed to match.
6. **Start with the W0 foundations:**
   - W0b validators and test vectors;
   - W0c registry;
   - W0d schema;
   - W0f corpus and budgets;
   - W0g Gitleaks import;
   - W0h licences.

   Then one agent per guardrail works against the shared test kit. Adapters follow, and integration waits for the 1.6.0 hooks.

**Admin configurability (all through Console).**
- **Admins can set:**
  - per guardrail or variant: on/off, mode, action and `action_by_kind`;
  - packs as presets, with admin keys winning;
  - per scope: `opaque`, `signed_finding`, `split_finding`, `default_region`, keyword, regex and domain lists, Tier B call caps;
  - attachment globally, per section or per instance.
- **Fixed:** the definition contents (versioned in the plugin) and the engine safety limits.

## 12. DESIGN.md changes requested by this document

**Applied in DESIGN v7 and v8:**
1. `PRIOR_TAIL` carries across windows.
2. The timeout is validated against the watchdog.
3. The C2 cross-reference.
4. The C5a prerequisite and its cause.
5. The multipart adapter.
6. The `rw` text in §2.4.
7. The route-refusal preview.
8. The 1500 ms monitor cap.

**Requested in v6 and applied in DESIGN v9:**

9. **Remove "plane kind" from the §2.2 fact list.** `S_PLANE` is retired, and the plane is inferred from the format.
10. **§2.2 and §5 unadapted formats.** Superseded by DESIGN v10: a gate rejects an unadapted format, and a tap counts it.
11. **The `unscreened` reasons the plugin emits** (`needs_whole`, `short_tail`, `split_unmasked`, `signed`, `degraded`, `module_error`, `unknown_format`, `binary`, `deadline`). These are the plugin's own metric, distinct from core's `busbar_hook_unscreened_total`.

**Requested in v7, applied in DESIGN v10:**

12. **§5 item 1** must match §2.2: a gate rejects an unadapted text format; a tap counts it.
13. **Role and grant.** Applied in DESIGN v10 and v11: monitor runs as taps and enforce as gates (`on_error: reject`); the plugin reads its role from the call point and `S_GRANT`; core fails a `rewrite` from an `ro` gate; C4 is make-before-break for kind or grant changes and a single PUT otherwise.
14. **`output_holdback_bytes`.** Core holds back that many trailing bytes of each non-final window, unreleased, and they lead the next window. Guardrails set **8192, with 16384-byte windows** (DESIGN D10). The engine default is 0. This makes values split across a window boundary maskable without partial matching.
