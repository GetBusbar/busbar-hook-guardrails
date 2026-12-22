# Packaged guardrails: hook modifications for 1.6.0

Status: **APPROVED v12, 2026-12-01.** The final classified audit found no blockers and one design-level major: contradictory window and holdback defaults, resolved in v12 (D10). Its implementation-level findings are in §7a (O12–O15). Stop rule (owner, 2026-12-01): approved when an audit finds no blockers and no design-level majors; implementation-level findings go to §7a.
- **Model change in v10.** Monitor guardrails are **taps** on the send and output points: they observe a copy and are never in the traffic path. Enforce guardrails are **gates**: inline, and they always fail closed. This follows the owner's model ("taps branch, gates are inline"). It removes the "monitor gate" machinery that rounds 4–8 kept finding problems in.
- **Audit history:**
  - Round 9: 1 blocker, 7 major, 13 minor (v10). The design-level ones are fixed in v11; the rest are in §7a.
  - Round 8: 2 blockers, 6 major, 10 minor.
  - Round 7: 0 blockers, 8 major, 12 minor.
  - Round 6: 0 blockers, 9 major, 13 minor.
  - Round 5: 1 blocker, 8 major, 18 minor.
  - Round 4: 0 blockers, 6 major, 8 minor.
  - Round 3: 2 blockers, 6 major, 10 minor.
  - Round 2: 1 blocker, 10 major, 13 minor.
  - Round 1: 12 major, 13 minor.
- **GUARDRAILS requests 1–14** are folded in.

**Sources.** `origin/dev` of `GetBusbar/busbar` at 22f944723a, plus the five plane repos and `example-private/console`. Nothing was built or run.

**Path prefixes:**

| Prefix | Path |
|---|---|
| `PD` | `crates/busbar-kernel/src/plane_driver` |
| `K` | `crates/busbar-kernel/src` |
| `SDK` | `crates/busbar-plugin-sdk/src` |
| `R` | `crates/busbar/src/root` |

## 0. Owner principles (binding)

1. **Hooks work on what the plane produced.** Hooks and planes are separate plugins.
   - On the request side, a hook sees the upstream request the plane encoded, just before core sends it.
   - On the response side, it sees the caller-bound records the plane encoded, just before core releases them.
2. **A hook never talks to a plane.** Core never calls a plane back to apply a hook's result. A gate returns "send x′" (x unchanged or modified) or "halt", and core sends x′ itself.
3. **Taps branch, gates are inline.** There are no new verbs and no new hook kinds. `rewrite` means "send x′" and `reject` means "halt".
4. **Guardrails need no plane work.** Understanding wire formats is the hook's job, handled in the guardrail SDK.
5. **Don't change the hook model for its own sake.** Change only what stops packaged guardrails working.
6. **Delivery.**
   - 1.6.0 ships the engine and Console support.
   - The guardrail plugins ship separately. Tier A is OSS and listed on the website; Tier B is Enterprise.
   - Each guardrail can be set per finding to log, alert, mask or block, in monitor or enforce mode.
   - Monitor mode must never block traffic.

## 1. What exists today (verified)

| Area | Fact | Where |
|---|---|---|
| Request stage | Plane-applied rewrites run in sequence. Request taps fire next. Gates then run concurrently and are resolved in this order: reject, restrict, prefer/prioritize. All of this happens before routing, before the unit opens and before money is held. | `PD/port_hooks/stage.rs:539-942`; `PD/port_serve.rs:654-739` |
| What gates see | A projection the plane built (`CONVERSATION` / `conversation1`) | `PD/port_hooks/call.rs:186-199,321-530`; `SDK/host_side/codec/hook.rs:135,179-185` |
| Output gates | See the plane's OUTPUT document. Only `reject` and `abstain` are honoured. They run concurrently, attach only where the plane declares an output type, and need `on_error: reject`. `allow_unread_output` skips screening. | `stage.rs:197-271`; `K/config_validate/mod.rs:830-858`; `K/off_path/plane_native_hooks.rs:733-737`; `K/config/min3.rs:137,165-194` |
| Taps | Fire-and-forget. At most 1024 are in flight; drops are counted. Only request-stage taps are lent content. | `K/hooks/taps.rs:4-36`; `stage.rs:395-412` |
| Request send path | Each attempt turns the plane's `upstream` answer into an `UpExchange`. `effects.dialled()` and `resolver.reached()` run **before** `send.open`. Follow exchanges use the same order. | `PD/port_session.rs:588-609`; `PD/port_upstream.rs:1284-1361,1411-1440`; `PD/money.rs:790-795`; `PD/port_intents.rs:1400-1410` |
| `UP_OPEN` bodies | `exchange.msgs` are body pieces. `write_opening` reassembles them below `Effects`. | `PD/port_egress.rs:1315-1356` |
| Held sessions | Plane-opened exchanges are sent by `Follow::carry`, outside `run_attempts`. `Follow` lends only `send` and `member` and has no `Members`. | `PD/port_carrier.rs:273-282,613-633` |
| Channels | `write_channels` can run before any walk. `Intent::Channel` opens a held upstream request (`ChannelAttach.head`). | `PD/port_serve.rs:967,1006`; `PD/port_carrier.rs:381-438,530`; `PD/port_channels.rs:103-113`; `PD/port_intents.rs:1662-1683` |
| Line sessions | Walk through `drive_session`, but their effects carry `hooks: None`. MCP has a stdio `ROUTE_LINE`. | `PD/port.rs:1335,1691`; `plane-tools/src/describe.rs:154` |
| Request finalisation | Core strips the plane's Content-Length, host and hop-by-hop headers. Auth and signing run in `send_attempt`. Core asks for `accept-encoding: identity` on the HTTP carrier only. | `PD/far_end.rs:2689,2926-2953,2955-3102` |
| Response hold | The plane writes `ToClient{Head,Body,Msg,Trailers,End}` as caller-dialect bytes. Core holds them while screening, cuts them by window, and releases them through `hand_out`. `Body` items aren't aligned to SSE events, and `Msg` items may be fragments. | `PD/port_session.rs:487-500,1023-1150`; `PD/port_upstream.rs:725-899`; `plane-models/src/plane.rs:1203-1204` |
| `RQ_OUTPUT` uses in planes | **mcp** refuses calls whose server-initiated records would go out unscreened. **streaming** refuses SDP/WebRTC and turns on output transcription. | `plane-tools/src/session.rs:953-960,1429,2194-2196`; `line_flow.rs:184`; `listen_flow.rs:100`; `plane-streams/src/plane.rs:1612-1616,1671,1816` |
| Refusals | Rendered through the plane's `render(RENDER_REFUSAL)`, or by core if the plane can't. A late HTTP refusal is `P_ERROR` with `Ok(Ran{rejected_by_gate})`. A duplex refusal is `Err(HookRefused)` and `END_POLICY_BLOCKED`. | `PD/port_session.rs:2276-2288,1192`; `PD/port_upstream.rs:893-897`; `PD/port_serve.rs:1077-1099,1229-1244`; `PD/port_duplex.rs:588-595` |
| Limits | Hook view and answer: 1 MiB (`max_out`), clamped by kind at describe. `output_window_bytes`: 1 B to 4 MiB, default 4 MiB. Body cap: 32 MiB. Call deadline: `min(timeout_ms, min(1 s, instance timeout_ms))`. Watchdog hard limit: max(20 × ceiling, 2 s), where non-blocking ceilings are clamped to between 1 ms and 1 s. | `plugin-loader/src/instance.rs:681-687`; `chains.rs:1371-1383`; `K/config/hooks.rs:557`; `registry.rs:67`; `R/min3_hooks.rs:220-225`; `plugin-loader/src/watchdog.rs:121-128,187-199` |
| Replace semantics | `PUT /hooks/{name}` replaces the whole definition, settings included. `kind`, `prompt` and `user` are immutable. | `busbar-core-admin/src/verb.rs:345`; `v1/service.rs:878-886` |

## 2. Design

### 2.0 Two roles at the send and output points

| Role | Kind | Where it runs | What it can do | Failure |
|---|---|---|---|---|
| **Enforce** (guardrail in enforce mode) | `gate`, phase `send` or `output` | **Inline.** Core waits for it. | `abstain`, `rewrite(x′)` (send x′), `reject` (halt) | **Always fails closed.** Send and output gates must declare `on_error: reject`. |
| **Monitor** (guardrail in monitor mode) | `tap`, phase `send` or `output` | **Branch.** It gets a copy of the bytes **after they have gone out** (x′ as sent), off the traffic path. | Observe and count only. A tap's verdict is ignored, as today. | Never affects traffic. If it can't run, it's dropped and counted. |

**Consequences:**
- **Gates hold only enforcing work.** A gate instance carries only guardrail variants that enforce `block`, `mask` or `strip`. Everything else goes in taps: monitor mode and log/alert actions. Console builds instances this way (C2), so no counted-only work sits inline.
- **Taps are fully isolated from gates** (2.6, "Tap isolation"). They have:
  - their own offload lane;
  - their own byte budget;
  - their own in-flight bound;
  - their own plugin instances;
  - their own audit-amendment path.
  
  So nothing a tap does can make a gate wait or fail, and monitor can't block, delay or modify traffic.
- **Switching between monitor and enforce changes the hook kind**, and a grant change touches an immutable field. Both are make-before-break (C4).

### 2.1 Where they fire

> **Amended for corev2, 2026-12-01.** In corev2, S4 (`UP_OPEN` messages) has no path: carry ignores them beside an upstream head, so the committed answer's messages are screened as S5 (O18). S7 (channel attach) screens nothing: the held request has no body (O1 settled, O2 moot). S1 to S3 are one screen call at `send_head`. Rows below for S4 and S7 apply to rc1 only.

**New phase `send`.**
- `send` is a new value on the existing `phase:` axis (`HookStage`) and ABI stage word `STAGE_SEND`. It applies to both gates and taps.
- A `send` gate runs **before** `effects.dialled()` and `resolver.reached()`, outside `timed_upstream`, and inside the cut race that guards the send.

**Send points:**

| # | Send point | Where |
|---|---|---|
| S1 | The first exchange of each attempt, after the plane's `upstream` answer | `port_upstream.rs`, before 1349 |
| S2 | Each `follow` exchange | before 1431 |
| S3 | Each held-session exchange in `Follow::carry` | `port_carrier.rs:613-625` |
| S4 | `UP_OPEN` msgs, reassembled into whole messages, **at the S1 placement (before 1349)**. x′ is passed down to `write_opening`, which runs inside `send.open` (`port_egress.rs:1309-1320`). This applies only where `write_opening` will run, found through a new `UpSend` query. Messages screened here are marked as gated. The trailing partial and the `member_sent` branch go to S5. | before 1349 |
| S5 | Every whole upstream-bound duplex message, including pre-101 queued ones | `port_duplex.rs:616-636,797-815` |
| S6 | Every carrier channel write | `port_carrier.rs:408,530`; `port_serve.rs:967,1006` |
| S7 | **Channel attach:** the held upstream request that `Intent::Channel` opens (`ChannelAttach.head` and its body) | `port_intents.rs:1662-1683`; `port_channels.rs:103-113` |

**Phase `output`.**
- Output gates screen held caller-bound bytes before release (2.2–2.4).
- Output taps get a copy after release.
- **EMIT** needs no screening; see "EMIT" below.

**Unchanged:** request-stage gates, plane-applied pre-routing rewrites, and existing taps.

#### Flags

Today's `has_hooks` / `active()` splits into two flags:
- **`binds_hooks`** is true for any hook, including send/output gates and taps.
- **`request_hooks`** is true for request, candidate or routing taps and gates, and for pre-routing rewrites.

| Site | Becomes |
|---|---|
| `R/min3_hooks.rs:268` `with_hooks` | `binds_hooks` |
| `plane_native_hooks.rs:323,787,838-839` table and member-set `active` | Two booleans. The routing `policy` counts toward `request_hooks`. |
| `plane_native_hooks.rs:488-492` seat bind error | `request_hooks`, or a send/output **gate**. Taps alone give a warning. |
| `PD/native_hook_bindings.rs:128-134,310` | `binds(route)` and `request(route)` |
| `PD/port.rs:2326-2339` binder kept | `binds_hooks`, with per-call filtering |
| `PD/port.rs:1335` line effects `hooks: None` | Line and recovery effects get the seat binder, so per-call filtering sees member-set gates |
| `PD/port.rs:1490-1497` line refusal | `request_hooks`, plus the mount rule below |
| `PD/port.rs:1606-1615` recovery refusal | `request_hooks` only. Recovery polls are excluded. |
| `PD/port.rs:2417-2418` `RQ_PROJECT` | `request_hooks(route) \|\| keeps_end_user` |
| `PD/port.rs:2430-2440` `RQ_OUTPUT` | **Set when a send or output gate can select the unit** (the "gated unit" flag; see below) |
| `PD/port_serve.rs:518-524,669-686` `run_hook_session`, `stage::enforce` | Split. Request stage only if `request_hooks`. The send/output stage needs only `binds_hooks`, with no `HookPrerequisite` (`stage.rs:548-608`). |
| `PD/port_serve.rs:611-622` `resolve_before_hooks`; `774-799` `enforcing()` | `request_hooks` |
| `PD/port_serve.rs:1155-1183` late FORWARD | `request_hooks` |
| `K/auth/native_data.rs:338-339,388-410` mount refusals | `request_hooks`, plus the mount rule below |
| `K/auth/native_data.rs:440`; `R/listener_native_unbilled.rs:180-183` unbilled minting | Minted if `binds_hooks`. Refused only if `request_hooks`, or by the mount rule. |
| `K/auth/native_signed_route.rs:225`; `K/auth/native_upgrade.rs:62-64` | `request_hooks`, plus the mount rule |
| `K/config_validate/media_hooks.rs:18-33`; `plane_native_hooks.rs:456-470` `attaches_hooks` | Request-stage hooks only |
| `plane_native_hooks.rs:866-867` `inherited_ordering`; `:100` fallback chains | Exclude send and output gates and taps |
| `plane_native_hooks.rs:758-760,875-889` decision and rewrite definitions | Exclude `send` |

#### The gated-unit flag (`RQ_OUTPUT`)

Planes rely on `RQ_OUTPUT` to fail closed:
- mcp refuses side channels it can't screen;
- streaming refuses SDP/WebRTC.

So core **keeps setting it whenever a send or output gate can select the unit**. This doesn't break principle 2: it is core telling a plane that its unit is gated, not a hook talking to a plane.
- The planes' fail-closed behaviour is unchanged.
- Planes still build OUTPUT documents that core no longer reads. Splitting the flag is later cleanup.
- **Taps alone don't set it.** Monitor never causes SDP refusals.

#### Selecting the chain at each call point

Today scope comes from the request stage (`stage.rs:556-610`), and `Selections::unscoped` silently misses member-set gates.

**E1 records the walk's `RoutedScope` when it serves a member**, and carries it into `Follow`, `Relay`, carrier sessions and the unit's output state. Selection then uses:

| Call point | Scope |
|---|---|
| S1, S2, S4 | The attempt's walk and member |
| Output | The unit's walk and served member |
| S3, S5, S6, S7 | The recorded scope of the walk that opened the session or channel. MCP mailbox and held-stream deliveries (`plane-tools/src/session/flows.rs:136-165`) use the scope recorded when the walk served them. |

**No walk scope** applies to pre-walk `write_channels`, emits buffered before the stage, and walkless held streams. There, selection counts **every send/output gate on the seat**, including member-set ones:
- if any gate exists, the content is treated as **"can't run here"**;
- taps are dropped and counted.

A selection error is also treated as "can't run here".

#### Per-call filtering (gates only)

Gates can run at a call point only if all of these hold:
- an invocation exists;
- a unit exists, an admission is pending, or the invocation opens no unit (`PD/port.rs:2329-2334`);
- `hooks_allowed()` holds;
- the session isn't media-owned or a line session;
- selection succeeded.

If they can't run and any gate was selected (or the no-scope rule applies), **core refuses with the fixed text (2.5)**. Taps that can't run are dropped and counted (`busbar_hook_unscreened_total{hook,reason="route"}`).

Send/output gates never raise `ServeError::Invocation` or `HookPrerequisite`. The posture rule never reuses `hooks_run`'s per-authority arms (for example `Authority::Upgrade` at `native_data.rs:410`).

#### Coverage per authority

| Authority | Gates and taps run | Points |
|---|---|---|
| Walk/Billed, including `Admission::PrincipalOnly` (served as Billed, `admission_table.rs:215-224`) and ticket routes when money moves (`:259-268`) | always | S1, S2, S4, S7, output |
| Chain-verified unbilled (`VerifyBy::Chain`, `native_data.rs:406`; minting `R/listener_native_unbilled.rs:180-183`) | always | S1, S2, S4, output; S3, S5, S6, S7 when it opens sessions |
| Upgrade (realtime, Live, Twilio, Sideband), via `data::prepare_for` (`R/listener_native_upgrade.rs:145-158`) | always | S1 (handshake), S5, output on `Msg` |
| Held and carrier sessions | always | S3, S6, S7, output |
| `Admission::Selected` (`native_data.rs:394-397`) | never | — |
| Signed (`R/listener_native_dispatch.rs:570`: no key, unit or invocation) | never | — |
| Public, and unverified unbilled (`hooked: None`, `R/listener_native_unbilled.rs:331,361`) | never | — |
| Optional-auth without a credential | never (decided per request) | — |
| **Operator** (plane admin routes, `RouteClass::Admin`, `admission_table.rs:49,292-301`, served on the admin door, `listener_native_dispatch.rs:571-572`) | **not in scope.** Send and output gates and taps don't apply, and these routes are never refused because of them. | — |
| Media (answer-first walks, `PD/port_serve.rs:624-647`) | never | — |
| Line (`PD/port.rs:1490`) | never | — |

**Mount rule for "never" authorities.** These rules apply to gates only. Taps are skipped there and counted.

| Authority | Which `reject` gates count | When it refuses |
|---|---|---|
| Signed, Selected, Public, unverified unbilled | Gates attached **globally, or to that route's section or instance**. These authorities start no walk, so member-set gates can't reach them (E19). | At mount |
| **Media and line** | **Every gate on the seat**, member-set gates included, because these sessions do walk | At mount. **Line sessions are refused at mount, not at session start.** |
| Optional-auth without a credential | Static rule, as for Signed | Per request |

**Known effect.** A gate attached globally, or to the a2a section or instance, refuses `/a2a/push` and signed webhook routes. Attaching it to member sets avoids this, except on a2a media or line routes. Console previews this (C2, C4).

**Liveness (E17).** Send/output gate and tap calls are allowed **while the unit or invocation is open**. That gives them the media-owned exemption from the request deadline in both branches: after money, and unbilled `before_money` (`native_data.rs:1933-1953`; `request_admission.rs:41-44,69-72`).

**Head wait.** A `whole` hold, and sequential `reject` send gates, count against the listener's head wait (`listener_native_data.rs:1852-1868`; default 300 s, `registry.rs:70`). Answers held past it end as a headless 502. This is documented, and Console shows the request timeout. **Taps never hold anything.**

**Excluded.** These are never gated and never refused.

| Excluded | Why |
|---|---|
| Datagram legs (`port_upstream.rs:1329-1345`) | No gated content. While a gate is present, streaming refuses SDP/WebRTC itself through the gated-unit flag. |
| Recovery polls (`PD/port.rs:1591-1615,1758-1772`) | Discard sink and no caller content |
| Probes (`port_upstream.rs:1562`) and sighting fetches (`port_egress.rs:1110`) | No gated content |
| Plane PUSH (`Intent::Push`/`PushHeld`, `port_intents.rs:1608-1643`), including a2a push | Bodies come from the plane's own state and ids (`plane-agents/src/push.rs:26-29`). **Stated gap:** a plane that copied caller content into a push would bypass gates. |
| ADMIN_TICK emits and catalog listings (`PD/port_channels.rs:14`; `PD/port.rs:2478-2486`) | Plane- or operator-originated, with no caller content |

#### EMIT (no screening needed)

- **Why gates never see EMIT.** EMIT reaches only stdio line carriers (`K/channels/line_carriers.rs:4-7`; `PD/port.rs:73-77,150-152`). Line routes are refused at mount whenever the seat has any send or output gate. So on a gated seat there's no carrier for an EMIT to reach, and gates never need to screen one.
- **Taps.** Taps don't run on line routes ("never" class).
- **Exclusion.** EMIT is listed in the exclusions with this reason.
- **E18 is withdrawn.** Lines are served only by `--stdio` (`crates/busbar/src/main.rs:1800`; `R/off_path/serve_lines.rs:216`). That is the mount site for the line rule (E19). The known effect is that MCP `--stdio` is refused on a seat that has gates.

### 2.2 What a gate or tap sees

**Units of content:**
- Request side: one exchange body, one reassembled whole message, one channel write, or one channel attach.
- Response side:
  - a window's `Body` items, concatenated;
  - each `Msg` gathered up to `MSG_FIN`, bounded by `max_content_bytes`.

  `Head` and `Trailers` are not content.
- **Taps work on a copy-side accumulator, never on the traffic path.**
  - Request side: a tap gets one copy per unit of content, after it is sent.
  - Response side, `Body`: core appends a **copy** of each released `Body` item to a tap buffer. The buffer is cut at `tap_window_bytes` (default 4096) or `tap_window_ms` (default 250), and the copy is drawn from the tap budget. Release is never delayed.
  - Response side, `Msg`: one tap call per `Msg` at `MSG_FIN`.
  - Each tap call also gets `PRIOR_TAIL` (bytes released before this tap window), `S_FINAL` and `S_DEADLINE_MS`.
  - Without a tap budget the copy is dropped and counted.

**`PRIOR_TAIL`.** A new bytes record holding the last `output_overlap_bytes` **already released in the unit**. It runs across windows and forced cuts, holds the released x′, is read-only, and is lent under the same grant and amendment.

**Holdback (gates).**
- `output_holdback_bytes` (engine default 0) keeps the last N bytes **of x′, after the whole chain**, unreleased in each non-final window. They lead the next window's content, so they count once: they enter `PRIOR_TAIL` only when they are released.
- **Several gates:** the unit's holdback is the maximum across its gates, and the unit's byte window is raised to match it (§2.4, "One window per unit").
- **New fact `S_RELEASE_LEN`.** This is the byte offset in the current content where the **held-back tail begins**. Content before it is released after this chain; content from it onward is held for the next window. It is **informational**: block, mask and strip act on all the content, holdback included. For every gate except the last, it is **provisional**, because a later gate's rewrite in the tail moves the final boundary.
  - **Plugins act on every complete finding in the content, the holdback included.** The only deferral is a match that reaches the end of the content in a non-final window and starts in the held-back tail (at or after `S_RELEASE_LEN`), where it may be truncated; one starting earlier is acted on now; the holdback carries it whole into the next window. A finding is counted when it is acted on. `S_RELEASE_LEN` lets plugins see where the release boundary is, for diagnostics.
  - A rewrite that changes length moves the boundary. Core computes the holdback from the final x′.
- **Flushes:** at the unit's `End` and at forced cuts (follow exchange, upgrade commit, `port_upstream.rs:829-835`), the holdback is screened as part of the window and released. The content ceiling is not a flush: nothing held is released there (D3).
- **Sizing.** Holdback is measured in wire bytes. Guardrails set **8 KiB** holdback with **16 KiB** windows, so a split value of up to about 8 KiB of wire bytes is masked whole. That covers about 40–120 characters of streamed SSE text (GUARDRAILS §5).
- **Cost.** Release is delayed by up to the holdback, which is roughly 40 tokens on OpenAI SSE. This applies only to enforce gates.

**Facts:**

| Fact | Source |
|---|---|
| `S_WIRE_FORMAT` (when known) | S1–S4: the attempt's `TargetIn.protocol`. S5–S7: the recorded member protocol. Output: the plane's `ingress` label, threaded from `ran.labels` (E15). |
| `S_CONTENT_TYPE` (existing, 0x116) | The content's content-type: the request, the response head's, or the message's opening exchange's. **Every** response window carries the response head's, not just the first. |
| Path (query removed; request side relative to the member base URL), method | Every call. mcp's session id lives in the query (`plane-tools/src/link.rs:345-366`). The member base can carry secrets. |
| S5/S6/S7: the held exchange's or channel's head path | Messages |
| Response head status | Output windows |
| Message kind (text or binary) | Messages |
| Direction, attempt, member | Every call. **No plane fact:** `S_PLANE` is retired, and the plane is inferred from the format. |
| `S_DEADLINE_MS`, `S_FINAL` (unit `End` seen), `S_RESEND` | `S_RESEND` is set on S1 only when **the same gate actually screened** that content on an earlier attempt |
| **`S_GRANT`** (`ro` or `rw`) | Every gate call. The call point (`POINT_NOTIFY` for taps) tells the plugin whether it's tapping or gating. |

**Formats are decided in the SDK** (§5), never by core.

**Grants widen what's lent.** `prompt: ro` at `send` or `output` lends raw wire bytes. That includes operator system prompts, tool schemas, base64 attachments, member params, the a2a push-callback token (`plane-agents/src/push.rs:20-22`), provider ids, usage, reasoning and signatures.
- The amendment records this as `wire`.
- Headers are never content.
- The plane adds the upstream query string itself. The gate never receives it, because the query is removed from the path fact.

### 2.3 What a gate answers

| Verb | Core does |
|---|---|
| `abstain` | Sends x |
| `rewrite(bytes)` | Sends those bytes exactly. No plane call, no `D_REWRITE_KEY` check and no re-parse. At `STAGE_SEND` and `STAGE_OUTPUT` the `REWRITE` body is wire bytes (E2). **A rewrite from an `ro` gate is a failure, and the gate fails closed.** |
| `reject` | Halt (2.5) |
| anything else | Failure, so the gate fails closed |

- **Order.** Gates run in sequence, in priority order, each seeing the previous x′ (`stage.rs:655-763`). Output gates change from concurrent to sequential.
- **Taps are fire-and-forget.** They use today's bound of 1024 in flight, with drops counted. Their verdicts are ignored.
- **Quarantine.** Instance failures use the existing plugin quarantine (`plugin-loader/src/adapters/hook.rs:166-167`). A quarantined gate fails closed; a quarantined tap is dropped and counted.

### 2.4 Encoding, headers and windows

**Encoding.**
- Non-identity content isn't screened. llm's same-dialect relay copies the far end's `content-encoding` (`wire.rs:69-86`). Caller-compressed request bodies reach S1 compressed.
- **Gates:** fail closed (D12).
- **Taps:** dropped and counted (`encoded`).
- A **206** response is handled the same way (`partial`).

**Request headers (E7b).** If a unit has an `rw` send gate, core strips `content-md5`, `digest`, `content-digest` and `repr-digest` before `send_attempt`.

**Response headers (E7).**
- **When:** the unit has an **`rw` output gate**, and the response has a body (not HEAD, 204, 304 or 206) and is identity-encoded.
- **Stripped:** `content-length`, `etag`, `content-md5`, `digest`, `content-digest` and `repr-digest`.
- **Never stripped:** `content-encoding`, `transfer-encoding` and `content-range`.
- **Released as:** x′ goes out as a single `Body`.
- **Grant rule:** guardrail output instances are `rw` only for mask or strip.

**Windows (gates only; taps never hold).**
- **Cut timing.**
  - New `output_window_ms`, engine default 250 ms, for every output gate. A window is cut at its byte limit or its time limit, whichever comes first.
  - A timer raced against the far-end read fires the time cut.
  - Guardrails set `output_window_bytes: 16384` with `output_holdback_bytes: 8192` (D10). The engine's byte default stays at 4 MiB, and its holdback default is 0.
- **One window per unit.** If any output gate on the unit is `whole`, the unit is `whole`. Otherwise the smallest ms window applies, and the effective byte window is the smallest across the unit's gates, **raised to at least twice the unit's holdback** (even past the 4 MiB per-hook maximum). Every byte cut then releases content, and no gate's holdback shrinks.
  - Example: a gate with a 4 MiB window and a 64 KiB holdback plus a gate with a 16 KiB window and no holdback give a 128 KiB window and a 64 KiB holdback.
  - Hook status reports the effective window and the effective holdback.
- **`whole`** holds to `End`, or to a forced cut (a follow exchange or an upgrade commit, `port_upstream.rs:830-835,1411-1427`), within `max_content_bytes`.
  - When a `whole` hold reaches `max_content_bytes`, an enforce gate **fails closed** with reason `ceiling` (D3). Nothing held is released, so a value that straddles the ceiling never leaks its first part.
  - `PRIOR_TAIL` carries across forced cuts.
  - `S_FINAL` is set only at the unit's `End`.
  - Streaming is lost while `whole` is on.
- **Messages.** A `Msg` is held until `MSG_FIN`, bounded by `max_content_bytes`. A time cut never splits a message.

### 2.5 Halts

**Settlement.**
- Only usage the upstream has reported is charged.
- `releases_request` is unchanged: it needs `!dialled`, `!ledgered` and all-zero amounts (`PD/money.rs:790-795`).
- Core never forces a release.

**Mechanism.**

| Case | Walk returns | Settlement |
|---|---|---|
| **Before release, never dialled** (S1, S4 or S7 when nothing in the walk has been dialled yet; earlier `ATT_DECLINE` attempts don't count) | New `SessionError::GateHalted`, mapped in `PD/port.rs:2715-2847` with outcome `rejected_by_gate` | The refusal-after-money branch (`R/listener_native_data.rs:1897-1927`): `ran=false`, so `refused_unspent`. `walk_ended` closes an unreached run (`PD/port_serve.rs:505`; `port_intents.rs:1405-1409`). |
| **Before release, dialled** (S1 on a later attempt; S2 with nothing released) | A new **`Attempted::GateHalted { last_dialled }`**, which becomes `Ok(Ran{rejected_by_gate})`. `ran.member` is the **last dialled member**, not the current one, and the current member's rehold (`port_upstream.rs:1293-1301`) is released **only when it differs from `last_dialled`** (§7a O15; `ATT_DECLINE` releases no hold, so this is new code). This differs from `Attempted::Blocked`, which treats the current member as served (`PD/port_serve.rs:1075-1098`). | Usage the dialled members actually reported |
| **After release** (S2 released, S3, S5, S6, S7 mid-session, and output) | `Ok(Ran{rejected_by_gate})`. The duplex `Relay` `Err(HookRefused)` is converted to this (`port_duplex.rs:588-595`). | Observed usage |

- `GateHalted` is exempt at all three `failed()` sites (`PD/port_serve.rs:532-536,742-745,825-828`).
- `response_tap(status, gate=true)` fires.

**Rows:**

| Where | Caller gets | Money and state | Plane |
|---|---|---|---|
| S1, S4 or S7 (attach before any session output), never dialled or reached | Refusal at the gate's status, through `render_refusal` | Count released per `releases_request`. Run closed unsent. Hold released with zero usage. The reheld member permit and hold are released by new code (§7a O15; `ATT_DECLINE` itself releases no hold), with no breaker input. The walk ends. | `P_ENDING` with `END_POLICY_BLOCKED`. Returned items are dropped. Intents already applied stand. |
| S1 after a datagram leg | As above | `dial_leg` sets reached but not dialled (`port_upstream.rs:1215`). So the count is still released, but the run isn't closed unsent. | As above |
| S1 on a later attempt, or S2 not yet released | As above | Dialled. `Attempted::GateHalted{last_dialled}`; count kept; observed usage settled; current member's rehold released. | As above |
| S2 already released | Core-only in-stream termination. No `P_ERROR` goes to the plane. | Observed usage | As above |
| S3, S7 mid-session | `policy_end` | Observed usage. No further exchanges. | `END_POLICY_BLOCKED` |
| S5, S6 | The message is dropped, nothing more is relayed, and `policy_end` ends the session (`PD/port_session.rs:1192`) | Observed usage | `END_POLICY_BLOCKED` |

**Notes on halts:**
- A send halt never fails over to another member.
- **Output gate halts behave as they do today.** A late HTTP refusal delivers `P_ERROR` through core's existing refusal path. The hook's x′ and message never reach the plane.
- **Every gate halt uses fixed core text** ("the request was refused by policy"). Validation refuses `expose_message` on send and output gates.
- See D1.

### 2.6 Validation, limits and execution

**Send and output gates.**
- `kind: gate`, with a single phase.
- **`on_error: reject`** is required.
- `prompt: ro` or `rw`, at both send and output.
- `timeout_ms` must be stated.
- `whole` is allowed.
- The output-type requirement, the "no stated OUTPUT" refusal and `allow_unread_output` are removed. Output gates now attach on every plane.

**Send and output taps.**
- `kind: tap`, with a single phase, `send` or `output`.
- `prompt: ro` only (`rw` is refused).
- `timeout_ms` of 1500 ms or less.
- `tap_window_bytes` and `tap_window_ms`. Taps can't use gate windows or `whole`.

**Tap isolation.** Nothing a tap does can make a gate wait or fail.
- **Lane.** Taps get a separate bounded offload lane. A tap worker that times out still holds its tap-lane slot until it returns, but it never holds a gate's slot.
- **Budget.** Taps get a separate fixed budget, `limits.hook_tap_bytes` (default 64 MiB). Gates never borrow from it, and taps never take from `hook_held_bytes`.
- **In-flight bound.** Send and output taps get their **own** in-flight bound (default 1024) and drop counter. They don't share today's global tap bound (`K/hooks/taps.rs:4-36`), so existing request, candidate, routing and response taps are unaffected.
- **Plugin instances.** Validation refuses using one plugin instance for both taps and gates. Quarantine and the watchdog work per instance (`plugin-loader/src/adapters/hook.rs:166-167`; `watchdog.rs:121-143`), so a hanging tap can't quarantine a gate. C2 and C4 always create separate instances.
- **Audit amendments.** A tap's content-read amendment is committed on a **separate, coalesced, lower-priority** path, and the tap gets content only after that commit. Gate amendments keep their own path (`K/audit/amend.rs:50-73`; `call.rs:203-214`). A tap whose amendment fails is dropped.

**Core `busbar_hook_unscreened_total{hook,reason}` reasons.** For gates these are fail-closed causes; for taps they are drop causes.

| Reason | Meaning |
|---|---|
| `encoded` | The content isn't identity-encoded |
| `partial` | 206 partial response |
| `budget` | Held-bytes budget exhausted |
| `ceiling` | Content over `max_content_bytes` or `max_out` |
| `pool` | The offload lane is full |
| `route` | The hook can't run on this route |
| `selection` | Chain selection failed |
| `timeout` | The hook timed out |
| `failed` | The hook call failed |
| `unconfirmed` | The audit amendment failed (`call.rs:203-214`) |
| `binary` | Skipped under `messages: text` |
| `quarantined` | The instance is quarantined |
| `tap_dropped` | A send or output tap's own in-flight bound was full. Today's taps keep `busbar_tap_notifications_dropped_total` (`taps.rs:40`). |

The plugin's own `guardrail_unscreened_total` is separate (§5).

**`max_content_bytes`.**
- Defaults: the body cap for send hooks, 8 MiB for output hooks.
- It is always clamped to the body cap, never refused.
- **E10: `max_out`.**
  - Core knows at bind which instances back send or output definitions. For those instances it raises the kind ceiling of `max_out` to the body cap, and allows exact allocation above 16 MiB (`SDK/host_side/out_bufs.rs:53,57`).
  - Plugins declare `D_MAX_OUT`.
  - An instance without it keeps 1 MiB; larger content then gets `reason="ceiling"`. It isn't refused at bind.

**Held-bytes budget `limits.hook_held_bytes`** (default 256 MiB, D9).
- **Output gates reserve when a window opens.** The reservation covers the unit's effective byte window (§2.4; it includes the effective holdback), or `max_content_bytes` for `whole`, plus the view, plus an answer bound. It's all or nothing; pieces don't add to it as they arrive.
- **Send gates reserve per exchange or message, from actual sizes.** The reservation is x + view + answer bound, where the answer bound is small for `ro` and 2 × x for `rw`, capped at `max_out`. A send point's "window" is its exchange or message.
- **Released when the worker returns.** The reservation and the gate-lane slot are freed when the worker actually returns, not at the deadline (`call.rs:216-219,300-306`).
- **FIFO.** Gate units wait in a FIFO queue, for at most half their deadline. Taps use their own budget (above).
- **Sizing.** At least the number of concurrent gated units × (window or x + view + answer bound), plus the plugin's working memory × gate-lane concurrency (GUARDRAILS §1.1).
- **Refusals.** Sustained overload, or a single reservation larger than the budget, refuses enforce traffic. This is stated.

**Deadlines and execution (E9).** This applies to send/output gates and taps only. Other hooks are unchanged.
- **No 1 s cap.** Maximums are 15 s for gates and 1500 ms for taps.
- **Bind check.** At bind, `timeout_ms` must be below the instance's watchdog hard limit, max(20 × `D_CEILING`, 2 s). Non-blocking ceilings are at least 1 ms. With the default 50 ms ceiling the hard limit is 2 s, so longer timeouts need a higher declared `D_CEILING`.
- **Two dedicated, bounded offload lanes**, both separate from `OffloadWorkers`: one for send/output gates and one for send/output taps.
  - A full gate lane means a gate fails closed (`pool`).
  - A full tap lane means a tap is dropped.
- Plugins check `S_DEADLINE_MS`.
- Tier B plugins use `on_io` and host FETCH. FETCH calls in a step run sequentially (`SDK/host_side/driver.rs:1006-1047`).

**Duplex.**
- `messages: text|all` sets which messages are screened. The default `text` skips binary messages.
- SDK adapters abstain quickly on audio events.
- The CI harness includes a 50 Hz realtime stream.

**Routes that gain only guardrails.**
- **Taps change nothing.**
- **Gates change only:**
  - the mount rule (2.1);
  - the gated-unit flag (`RQ_OUTPUT`) that planes already honour.

**Compatibility.**
- Output gates and `allow_unread_output` are unreleased. CHANGELOG `[1.6.0]` is unreleased, and neither appears in `v1.6.0-dev.1` to `-dev.5`.
- `origin/dev` (22f944723a, a merge of `acb44d85fd`) is preparing rc.1. **Re-check before any rc tag.**

### 2.7 Audit

- **Content-read amendment.** Written once per unit, per hook and per direction, after a durable commit. Content is never lent before that commit. Taps that are lent content are amended the same way.
- **Gate verdicts are aggregated.** Each unit records one aggregate per gate and per point: call count, counts by verdict, the index of the first `Veto` or `Modify`, and HMAC-SHA256 digests of the first modified x and x′.
  - It goes in a **new unit-record `Recipe` V10** (`busbar-kernel-audit/src/{journal.rs:54-60,116-117, recipe.rs:15,241-246, off_path/journal.rs:150,269-283}`), written at unit end. It needs a digest recipe, a journal tag, an `off_path` decoder and `audit_verify` support. V7 to V9 keep verifying.
  - **Unbilled requests** carry it through `HookRecords` into the delivery or refusal record (`record.rs:834-835`; `R/listener_native_delivery.rs:213`).
  - **Digests** use `derived_secret` with the label `busbar/hook-digest/v1` (`sign.rs:182-192`). With no signer they're omitted (`digests: absent`).
- **Taps** produce no verdict record, as today.

### 2.8 Risks

| # | Risk | Mitigation |
|---|---|---|
| R1 | An `rw` send gate controls the upstream bytes completely | Signed plugins only; SDK adapters edit text spans only; HMAC digests; usage is settled from what the provider reports |
| R2 | Earlier stages still see unmasked content | DLP must be a `send` gate |
| R3 | `child_dispatch` allows one child per unit | Guardrails don't use it |
| R4 | Failover repeats findings | Not counted when `S_RESEND` is set |
| R5 | Masked values can't be restored in responses | None. This is a stated gap. |
| R6 | Plugin code decides which variants a gate enforces | Core can't verify that a `reject` comes from an enforcing variant. Mitigations: gates hold only enforcing variants (C2), and the plugin is signed. |

## 3. Engine work items

| ID | Change | Main sites |
|---|---|---|
| E1 | Flag split at every site in the 2.1 table. `RoutedScope` recorded and carried into `Follow`, `Relay`, carriers and output state, with per-call-point selection and the no-scope rule. Line and recovery effects get the seat binder. Per-call filtering. The mount rule, including media/line counting of every seat gate. The gated-unit `RQ_OUTPUT`. Exclusions from definitions, ordering and fallbacks. `HookStage::Send` for gates and taps. Tests per authority and for member-set scope. | 2.1 site table; `PD/port_hooks/stage.rs:548-610`; `PD/port_egress.rs:729-732`; `PD/port_carrier.rs:279-282` |
| E2 | **ABI:** `STAGE_SEND`; facts `S_WIRE_FORMAT`, `S_RESEND`, `S_DEADLINE_MS`, `S_FINAL`, `S_GRANT`, `S_RELEASE_LEN`; plugins declare `POINT_ROUTE` (gates) and/or `POINT_NOTIFY` (taps) in `D_POINTS`, checked at bind (`call.rs:180-182`); `PRIOR_TAIL`; path, method, message-kind and message-head facts; reuse `S_CONTENT_TYPE`; `REWRITE` as wire bytes at the new stages; avoid 0x115 and 0x119; no plane fact; typed SDK | `SDK/kinds/hook.rs:80-82,146-151,187,190-198`; `SDK/typed/hook_adapter.rs` |
| E3 | `Effects::screen_send`, with S1, S2 and S3 placement inside the cut race | `PD/port_upstream.rs:1328-1361,1411-1440`; `PD/port_carrier.rs:613-633` |
| E4 | S4 via the `UpSend` query | `PD/port_egress.rs:1316-1356,1449-1468` |
| E5 | S5, S6 and S7, with member protocol and scope threaded through. Upstream halt = `policy_end`. | `PD/port_duplex.rs:616-636,797-815`; `PD/port_carrier.rs:381-438,530`; `PD/port_serve.rs:967,1006`; `port_intents.rs:1662-1683` |
| E6 | **Output on held bytes:** a sequential chain, `Body` concatenation, `Msg` to FIN, `PRIOR_TAIL` across the unit, holdback, head facts on every window, `S_FINAL`, the unit window rule, the `output_window_ms` timer, failing closed at the content ceiling, OUTPUT-document reading removed | `PD/port_hooks/stage.rs:197-271,494-508`; `PD/port_session.rs:1023-1192`; `PD/port_upstream.rs:823-899` |
| E7 / E7b | Response and request header stripping (2.4) | `PD/port_session.rs:1002-1016`; `PD/far_end.rs:2905-2953` |
| E8 | Halts (2.5): `GateHalted`, the new `Attempted::GateHalted{last_dialled}`, the `Ok(Ran)` conversion, `failed()` exemptions, `response_tap`, member release, fixed text | `PD/port_upstream.rs:1215,1284-1440`; `PD/port.rs:2715-2847`; `PD/port_serve.rs:505,532-536,742-745,825-828,1077-1099,1229-1244`; `port_duplex.rs:588-595`; `R/listener_native_data.rs:1894-1928` |
| E9 | Deadlines, the bind check, the offload lane and quarantine (2.6) | `R/min3_hooks.rs:192,220-225`; `plane_native_hooks.rs:577`; `call.rs:216-219,270-318`; `watchdog.rs:121-133,187-199` |
| E10 | `max_content_bytes`, the `max_out` ceiling for send/output instances, the budget (reserve at window open, FIFO, release on worker return, taps never wait) | `plugin-loader/src/instance.rs:681-687`; `chains.rs:1371-1383`; `adapters/hook.rs:172-207`; `out_bufs.rs:53,57` |
| E11 | Typed SDK `Verdicts::metric(...)` | `SDK/typed/hook_adapter.rs:336-412` |
| E12 | Audit: amendment flag, the `wire` field, Recipe V10, the unbilled path, digests | as 2.7 |
| E13 | **Validation:** send/output gate rules (`on_error: reject` required); send/output tap rules (`ro`, no gate windows, `tap_window_bytes`, `tap_window_ms`, `limits.hook_tap_bytes`, at most 1500 ms, no windows); keys `max_content_bytes`, `output_overlap_bytes`, `output_holdback_bytes`, `output_window_ms`, `messages` and `limits.hook_held_bytes`; **`output_holdback_bytes` < `output_window_bytes`** per hook (refused otherwise), and across a unit's gates the effective window is raised to at least twice the effective holdback (§2.4); `whole`; `allow_unread_output` removed; `expose_message` refused; admin hook-write validation; diagnostic codes | `K/config/hooks.rs`; `K/config_validate/mod.rs:819-873`; `K/config/min3.rs:137,165-194`; `busbar-core-admin/src/v1/service.rs:860-864` |
| E14 | View construction for byte content | `PD/port_hooks/call.rs:186-199,491-504` |
| E15 | Thread `ingress` into `Effects` | `PD/port_serve.rs:962` |
| E16 | Docs and changelog | `docs/hooks.md`, `CHANGELOG.md` |
| E17 | Liveness exemption in both branches | `native_data.rs:1933-1953`; `request_admission.rs:41-44,69-72` |
| E18 | **Withdrawn.** EMIT reaches only stdio line carriers, which are refused on gated seats (2.1). | — |
| E19 | Static mount rule (2.1) and the preview data | `PD/native_hook_bindings.rs:127-146`; `plane_native_hooks.rs:300-323,444-450`; `native_data.rs:338-340` |
| E20 | **Send/output taps, isolated from gates.** A copy-side accumulator (`tap_window_bytes` / `tap_window_ms`, plus `PRIOR_TAIL`, `S_FINAL`, `S_DEADLINE_MS`). Own lane, own budget (`limits.hook_tap_bytes`), own in-flight bound and drop counter. Validation keeps tap and gate instances separate. Tap amendments are coalesced at lower priority. Copies are refcounted, not memcpy'd. | `K/hooks/taps.rs`; `stage.rs:395-412`; `K/audit/amend.rs:50-73`; `port_egress.rs:1343-1347` |

## 4. Plane work

None.
- The format comes from facts plus SDK detection.
- Planes keep their existing fail-closed behaviour under the gated-unit flag.
- Retiring the now-unread OUTPUT documents is later cleanup.

## 5. What a guardrail plugin must do

GUARDRAILS.md specifies the catalogue. Any send or output plugin must:

1. **Formats.**
   - Detect the format from `S_WIRE_FORMAT`, falling back to path, method and `S_CONTENT_TYPE`.
   - **As a gate:** reject an unadapted text format, and abstain on binary content (opaque parts follow the plugin's `opaque` setting).
   - **As a tap:** count only.
   - Edit text spans only, never structure.
   - Never edit signed spans.
   - **Length-prefixed formats** (a2a gRPC): edit only whole frames that are in the current window, and re-frame them.
2. **Gate versus tap.**
   - The call point (`POINT_NOTIFY` for a tap) and `S_GRANT` tell the plugin its role.
   - It returns `reject` or `rewrite` only as a gate, and `rewrite` only with `rw`.
3. **Deadlines.**
   - Check `S_DEADLINE_MS`.
   - Declare `D_CEILING` and `D_MAX_OUT`.
   - Network I/O goes through host FETCH on `on_io`.
4. **Windows.**
   - Use `PRIOR_TAIL` and the holdback.
   - Act on every complete finding; defer only a match that reaches the end of a non-final window's content and starts in the held-back tail (at or after `S_RELEASE_LEN`); count findings when they are acted on.
5. **Metrics.**
   - The plugin's own `guardrail_unscreened_total`, separate from core's.
   - 8 keys and 256 label sets per metric per instance; label values are at most 64 bytes (`busbar-ports/src/metric.rs:34-38`).

**Format adapters required**, owned by the guardrail SDK:

| Family | Formats |
|---|---|
| LLM | openai chat, responses, embeddings; anthropic messages; gemini; bedrock converse and invoke; cohere; ag-ui; ui-message-stream; batch JSONL; `multipart/form-data` text parts |
| MCP | JSON-RPC over HTTP and SSE |
| A2A | JSON-RPC v0.3 and v1.0, HTTP+JSON, gRPC (uncompressed), ag-ui |
| Other | decisions, OpenAI realtime WebSocket, gemini-live, twilio-media-streams (text events only) |

Planned: a test-kit assertion verifying that every format word a plane declares has a registered adapter
(several formats listed above, including `ui-message-stream` and `gemini-live`, are not yet implemented in
the adapter registry).

## 6. Console work

| ID | Change |
|---|---|
| C1 | **Catalogue and delivery.** Guardrail category. Licensed delivery for Tier B: `console/src/api_v1/admin_proxy/plugins/catalog.rs:22-25` has only `Delivery { Public }`. Re-enable store install: `spa/.../compatibility.ts:38-41` never returns `compatible`. |
| C2 | **"Add guardrail".**<br>• Schema form.<br>• **Taps:** monitor guardrails, plus log and alert actions, always go into **send and output taps** (`ro`, ≤ 1500 ms, tap windows).<br>• **Gates:** only variants that enforce block, mask or strip go into **send and output gates** (`on_error: reject`, grant per GUARDRAILS §1.1). Gate windows are 16 KiB with an 8 KiB holdback, 250 ms and a 16 KiB overlap; `whole` is optional.<br>• **Separate instances:** taps and gates are always separate plugin instances.<br>• **Timeout cap:** 9.5 s (the bind check needs it strictly below the 10 s hard limit that a 500 ms `D_CEILING` gives). At the default ceiling the hard limit is 2 s.<br>• **Preview before applying:** routes that would be refused (mount rule), scopes that would lose streaming, the request timeout, and endpoints with no adapter.<br>• Built on `PluginInstanceForm`, `SchemaForm` and approval. |
| C3 | Attachment editor with position. The backend exists. |
| C4 | **What needs make-before-break.** Moving a guardrail between monitor and enforce, or changing a gate's grant (`ro` ↔ `rw`, for example enabling mask on an `ro` gate), touches immutable fields: kind and `prompt`. Console works out the grant from the settings and refuses mask or strip settings on an `ro` instance. **Make-before-break:**<br>1. Register the new hook with its full settings, `on_error`, timeout and windows in one PUT.<br>2. Attach it at the old position.<br>3. Detach and delete the old hook.<br>The three steps are **approved together as one bundle**, so no hook is left orphaned. A stable `guardrail` label on metrics survives the hook-name change, so C5 series and alert filters keep working. While both hooks are live, findings are double-counted, and Console labels that period.<br>**Other changes** that don't change the kind or grant are one PUT.<br>Depends on C8. |
| C5 | **Alerts through metrics. Hard prerequisite.**<br>(a) The engine agent keeps labelled series. Today it keeps only `MAX_HOOK_METRICS = 64` and the first sample per name (`console-engine-agent telemetry/state.rs:352-360`), and only `MAX_ITEMS = 64` hooks (`state.rs:20`). The comment at `state.rs:17` is stale. Frames already split at 256 samples or 56 KiB (`state.rs:503-545`). Size ingest from GUARDRAILS §6.<br>(b) Metric rules pass a label filter (`alerts.rs:1415`).<br>(c) Picker entries.<br>(d) Guardrails widget.<br>(e) Confirm direct-engine ingestion. |
| C6 | Packs: selected in Console, with the data in the plugin |
| C7 | Entitlements: fleet push needs `limits.plugin_push` (Pro); Tier B by SKU |
| C8 | **SPA types.**<br>• `HookStage` gains `send` and `output`, for both gates and taps.<br>• `HookWrite` gains `max_content_bytes`, `messages`, `output_overlap_bytes`, `output_holdback_bytes`, `output_window_bytes` (including `whole`) and `output_window_ms`.<br>• Regenerate the wire types.<br>• Show per-route coverage and the mount-rule effects, including a2a push and signed webhooks. |

## 7. Owner decisions (recommended default in bold)

- **D1.** Gate halt rendering: **the plane-rendered dialect error, with fixed core text.**
- **D2.** Strict masking: **`whole`, which turns off streaming for the whole unit.**
- **D3.** Content ceiling: **the body cap for send hooks and 8 MiB for output hooks, clamped. Gates fail closed above it; taps drop.**
- **D4.** `rw` at send: **trust signed hooks, plus SDK structural invariance and HMAC digests.**
- **D5.** A request halt never fails over to another member: **yes.**
- **D6.** Deadlines: **15 s for gates, 1500 ms for taps, checked at bind against the watchdog, on a dedicated lane.**
- **D7.** Free plan: are Tier A guardrails allowed on a single engine without push?
- **D8.** Where this design lives.
- **D9.** Budget: **256 MiB, reserved per window, FIFO, with taps never waiting.**
- **D10.** Guardrail gate windows: **16 KiB or 250 ms, with a 16 KiB overlap and an 8 KiB holdback.** That is about 40 tokens of streaming delay on OpenAI SSE, and it applies to enforce gates only. Taps: 4 KiB or 250 ms copy windows.
- **D11.** **Mount rule, static per route.**
  - Signed, Selected, Public and unverified-unbilled routes count gates that are global, section or instance gates.
  - Media and line routes count every gate on the seat.
  - Taps are never refused.
  - **Known effect:** a2a push and signed webhooks.
- **D12.** Compressed bodies: **gates refuse them; taps drop them.**
- **D13 (new).** **Monitor (and log or alert actions) runs as taps. Enforce (block, mask, strip) runs as gates. Taps are fully isolated from gates.** A mode switch is make-before-break.

## 7a. Open issues for the build (implementation-level)

Each of these is settled during implementation, with a failing test committed first (red) and then the fix (green) in CI. None of them changes the design.

**S7 (channel attach)**
- **O1.** `ChannelAttach` has no body (`port_channels.rs:103-113`), and headers are never content. Define exactly what S7 screens: the head path only, or nothing; if nothing, move S7 to the exclusions.
- **O2.** Define the halt row for an attach made inside a walk after the dial.

**Carriers, planes and projections**
- **O3.** Exclude rendezvous media frames (`MSG_FLUSH`, `MSG_PACED`; `port_carrier.rs:398-409`) from S6.
- **O4.** Add a2a to the `RQ_OUTPUT` users (`plane-agents/src/session.rs:620,840,1216`). Its `R_POLICY` refusals on streaming operations are rendered as `unsupported_operation` (`:1880-1888`), which changes how a gate halt looks (D1). llm also builds OUTPUT documents under that flag.
- **O5.** **Stated gap:** monitor taps on realtime voice see audio only. Taps don't set `RQ_OUTPUT`, so streaming doesn't turn on output transcription (`plane-streams/src/plane.rs:1671,1816`).
- **O6.** `RQ_PROJECT` must also be set for `user`-granted send/output hooks: `request_hooks || any user-granted hook || keeps_end_user` (`PD/port.rs:2417-2427`).

**Plugin instances and bind checks**
- **O7.** An instance with no `D_MAX_OUT` gets the kind ceiling, not 1 MiB (`plugin-loader/src/chains.rs:1373-1383`). When E10 raises that ceiling, require `D_MAX_OUT` from send/output plugins.
  - `max_out` is fixed when the instance opens, so a send gate added later through admin needs the instance reopened.
  - Sync call args and out buffers (`adapters/hook.rs:170-180`) count toward the budget.
- **O8.** Validate at bind that a send/output plugin declares the `D_POINTS` its role needs.

**Halts and refusal rendering**
- **O9.** The S2-released row uses core-only termination, but an output-gate halt after release still sends `P_ERROR` through the existing refusal path (`port_upstream.rs:893-897`). Keep both as specified, and test that the hook's text never reaches the plane.
- **O10.** The citation `record.rs:834-835` for `HookRecords` is wrong; correct it during E12.

**Housekeeping**
- **O11.** Check the compatibility claim again before any rc tag.

**Added after the final audit:**
- **O16. Chain order.** Console orders `busbar-guardrails` gates **last** in a unit's chain. Otherwise a later rewriting gate could grow the tail and move an unfinished match into the released part. If an operator places one earlier, a warning is raised.
- **O12. Tap audit amendments share the node journal.** `NodeAmendments` is one chain for the whole node, and every commit stages against one pending budget (`busbar-kernel-audit/src/amend.rs:560-571,656-740`; `crates/busbar/src/root/durability/amend.rs:291-322`; `persistence/journal/runtime.rs:839-870`). So tap amendments must be admitted only within a **capped share** of that budget and refused first, which drops the tap as `unconfirmed`. The §2.6 citation is corrected at the same time.
- **O13. Output taps need a grant taken when the copy is made**, as today's taps do with `offload_granted_hook` (`call.rs:~300`). Otherwise the last tap window, cut at `End`, would find the unit already closed.
- **O14. The rule that taps and gates use separate instances covers every gate kind**, request-stage gates included. Quarantine is per instance.
- **O15. Settlement for a dialled halt.** Usage is priced with `served()` under the lane of `last_dialled`. The rehold and permit are undone **only when the current member isn't `last_dialled`**. The breaker gets no failure input. `ATT_DECLINE` itself releases no hold (`port_upstream.rs:1316-1323`; `port_admission.rs:225-240`), so this is new code.

## 8. Drift found (separate fixes)

- `docs/hooks.md:213` says no standard plane declares output; three do: llm `describe.rs:569`, mcp `describe.rs:286` and streaming `plane.rs:1204`.
- `docs/hooks.md:358` says there's no size ceiling; there is a 1 MiB view buffer.
- Pro limits disagree: `website/src/data/console-plans.json:43-45` says 50 and 50, while Console `licensing_kernel.rs:108,110` says 10 and 10.
