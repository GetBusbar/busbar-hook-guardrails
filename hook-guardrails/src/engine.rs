// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine: one [`Guardrails`] per instance, one [`Guardrails::screen`] per send or output call.

use std::collections::{BTreeMap, HashMap};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::adapters::{self, Cx, Parsed};
use crate::compile::{compile, Compiled};
use crate::def::{Definition, PackDef};
use crate::framing::{media_type, Framing};
use crate::modules::{CallCx, ModuleOutcome, Sha256Fn};
use crate::registry;
use crate::rewrite::{self, Edits, Op};
use crate::scan::{
    scan_stream_with_whole_and_modules, Finding, ModuleError, ModuleErrorKind,
    Scratch as ScanScratch, StreamJob,
};
use crate::settings::{
    BlockScope, Opaque, Scope, Settings, SignedFinding, SplitFinding, UnsupportedFormat,
};
use crate::types::{Action, Direction, Grant, MessageKind, Role, SpanKind};
use crate::verdict::{Count, Decision, FailReason, Metric, RejectReason, Unscreened, Verdict};
use crate::view::{Enc, RawPiece, Stream};

/// Core retains this many released wire bytes in PRIOR_TAIL (GUARDRAILS §5, DESIGN D10).
const PRIOR_TAIL_BYTES: usize = 16 * 1024;

/// Whether the host can identify a document tail that still starts at byte zero.
/// This matters before the first release, when the current tail is empty either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentReplay {
    /// The host reports the origin of subsequent tails via [`Input::tail_at_start`].
    Supported,
    /// Subsequent nonempty tails can only be scanned as raw text.
    Unavailable,
}

/// Metadata hints supplied by the engine (`P_FIELD`). Only what screening reads is kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EngineMeta<'a> {
    /// Plane kind/term hint (e.g. `models`, `tools`, `agents`, `decisions`, `streams`): picks the adapter when the
    /// wire format alone does not.
    pub plane: &'a str,
}

/// One call's input: the wire bytes and core's facts (DESIGN §2.2).
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// The content (x).
    pub bytes: &'a [u8],
    /// `send` or `output`.
    pub direction: Direction,
    /// Gate (inline) or tap (audit-only observer).
    pub role: Role,
    /// `S_GRANT`.
    pub grant: Grant,
    /// `S_WIRE_FORMAT`.
    pub wire_format: &'a str,
    /// `S_CONTENT_TYPE`.
    pub content_type: &'a str,
    /// The request path.
    pub path: &'a str,
    /// `PRIOR_TAIL`: bytes already released in this unit (read-only).
    pub prior_tail: &'a [u8],
    /// `PRIOR_TAIL` starts at the unit's first byte: everything released in the unit so far is in it (core's
    /// released total is at most the tail's length). A continued stream is then reparsed from its start. `false`
    /// when unknown: the tail is then resynced at its first event or element boundary.
    pub tail_at_start: bool,
    /// `S_RELEASE_LEN`: where the held-back tail begins (`None`: no holdback).
    pub release_len: Option<usize>,
    /// `S_FINAL`.
    pub is_final: bool,
    /// From `S_DEADLINE_MS`.
    pub deadline: Option<Instant>,
    /// Optional framed message kind from `S_MESSAGE_KIND` (`Text` or `Binary`).
    pub message_kind: Option<MessageKind>,
    /// Engine-supplied metadata hints (`P_FIELD`).
    pub meta: EngineMeta<'a>,
}

impl Input<'_> {
    /// The deadline `S_DEADLINE_MS` states: `ms` milliseconds from this one clock reading, taken once per call and
    /// passed down (`None` when it does not fit an `Instant`).
    pub fn deadline_in_ms(ms: u64) -> Option<Instant> {
        Instant::now().checked_add(Duration::from_millis(ms))
    }
}

/// Reusable per-worker buffers.
#[derive(Default)]
pub struct Scratch {
    scan: ScanScratch,
    findings: Vec<Finding>,
    errors: Vec<ModuleError>,
    buf: Vec<u8>,
}

/// An opened instance.
pub struct Guardrails {
    defs: &'static [Definition],
    settings: Settings,
    pack: Option<PackDef>,
    scope: Scope,
    compiled: [OnceLock<Result<Compiled, String>>; 2],
}

fn slot(dir: Direction) -> usize {
    match dir {
        Direction::Send => 0,
        Direction::Output => 1,
    }
}

impl Guardrails {
    /// Open from the settings document.
    ///
    /// Every pattern, validator, and module named is compiled eagerly for both directions (`send` and `output`)
    /// so a bad setting fails at open, never on traffic. Actions are `audit`, `mask`, `strip`, `block` (plus
    /// `off` to disable); execution role (`tap` = audit-only vs `gate` = inline) comes from how Busbar mounts
    /// the hook.
    pub fn open(settings_json: &[u8]) -> Result<Guardrails, String> {
        let settings = Settings::parse(settings_json)?;
        let cat = registry::catalogue()?;
        settings.check(&cat.definitions)?;
        let pack = match &settings.pack {
            None => None,
            Some(id) => Some(
                cat.packs
                    .iter()
                    .find(|p| p.id == *id)
                    .cloned()
                    .ok_or_else(|| format!("settings: unknown pack {id}"))?,
            ),
        };
        let scope = Scope::resolve(&settings.scope, pack.as_ref().map(|p| &p.settings));
        let g = Guardrails {
            defs: &cat.definitions,
            settings,
            pack,
            scope,
            compiled: Default::default(),
        };
        for dir in [Direction::Send, Direction::Output] {
            g.compiled_for(dir).map_err(Clone::clone)?;
        }
        Ok(g)
    }

    fn compiled_for(&self, dir: Direction) -> Result<&Compiled, &String> {
        self.compiled[slot(dir)]
            .get_or_init(|| {
                compile(
                    self.defs,
                    &self.settings,
                    self.pack.as_ref(),
                    &self.scope,
                    dir,
                )
            })
            .as_ref()
    }

    /// Resolved scope settings.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// Screen one call.
    pub fn screen(&self, input: &Input<'_>, scratch: &mut Scratch) -> Verdict {
        self.screen_with_sha256(input, scratch, None)
    }

    /// Screen one call with a host-supplied FIPS SHA-256 digester (used for `injection.tool-description` pinning).
    pub fn screen_with_sha256(
        &self,
        input: &Input<'_>,
        scratch: &mut Scratch,
        sha256: Option<Sha256Fn<'_>>,
    ) -> Verdict {
        self.screen_with_host(input, scratch, sha256, DocumentReplay::Supported)
    }

    /// Screen with the host's digest service and document replay capability.
    pub fn screen_with_host(
        &self,
        input: &Input<'_>,
        scratch: &mut Scratch,
        sha256: Option<Sha256Fn<'_>>,
        document_replay: DocumentReplay,
    ) -> Verdict {
        let mut counts = Vec::new();
        let decision = match self.compiled_for(input.direction) {
            Ok(c) => self.screen_with(c, input, sha256, document_replay, scratch, &mut counts),
            Err(_) => {
                counts.push(Count {
                    metric: Metric::Unscreened(Unscreened::ModuleError),
                    guardrail: None,
                    direction: input.direction,
                });
                Decision::Fail(FailReason::Malformed)
            }
        };
        let decision = match (input.role, decision) {
            // A tap never changes traffic.
            (Role::Tap, _) => Decision::Abstain,
            (Role::Gate, d) => d,
        };
        if scratch.findings.capacity() > 4096 {
            scratch.findings.clear();
            scratch.findings.shrink_to(1024);
        }
        if scratch.errors.capacity() > 256 {
            scratch.errors.clear();
            scratch.errors.shrink_to(64);
        }
        if !scratch.buf.is_empty() {
            scratch.buf.fill(0);
            std::hint::black_box(scratch.buf.as_slice());
            scratch.buf.clear();
        }
        if scratch.buf.capacity() > 64 * 1024 {
            scratch.buf = Vec::new();
        }
        scratch.scan.shrink();
        Verdict { decision, counts }
    }

    fn screen_with(
        &self,
        c: &Compiled,
        input: &Input<'_>,
        sha256: Option<Sha256Fn<'_>>,
        document_replay: DocumentReplay,
        scratch: &mut Scratch,
        counts: &mut Vec<Count>,
    ) -> Decision {
        let dir = input.direction;
        let gate = input.role == Role::Gate;
        let count = |counts: &mut Vec<Count>, metric: Metric, g: Option<&Arc<str>>| {
            counts.push(Count {
                metric,
                guardrail: g.cloned(),
                direction: dir,
            })
        };
        let expired = || input.deadline.is_some_and(|d| Instant::now() >= d);
        let timed_out = |counts: &mut Vec<Count>| {
            count(counts, Metric::Unscreened(Unscreened::Deadline), None);
            if gate {
                Decision::Fail(FailReason::Deadline)
            } else {
                Decision::Abstain
            }
        };
        let refuse_logprobs = gate && self.scope.refuse_logprobs;
        let reject_opaque = gate && self.scope.opaque == Opaque::Reject;
        let reject_unsupported = gate && self.scope.unsupported_format == UnsupportedFormat::Reject;
        // These settings hold for every direction, also one no rule applies to.
        if c.is_empty() && !refuse_logprobs && !reject_opaque && !reject_unsupported {
            return Decision::Abstain;
        }
        // An empty window has nothing new to screen, except a tap's final window: a match it deferred at the end
        // of the previous window is counted from PRIOR_TAIL now.
        if input.bytes.is_empty() && (gate || !input.is_final || input.prior_tail.is_empty()) {
            return Decision::Abstain;
        }

        // Explicit binary frame (e.g. WebRTC audio, binary WS message): apply opaque policy without parsing,
        // unless the bytes are a UTF-8 JSON payload (a caller sending JSON events in binary WS frames is
        // screened like text).
        let binary_json = input.message_kind == Some(MessageKind::Binary)
            && !input
                .content_type
                .eq_ignore_ascii_case("application/octet-stream")
            && std::str::from_utf8(input.bytes)
                .is_ok_and(|s| matches!(s.trim_start().as_bytes().first(), Some(b'{' | b'[')));
        if input.message_kind == Some(MessageKind::Binary) && !binary_json {
            count(counts, Metric::Unscreened(Unscreened::Binary), None);
            return if reject_opaque {
                Decision::Reject(RejectReason::Opaque)
            } else {
                Decision::Abstain
            };
        }

        // Adapter.
        let mut text_fallback = false;
        let adapter = match adapters::for_direction_and_context(
            dir,
            input.wire_format,
            input.path,
            input.content_type,
            input.meta.plane,
        ) {
            Some(a) => a,
            None => {
                // A frame the host states is text is text, whatever its content type says.
                if input.message_kind != Some(MessageKind::Text) && !is_textual(input.content_type)
                {
                    count(counts, Metric::Unscreened(Unscreened::Binary), None);
                    return if reject_opaque {
                        Decision::Reject(RejectReason::Opaque)
                    } else {
                        Decision::Abstain
                    };
                }
                match self.scope.unsupported_format {
                    UnsupportedFormat::Text => {
                        text_fallback = true;
                        &adapters::text::ADAPTER
                    }
                    UnsupportedFormat::Pass => {
                        count(counts, Metric::Unscreened(Unscreened::UnknownFormat), None);
                        return Decision::Abstain;
                    }
                    UnsupportedFormat::Reject => {
                        count(counts, Metric::Unscreened(Unscreened::UnknownFormat), None);
                        return if gate {
                            Decision::Reject(RejectReason::UnknownFormat)
                        } else {
                            Decision::Abstain
                        };
                    }
                }
            }
        };
        if c.is_empty() && !refuse_logprobs && !reject_opaque {
            return Decision::Abstain;
        }

        // The streams may start mid-response: the unit's start is not in the parse buffer. When core states the
        // tail starts at the unit's first byte, the whole unit is reparsed and nothing before it is unseen.
        let continued = !input.prior_tail.is_empty() && !input.tail_at_start;
        // The call context; `prefix_len` is set once the parse buffer is built below.
        let probe = Cx {
            direction: dir,
            path: input.path,
            content_type: input.content_type,
            prefix_len: 0,
            continued,
            is_final: input.is_final,
        };
        let framing = match Framing::detect(
            input.content_type,
            input.path,
            input.bytes,
            input.prior_tail,
        ) {
            // A request body is never an AWS event stream or SSE stream (every adapter parses a send body as
            // JSON): a caller-supplied streaming content type must not bypass send-direction parsing.
            Framing::EventStream | Framing::Sse if dir == Direction::Send => Framing::Document,
            // The Bedrock adapter also recognises an unlabelled output event stream by its first bytes. A first
            // window that can't start a JSON body is framed as the adapter reads it, so edits rebuild the frames.
            Framing::Document
                if dir == Direction::Output
                    && adapter.name() == "bedrock"
                    && input.prior_tail.is_empty()
                    && input
                        .bytes
                        .first()
                        .is_some_and(|&b| !matches!(b, b'{' | b' ' | b'\t' | b'\n' | b'\r')) =>
            {
                Framing::EventStream
            }
            f => f,
        };
        let doc_with_tail = !framing.resyncs() && !input.prior_tail.is_empty();
        // When `tail_at_start` is true, `prior_tail + bytes` begins at byte 0 of the document and can be
        // parsed structurally; only a mid-document continuation (`!tail_at_start`) degrades to raw text.
        let continued_doc = doc_with_tail && !input.tail_at_start;
        let mut sse_tap_fallback = None;
        // Where the leading fragment of an event (element) whose start is lost ends in the parse buffer. The adapter
        // reads what follows it.
        let mut fragment: Option<usize> = None;
        // Parse buffer: PRIOR_TAIL is prepended as read-only context: for SSE and JSON-array streams from the start
        // of the event (element) this window continues, for an AWS event stream and a document the whole tail.
        let resync = if framing.resyncs() && !input.prior_tail.is_empty() {
            framing.resync_point(input.prior_tail, input.tail_at_start)
        } else {
            None
        };
        let (mut buf, mut prefix_len): (&[u8], usize) =
            if gate && framing.resyncs() && !input.prior_tail.is_empty() && resync.is_none() {
                scratch.buf.clear();
                scratch.buf.extend_from_slice(input.prior_tail);
                scratch.buf.extend_from_slice(input.bytes);
                let from = input.prior_tail.len();
                if !framing.opens(&scratch.buf) {
                    // The start of the event (element) this window continues is no longer in PRIOR_TAIL, so the
                    // window's leading fragment can't be followed structurally (GUARDRAILS §11a O22).
                    count(counts, Metric::Unscreened(Unscreened::ShortTail), None);
                    fragment = Some(framing.boundary_after(&scratch.buf, from));
                }
                (&scratch.buf, from)
            } else if framing.resyncs() && !input.prior_tail.is_empty() {
                let mut r = resync.unwrap_or_else(|| {
                    // A tap skips the fragment.
                    count(counts, Metric::Unscreened(Unscreened::ShortTail), None);
                    input.prior_tail.len()
                });
                // A tap may need the first delta even when the tail also holds
                // part of the next event. Try a plausible field start, keeping
                // the proven boundary in case the leading field is a fragment.
                if !gate
                    && framing == Framing::Sse
                    && !input.tail_at_start
                    && looks_like_sse_start(input.prior_tail)
                {
                    sse_tap_fallback = Some(r);
                    r = 0;
                }
                let pre = &input.prior_tail[r..];
                scratch.buf.clear();
                scratch.buf.extend_from_slice(pre);
                scratch.buf.extend_from_slice(input.bytes);
                (&scratch.buf, pre.len())
            } else if doc_with_tail {
                // A document's tail is prepended as read-only context: when `tail_at_start` is true the adapter
                // reparses the document structurally from byte 0; otherwise it is scanned as raw text so a value
                // split across the window boundary is seen whole through PRIOR_TAIL (GUARDRAILS §2, §5).
                scratch.buf.clear();
                scratch.buf.extend_from_slice(input.prior_tail);
                scratch.buf.extend_from_slice(input.bytes);
                (&scratch.buf, input.prior_tail.len())
            } else {
                (input.bytes, 0)
            };
        let mut cx = Cx {
            prefix_len,
            ..probe
        };
        let mut parsed = Parsed::default();
        let raw_kind = match dir {
            Direction::Send => SpanKind::User,
            Direction::Output => SpanKind::Assistant,
        };
        // `unsupported_format: text` over a JSON document: still text, but its escapes are read and its edits keep
        // it valid JSON.
        let json_text = text_fallback
            && framing == Framing::Document
            && json_document(input.content_type, buf, continued_doc);
        // What no adapter follows, scanned as text (the tail as released context): a document continued from the
        // previous window, or the rest of an event whose start is lost. Plain text loses nothing; JSON can't be
        // followed structurally there (degraded).
        let raw_end = if continued_doc || json_text {
            Some(buf.len())
        } else {
            // An empty rest is an event that was released whole.
            fragment.filter(|&end| !buf[prefix_len..end].iter().all(u8::is_ascii_whitespace))
        };
        let raw_is_json = json_text || adapter.name() != "text";
        // The adapter's part of the buffer starts here.
        let body_at = fragment.unwrap_or(0);
        if raw_end.is_some() && adapter.name() != "text" {
            count(counts, Metric::Unscreened(Unscreened::Degraded), None);
            // Without an adapter parse, logprobs and opaque parts go unseen: a gate told to refuse them
            // cannot tell whether the window holds any, so it fails closed.
            if gate
                && (refuse_logprobs
                    || reject_opaque
                    || degraded_blocks_enforcing(c, dir, raw_kind, input.path))
            {
                return Decision::Fail(FailReason::Malformed);
            }
        }
        if !continued_doc && !json_text && body_at < buf.len() {
            cx.prefix_len = prefix_len.saturating_sub(body_at);
            let mut parse_err = adapter
                .parse_for_role(&buf[body_at..], &cx, &mut parsed, input.role)
                .is_err()
                || parsed.malformed_text
                || (input.is_final && parsed.truncated);
            if let Some(boundary) = sse_tap_fallback.filter(|_| parse_err) {
                parsed = Parsed::default();
                buf = &buf[boundary..];
                prefix_len -= boundary;
                cx.prefix_len = prefix_len;
                parse_err = adapter.parse(buf, &cx, &mut parsed).is_err()
                    || parsed.malformed_text
                    || (input.is_final && parsed.truncated);
            }
            if parse_err {
                count(counts, Metric::Unscreened(Unscreened::UnknownFormat), None);
                return if gate {
                    Decision::Fail(FailReason::Malformed)
                } else {
                    Decision::Abstain
                };
            }
            if body_at > 0 {
                shift(&mut parsed.streams, body_at);
            }
        }
        if let Some(end) = raw_end {
            parsed.degraded = adapter.name() != "text";
            // The fragment ends with its event; a document goes on until the last window.
            let open = !input.is_final && end == buf.len();
            let raw_signed = continued_doc
                && (matches!(
                    adapter.name(),
                    "anthropic" | "bedrock" | "gemini" | "openai_responses"
                ) || has_signed_marker(buf));
            parsed.streams.push(if raw_is_json {
                json_window(&buf[..end], raw_kind, open, raw_signed)
            } else {
                raw_window(&buf[..end], prefix_len, raw_kind, open)
            });
        }

        if refuse_logprobs
            && ((dir == Direction::Send && parsed.wants_logprobs)
                || (dir == Direction::Output
                    && (parsed.has_logprobs || parsed.streams.iter().any(|st| st.tap_only))))
        {
            return Decision::Reject(RejectReason::Logprobs);
        }
        let release_len = input.release_len.unwrap_or(input.bytes.len());
        let holdback_follows = release_len < input.bytes.len() && !input.is_final;
        let binary = if reject_opaque || !holdback_follows || parsed.opaque_parts == 0 {
            parsed.opaque_parts
        } else if release_len == 0 {
            0
        } else if framing == Framing::Document
            && (document_replay == DocumentReplay::Unavailable
                || prefix_len + release_len > PRIOR_TAIL_BYTES)
        {
            // Even a replay-capable host loses structural parsing once byte zero falls out of the tail.
            parsed.opaque_parts
        } else {
            // Count only parts the next window won't see as new. Reuse each adapter's
            // replay boundary on the same bytes so a cut inside a JSON field or a base64
            // quantum can't change how the part is classified. This pass is for metrics only.
            let replay = Cx {
                prefix_len: (prefix_len + release_len).saturating_sub(body_at),
                ..cx
            };
            let mut held = Parsed::default();
            match adapter.parse_for_role(&buf[body_at..], &replay, &mut held, input.role) {
                Ok(()) => parsed.opaque_parts.saturating_sub(held.opaque_parts),
                Err(_) => parsed.opaque_parts,
            }
        };
        for _ in 0..binary {
            count(counts, Metric::Unscreened(Unscreened::Binary), None);
        }
        if reject_opaque && parsed.opaque_parts > 0 {
            return Decision::Reject(RejectReason::Opaque);
        }

        // Check whole-unit delivery eligibility before invoking per-stream or whole-call modules so
        // partial/continued windows never emit misleading monitoring or would-block counts for ineligible
        // modules, and enforcing gates fail closed immediately.
        let is_whole = input.is_final && input.prior_tail.is_empty();
        if !is_whole {
            for cm in &c.modules {
                if input.deadline.is_some_and(|d| Instant::now() >= d) {
                    count(counts, Metric::Unscreened(Unscreened::Deadline), None);
                    if gate {
                        return Decision::Fail(FailReason::Deadline);
                    }
                    return Decision::Abstain;
                }
                if cm.instance.requires_whole_for(dir, input.path) {
                    count(
                        counts,
                        Metric::Unscreened(Unscreened::NeedsWhole),
                        Some(&cm.gid),
                    );
                    if gate
                        && cm.variants.iter().any(|&(_, vi)| {
                            c.variants[vi as usize]
                                .resolved
                                .per_kind
                                .iter()
                                .any(|a| a.enforcing())
                        })
                    {
                        return Decision::Fail(FailReason::NeedsWhole(cm.gid.clone()));
                    }
                }
            }
        }

        // Scan.
        scratch.findings.clear();
        scratch.errors.clear();
        let active_kinds: u16 = c.variants.iter().fold(0u16, |acc, v| acc | v.kinds)
            | c.modules
                .iter()
                .filter(|cm| !cm.instance.scans_reply())
                .fold(0u16, |acc, cm| acc | cm.kinds);
        for (si, st) in parsed.streams.iter_mut().enumerate() {
            if gate && st.tap_only {
                continue;
            }
            if (st.kind.bit() & active_kinds) == 0 {
                continue;
            }
            let stream_continued = continued
                && (continued_doc
                    || prefix_len == 0
                    || st.replay_join.is_some()
                    || st
                        .segs
                        .first()
                        .is_none_or(|s| (s.raw_start as usize) < prefix_len));
            // Checked before each stream (its normalisation included) and, inside it, before each variant's
            // regex and each module.
            let expired = input.deadline.is_some_and(|d| Instant::now() >= d) || {
                st.normalise();
                let job = StreamJob {
                    st,
                    si: si as u32,
                    direction: dir,
                    path: input.path,
                    deadline: input.deadline,
                    continued: stream_continued,
                    sha256,
                };
                !scan_stream_with_whole_and_modules(
                    c,
                    job,
                    is_whole,
                    c.modules.iter().filter(|cm| !cm.instance.scans_reply()),
                    None,
                    true,
                    &mut scratch.scan,
                    &mut scratch.findings,
                    &mut scratch.errors,
                )
            };
            if expired {
                count(counts, Metric::Unscreened(Unscreened::Deadline), None);
                if gate {
                    return Decision::Fail(FailReason::Deadline);
                }
                return Decision::Abstain;
            }
        }
        if is_whole && c.modules.iter().any(|cm| cm.instance.scans_reply()) {
            let Some(replies) = assemble_replies(&parsed, gate, || {
                input.deadline.is_some_and(|d| Instant::now() >= d)
            }) else {
                count(counts, Metric::Unscreened(Unscreened::Deadline), None);
                return if gate {
                    Decision::Fail(FailReason::Deadline)
                } else {
                    Decision::Abstain
                };
            };
            for (first_si, reply_bytes) in replies {
                let st = &parsed.streams[first_si];
                let expired = input.deadline.is_some_and(|d| Instant::now() >= d) || {
                    let job = StreamJob {
                        st,
                        si: first_si as u32,
                        direction: dir,
                        path: input.path,
                        deadline: input.deadline,
                        continued,
                        sha256,
                    };
                    !scan_stream_with_whole_and_modules(
                        c,
                        job,
                        is_whole,
                        c.modules.iter().filter(|cm| cm.instance.scans_reply()),
                        Some(&reply_bytes),
                        false,
                        &mut scratch.scan,
                        &mut scratch.findings,
                        &mut scratch.errors,
                    )
                };
                if expired {
                    count(counts, Metric::Unscreened(Unscreened::Deadline), None);
                    if gate {
                        return Decision::Fail(FailReason::Deadline);
                    }
                    return Decision::Abstain;
                }
            }
        }
        // Whole-call module checks (size, parameter limits, tool-args schema).
        let mut whole: Vec<(u32, Arc<str>)> = Vec::new();
        {
            // A resyncing stream gives modules its resynced buffer, so an event or element straddling the window
            // start is whole; a document gives the window alone (its tail can't be followed structurally).
            let (call_bytes, call_prefix) =
                if framing.resyncs() || (doc_with_tail && input.tail_at_start) {
                    (&buf[body_at..], prefix_len.saturating_sub(body_at))
                } else {
                    (input.bytes, 0)
                };
            let ccx = CallCx {
                bytes: call_bytes,
                prefix_len: call_prefix,
                direction: dir,
                path: input.path,
                content_type: input.content_type,
                parsed: &parsed,
                is_final: input.is_final,
                framing,
            };
            for cm in &c.modules {
                // The deadline is checked before each whole-call module too, as before each stream.
                if input.deadline.is_some_and(|d| Instant::now() >= d) {
                    count(counts, Metric::Unscreened(Unscreened::Deadline), None);
                    if gate {
                        return Decision::Fail(FailReason::Deadline);
                    }
                    return Decision::Abstain;
                }
                if !is_whole && cm.instance.requires_whole_for(dir, input.path) {
                    continue;
                }
                let mut out = Vec::new();
                let r = catch_unwind(AssertUnwindSafe(|| {
                    cm.instance
                        .check_call_with_sha256_checked(&ccx, sha256, &mut out)
                }));
                match r {
                    Err(_) => {
                        scratch.errors.push(ModuleError {
                            gid: cm.gid.clone(),
                            kind: ModuleErrorKind::Panic,
                        });
                        continue;
                    }
                    Ok(ModuleOutcome::BudgetExhausted) => {
                        scratch.errors.push(ModuleError {
                            gid: cm.gid.clone(),
                            kind: ModuleErrorKind::BudgetExhausted,
                        });
                    }
                    Ok(ModuleOutcome::Complete) => {}
                }
                for f in out {
                    if let Some(&(_, vi)) = cm.variants.iter().find(|(id, _)| **id == *f.variant) {
                        whole.push((vi, cm.gid.clone()));
                    }
                }
            }
        }
        for e in &scratch.errors {
            let reason = match e.kind {
                ModuleErrorKind::Panic => Unscreened::ModuleError,
                ModuleErrorKind::BudgetExhausted => Unscreened::BudgetExhausted,
            };
            count(counts, Metric::Unscreened(reason), Some(&e.gid));
        }
        if gate {
            if let Some(e) = scratch
                .errors
                .iter()
                .find(|e| e.kind == ModuleErrorKind::Panic)
            {
                return Decision::Fail(FailReason::Module(e.gid.clone()));
            }
        }
        // Only a guardrail that enforces something fails the gate: an `audit` rule never changes traffic, so an
        // unfinished one is only counted.
        let enforces = |gid: &Arc<str>| {
            c.variants
                .iter()
                .any(|v| v.gid == *gid && v.resolved.per_kind.iter().any(|a| a.enforcing()))
        };
        let budget_exhausted_gid = if gate {
            scratch
                .errors
                .iter()
                .find(|e| e.kind == ModuleErrorKind::BudgetExhausted && enforces(&e.gid))
                .map(|e| e.gid.clone())
        } else {
            None
        };

        // Whole-call findings: no range to edit, so any enforcing action blocks at a gate. They belong to
        // no single kind: the strongest action across the variant's kinds applies.
        for (vi, gid) in &whole {
            let v = &c.variants[*vi as usize];
            let action = v
                .resolved
                .per_kind
                .iter()
                .copied()
                .max()
                .unwrap_or(Action::Off);
            count(counts, Metric::Detected, Some(gid));
            if action.enforcing() {
                if gate {
                    count(counts, Metric::Blocked, Some(gid));
                    return Decision::Reject(RejectReason::Blocked(gid.clone()));
                }
                count(counts, Metric::WouldBlock, Some(gid));
            } else if action == Action::Audit {
                count(counts, Metric::Audited, Some(gid));
            }
        }

        // Group overlapping findings per stream, in decoded coordinates.
        let mut groups: Vec<Group> = Vec::new();
        {
            let f = &mut scratch.findings;
            for x in f.iter_mut() {
                let st = &parsed.streams[x.stream as usize];
                if !x.decoded {
                    let (a, b) = st.to_decoded(x.start, x.end);
                    x.start = a;
                    x.end = b;
                    x.decoded = true;
                }
            }
            f.sort_by_key(|x| (x.stream, x.start, x.end));
            // Drop duplicate findings for the same variant whose raw wire pieces are fully
            // covered by kept findings on other streams (e.g. generic SSE emitting both
            // a joined stream and per-event snapshots over the same wire bytes), preferring
            // the widest span (and joined stream on ties) while preserving partial overlaps
            // so `rewrite::collect` can union their edits without exposing any suffix.
            if f.len() > 1 && parsed.streams.len() > 1 {
                let pieces: Vec<_> = f
                    .iter()
                    .map(|x| parsed.streams[x.stream as usize].raw_pieces(x.start, x.end))
                    .collect();
                let widths: Vec<usize> = pieces
                    .iter()
                    .map(|ps| ps.iter().map(|p| (p.2 - p.1) as usize).sum())
                    .collect();
                let mut order: Vec<usize> = (0..f.len()).collect();
                order.sort_by_key(|&i| {
                    (
                        std::cmp::Reverse(widths[i]),
                        f[i].stream,
                        f[i].start,
                        f[i].end,
                    )
                });
                let mut kept_by_var: HashMap<u32, Kept> = HashMap::new();
                let mut keep = vec![false; f.len()];
                for (done, i) in order.into_iter().enumerate() {
                    if done & 255 == 0 && expired() {
                        return timed_out(counts);
                    }
                    let kept = kept_by_var.entry(f[i].var).or_default();
                    keep[i] = pieces[i].is_empty()
                        || !pieces[i].iter().all(|p| kept.covers(f[i].stream, p.1, p.2));
                    if keep[i] {
                        for p in &pieces[i] {
                            kept.add(f[i].stream, p.1, p.2);
                        }
                    }
                }
                let mut idx = 0usize;
                f.retain(|_| {
                    let k = keep[idx];
                    idx += 1;
                    k
                });
            }
            let is_enforcing = |x: &Finding| {
                let kind = parsed.streams[x.stream as usize].kind;
                c.variants[x.var as usize].resolved.per_kind[kind.idx()].enforcing()
            };
            // Partition enforcing findings from audit-only findings so an audit-only span
            // (e.g. an open code fence) never blocks deferral of an enforcing match in the
            // holdback tail, never bridges unrelated enforcing findings into one group, and
            // never defers settled findings inside it on a tap. Audit-only findings only merge
            // with overlapping audit-only findings of the same guardrail.
            f.sort_by(|a, b| {
                let ea = is_enforcing(a);
                let eb = is_enforcing(b);
                let ga = if ea {
                    ""
                } else {
                    c.variants[a.var as usize].gid.as_ref()
                };
                let gb = if eb {
                    ""
                } else {
                    c.variants[b.var as usize].gid.as_ref()
                };
                (a.stream, !ea, ga, a.start, a.end).cmp(&(b.stream, !eb, gb, b.start, b.end))
            });
            for (idx, x) in f.iter().enumerate() {
                let ex = is_enforcing(x);
                let same_bucket = groups.last().is_some_and(|g| {
                    let first = &f[g.members.start];
                    let ef = is_enforcing(first);
                    g.stream == x.stream
                        && ef == ex
                        && (ex
                            || c.variants[first.var as usize].gid == c.variants[x.var as usize].gid)
                        && x.start < g.end
                });
                if same_bucket {
                    let g = groups.last_mut().expect("checked");
                    g.end = g.end.max(x.end);
                    g.members.end = idx + 1;
                } else {
                    groups.push(Group {
                        stream: x.stream,
                        start: x.start,
                        end: x.end,
                        members: idx..idx + 1,
                    });
                }
            }
        }

        // An AWS event-stream frame whose prelude is already released precedes the first whole frame of the
        // content: a finding starting before that point is counted as split (GUARDRAILS §2).
        let editable_from = if framing == Framing::EventStream && !groups.is_empty() {
            crate::framing::first_frame(buf, prefix_len).unwrap_or(buf.len())
        } else {
            prefix_len
        };
        // ... and nothing in a trailing frame cut off by the end of the window: it can't be rebuilt either.
        let editable_to = if framing == Framing::EventStream && !groups.is_empty() {
            crate::framing::whole_frames_end(buf, editable_from)
        } else {
            buf.len()
        };
        let mut edits = Edits::default();
        // Where a raw-scanned JSON window's strings are, built on its first edit.
        let mut raw_json: Option<RawJson> = None;
        // The same for the arguments of the tool call (stream) edited last, when they are JSON.
        let mut tool_json: Option<(u32, Option<RawJson>)> = None;

        for (done, g) in groups.iter().enumerate() {
            if done & 63 == 0 && expired() {
                return timed_out(counts);
            }
            let st = &parsed.streams[g.stream as usize];
            let kind = st.kind;
            let pieces = st.raw_pieces(g.start, g.end);
            let first_raw = pieces.first().map_or(0, |p| p.1 as usize);
            let last_raw = pieces.last().map_or(0, |p| p.2 as usize);
            // Deferral: a match running into the end of a still-growing stream may be truncated. A gate defers it
            // only when it lies wholly in the held-back tail, which leads the next window; anything earlier is
            // released by this call, so it is acted on now. A tap's next window carries it through PRIOR_TAIL.
            let members = &scratch.findings[g.members.clone()];
            // A domain can grow past a dot even when the regex currently ends
            // before it. Use the same boundary for deferral and replay, without
            // widening the actual finding or its wire range.
            let email = !gate
                && members.iter().any(|m| {
                    m.end == g.end && c.variants[m.var as usize].gid.as_ref() == "pii.email"
                });
            let mut boundary = if email {
                email_boundary(st, g.end)
            } else {
                g.end
            };
            for m in members {
                let gid = c.variants[m.var as usize].gid.as_ref();
                boundary = boundary.max(settled_at(st, gid, g.end));
            }
            let at_end = boundary >= st.text.len() && st.open;
            // A pending delta can change a finding touching its left edge or
            // inside it. Earlier findings in the same block are already settled.
            let pending = st.pending_start.is_some_and(|at| boundary >= at);
            let can_defer = if gate {
                holdback_follows && first_raw >= prefix_len + release_len
            } else {
                !input.is_final
            };
            if can_defer && (at_end || pending) {
                continue;
            }
            // Released context: entirely before the content → already handled; straddling → split. A tap counts a
            // finding that ends at or after the PRIOR_TAIL boundary (O20), and one the previous window deferred:
            // the last text of its stream there (its raw end may precede the event's closing bytes), followed
            // only by text from this window, or by none while the stream is still open or closed in this window.
            if prefix_len > 0 && last_raw <= prefix_len {
                // Replay the entire previously pending suffix, including a
                // match ending exactly where the preceding stream resumed.
                let deferred = !gate
                    && (last_raw == prefix_len
                        || st.replay_join.is_some_and(|at| boundary >= at)
                        || if boundary < st.text.len() {
                            delimiter_in_window(st, boundary, prefix_len, email)
                        } else {
                            // A raw document has no closing token. EOF settles
                            // its trailing suffix even in an empty window.
                            st.open
                                || st.closed_at.map_or(
                                    input.is_final && (continued_doc || adapter.name() == "text"),
                                    |at| at >= prefix_len,
                                )
                        });
                if !deferred {
                    continue;
                }
            }
            // Counting (GUARDRAILS §2): new spans only (`count: new`). A finding left unedited in the holdback is
            // counted by the next window, where the holdback is content again (O25).
            let counted = st.new;
            let held = holdback_follows && last_raw > prefix_len + release_len;

            // Label: highest confidence, then rank.
            let label = members
                .iter()
                .max_by(|a, b| {
                    let (va, vb) = (&c.variants[a.var as usize], &c.variants[b.var as usize]);
                    a.confidence
                        .partial_cmp(&b.confidence)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then(va.rank.cmp(&vb.rank))
                })
                .expect("group has members");
            let lv = &c.variants[label.var as usize];
            let gid = lv.gid.clone();

            // Evaluate `block_scope` before signed-span handling so `block_scope: all` blocks on signed
            // history spans too (a block edits nothing), while `block_scope: new` audits history spans.
            let block_applies =
                st.new || dir != Direction::Send || self.scope.block_scope == BlockScope::All;
            let action_of = |m: &Finding| c.variants[m.var as usize].resolved.per_kind[kind.idx()];
            // A gate audits a block that does not apply; the other members of its group still act.
            let audited_block =
                |m: &Finding| gate && !block_applies && action_of(m) == Action::Block;
            let enforced = |m: &Finding| action_of(m).enforcing() && !audited_block(m);

            // Strongest enforcing action (`mask` < `strip` < `block`) among members; `audit` only counts. Of the
            // findings to edit with the same action, the widest one names the edit.
            let mut act: Option<(Action, &Finding)> = None;
            for m in members.iter().filter(|m| enforced(m)) {
                let a = action_of(m);
                if act.is_none_or(|(x, w)| {
                    a > x || (a == x && a.edits() && m.end - m.start > w.end - w.start)
                }) {
                    act = Some((a, m));
                }
            }
            let history_block = members.iter().find(|m| audited_block(m));
            if let Some(m) = history_block.filter(|_| !held) {
                let bgid = &c.variants[m.var as usize].gid;
                count(counts, Metric::Detected, Some(&gid));
                if st.signed {
                    count(counts, Metric::Unscreened(Unscreened::Signed), Some(bgid));
                }
                count(counts, Metric::Audited, Some(bgid));
            }

            let Some((action, am)) = act else {
                // Audit-only finding (`Action::Audit`): record without modifying or blocking traffic.
                if history_block.is_none() && counted && !held {
                    count(counts, Metric::Detected, Some(&gid));
                    if lv.resolved.per_kind[kind.idx()] == Action::Audit {
                        count(counts, Metric::Audited, Some(&gid));
                    }
                }
                continue;
            };
            let av = &c.variants[am.var as usize];
            let agid = av.gid.clone();

            if !gate {
                // Taps are strictly audit-only observers: never modify or block traffic.
                if counted && !held {
                    count(counts, Metric::Detected, Some(&gid));
                    count(counts, would(action), Some(&agid));
                    if lv.resolved.per_kind[kind.idx()] == Action::Audit {
                        count(counts, Metric::Audited, Some(&gid));
                    }
                }
                continue;
            }
            // Signed spans cannot be edited without invalidating provider signatures.
            // - Under `signed_finding: block`, an enforcing finding in a signed span rejects with `Signed`
            //   when `block_scope` applies (`block_applies`), and audits otherwise (signed request history
            //   under `block_scope: new`).
            // - Under `signed_finding: audit` (default), `block` still blocks (it edits nothing), while
            //   `mask`/`strip` audit the finding and leave the signed bytes untouched.
            if st.signed {
                if self.scope.signed_finding == SignedFinding::Block {
                    if block_applies {
                        count(counts, Metric::Detected, Some(&gid));
                        count(counts, Metric::Unscreened(Unscreened::Signed), Some(&agid));
                        count(counts, Metric::Blocked, Some(&agid));
                        return Decision::Reject(RejectReason::Signed(agid));
                    }
                    if counted && !held {
                        count(counts, Metric::Detected, Some(&gid));
                        count(counts, Metric::Unscreened(Unscreened::Signed), Some(&agid));
                        count(counts, Metric::Audited, Some(&agid));
                    }
                    continue;
                }
                if action.edits() {
                    if counted && !held {
                        count(counts, Metric::Detected, Some(&gid));
                        count(counts, Metric::Unscreened(Unscreened::Signed), Some(&agid));
                        count(counts, Metric::Audited, Some(&agid));
                    }
                    continue;
                }
            }
            // The action applies over the union of the enforcing members' spans (GUARDRAILS §3 rule 3), never over
            // text only an audit-only member widened the group to. The third field is the variant whose own finding
            // is the whole range: members come sorted by start, so it can only begin where the range does.
            let mut ranges: Vec<(usize, usize, Option<u32>)> = Vec::new();
            for m in members.iter().filter(|m| enforced(m)) {
                let own = (action_of(m) == action).then_some(m.var);
                match ranges.last_mut() {
                    Some(r) if m.start < r.1 => {
                        if m.end > r.1 {
                            r.1 = m.end;
                            r.2 = own.filter(|_| m.start == r.0);
                        } else if m.start == r.0 && m.end == r.1 && r.2.is_none() {
                            r.2 = own;
                        }
                    }
                    _ => ranges.push((m.start, m.end, own)),
                }
            }
            let (mut lo, mut hi) = (usize::MAX, 0usize);
            // A piece already released in part that can only be rewritten whole: the rest can't be edited.
            let mut torn = false;
            for &(s, e, _) in &ranges {
                for p in st.raw_pieces(s, e) {
                    let (from, to) = (p.1 as usize, p.2 as usize);
                    lo = lo.min(from);
                    hi = hi.max(to);
                    torn |= from < editable_from
                        && to > editable_from
                        && st.segs[p.0].enc.rewrites_whole();
                }
            }
            // An AWS event-stream frame cut off by the end of the window can't be rebuilt, so no edit can reach
            // into it. A finding in the held-back tail whose cut frame starts there too leads the next window, where
            // that frame is whole, and is handled there; otherwise the part in it is handled as split.
            let cut = action.edits() && hi > editable_to;
            let release_end = prefix_len + release_len;
            if cut && holdback_follows && lo >= release_end && editable_to >= release_end {
                continue;
            }
            let straddles = lo < editable_from || cut;
            if straddles && self.scope.split_finding == SplitFinding::Block {
                count(counts, Metric::Detected, Some(&gid));
                count(
                    counts,
                    Metric::Unscreened(Unscreened::SplitUnmasked),
                    Some(&agid),
                );
                count(counts, Metric::Blocked, Some(&agid));
                return Decision::Reject(RejectReason::Split(agid));
            }
            match action {
                Action::Block => {
                    count(counts, Metric::Detected, Some(&gid));
                    if straddles {
                        // Part of the value was already released before the block.
                        count(
                            counts,
                            Metric::Unscreened(Unscreened::SplitUnmasked),
                            Some(&agid),
                        );
                    }
                    count(counts, Metric::Blocked, Some(&agid));
                    return Decision::Reject(RejectReason::Blocked(agid));
                }
                Action::Mask | Action::Strip => {
                    if input.grant == Grant::Ro {
                        return Decision::Fail(FailReason::Grant);
                    }
                    if torn {
                        return Decision::Fail(FailReason::Malformed);
                    }
                    // A raw-scanned JSON window: an edit that cuts an escape, covers a quote or lies outside a
                    // string would leave invalid JSON, so the gate fails closed instead.
                    if st.raw_json {
                        let json: &RawJson = raw_json.get_or_insert_with(|| {
                            if continued_doc || fragment.is_some() {
                                RawJson::new(&buf[..raw_end.unwrap_or(buf.len())])
                            } else {
                                RawJson::at_start(buf)
                            }
                        });
                        if !ranges.iter().all(|&(s, e, _)| {
                            raw_edit_safe(buf, &st.raw_pieces(s, e), prefix_len, json)
                        }) {
                            return Decision::Fail(FailReason::Malformed);
                        }
                    }
                    // Tool-call arguments are JSON inside a JSON string: an edit must leave that document valid too.
                    if st.kind == SpanKind::ToolCall
                        && tool_json.as_ref().is_none_or(|&(si, _)| si != g.stream)
                    {
                        tool_json = Some((g.stream, inner_json(st, continued)));
                    }
                    let inner = tool_json
                        .as_ref()
                        .filter(|&&(si, _)| si == g.stream)
                        .and_then(|(_, json)| json.as_ref());
                    let mut edited = false;
                    for &(s, e, own) in &ranges {
                        // A partial mask keeps the end of the value it was written for: over a longer range that
                        // would show the end of something else.
                        let mask = own.map(|vi| &c.variants[vi as usize].mask);
                        let full = mask.unwrap_or(&av.mask).placeholder.as_str();
                        let mut op = match (action, mask) {
                            (Action::Strip, _) => Op::Strip,
                            (_, Some(m)) => Op::Mask(m),
                            (_, None) => Op::Text(full),
                        };
                        let (mut s, mut e) = (s, e);
                        let quoted;
                        if let Some(json) = inner {
                            let Some((a, b, bare)) = inner_edit(&st.text, json, s, e) else {
                                return Decision::Fail(FailReason::Malformed);
                            };
                            (s, e) = (a, b);
                            if bare {
                                // A bare number becomes a string. Its quotes are escaped for the outer one, and a
                                // number whose first digits are gone can't become one.
                                if straddles || !st.segs.iter().all(|x| x.enc == Enc::Json) {
                                    return Decision::Fail(FailReason::Malformed);
                                }
                                let text = if action == Action::Strip { "" } else { full };
                                quoted = format!("\\\"{text}\\\"");
                                op = Op::Text(&quoted);
                            }
                        }
                        edited |= rewrite::add(
                            &mut edits,
                            buf,
                            st,
                            g.stream,
                            s..e,
                            op,
                            editable_from..editable_to,
                        );
                    }
                    // Prevent masked/stripped output values from leaking through unedited logprob tokens or another
                    // copy no edit can follow.
                    // Check before recording Masked/Stripped so metrics report Blocked for the rejection.
                    if edited
                        && dir == Direction::Output
                        && (parsed.has_logprobs || parsed.unmaskable_copy)
                    {
                        count(counts, Metric::Detected, Some(&gid));
                        if straddles {
                            count(
                                counts,
                                Metric::Unscreened(Unscreened::SplitUnmasked),
                                Some(&agid),
                            );
                        }
                        count(counts, Metric::Blocked, Some(&agid));
                        return Decision::Reject(if parsed.has_logprobs {
                            RejectReason::Logprobs
                        } else {
                            RejectReason::Blocked(agid)
                        });
                    }
                    // Edited now, so never seen again: counted now, the holdback included. Masked (stripped) is
                    // counted only when a piece was actually edited.
                    if counted {
                        count(counts, Metric::Detected, Some(&gid));
                        if straddles {
                            count(
                                counts,
                                Metric::Unscreened(Unscreened::SplitUnmasked),
                                Some(&agid),
                            );
                        }
                        if edited {
                            count(
                                counts,
                                if action == Action::Mask {
                                    Metric::Masked
                                } else {
                                    Metric::Stripped
                                },
                                Some(&agid),
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(gid) = budget_exhausted_gid {
            return Decision::Fail(FailReason::BudgetExhausted(gid));
        }
        if edits.is_empty() {
            return Decision::Abstain;
        }
        // Prevent masked/stripped output values from leaking through unedited logprob tokens.
        if dir == Direction::Output && parsed.has_logprobs {
            return Decision::Reject(RejectReason::Logprobs);
        }
        let list = rewrite::collect(editable_from, edits, &parsed.streams);
        if framing == Framing::EventStream {
            // Edited frames carry new lengths and CRCs; an edit that can't be reframed fails closed.
            return match crate::framing::rebuild_event_stream(buf, prefix_len, &list) {
                Ok(x) => Decision::Rewrite(x),
                Err(_) => Decision::Fail(FailReason::Malformed),
            };
        }
        Decision::Rewrite(rewrite::splice(buf, prefix_len, list))
    }
}

/// Group assistant parts by message, retaining the first stream for finding attribution.
/// Expiry discards the partial assembly so a truncated reply is never validated.
fn assemble_replies(
    parsed: &Parsed,
    gate: bool,
    mut expired: impl FnMut() -> bool,
) -> Option<Vec<(usize, Vec<u8>)>> {
    let mut replies: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut by_msg: HashMap<u32, usize> = HashMap::new();
    for pos in 0..parsed.streams.len() {
        if expired() {
            return None;
        }
        let si = parsed.reply_order.get(pos).copied().unwrap_or(pos);
        let st = &parsed.streams[si];
        if st.kind != SpanKind::Assistant || !st.new || st.meta || (gate && st.tap_only) {
            continue;
        }
        if let Some(id) = st.msg {
            if let Some(&ri) = by_msg.get(&id) {
                replies[ri].1.extend_from_slice(&st.text);
                continue;
            }
            by_msg.insert(id, replies.len());
        }
        replies.push((si, st.text.clone()));
    }
    // A tool-call turn with `"content":""` is not a malformed JSON reply.
    replies.retain(|(first_si, bytes)| {
        if !bytes.is_empty() {
            return true;
        }
        let msg = parsed.streams[*first_si].msg;
        !parsed.streams.iter().any(|s| {
            s.kind == SpanKind::ToolCall
                && match (msg, s.msg) {
                    (Some(a), Some(b)) => a == b,
                    _ => true,
                }
        })
    });
    Some(replies)
}

struct Group {
    stream: u32,
    start: usize,
    end: usize,
    members: std::ops::Range<usize>,
}

/// The wire ranges kept findings of one variant hold: disjoint, by start, merged where findings overlap. Each has
/// the one stream that holds it, or `None` when several do.
#[derive(Default)]
struct Kept(BTreeMap<u32, (u32, Option<u32>)>);

impl Kept {
    /// Whether one range holds `start..end`, not all of it from `stream` itself.
    fn covers(&self, stream: u32, start: u32, end: u32) -> bool {
        self.0
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &(e, owner))| end <= e && owner != Some(stream))
    }

    /// Add `start..end` of `stream`. Every merge removes a range, so the total cost stays near-linear.
    fn add(&mut self, stream: u32, start: u32, end: u32) {
        if start >= end {
            return;
        }
        let (mut from, mut to, mut owner) = (start, end, Some(stream));
        while let Some((&s, &(e, o))) = self.0.range(..to).next_back() {
            if e <= from {
                break;
            }
            self.0.remove(&s);
            from = from.min(s);
            to = to.max(e);
            if o != owner {
                owner = None;
            }
        }
        self.0.insert(from, (to, owner));
    }
}

/// Move streams parsed from `buf[by..]` to offsets into `buf`.
fn shift(streams: &mut [Stream], by: usize) {
    for st in streams {
        for seg in &mut st.segs {
            seg.raw_start += by as u32;
        }
        st.closed_at = st.closed_at.map(|at| at + by);
    }
}

/// A delimiter can start in the tail but finish in this window. Map the
/// whole decoded character for emails so both UTF-8 and JSON escapes use
/// their exclusive wire end, even across raw window segments.
fn delimiter_in_window(st: &Stream, at: usize, prefix_len: usize, email: bool) -> bool {
    let rest = &st.text[at..];
    let width = if email && !rest[0].is_ascii() {
        rest[..rest.len().min(4)]
            .utf8_chunks()
            .next()
            .and_then(|chunk| chunk.valid().chars().next())
            .map_or(1, char::len_utf8)
    } else {
        1
    };
    st.raw_pieces(at, at + width)
        .last()
        .is_some_and(|p| p.1 as usize >= prefix_len || p.2 as usize > prefix_len)
}

/// Position past `end` where later streamed text can no longer change a finding for `gid`.
fn settled_at(st: &Stream, gid: &str, end: usize) -> usize {
    match gid {
        "agent.sql" => {
            if !st.open {
                return end;
            }
            // In streamed tool-call arguments, a SQL statement (e.g. `UPDATE ... SET ... WHERE ...`)
            // is not settled until the closing quote of its JSON string arrives.
            let b = &st.text;
            let mut i = end;
            while i < b.len() {
                if b[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    return i + 1;
                }
                i += 1;
            }
            b.len()
        }
        "agent.ssrf" => {
            // An IP or URL ending in punctuation (e.g. `http://93.`) can still grow into a public host.
            let b = &st.text;
            let mut i = end;
            while i < b.len() && matches!(b[i], b'.' | b',' | b';' | b':' | b'!' | b'?') {
                i += 1;
            }
            i
        }
        _ => end,
    }
}

/// Skip a possible unfinished domain suffix (e.g. `.` or `.u` after `a@b.co`).
/// A delimiter, block close or final window settles the shorter address.
fn email_boundary(st: &Stream, end: usize) -> usize {
    // Follow the same normalised separators as detection, then map only the
    // deferral boundary back to the decoded coordinates used by the joiner.
    let start = st.norm.as_ref().map_or(end, |n| n.suffix_start(end));
    let suffix = &st.scan_text().0[start..];
    // Normalisation preserves the bytes of a cut-off scalar. It may
    // become a domain separator (e.g. fullwidth dot) in the next window.
    if suffix.len() < 4
        && std::str::from_utf8(suffix)
            .is_err_and(|e| e.valid_up_to() == 0 && e.error_len().is_none())
    {
        return st.text.len();
    }
    if !matches!(suffix.first(), Some(b'.' | b'-')) {
        return end;
    }
    let len = suffix
        .iter()
        .take_while(|&&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-') || !b.is_ascii())
        .count();
    st.to_decoded(start, start + len).1
}

/// Whether `tail` starts with a plausible SSE field line, including an empty event name.
fn looks_like_sse_start(tail: &[u8]) -> bool {
    let tail = tail.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(tail);
    tail.starts_with(b"data:")
        || tail.starts_with(b"event:")
        || tail.starts_with(b"event\n")
        || tail.starts_with(b"event\r")
        || tail.starts_with(b"id:")
        || tail.starts_with(b"retry:")
        || tail.starts_with(b":")
}

fn degraded_blocks_enforcing(
    c: &Compiled,
    dir: Direction,
    fallback_kind: SpanKind,
    path: &str,
) -> bool {
    // Any active enforcing module that requires structured JSON parsing for this path cannot safely
    // enforce on a degraded raw-text fragment.
    let structured_module_enforcing = c.modules.iter().any(|cm| {
        cm.instance.requires_structured_for(dir, path)
            && cm.variants.iter().any(|&(_, vi)| {
                c.variants[vi as usize]
                    .resolved
                    .per_kind
                    .iter()
                    .any(|&act| act.enforcing())
            })
    });
    if structured_module_enforcing {
        return true;
    }
    // Any active enforcing variant that targets structured span kinds (e.g. `ToolCall`, `ToolArgs`,
    // `ToolDescription`, `ToolResult`) and does not enforce on the degraded fallback kind would be
    // silently skipped when `parsed.streams` degrades to raw `User`/`Assistant` text.
    c.variants.iter().any(|v| {
        let enforces_any = v.resolved.per_kind.iter().any(|&act| act.enforcing());
        let enforces_fallback = v.resolved.per_kind[fallback_kind.idx()].enforcing();
        enforces_any && !enforces_fallback
    })
}

fn would(a: Action) -> Metric {
    match a {
        Action::Block => Metric::WouldBlock,
        Action::Strip => Metric::WouldStrip,
        _ => Metric::WouldMask,
    }
}

/// Whether a content type may hold text. Only types known to be binary are not: taking an unknown one for binary
/// would pass it as an opaque part instead of applying `unsupported_format`.
fn is_textual(ct: &str) -> bool {
    let mt = media_type(ct).to_ascii_lowercase();
    if mt.contains("json") || mt.ends_with("+xml") || mt.ends_with("+yaml") {
        return true;
    }
    if ["image/", "audio/", "video/", "font/"]
        .iter()
        .any(|p| mt.starts_with(p))
    {
        return false;
    }
    // The subtype without its vendor and experimental prefixes.
    let sub = mt
        .strip_prefix("application/")
        .or_else(|| mt.strip_prefix("binary/"));
    let Some(sub) = sub else { return true };
    let sub = sub.strip_prefix("x-").unwrap_or(sub);
    let sub = sub.strip_prefix("vnd.").unwrap_or(sub);
    let binary = [
        "octet-stream",
        "pdf",
        "zip",
        "gzip",
        "tar",
        "bzip2",
        "7z-compressed",
        "rar",
        "rar-compressed",
        "zstd",
        "wasm",
        "msgpack",
        "cbor",
        "protobuf",
        "google.protobuf",
        "avro",
        "apache.parquet",
        "java-archive",
        "msword",
        "amazon.eventstream",
    ];
    let family = ["grpc", "ms-", "openxmlformats-officedocument"];
    !(binary.contains(&sub)
        || family.iter().any(|p| sub.starts_with(p))
        || sub.ends_with("+zip")
        || sub.ends_with("+cbor")
        || sub.ends_with("+protobuf"))
}

/// Whether a body without an adapter is a JSON document: its content type says so or, with none, a window that
/// starts it reads as one.
fn json_document(ct: &str, buf: &[u8], continued: bool) -> bool {
    let mt = media_type(ct).to_ascii_lowercase();
    if !mt.is_empty() {
        return mt.contains("json");
    }
    !continued && opens_json(buf) && fits(buf, &RawJson::at_start(buf).quotes, true)
}

/// Whether the first byte that is not whitespace opens an object or array.
fn opens_json(b: &[u8]) -> bool {
    matches!(
        b.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'{' | b'[')
    )
}

/// Whether a raw JSON window carries a key indicating a signed thinking/reasoning block.
fn has_signed_marker(buf: &[u8]) -> bool {
    const MARKERS: [&[u8]; 6] = [
        b"\"signature\"",
        b"\"thoughtSignature\"",
        b"\"thought_signature\"",
        b"\"thinking\"",
        b"\"reasoning_details\"",
        b"\"reasoningContent\"",
    ];
    memchr::memchr_iter(b'"', buf).any(|i| MARKERS.iter().any(|m| buf[i..].starts_with(m)))
}

/// JSON no adapter follows, as text: read as the inside of one long string, so a value next to an escape
/// (`\n4111…`) or spelled with escapes reads as the receiver's parser reads it. The released tail is decoded with
/// the content, as an escape may lie across the boundary.
fn json_window(buf: &[u8], kind: SpanKind, open: bool, signed: bool) -> Stream {
    let mut s = Stream::new(kind, true, signed);
    let (text, map, used) = crate::json::decode_str(buf, !open);
    s.push(0, used, Enc::Json, &text, map);
    s.open = open;
    s.raw_json = true;
    s
}

/// A continued plain-text window: the released tail (`..prefix_len`) and the content as two segments,
/// so a value straddling the boundary is seen whole and only its content part is editable.
fn raw_window(buf: &[u8], prefix_len: usize, kind: SpanKind, open: bool) -> Stream {
    let mut s = Stream::new(kind, true, false);
    if prefix_len > 0 {
        s.push(0, prefix_len, Enc::Raw, &buf[..prefix_len], None);
    }
    if prefix_len < buf.len() {
        s.push(
            prefix_len,
            buf.len() - prefix_len,
            Enc::Raw,
            &buf[prefix_len..],
            None,
        );
    }
    s.open = open;
    s
}

/// Where the strings of a raw-scanned JSON window are. A window that starts mid-document may start inside a
/// string; which one it is, is inferred: outside strings, JSON holds only structure, numbers and literals. When
/// both readings (or neither) fit, it is unknown.
struct RawJson {
    /// Offsets of the unescaped quotes.
    quotes: Vec<usize>,
    /// Whether the first byte is inside a string (`None`: unknown).
    starts_inside: Option<bool>,
}

impl RawJson {
    /// A buffer that starts with the document.
    fn at_start(buf: &[u8]) -> RawJson {
        RawJson {
            quotes: memchr::memchr_iter(b'"', buf)
                .filter(|&i| backslashes_before(buf, i).is_multiple_of(2))
                .collect(),
            starts_inside: Some(false),
        }
    }

    /// A buffer that may start anywhere in the document.
    fn new(buf: &[u8]) -> RawJson {
        let mut quotes = Vec::new();
        // A quote whose run of backslashes (possibly empty) reaches the first byte may be escaped or not: a
        // backslash may precede the window. Only the first quote can be one.
        let mut ambiguous = None;
        for i in memchr::memchr_iter(b'"', buf) {
            let n = backslashes_before(buf, i);
            if n == i {
                ambiguous = Some(i);
            }
            if n.is_multiple_of(2) {
                quotes.push(i);
            }
        }
        // The other reading of the ambiguous quote.
        let alt = ambiguous.map(|q| {
            let mut a = quotes.clone();
            match a.binary_search(&q) {
                Ok(k) => {
                    a.remove(k);
                }
                Err(k) => a.insert(k, q),
            }
            a
        });
        // Every reading that fits: (alternative quotes, first byte outside a string). Only a single one decides.
        let mut readings: Vec<(bool, bool)> = Vec::new();
        for first_outside in [true, false] {
            if fits(buf, &quotes, first_outside) {
                readings.push((false, first_outside));
            }
            if alt.as_ref().is_some_and(|a| fits(buf, a, first_outside)) {
                readings.push((true, first_outside));
            }
        }
        match readings[..] {
            [(use_alt, first_outside)] => RawJson {
                quotes: if use_alt {
                    alt.unwrap_or(quotes)
                } else {
                    quotes
                },
                starts_inside: Some(!first_outside),
            },
            _ => RawJson {
                quotes,
                starts_inside: None,
            },
        }
    }

    /// Whether offset `at` (not a quote) is inside a string; `false` when unknown.
    fn in_string(&self, at: usize) -> bool {
        let k = self.quotes.partition_point(|&q| q < at);
        self.starts_inside
            .is_some_and(|inside| k.is_multiple_of(2) == inside)
    }
}

/// Whether reading `quotes` as the window's unescaped quotes fits JSON. Region k runs between quote k-1 and quote
/// k; if the first byte is outside a string, even regions are outside, and must hold only bytes JSON allows there.
fn fits(buf: &[u8], quotes: &[usize], first_outside: bool) -> bool {
    let mut start = 0;
    for k in 0..=quotes.len() {
        let end = quotes.get(k).copied().unwrap_or(buf.len());
        if k.is_multiple_of(2) == first_outside && !buf[start..end].iter().all(|&b| json_outside(b))
        {
            return false;
        }
        start = end + 1;
    }
    true
}

/// A byte JSON allows outside strings: whitespace, structure, numbers and the letters of `true`, `false`, `null`.
fn json_outside(b: u8) -> bool {
    b.is_ascii_digit() || b" \t\n\r{}[],:-+.eEtrufalsn".contains(&b)
}

/// Whether editing these raw pieces of a raw-scanned JSON window keeps it valid JSON. What lies before `from` is
/// released context and never edited. No edited piece may start or end inside an escape, contain an unescaped
/// quote (it could cover structure), or lie outside a string (a bare number or literal). Whole escapes inside a
/// piece are replaced with it and are safe.
fn raw_edit_safe(buf: &[u8], pieces: &[RawPiece], from: usize, json: &RawJson) -> bool {
    pieces
        .iter()
        .filter(|p| p.2 as usize > from)
        .all(|&(_, rs, re, _, _)| {
            let (rs, re) = ((rs as usize).max(from), re as usize);
            !inside_escape(buf, rs)
                && !inside_escape(buf, re)
                && !(rs..re).any(|i| buf[i] == b'"' && backslashes_before(buf, i).is_multiple_of(2))
                && json.in_string(rs)
        })
}

/// The number of consecutive backslashes right before `at`.
fn backslashes_before(buf: &[u8], at: usize) -> usize {
    buf[..at].iter().rev().take_while(|&&b| b == b'\\').count()
}

/// Whether offset `at` falls strictly inside a JSON escape: right after an escaping backslash, or inside the
/// `u` and four hex digits of a `\uXXXX` escape.
fn inside_escape(buf: &[u8], at: usize) -> bool {
    escape_around(buf, at).is_some()
}

/// The JSON escape that offset `at` falls strictly inside, as `start..end`.
fn escape_around(buf: &[u8], at: usize) -> Option<(usize, usize)> {
    let start = if !backslashes_before(buf, at).is_multiple_of(2) {
        at - 1
    } else {
        // `at` is k (0..=3) hex digits after the `u` of an escape `\u`.
        let k = (0..4usize).find(|&k| {
            at >= k + 2
                && buf[at - k - 1] == b'u'
                && buf[at - k - 2] == b'\\'
                && !backslashes_before(buf, at - k - 1).is_multiple_of(2)
                && buf[at - k..at].iter().all(u8::is_ascii_hexdigit)
        })?;
        at - k - 2
    };
    let hex = if buf.get(start + 1) == Some(&b'u') {
        buf[start + 2..]
            .iter()
            .take(4)
            .take_while(|b| b.is_ascii_hexdigit())
            .count()
    } else {
        0
    };
    Some((start, (start + 2 + hex).min(buf.len())))
}

/// The JSON document a tool call's text is, or a part of one when the stream may start in its middle (`continued`).
/// `None` for plain text (a free-form tool's input), which any edit leaves as valid as it was.
fn inner_json(st: &Stream, continued: bool) -> Option<RawJson> {
    if opens_json(&st.text) {
        let json = RawJson::at_start(&st.text);
        if fits(&st.text, &json.quotes, true) {
            return Some(json);
        }
    }
    if !continued {
        return None;
    }
    let json = RawJson::new(&st.text);
    (json.starts_inside.is_some() && !json.quotes.is_empty()).then_some(json)
}

/// Where to edit `s..e` of a tool call's JSON arguments so they stay valid JSON, and whether it is a bare number
/// (its replacement needs quotes). `None`: no edit there is safe.
fn inner_edit(text: &[u8], json: &RawJson, s: usize, e: usize) -> Option<(usize, usize, bool)> {
    let a = escape_around(text, s).map_or(s, |(start, _)| start);
    let b = match escape_around(text, e) {
        // Only the backslash was matched, as if it were text: the character it escapes is not part of the value.
        Some((start, _)) if start + 1 == e && start > a => start,
        Some((_, end)) => end,
        None => e,
    };
    let quote = |i: usize| text[i] == b'"' && backslashes_before(text, i).is_multiple_of(2);
    if (a..b).any(quote) {
        return None;
    }
    if json.in_string(a) {
        return Some((a, b, false));
    }
    let edge = |c: Option<&u8>| c.is_none_or(|c| b" \t\r\n:,[]{}".contains(c));
    let number = json.starts_inside.is_some()
        && a < b
        && text[a..b].iter().all(|c| c.is_ascii_digit() || *c == b'-')
        && edge(a.checked_sub(1).map(|i| &text[i]))
        && edge(text.get(b));
    number.then_some((a, b, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_assembly_checks_deadline_between_parts() {
        let mut parsed = Parsed::default();
        for part in [b"{", b"}"] {
            let mut st = Stream::new(SpanKind::Assistant, true, false);
            st.msg = Some(0);
            st.text.extend_from_slice(part);
            parsed.streams.push(st);
        }
        assert_eq!(
            assemble_replies(&parsed, true, || false),
            Some(vec![(0, b"{}".to_vec())])
        );
        let mut checks = 0;
        let result = assemble_replies(&parsed, true, || {
            checks += 1;
            checks == 2
        });
        assert!(result.is_none());
        assert_eq!(checks, 2);
    }

    #[test]
    fn open_compiles_every_slot() {
        let g = Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "mask"}}}"#)
            .expect("open");
        assert!(g.compiled[slot(Direction::Send)].get().is_some());
        assert!(g.compiled[slot(Direction::Output)].get().is_some());
    }

    /// A module that fails on every stream.
    struct Broken;

    impl crate::modules::ModuleInstance for Broken {
        fn scan(
            &self,
            _: &[u8],
            _: &crate::modules::ScanCx<'_>,
            _: &mut Vec<crate::modules::ModFinding>,
        ) {
            panic!("broken module");
        }
    }

    #[test]
    fn a_panicking_module_fails_a_gate_closed_and_is_counted_at_a_tap() {
        let mut g = Guardrails::open(br#"{"rules": {"pii.payment-card": {"action": "block"}}}"#)
            .expect("open");
        let at = slot(Direction::Output);
        let mut c = g.compiled[at].take().expect("compiled").expect("valid");
        c.modules.push(crate::compile::CModule {
            name: "broken".to_owned(),
            instance: Box::new(Broken),
            gid: "test.broken".into(),
            variants: Vec::new(),
            kinds: u16::MAX,
        });
        g.compiled[at] = OnceLock::from(Ok(c));
        let mut input = Input {
            bytes: b"nothing to find",
            direction: Direction::Output,
            role: Role::Gate,
            grant: Grant::Ro,
            wire_format: "text",
            content_type: "text/plain",
            path: "",
            prior_tail: b"",
            tail_at_start: false,
            release_len: None,
            is_final: true,
            deadline: None,
            message_kind: None,
            meta: EngineMeta::default(),
        };
        for (role, want) in [
            (
                Role::Gate,
                Decision::Fail(FailReason::Module("test.broken".into())),
            ),
            (Role::Tap, Decision::Abstain),
        ] {
            input.role = role;
            let v = g.screen(&input, &mut Scratch::default());
            assert_eq!(v.decision, want);
            assert!(v.counts.iter().any(|c| {
                c.metric == Metric::Unscreened(Unscreened::ModuleError)
                    && c.guardrail.as_deref() == Some("test.broken")
            }));
        }
    }
    #[test]
    fn raw_edits_never_cut_an_escape_or_a_quote() {
        let buf = br#"password=abc\"x and abc"#;
        assert!(!safe(buf, &[(0, 9, 13, 0, 4)]));
        assert!(!safe(buf, &[(0, 13, 15, 0, 2)]));
        assert!(safe(buf, &[(0, 20, 23, 0, 3)]));
    }

    #[test]
    fn raw_edits_may_cover_whole_escapes() {
        // `hunter2\nuser=app\\x`: the piece covers two complete escapes and is safe to replace.
        let buf = br#"password=hunter2\nuser=app\\x end"#;
        assert!(safe(buf, &[(0, 9, 30, 0, 21)]));
        // Starting right after an escaped backslash pair is a boundary, not inside an escape.
        assert!(safe(buf, &[(0, 28, 29, 0, 1)]));
        // Ending between the two backslashes of `\\` cuts the escape.
        assert!(!safe(buf, &[(0, 9, 27, 0, 18)]));
        // An escaped quote inside the piece is whole; an unescaped one is structure.
        assert!(safe(br#"a\"b c"#, &[(0, 0, 4, 0, 4)]));
        assert!(!safe(br#"ab" c"#, &[(0, 0, 4, 0, 4)]));
        // Inside the hex digits of `\u0041`, and a piece ending on a dangling backslash at the window end.
        assert!(!safe(br#"a\u0041b"#, &[(0, 0, 4, 0, 4)]));
        assert!(safe(br#"a\u0041b"#, &[(0, 0, 7, 0, 7)]));
        assert!(!safe(br#"abc\"#, &[(0, 0, 4, 0, 4)]));
    }

    #[test]
    fn textual_media_types_are_not_binary() {
        for ct in [
            "application/yaml",
            "application/x-yaml",
            "application/graphql",
            "application/javascript",
            "application/sql",
            "application/toml",
            "application/soap+xml; charset=utf-8",
            "application/xhtml+xml",
            "Application/JSON",
        ] {
            assert!(is_textual(ct), "{ct}");
        }
        for ct in ["application/octet-stream", "image/png", "application/pdf"] {
            assert!(!is_textual(ct), "{ct}");
        }
    }

    fn safe(buf: &[u8], pieces: &[RawPiece]) -> bool {
        raw_edit_safe(buf, pieces, 0, &RawJson::new(buf))
    }

    #[test]
    fn raw_edits_stay_inside_strings() {
        // A bare JSON number is structure: masking it would splice the placeholder outside a string.
        let buf = br#"cut text", "args": {"card": 4111111111111111}}"#;
        let at = buf.windows(4).position(|w| w == b"4111").expect("number");
        assert!(!safe(buf, &[(0, at as u32, at as u32 + 16, 0, 16)]));
        // The same digits inside a string are text.
        let buf = br#"cut text", "args": {"card": "4111111111111111"}}"#;
        let at = buf.windows(4).position(|w| w == b"4111").expect("string");
        assert!(safe(buf, &[(0, at as u32, at as u32 + 16, 0, 16)]));
        // Nothing tells structure from text: unknown, so not safe.
        assert!(!safe(b"4111111111111111", &[(0, 0, 16, 0, 16)]));
    }

    #[test]
    fn a_quote_after_backslashes_at_the_window_start_is_ambiguous() {
        // R57: the window starts at the second backslash of `"x\\"`, so the closing quote looks escaped. Both
        // readings fit, so the bare number is not taken to be inside a string.
        let buf = br#"\","n":4111111111111111,"a":"s"}"#;
        let at = buf.windows(4).position(|w| w == b"4111").expect("number");
        assert!(!RawJson::new(buf).in_string(at));
        assert!(!safe(buf, &[(0, at as u32, at as u32 + 16, 0, 16)]));
        // A window whose first quote is preceded by other text still decides.
        let buf = br#"x\\","n":"4111111111111111"}"#;
        let at = buf.windows(4).position(|w| w == b"4111").expect("string");
        assert!(RawJson::new(buf).in_string(at));
    }

    #[test]
    fn released_context_is_read_when_deciding_an_escape() {
        // The tail ends with the backslash of `\n`: the content's first byte is inside that escape.
        let buf = br#"{"a":"x\n4111111111111111 end"#;
        let from = buf.iter().position(|&b| b == b'n').expect("n");
        let pieces: [RawPiece; 1] = [(0, from as u32, from as u32 + 5, 0, 5)];
        assert!(!raw_edit_safe(buf, &pieces, from, &RawJson::new(buf)));
        // Pieces in the released context are never edited and are not checked.
        let pieces: [RawPiece; 2] = [(0, 0, 2, 0, 2), (1, from as u32 + 1, from as u32 + 5, 0, 4)];
        assert!(raw_edit_safe(buf, &pieces, from, &RawJson::new(buf)));
    }

    #[test]
    fn a_continued_document_window_is_raw_text_with_its_tail_as_context() {
        let s = raw_window(b"tail|content", 5, SpanKind::Assistant, true);
        assert_eq!(s.text, b"tail|content");
        assert_eq!(s.segs.len(), 2);
        assert_eq!(s.segs[1].raw_start, 5);
        let p = s.raw_pieces(2, 8);
        assert_eq!(p.len(), 2);
        assert_eq!((p[1].1, p[1].2), (5, 8));
    }
}
