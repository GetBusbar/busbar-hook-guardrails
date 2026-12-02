// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The small shared vocabulary: directions, roles, message kinds, span kinds, and actions.

use serde::{Deserialize, Serialize};

/// Which way the bytes are going (DESIGN §2.0): `send` is upstream-bound, `output` is caller-bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Bytes core is about to send upstream (S1–S7).
    Send,
    /// Bytes core is about to release to the caller.
    Output,
}

/// How this instance was attached (DESIGN §2.0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Inline, fail closed: may audit, mask, strip, or block.
    Gate,
    /// Off-path observer (default): audits only, never modifies or blocks traffic.
    Tap,
}

/// The `prompt` grant core states in `S_GRANT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// May read, may not rewrite.
    Ro,
    /// May read and rewrite (`mask` / `strip`).
    Rw,
}

/// Framed message kind reported by the engine via `S_MESSAGE_KIND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// UTF-8 / textual message frame.
    Text,
    /// Opaque binary frame (e.g. WebRTC / realtime audio, binary WS).
    Binary,
}

/// What a span of text is (GUARDRAILS §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SpanKind {
    /// System or developer instructions.
    System = 0,
    /// End-user text.
    User = 1,
    /// Model text.
    Assistant = 2,
    /// Thinking or reasoning blocks.
    Reasoning = 3,
    /// A model's tool call (arguments as the model wrote them).
    ToolCall = 4,
    /// Tool arguments sent upstream (MCP `tools/call`).
    ToolArgs = 5,
    /// A tool's result.
    ToolResult = 6,
    /// A tool's description (MCP `tools/list`).
    ToolDescription = 7,
    /// An agent-to-agent message.
    AgentMessage = 8,
    /// Audio transcripts.
    Transcript = 9,
    /// A URL field.
    Url = 10,
}

impl SpanKind {
    /// Every kind, in index order.
    pub const ALL: [SpanKind; 11] = [
        SpanKind::System,
        SpanKind::User,
        SpanKind::Assistant,
        SpanKind::Reasoning,
        SpanKind::ToolCall,
        SpanKind::ToolArgs,
        SpanKind::ToolResult,
        SpanKind::ToolDescription,
        SpanKind::AgentMessage,
        SpanKind::Transcript,
        SpanKind::Url,
    ];

    /// The kind's index into per-kind tables.
    #[inline]
    pub fn idx(self) -> usize {
        self as usize
    }

    /// The kind's bit in a kind mask.
    #[inline]
    pub fn bit(self) -> u16 {
        1u16 << (self as u16)
    }
}

/// What to do with a finding. Ordered by strength: `Off < Audit < Mask < Strip < Block`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Not run.
    Off,
    /// Observe and record finding without modifying or blocking traffic.
    #[serde(alias = "log", alias = "alert")]
    Audit,
    /// Replaced by the definition's placeholder or partial mask.
    Mask,
    /// Removed.
    Strip,
    /// The whole call is refused.
    Block,
}

impl Action {
    /// Whether this action changes or blocks traffic at a gate.
    #[inline]
    pub fn enforcing(self) -> bool {
        matches!(self, Action::Mask | Action::Strip | Action::Block)
    }

    /// Whether this action edits wire bytes.
    #[inline]
    pub fn edits(self) -> bool {
        matches!(self, Action::Mask | Action::Strip)
    }
}
