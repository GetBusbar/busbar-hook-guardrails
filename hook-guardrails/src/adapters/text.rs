// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plain text: the whole buffer is one stream (user text at send, model text at output).

use super::{Adapter, Cx, ParseError, Parsed};
use crate::types::{Direction, SpanKind};
use crate::view::{Enc, Stream};

/// The plain-text adapter.
pub struct Text;

/// The instance.
pub static ADAPTER: Text = Text;

impl Adapter for Text {
    fn name(&self) -> &'static str {
        "text"
    }

    fn parse(&self, buf: &[u8], cx: &Cx<'_>, out: &mut Parsed) -> Result<(), ParseError> {
        let kind = match cx.direction {
            Direction::Send => SpanKind::User,
            Direction::Output => SpanKind::Assistant,
        };
        out.streams.push(raw_stream(buf, kind, !cx.is_final));
        Ok(())
    }
}

/// The whole buffer as one raw stream. (The engine's degraded fallback for a continued document is its own
/// `raw_window`, which keeps the released tail as a separate segment.)
pub fn raw_stream(buf: &[u8], kind: SpanKind, open: bool) -> Stream {
    let mut s = Stream::new(kind, true, false);
    s.push(0, buf.len(), Enc::Raw, buf, None);
    s.open = open;
    s
}
