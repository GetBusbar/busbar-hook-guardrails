// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Windowed tool-description checks have their own opener so configured pins cannot
//! change their delivery requirements, even when both variants share a monitor tap.

use super::injection_tool_description::{parse_pins, Heuristics};
use super::{ModuleInstance, OpenCx};

/// The module name used by the heuristics variant.
pub const NAME: &str = "injection_tool_heuristics";

/// Validate the shared settings and open the windowed scanner.
pub fn open(cx: &OpenCx<'_>) -> Result<Box<dyn ModuleInstance>, String> {
    // Continue to reject malformed settings when only heuristics are enabled.
    let _ = parse_pins(cx.params).map_err(|e| format!("{}: {e}", cx.guardrail))?;
    Ok(Box::new(Heuristics))
}
