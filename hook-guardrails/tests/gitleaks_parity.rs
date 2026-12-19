// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Gitleaks parity (W0g): every `secrets.gitleaks` fixture is also run through the real Gitleaks v8.30.1
//! binary, and the rule ids it reports must equal the variants the fixture expects. Differences that are
//! deliberate are listed in `third_party/gitleaks/README.md` and skipped by name below.
//!
//! Discovers Gitleaks from `GITLEAKS_BIN`, `PATH`, or standard Homebrew locations; fails in CI
//! if no binary is available, and returns early locally when uninstalled.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::Command;

use busbar_hook_guardrails::testkit::Fixtures;

/// Fixture cases whose difference from Gitleaks is a documented parity note, not a bug.
const DOCUMENTED: &[&str] = &[
    "path-dependent terraform password still matches without the path (default log)",
    "path-dependent nuget password still matches without the path (default log)",
];

const GITLEAKS_CANDIDATES: &[&str] = &[
    "gitleaks",
    "/opt/homebrew/bin/gitleaks",
    "/usr/local/bin/gitleaks",
];

fn resolve_gitleaks_bin() -> Option<PathBuf> {
    if let Some(bin) = std::env::var_os("GITLEAKS_BIN").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(bin));
    }
    GITLEAKS_CANDIDATES
        .iter()
        .map(PathBuf::from)
        .find(|candidate| {
            Command::new(candidate)
                .arg("version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
}

#[test]
fn gitleaks_binary_agrees_with_fixtures() {
    let Some(bin) = resolve_gitleaks_bin() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "GITLEAKS_BIN must be set or gitleaks must be installed in CI"
        );
        return;
    };
    let ver = Command::new(&bin)
        .arg("version")
        .output()
        .expect("gitleaks version");
    let ver = String::from_utf8_lossy(&ver.stdout);
    assert_eq!(
        ver.trim().trim_start_matches('v'),
        "8.30.1",
        "parity is pinned to Gitleaks v8.30.1"
    );
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let yaml = std::fs::read_to_string(root.join("definitions/secrets.gitleaks/fixtures.yaml"))
        .expect("fixtures");
    let fx: Fixtures = serde_saphyr::from_str(&yaml).expect("parse fixtures");
    let tmp = std::env::temp_dir().join(format!("gitleaks-parity-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("tmp");
    let mut failures = Vec::new();
    for (i, case) in fx.cases.iter().enumerate() {
        if DOCUMENTED.contains(&case.name.as_str()) {
            continue;
        }
        let dir = tmp.join(format!("case-{i}"));
        std::fs::create_dir_all(&dir).expect("case dir");
        std::fs::write(
            dir.join("input.txt"),
            busbar_hook_guardrails::testkit::unsplit(&case.text),
        )
        .expect("write");
        let report = dir.join("report.json");
        let status = Command::new(&bin)
            .args([
                "dir",
                "--no-banner",
                "--exit-code",
                "0",
                "--report-format",
                "json",
                "--report-path",
            ])
            .arg(&report)
            .arg(dir.join("input.txt"))
            .status()
            .expect("run gitleaks");
        assert!(status.success(), "gitleaks failed on case {}", case.name);
        let text = std::fs::read_to_string(&report)
            .unwrap_or_else(|e| panic!("gitleaks report for case {}: {e}", case.name));
        let out: serde_json::Value = serde_json::from_str(&text).expect("report json");
        let arr = out
            .as_array()
            .unwrap_or_else(|| panic!("gitleaks report for case {} is not an array", case.name));
        let got: BTreeSet<String> = arr
            .iter()
            .map(|f| {
                f["RuleID"]
                    .as_str()
                    .unwrap_or_else(|| panic!("finding without RuleID in case {}", case.name))
                    .to_owned()
            })
            .collect();
        // generic-api-key lives in secrets.entropy here; Gitleaks still reports it.
        let got: BTreeSet<String> = got.into_iter().filter(|r| r != "generic-api-key").collect();
        let want: BTreeSet<String> = case.expect.iter().map(|e| e.variant.clone()).collect();
        if got != want {
            failures.push(format!("{}: gitleaks {got:?}, fixture {want:?}", case.name));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
