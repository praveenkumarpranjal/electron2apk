//! Kiro-assisted development workflow support.
//!
//! For every module under repair the engine writes a Kiro spec
//! (`.kiro/specs/e2a-repair-<slug>/{requirements,design,tasks}.md`) inside the repair
//! workspace. Opening the workspace in Kiro lets a developer (with Kiro's agent) implement or
//! refine `modules/<slug>/adapter.js` against EARS-style requirements derived from the
//! captured call signatures and desktop reference results, then close the loop with
//! `electron2apk repair verify`.

use super::generator::RUNTIME_CONSTRAINTS;
use super::harness::{HarnessOutput, TestReport, Vector};
use electron2apk_rt::CompatGap;
use std::fs;
use std::path::{Path, PathBuf};

pub struct SpecInput<'a> {
    pub workspace: &'a Path,
    pub module: &'a str,
    pub slug: &'a str,
    pub gaps: &'a [CompatGap],
    pub vectors: &'a [Vector],
    pub reference: Option<&'a HarnessOutput>,
    pub last_report: Option<&'a TestReport>,
    pub status: &'a str,
}

fn reference_text(reference: Option<&HarnessOutput>, id: &str) -> Option<String> {
    reference
        .and_then(|r| r.results.iter().find(|x| x.id == id))
        .map(|x| {
            if x.ok {
                format!("return a value equal to `{}`", x.value)
            } else {
                format!(
                    "throw an error with code `{}`",
                    x.error_code.clone().unwrap_or_else(|| "ERROR".into())
                )
            }
        })
}

pub fn write_spec(input: &SpecInput) -> Result<PathBuf, String> {
    let dir = input
        .workspace
        .join(".kiro/specs")
        .join(format!("e2a-repair-{}", input.slug));
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating {}: {e}", dir.display()))?;
    let m = input.module;

    // requirements.md — EARS acceptance criteria per captured access
    let mut req = format!(
        "# Requirements: Android compatibility adapter for `{m}`\n\n## Introduction\n\nThe Electron app uses `{m}`, which is unavailable in the electron2apk Android runtime. On Android the access was intercepted by a recording stub, so the app silently lost this behavior. This spec defines an adapter that restores the observed API surface with desktop-equivalent behavior.\n\nCurrent status: **{}**\n\n## Requirements\n\n### Requirement 1: Module loads\n\n**User Story:** As the app, I want `require('{m}')` / `import '{m}'` to resolve to a working implementation, so that startup does not depend on a no-op stub.\n\n#### Acceptance Criteria\n\n1. WHEN the app requires `{m}` THEN the adapter SHALL load without throwing and SHALL NOT record a compatibility gap.\n",
        input.status
    );
    for (i, v) in input.vectors.iter().filter(|v| v.op != "load").enumerate() {
        let expectation = reference_text(input.reference, &v.id).unwrap_or_else(|| match v.op.as_str() {
            "get" => "provide a defined value (no desktop reference available — choose Android-appropriate semantics)".into(),
            _ => "complete without throwing (no desktop reference available — choose Android-appropriate semantics)".into(),
        });
        req.push_str(&format!(
            "\n### Requirement {}: `{}`\n\n**User Story:** As the app, I want `{}` to behave as on desktop Electron, so that dependent features keep working on Android.\n\n#### Acceptance Criteria\n\n1. WHEN the app evaluates `{}` (vector `{}`) THEN the adapter SHALL {}.\n",
            i + 2,
            v.signature,
            v.signature,
            v.signature,
            v.id,
            expectation
        ));
    }
    fs::write(dir.join("requirements.md"), req).map_err(|e| e.to_string())?;

    // design.md — evidence and constraints
    let mut design = format!(
        "# Design: `{m}` adapter\n\n## Overview\n\nImplement `modules/{slug}/adapter.js` (repair workspace root) as a CommonJS module. It is differentially tested by running the same generated harness (`modules/{slug}/harness.mjs`) on desktop Node.js/Electron with the real module and on android-rt (Rust + Boa) with the adapter.\n\n## Runtime constraints\n\n",
        slug = input.slug
    );
    for c in RUNTIME_CONSTRAINTS {
        design.push_str(&format!("- {c}\n"));
    }
    design.push_str("\n## Captured evidence\n\n");
    for g in input.gaps {
        design.push_str(&format!(
            "### `{}`\n\n- Access kinds: {}\n- Count: {}\n",
            g.symbol,
            if g.kinds.is_empty() {
                "(v1 report)".into()
            } else {
                g.kinds.join(", ")
            },
            g.count
        ));
        if !g.samples.is_empty() {
            design.push_str(&format!(
                "- Argument samples: `{}`\n",
                serde_json::to_string(&g.samples).unwrap_or_default()
            ));
        }
        if !g.stack.is_empty() {
            design.push_str(&format!("- JS stack (innermost first): {}\n", g.stack.join(" ← ")));
        }
        if let Some(ref f) = g.required_from {
            design.push_str(&format!("- Required from: `{f}`\n"));
        }
        if let Some(ref o) = g.observed {
            design.push_str(&format!("- Observed on Android: {o}\n"));
        }
        design.push('\n');
    }
    if let Some(r) = input.last_report {
        design.push_str(&format!("## Latest test run\n\n{}\n\n", r.summary()));
        for f in r.failures() {
            design.push_str(&format!(
                "- ❌ {} `{}` — expected `{}`, got `{}`\n",
                f.id,
                f.signature,
                f.expected.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                f.actual.as_ref().map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            ));
        }
    }
    fs::write(dir.join("design.md"), design).map_err(|e| e.to_string())?;

    // tasks.md — implementation plan that closes the loop through the repair engine
    let tasks = format!(
        "# Implementation Plan\n\n- [ ] 1. Implement the `{m}` adapter\n  - Edit `modules/{slug}/adapter.js` so every requirement in requirements.md holds\n  - Keep to the runtime constraints in design.md (CommonJS, no `__e2a*`, no eval)\n  - _Requirements: 1-{n}_\n\n- [ ] 2. Run differential verification\n  - Run `electron2apk repair verify {m} --workspace <this workspace>`\n  - Iterate on task 1 until all vectors pass\n\n- [ ] 3. Review and approve\n  - Inspect the adapter and test report, then run `electron2apk repair approve {m} --workspace <this workspace>`\n  - Rebuild the APK with `electron2apk build <app> -o <out.apk> --adapters <this workspace>`\n",
        slug = input.slug,
        n = input.vectors.iter().filter(|v| v.op != "load").count() + 1
    );
    fs::write(dir.join("tasks.md"), tasks).map_err(|e| e.to_string())?;
    Ok(dir)
}
