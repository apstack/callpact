//! Execute the corpus-owned protocol vectors without starting a subprocess.

use super::{apply_overlay, argv::resolve_command_argv, CliToolConverter, ToolOverlay};
use crate::governance::path_guard::AccessMode;
use crate::models::ScannedCLITool;
use crate::module::{approval::needs_prompt_for_input, CliModule};
use apcore_kit::toolkit::ScannedModule;
use serde::Deserialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    overlay: Value,
    cases: Vec<Value>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Case {
    #[serde(default)]
    path: Vec<String>,
    argv: Vec<String>,
    #[serde(default)]
    reject: bool,
    input: Option<Value>,
    approval: Option<bool>,
    write: Option<bool>,
    rendered: Option<Vec<String>>,
}

fn check_case(modules: &[ScannedModule], case: &Case) {
    let selected = modules.iter().find(|m| {
        let route = m.metadata["command_path"].as_array().unwrap();
        route[1..] == case.path
    });
    let Some(module) = selected else {
        assert!(case.reject, "Missing declared route {case:?}");
        return;
    };
    let parsed = resolve_command_argv(&case.argv, &module.input_schema, &case.path, None);
    let cli = CliModule::from_scanned(module, 1000).unwrap();
    if case.reject {
        if let Ok(resolved) = parsed {
            assert!(
                cli.planned_argv(&resolved.input).is_err(),
                "Unexpected admission {case:?}"
            );
        }
        return;
    }
    let input = parsed.unwrap().input;
    assert_eq!(Some(&input), case.input.as_ref(), "{case:?}");
    let annotations = module.annotations.as_ref().unwrap();
    let approval = annotations.requires_approval && needs_prompt_for_input(annotations, &input);
    assert_eq!(Some(approval), case.approval, "{case:?}");
    let write = cli.access_mode(&input) == AccessMode::Write;
    assert_eq!(Some(write), case.write, "{case:?}");
    let rendered = cli.planned_argv(&input).unwrap();
    if let Some(expected) = &case.rendered {
        assert_eq!(&rendered, expected);
    }
}

/// Inspect the stable envelope before decoding future body or case fields.
fn decode_vector(
    vector: Vector,
    minimum: bool,
) -> Result<Option<(ToolOverlay, Vec<Case>)>, String> {
    use crate::scanner::overlay_store::{parse_overlay, OverlayError};
    let overlay = match parse_overlay("vector", &vector.overlay.to_string()) {
        Err(OverlayError::UnsupportedCapability { .. }) if minimum => return Ok(None),
        result => result.map_err(|error| error.to_string())?,
    };
    let cases = vector
        .cases
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| error.to_string())?;
    Ok(Some((overlay, cases)))
}

#[test]
fn test_overlay_protocol_conformance_forward_boundary() {
    let future = || Vector {
        overlay: serde_json::json!({"schema_version":"2.0", "command":"toy", "variant":"unknown",
            "requires":["future"], "new_grammar":true}),
        cases: vec![serde_json::json!({"future_assertion":true})],
    };
    assert!(decode_vector(future(), true).unwrap().is_none());
    assert!(decode_vector(future(), false).is_err());
    let mut broken = future();
    broken.overlay["requires"] = serde_json::json!([]);
    assert!(decode_vector(broken, true).is_err());
}

#[test]
fn test_overlay_protocol_conformance() {
    let overlays = crate::environment::TEST_CORPUS
        .get_os()
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cli-permissions/overlays")
        });
    let directory = overlays.with_file_name("conformance");
    if !directory.is_dir() {
        assert!(
            std::env::var_os("CALLPACT_REQUIRE_CONFORMANCE").is_none(),
            "Missing protocol vectors in {}",
            directory.display()
        );
        return;
    }
    let minimum = std::env::var("CALLPACT_MINIMUM_READER").as_deref() == Ok("1");
    let mut features = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|ext| ext == "json") {
            continue;
        }
        let vector: Vector = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let Some((overlay, cases)) = decode_vector(vector, minimum)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
        else {
            continue;
        };
        features.extend(overlay.requires.clone().unwrap_or_default());
        let mut tool = ScannedCLITool {
            name: overlay.command.clone(),
            variant: overlay.variant,
            binary_path: "/fixture".into(),
            ..Default::default()
        };
        apply_overlay(&mut tool, &overlay);
        let modules = CliToolConverter::new().convert(&tool);
        assert!(!cases.is_empty());
        for case in cases {
            check_case(&modules, &case);
        }
    }
    assert!(!features.is_empty(), "No supported vectors");
    // A reader may implement a capability before the corpus adopts it.
    for entry in std::fs::read_dir(overlays).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|ext| ext == "json") {
            continue;
        }
        let raw: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for name in raw["requires"].as_array().into_iter().flatten() {
            let name = name.as_str().unwrap();
            if !minimum || super::overlay::SUPPORTED_CAPABILITIES.contains(&name) {
                assert!(features.contains(name), "Missing vector for {name}");
            }
        }
    }
}
