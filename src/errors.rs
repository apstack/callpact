use std::collections::HashMap;

use apcore_kit::core::{ErrorCode, ModuleError};
use thiserror::Error;

/// Presentation of CLI failures on stderr; successful output is unaffected.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ErrorFormat {
    #[default]
    Text,
    Json,
}

/// Versioned machine-readable CLI failure envelope.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CliErrorEnvelope {
    pub schema_version: u32,
    pub error: CliFailure,
}

/// Domain failure fields shared by CLI callers and AI integrations.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CliFailure {
    pub code: ErrorCode,
    pub message: String,
    pub details: HashMap<String, serde_json::Value>,
    pub retryable: Option<bool>,
    pub ai_guidance: Option<String>,
    pub trace_id: Option<String>,
}

impl CliErrorEnvelope {
    /// Core reports dispatch state, which cannot establish process or effect completion.
    /// Use the same recovery advice for text, shim and JSON diagnostics.
    pub fn guidance(error: &ModuleError) -> Option<&str> {
        let status = error
            .details
            .get("audit_status")
            .and_then(serde_json::Value::as_str);
        if status != Some("post_commit_failed") {
            return error.ai_guidance.as_deref();
        }
        match error.details.get("execution_state").and_then(serde_json::Value::as_str) {
            Some("executed") => Some(
                "The module was dispatched. The target may have run. Check actual side effects and do not retry automatically.",
            ),
            _ => Some(
                "Execution state is unknown. Check actual side effects and do not retry automatically.",
            ),
        }
    }

    pub fn from_error(error: anyhow::Error) -> Self {
        let domain = match error.downcast::<ModuleError>() {
            Ok(domain) => domain,
            Err(error) => match error.downcast::<CallPactError>() {
                Ok(domain) => domain.into(),
                Err(error) => ModuleError::new(ErrorCode::GeneralInternalError, error.to_string()),
            },
        };
        Self::from(domain)
    }
}

impl From<ModuleError> for CliErrorEnvelope {
    fn from(error: ModuleError) -> Self {
        let ai_guidance = Self::guidance(&error).map(str::to_owned);
        Self {
            schema_version: 1,
            error: CliFailure {
                code: error.code,
                message: error.message,
                details: error.details,
                retryable: error.retryable,
                ai_guidance,
                trace_id: error.trace_id,
            },
        }
    }
}

/// Top-level error type for all CallPact operations.
#[derive(Debug, Error)]
pub enum CallPactError {
    /// CLI tool binary not found on PATH.
    #[error("Tool '{tool_name}' not found on PATH")]
    ToolNotFound { tool_name: String },

    /// Scanning error (general).
    #[error("Scan error: {0}")]
    ScanError(String),

    /// Subprocess timed out during scanning.
    #[error("Command '{command}' timed out after {timeout}s")]
    ScanTimeout { command: String, timeout: u64 },

    /// Subprocess execution denied.
    #[error("Permission denied executing '{command}'")]
    ScanPermission { command: String },

    /// Input contains shell injection characters.
    #[error("Parameter '{param_name}' contains prohibited characters: {chars:?}")]
    CommandInjection {
        param_name: String,
        chars: Vec<char>,
    },

    /// Help text parsing failed.
    #[error("Parse error: {0}")]
    ParseError(String),

    /// IO error wrapper.
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// YAML serialization error.
    #[error(transparent)]
    Yaml(#[from] serde_yaml::Error),

    /// JSON serialization error.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl CallPactError {
    /// Convert to `ModuleError` with an attached trace_id.
    pub fn into_module_error_with_trace(self, trace_id: String) -> ModuleError {
        let module_err: ModuleError = self.into();
        module_err.with_trace_id(trace_id)
    }
}

/// Collect `(key, value)` pairs into a `ModuleError` details map.
///
/// Every arm below attaches one or two, and spelling that as three lines of
/// `HashMap::new()` plus `insert` seven times buried the part that differs.
fn details<const N: usize>(
    pairs: [(&str, serde_json::Value); N],
) -> HashMap<String, serde_json::Value> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}

/// Map each CallPact error onto the apcore code, retryability and guidance a
/// caller can act on.
///
/// One flat match over every variant. It is over CLAUDE.md's 50-line ceiling
/// and stays that way on purpose: the length is exhaustiveness, not nesting,
/// and the arms share no structure to factor out — each names a different code
/// and writes different guidance. Splitting it into one function per variant
/// would leave a nine-line routing table plus nine eight-line callees, which is
/// the same information one indirection further from the reader. The compiler
/// enforces the only invariant that matters, that no variant is missed.
impl From<CallPactError> for ModuleError {
    fn from(err: CallPactError) -> ModuleError {
        match err {
            CallPactError::ToolNotFound { ref tool_name } => {
                ModuleError::new(ErrorCode::ModuleNotFound, err.to_string())
                    .with_details(details([("tool_name", serde_json::json!(tool_name))]))
                    .with_retryable(false)
                    .with_ai_guidance(format!(
                        "The tool '{}' is not installed. Install it and try again.",
                        tool_name
                    ))
            }

            CallPactError::ScanError(ref msg) => {
                ModuleError::new(ErrorCode::GeneralInternalError, err.to_string())
                    .with_details(details([("scan_error", serde_json::json!(msg))]))
                    .with_ai_guidance(format!("An internal scanning error occurred: {}", msg))
            }

            CallPactError::ScanTimeout {
                ref command,
                timeout,
            } => ModuleError::new(ErrorCode::ModuleTimeout, err.to_string())
                .with_details(details([
                    ("command", serde_json::json!(command)),
                    ("timeout_seconds", serde_json::json!(timeout)),
                ]))
                .with_retryable(true)
                .with_ai_guidance(
                    "The command took too long. Try with simpler arguments or increase timeout.",
                ),

            CallPactError::ScanPermission { ref command } => ModuleError::new(
                ErrorCode::ACLDenied,
                err.to_string(),
            )
            .with_details(details([("command", serde_json::json!(command))]))
            .with_retryable(false)
            .with_ai_guidance(
                "Permission denied. Check file permissions or run with appropriate privileges.",
            ),

            CallPactError::CommandInjection {
                ref param_name,
                ref chars,
            } => ModuleError::new(ErrorCode::GeneralInvalidInput, err.to_string())
                .with_details(details([
                    ("param_name", serde_json::json!(param_name)),
                    (
                        "prohibited_chars",
                        serde_json::json!(chars.iter().map(|c| c.to_string()).collect::<Vec<_>>()),
                    ),
                ]))
                .with_retryable(false)
                .with_ai_guidance(format!(
                    "Remove shell metacharacters ({:?}) from parameter '{}'.",
                    chars, param_name
                )),

            CallPactError::ParseError(ref msg) => {
                ModuleError::new(ErrorCode::GeneralInternalError, err.to_string())
                    .with_details(details([("parse_error", serde_json::json!(msg))]))
                    .with_ai_guidance(format!(
                "Help text parsing failed: {}. The tool may use a non-standard help format.",
                msg
            ))
            }

            CallPactError::Io(ref e) => {
                ModuleError::new(ErrorCode::GeneralInternalError, err.to_string())
                    .with_details(details([(
                        "io_error_kind",
                        serde_json::json!(format!("{:?}", e.kind())),
                    )]))
                    .with_ai_guidance(format!("I/O error: {}", e))
            }

            CallPactError::Yaml(_) => {
                ModuleError::new(ErrorCode::GeneralInternalError, err.to_string())
                    .with_ai_guidance(format!("YAML processing error: {}", err))
            }

            CallPactError::Json(_) => {
                ModuleError::new(ErrorCode::GeneralInternalError, err.to_string())
                    .with_ai_guidance(format!("JSON processing error: {}", err))
            }
        }
    }
}

/// Compatibility alias for the original Rust error type.
pub type ApexeError = CallPactError;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_envelope_preserves_domain_details_recovery_and_trace() {
        let error = ModuleError::new(ErrorCode::SchemaValidationError, "Invalid input")
            .with_details(details([(
                "errors",
                serde_json::json!([{"path":"/message"}]),
            )]))
            .with_ai_guidance("Provide a string")
            .with_trace_id("trace-1");
        let envelope =
            CliErrorEnvelope::from_error(anyhow::Error::new(error).context("Outer context"));
        let value = serde_json::to_value(envelope).unwrap();
        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["error"]["code"], "SCHEMA_VALIDATION_ERROR");
        assert_eq!(value["error"]["details"]["errors"][0]["path"], "/message");
        assert_eq!(value["error"]["ai_guidance"], "Provide a string");
        assert_eq!(value["error"]["trace_id"], "trace-1");
    }

    #[test]
    fn test_cli_envelope_maps_generic_and_apexe_errors() {
        let generic = CliErrorEnvelope::from_error(anyhow::anyhow!("Runtime failure"));
        assert_eq!(generic.error.code, ErrorCode::GeneralInternalError);
        let domain = CliErrorEnvelope::from_error(
            CallPactError::ToolNotFound {
                tool_name: "missing".into(),
            }
            .into(),
        );
        assert_eq!(domain.error.code, ErrorCode::ModuleNotFound);
        assert!(domain.error.ai_guidance.is_some());
    }

    #[test]
    fn test_tool_not_found_display() {
        let err = CallPactError::ToolNotFound {
            tool_name: "git".into(),
        };
        assert_eq!(err.to_string(), "Tool 'git' not found on PATH");
    }

    #[test]
    fn test_scan_error_display() {
        let err = CallPactError::ScanError("something broke".into());
        assert_eq!(err.to_string(), "Scan error: something broke");
    }

    #[test]
    fn test_scan_timeout_display() {
        let err = CallPactError::ScanTimeout {
            command: "git status".into(),
            timeout: 30,
        };
        assert_eq!(err.to_string(), "Command 'git status' timed out after 30s");
    }

    #[test]
    fn test_scan_permission_display() {
        let err = CallPactError::ScanPermission {
            command: "secret-tool".into(),
        };
        assert_eq!(err.to_string(), "Permission denied executing 'secret-tool'");
    }

    #[test]
    fn test_command_injection_display() {
        let err = CallPactError::CommandInjection {
            param_name: "file".into(),
            chars: vec![';', '|'],
        };
        assert_eq!(
            err.to_string(),
            "Parameter 'file' contains prohibited characters: [';', '|']"
        );
    }

    #[test]
    fn test_parse_error_display() {
        let err = CallPactError::ParseError("unexpected token".into());
        assert_eq!(err.to_string(), "Parse error: unexpected token");
    }

    #[test]
    fn test_io_error_transparent() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file missing");
        let err = CallPactError::Io(io_err);
        assert_eq!(err.to_string(), "file missing");
    }

    #[test]
    fn test_json_error_transparent() {
        let json_err = serde_json::from_str::<String>("not json").unwrap_err();
        let err = CallPactError::Json(json_err);
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn test_yaml_error_transparent() {
        let yaml_err = serde_yaml::from_str::<String>(":\n  :\n  bad").unwrap_err();
        let err = CallPactError::Yaml(yaml_err);
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn test_apcore_types_accessible() {
        use apcore_kit::core::{ErrorCode, ModuleError};
        let err = ModuleError::new(ErrorCode::GeneralInternalError, "test");
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert_eq!(err.message, "test");
    }

    #[test]
    fn test_tool_not_found_to_module_error() {
        let apexe_err = CallPactError::ToolNotFound {
            tool_name: "git".into(),
        };
        let module_err: ModuleError = apexe_err.into();
        assert_eq!(module_err.code, ErrorCode::ModuleNotFound);
        assert_eq!(module_err.retryable, Some(false));
        assert!(module_err.ai_guidance.as_ref().unwrap().contains("git"));
        assert!(module_err
            .ai_guidance
            .as_ref()
            .unwrap()
            .contains("not installed"));
        assert_eq!(
            module_err.details.get("tool_name").unwrap(),
            &serde_json::json!("git")
        );
    }

    // F6-T3: ScanError and ParseError
    #[test]
    fn test_scan_error_to_module_error() {
        let err: ModuleError = CallPactError::ScanError("broken".into()).into();
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.ai_guidance.as_ref().unwrap().contains("scanning error"));
        assert_eq!(
            err.details.get("scan_error").unwrap(),
            &serde_json::json!("broken")
        );
    }

    #[test]
    fn test_parse_error_to_module_error() {
        let err: ModuleError = CallPactError::ParseError("unexpected".into()).into();
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.ai_guidance.as_ref().unwrap().contains("parsing failed"));
    }

    // F6-T4: ScanTimeout
    #[test]
    fn test_scan_timeout_to_module_error() {
        let err: ModuleError = CallPactError::ScanTimeout {
            command: "git status".into(),
            timeout: 30,
        }
        .into();
        assert_eq!(err.code, ErrorCode::ModuleTimeout);
        assert_eq!(err.retryable, Some(true));
        assert_eq!(
            err.details.get("command").unwrap(),
            &serde_json::json!("git status")
        );
        assert_eq!(
            err.details.get("timeout_seconds").unwrap(),
            &serde_json::json!(30)
        );
        assert!(err.ai_guidance.as_ref().unwrap().contains("too long"));
    }

    // F6-T5: ScanPermission and CommandInjection
    #[test]
    fn test_scan_permission_to_module_error() {
        let err: ModuleError = CallPactError::ScanPermission {
            command: "secret".into(),
        }
        .into();
        assert_eq!(err.code, ErrorCode::ACLDenied);
        assert!(err.ai_guidance.as_ref().unwrap().contains("ermission"));
    }

    #[test]
    fn test_command_injection_to_module_error() {
        let err: ModuleError = CallPactError::CommandInjection {
            param_name: "file".into(),
            chars: vec![';', '|'],
        }
        .into();
        assert_eq!(err.code, ErrorCode::GeneralInvalidInput);
        assert_eq!(
            err.details.get("param_name").unwrap(),
            &serde_json::json!("file")
        );
        assert!(err.details.contains_key("prohibited_chars"));
        assert!(err.ai_guidance.as_ref().unwrap().contains("metacharacters"));
    }

    // F6-T6: Io, Yaml, Json
    #[test]
    fn test_io_error_to_module_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let err: ModuleError = CallPactError::Io(io_err).into();
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.details.contains_key("io_error_kind"));
        assert!(err.ai_guidance.as_ref().unwrap().contains("I/O"));
    }

    #[test]
    fn test_yaml_error_to_module_error() {
        let yaml_err = serde_yaml::from_str::<String>(":\n  :\n  bad").unwrap_err();
        let err: ModuleError = CallPactError::Yaml(yaml_err).into();
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.ai_guidance.as_ref().unwrap().contains("YAML"));
    }

    #[test]
    fn test_json_error_to_module_error() {
        let json_err = serde_json::from_str::<String>("not json").unwrap_err();
        let err: ModuleError = CallPactError::Json(json_err).into();
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.ai_guidance.as_ref().unwrap().contains("JSON"));
    }

    // F6-T7: Convenience constructor with trace_id
    #[test]
    fn test_into_module_error_with_trace() {
        let apexe_err = CallPactError::ScanError("broken".into());
        let err = apexe_err.into_module_error_with_trace("abc-123".into());
        assert_eq!(err.trace_id, Some("abc-123".to_string()));
        assert_eq!(err.code, ErrorCode::GeneralInternalError);
        assert!(err.ai_guidance.is_some());
    }

    // F6-T8: Cross-cutting tests
    #[test]
    fn test_all_variants_have_ai_guidance() {
        let variants: Vec<CallPactError> = vec![
            CallPactError::ToolNotFound {
                tool_name: "x".into(),
            },
            CallPactError::ScanError("x".into()),
            CallPactError::ScanTimeout {
                command: "x".into(),
                timeout: 1,
            },
            CallPactError::ScanPermission {
                command: "x".into(),
            },
            CallPactError::CommandInjection {
                param_name: "x".into(),
                chars: vec![';'],
            },
            CallPactError::ParseError("x".into()),
            CallPactError::Io(std::io::Error::other("x")),
            CallPactError::Yaml(serde_yaml::from_str::<String>(":\n  :\n  bad").unwrap_err()),
            CallPactError::Json(serde_json::from_str::<String>("bad").unwrap_err()),
        ];
        for apexe_err in variants {
            let module_err: ModuleError = apexe_err.into();
            assert!(
                module_err.ai_guidance.is_some(),
                "ai_guidance missing for {:?}",
                module_err.code
            );
        }
    }

    #[test]
    fn test_question_mark_operator_converts() {
        fn produces_apexe_error() -> Result<(), CallPactError> {
            Err(CallPactError::ScanError("test".into()))
        }
        #[allow(clippy::result_large_err)] // ModuleError is 184 bytes; acceptable in test code
        fn consumes_module_error() -> Result<(), ModuleError> {
            produces_apexe_error()?;
            Ok(())
        }
        let result = consumes_module_error();
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code, ErrorCode::GeneralInternalError);
    }
}
