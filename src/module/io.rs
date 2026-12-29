use apcore_kit::core::{ErrorCode, ModuleError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StdinMode {
    #[default]
    Null,
    Inherit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionIo {
    #[default]
    Captured,
    Passthrough {
        stdin: StdinMode,
    },
}

/// I/O mode alone cannot distinguish a one-shot CLI from an embedded executor.
/// Only a local CLI can own the process-wide SIGINT disposition.
#[derive(Debug, Clone, Copy)]
pub(super) enum ExecutionSurface {
    Hosted(ExecutionIo),
    Local(ExecutionIo),
}

impl Default for ExecutionSurface {
    fn default() -> Self {
        Self::Hosted(ExecutionIo::Captured)
    }
}

impl ExecutionSurface {
    pub(super) fn io(self) -> ExecutionIo {
        match self {
            Self::Hosted(io) | Self::Local(io) => io,
        }
    }

    #[cfg(unix)]
    fn listen_for_interrupt(self) -> Option<tokio::signal::unix::Signal> {
        match self {
            Self::Hosted(_) => None,
            Self::Local(_) => {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok()
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassthroughOutput {
    pub exit_code: i32,
}

#[derive(Debug)]
pub(crate) enum ExecutionOutput {
    Captured(
        super::executor::SubprocessOutput,
        Option<crate::governance::SandboxOutcome>,
    ),
    Passthrough(PassthroughOutput, Option<crate::governance::SandboxOutcome>),
}

/// Per-command launch overrides for a prepared embedded invocation.
#[derive(Default)]
pub(super) struct LocalEnvironment<'a> {
    pub(super) path: Option<&'a std::ffi::OsStr>,
    pub(super) delegation: Option<&'a str>,
}

pub(crate) fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status.signal().map_or(1, |signal| 128 + signal)
    }
    #[cfg(not(unix))]
    1
}

#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
#[allow(clippy::too_many_arguments)] // Mirrors the execution inputs; a builder would only move them.
pub(super) async fn execute(
    binary: &str,
    args: &[String],
    timeout_ms: u64,
    max_output_bytes: usize,
    surface: ExecutionSurface,
    sandbox: Option<&crate::governance::SandboxRuntime>,
    module_id: &str,
    environment: LocalEnvironment<'_>,
    sandbox_outcome: &mut Option<crate::governance::SandboxOutcome>,
) -> Result<ExecutionOutput, ModuleError> {
    let plan = match sandbox
        .map(|runtime| runtime.plan(module_id, binary, args))
        .transpose()
    {
        Ok(plan) => plan.flatten(),
        Err(error) => {
            *sandbox_outcome = Some(error.outcome());
            return Err(error.into_module_error());
        }
    };

    let (program, argv) = match &plan {
        Some(plan) => (plan.program.as_str(), plan.args.as_slice()),
        None => (binary, args),
    };
    let run = async {
        #[cfg(unix)]
        let interrupt = surface.listen_for_interrupt();
        let mut child = super::executor::spawn_with_io(program, argv, surface.io(), environment)
            .inspect_err(|_| {
                *sandbox_outcome = plan.as_ref().map(|plan| plan.spawn_failed());
            })?;
        wait_for_output(
            &mut child,
            program,
            surface.io(),
            max_output_bytes,
            plan.as_ref(),
            #[cfg(unix)]
            interrupt,
        )
        .await
    };
    let result = super::executor::with_timeout(run, binary, timeout_ms).await;
    if result.is_err() && sandbox_outcome.is_none() {
        *sandbox_outcome = plan.as_ref().map(|plan| plan.observed_outcome(None));
    }
    result
}

#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
async fn wait_for_output(
    child: &mut tokio::process::Child,
    program: &str,
    io: ExecutionIo,
    max_output_bytes: usize,
    plan: Option<&crate::governance::SandboxPlan>,
    #[cfg(unix)] interrupt: Option<tokio::signal::unix::Signal>,
) -> Result<ExecutionOutput, ModuleError> {
    let observed = |code| plan.map(|plan| plan.observed_outcome(Some(code)));
    if io == ExecutionIo::Captured {
        let collect = super::executor::collect_output(child, program, max_output_bytes);
        #[cfg(unix)]
        let output = collect_until_interrupt(collect, interrupt).await?;
        #[cfg(not(unix))]
        let output = collect.await?;
        let outcome = observed(output.exit_code);
        return Ok(ExecutionOutput::Captured(output, outcome));
    }
    let status = wait_passthrough_child(
        child,
        #[cfg(unix)]
        interrupt,
    )
    .await
    .map_err(|error| {
        ModuleError::new(
            ErrorCode::ModuleExecuteError,
            format!("Failed to wait on '{program}': {error}"),
        )
    })?;
    let code = exit_code(status);
    Ok(ExecutionOutput::Passthrough(
        PassthroughOutput { exit_code: code },
        observed(code),
    ))
}

#[cfg(unix)]
fn is_foreground_tty() -> bool {
    // SAFETY: POSIX `tcgetpgrp` and `getpgrp` read process group state only.
    unsafe {
        let pgrp = libc::getpgrp();
        libc::tcgetpgrp(libc::STDIN_FILENO) == pgrp || libc::tcgetpgrp(libc::STDERR_FILENO) == pgrp
    }
}

/// Interactive programs may handle Ctrl-C themselves. Preserve their actual
/// exit status and avoid sending a second copy of a foreground terminal signal.
async fn wait_passthrough_child(
    child: &mut tokio::process::Child,
    #[cfg(unix)] interrupt: Option<tokio::signal::unix::Signal>,
) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(unix)]
    if let Some(mut interrupt) = interrupt {
        loop {
            tokio::select! {
                biased;
                status = child.wait() => return status,
                Some(()) = interrupt.recv() => {
                    if !is_foreground_tty() {
                        if let Some(pid) = child.id() {
                            // SAFETY: wait is cancel-safe and this direct child is unreaped.
                            unsafe { libc::kill(pid as libc::pid_t, libc::SIGINT); }
                        }
                    }
                }
            }
        }
    }
    child.wait().await
}

#[cfg(unix)]
#[allow(clippy::result_large_err)] // Preserve the crate-wide ModuleError boundary.
async fn collect_until_interrupt(
    collect: impl std::future::Future<Output = Result<super::executor::SubprocessOutput, ModuleError>>,
    interrupt: Option<tokio::signal::unix::Signal>,
) -> Result<super::executor::SubprocessOutput, ModuleError> {
    let Some(mut interrupt) = interrupt else {
        return collect.await;
    };
    let mut collect = std::pin::pin!(collect);
    tokio::select! {
        biased;
        result = &mut collect => result,
        Some(()) = interrupt.recv() => {
            // A PTY interrupt may already have stopped the child. Briefly drain
            // its streams before kill_on_drop stops a still-running process.
            tokio::time::timeout(std::time::Duration::from_millis(200), collect)
                .await
                .unwrap_or_else(|_| Err(ModuleError::new(
                    ErrorCode::ModuleExecuteError, "Command interrupted by SIGINT",
                ).with_retryable(false)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passthrough() -> ExecutionIo {
        ExecutionIo::Passthrough {
            stdin: StdinMode::Null,
        }
    }

    /// The regression behind a broken agent session: a local shim wrapped the
    /// caller's whole command in `default_timeout`, so an editor, a server or
    /// a TUI was killed at 30 s and its inherited output arrived torn.
    #[tokio::test]
    async fn test_passthrough_with_zero_timeout_is_unbounded() {
        let output = execute(
            "sleep",
            &["1".to_string()],
            0,
            1024,
            ExecutionSurface::Hosted(passthrough()),
            None,
            "cli.test",
            LocalEnvironment::default(),
            &mut None,
        )
        .await
        .expect("a zero local timeout must not arm a timer");
        match output {
            ExecutionOutput::Passthrough(output, _) => assert_eq!(output.exit_code, 0),
            ExecutionOutput::Captured(_, _) => panic!("expected passthrough output"),
        }
    }

    /// The knob still works: an operator who sets `local_timeout` gets a bound.
    #[tokio::test]
    async fn test_passthrough_with_a_timeout_still_bounds_the_run() {
        let error = execute(
            "sleep",
            &["10".to_string()],
            50,
            1024,
            ExecutionSurface::Hosted(passthrough()),
            None,
            "cli.test",
            LocalEnvironment::default(),
            &mut None,
        )
        .await
        .expect_err("a bounded passthrough call must time out");
        assert_eq!(error.code, ErrorCode::ModuleTimeout);
    }
}
