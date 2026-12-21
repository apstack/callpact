//! A circuit breaker that opens on dependency failures, not on caller mistakes.
//!
//! apcore-kit's [`CircuitBreakerGuard`] feeds every reported outcome into its
//! rolling window. For a module wrapping a CLI binary that inverts what the
//! breaker is for:
//!
//! * Five calls rejected by input validation — the binary never spawned — open
//!   the circuit for every caller of that module.
//! * Five calls where the binary really did fail (`ls` on a missing path,
//!   exit 1) leave it closed, because a non-zero exit is a successful
//!   execution as far as the module is concerned.
//!
//! So a tool that is broken keeps its circuit closed while a caller sending a
//! schema-invalid object disables the tool for everyone. A breaker exists to
//! stop calls to an unhealthy dependency; a validation rejection is evidence of
//! the opposite — the module was reachable and its contract was enforced
//! exactly as designed.
//!
//! It also collides with CallPact's audience. Schema trial-and-error is the
//! normal behaviour of an LLM caller: an agent that sends `{"l": true, "1":
//! true}`, reads the refusal and corrects itself is the success case for
//! `x-apexe-conflicts-with`. Doing that five times must not disable the tool.
//!
//! This wrapper keeps the guard's state machine and filters what reaches it, so
//! only outcomes that say something about the dependency's health count. A
//! filtered outcome still releases the permit's capacity: an ignored sample
//! must neither open nor close a circuit, but a half-open probe must not keep
//! the slot occupied forever.

use apcore_kit::core::resources::{
    AdmissionGuard, AdmissionPermit, AdmissionView, PermitOutcomeFacts,
};
use apcore_kit::core::ModuleError;
use apcore_kit::runtime::{CircuitBreakerGuard, CircuitBreakerGuardConfig, CircuitBreakerState};

/// Error codes that describe the caller or a governance decision, never the
/// health of the wrapped dependency.
///
/// Everything a caller can provoke by sending the wrong arguments is excluded:
/// the module answered correctly and is in no worse shape for having done so.
/// Governance refusals (ACL, approval) are excluded for the same reason, and
/// because letting a denied caller open a circuit shared with allowed callers
/// turns an access-control rule into a denial of service.
fn is_caller_fault_code(code: &str) -> bool {
    const CALLER_FAULT_CODES: &[&str] = &[
        // Argument objects that never became a subprocess.
        "SCHEMA_VALIDATION_ERROR",
        "SCHEMA_UNION_NO_MATCH",
        "SCHEMA_UNION_AMBIGUOUS",
        "SCHEMA_MAX_DEPTH_EXCEEDED",
        "GENERAL_INVALID_INPUT",
        "MODULE_NOT_FOUND",
        "INVALID_MODULE_ID",
        // Governance decisions: deliberate refusals, not failures.
        "ACL_DENIED",
        "APPROVAL_DENIED",
        "APPROVAL_TIMEOUT",
        "APPROVAL_PENDING",
        "EXECUTION_CANCELLED",
        "CALL_DEPTH_EXCEEDED",
        "CIRCULAR_CALL",
        "CALL_FREQUENCY_EXCEEDED",
        "CALL_BUDGET_EXCEEDED",
    ];
    CALLER_FAULT_CODES.contains(&code)
}

/// [`CircuitBreakerGuard`] with caller-fault outcomes filtered out.
#[derive(Debug)]
pub struct HealthOnlyCircuitBreaker {
    inner: CircuitBreakerGuard,
}

impl HealthOnlyCircuitBreaker {
    /// Wrap an already-configured guard.
    #[must_use]
    pub fn new(inner: CircuitBreakerGuard) -> Self {
        Self { inner }
    }

    /// Build one with the guard's default thresholds.
    ///
    /// # Panics
    ///
    /// Panics only if the compile-time default configuration is rejected by
    /// Kit's validator, which the default values never violate.
    #[must_use]
    pub fn with_defaults() -> Self {
        // INVARIANT: CircuitBreakerGuardConfig::default() has a valid
        // threshold, window and sample count.
        let inner = CircuitBreakerGuard::new(CircuitBreakerGuardConfig::default(), None, None)
            .expect("default circuit breaker configuration is valid");
        Self::new(inner)
    }

    /// Current state for a `(module_id, caller_id)` pair in the default
    /// partition. Test/observability accessor.
    #[must_use]
    pub fn state(&self, module_id: &str, caller_id: &str) -> CircuitBreakerState {
        self.inner.get_state("default", module_id, Some(caller_id))
    }
}

impl AdmissionGuard for HealthOnlyCircuitBreaker {
    fn acquire(&self, view: &AdmissionView) -> Result<Box<dyn AdmissionPermit>, ModuleError> {
        let inner = self.inner.acquire(view)?;
        Ok(Box::new(HealthOnlyPermit { inner }))
    }
}

/// A permit that suppresses caller-fault outcomes before they reach the
/// circuit's rolling window.
#[derive(Debug)]
struct HealthOnlyPermit {
    inner: Box<dyn AdmissionPermit>,
}

impl AdmissionPermit for HealthOnlyPermit {
    fn record_outcome(&self, facts: &PermitOutcomeFacts) {
        if let Some(code) = facts.error_code.as_deref() {
            if is_caller_fault_code(code) {
                tracing::debug!(
                    error_code = code,
                    "Not counting caller-fault error against the circuit breaker"
                );
                // Releasing here is idempotent: the pipeline also releases
                // after settlement. It matters for a half-open probe, whose
                // slot must be freed even though the outcome is ignored.
                self.inner.release_capacity();
                return;
            }
        }
        self.inner.record_outcome(facts);
    }

    fn release_capacity(&self) {
        self.inner.release_capacity();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Arc;

    use apcore_kit::core::resources::PermitOutcomeFacts;
    use apcore_kit::core::{
        AuditStatus, Clock, CommitState, ErrorCode, ExecutionState, ModuleOutcome,
    };

    /// A clock the test advances by hand, so half-open transitions are
    /// deterministic instead of depending on real elapsed time.
    #[derive(Debug)]
    struct TestClock {
        now: AtomicI64,
    }

    impl TestClock {
        fn new() -> Self {
            Self {
                now: AtomicI64::new(0),
            }
        }

        fn advance(&self, millis: i64) {
            self.now.fetch_add(millis, Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl Clock for TestClock {
        fn monotonic_ms(&self) -> i64 {
            self.now.load(Ordering::SeqCst)
        }

        fn wall_utc_ms(&self) -> Option<i64> {
            None
        }

        async fn sleep_until_ms(&self, _deadline_ms: i64) {}
    }

    fn breaker_with_clock(clock: &Arc<TestClock>) -> HealthOnlyCircuitBreaker {
        let inner = CircuitBreakerGuard::new(
            CircuitBreakerGuardConfig::default(),
            Some(clock.clone()),
            None,
        )
        .expect("default circuit breaker configuration is valid");
        HealthOnlyCircuitBreaker::new(inner)
    }

    fn view(module_id: &str) -> AdmissionView {
        AdmissionView {
            partition_id: "default".to_string(),
            module_id: module_id.to_string(),
            caller_id: None,
            attempt_id: "attempt-1".to_string(),
            generation: 1,
            remaining_ms: None,
        }
    }

    fn facts(error_code: Option<&str>) -> PermitOutcomeFacts {
        PermitOutcomeFacts {
            dispatched: true,
            execution_state: if error_code.is_some() {
                ExecutionState::Unknown
            } else {
                ExecutionState::Executed
            },
            module_outcome: if error_code.is_some() {
                ModuleOutcome::Error
            } else {
                ModuleOutcome::Ok
            },
            commit_state: CommitState::NotApplicable,
            audit_status: AuditStatus::Recorded,
            error_code: error_code.map(str::to_string),
            timed_out: false,
            cancelled: false,
        }
    }

    /// Acquire and settle up to `count` calls carrying `code`. Once the
    /// circuit opens, further acquires are refused and skipped.
    fn report_errors(breaker: &HealthOnlyCircuitBreaker, code: &str, count: usize) {
        for _ in 0..count {
            let Ok(permit) = breaker.acquire(&view("cli.ls")) else {
                continue;
            };
            permit.record_outcome(&facts(Some(code)));
            permit.release_capacity();
        }
    }

    #[test]
    fn test_validation_errors_do_not_open_the_circuit() {
        // Regression (#22): five conflict refusals — the binary never ran —
        // opened `cli.ls` for every caller, and the next valid call was
        // rejected outright.
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        report_errors(&breaker, "GENERAL_INVALID_INPUT", 10);

        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Closed);
        assert!(breaker.acquire(&view("cli.ls")).is_ok());
    }

    #[test]
    fn test_suppressed_error_releases_the_half_open_slot() {
        let clock = Arc::new(TestClock::new());
        let breaker = breaker_with_clock(&clock);
        report_errors(&breaker, "MODULE_TIMEOUT", 10);
        clock.advance(30_000);
        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::HalfOpen);

        let probe = breaker
            .acquire(&view("cli.ls"))
            .expect("half-open admits one probe");
        assert!(
            breaker.acquire(&view("cli.ls")).is_err(),
            "one probe at a time"
        );

        // A caller-fault outcome on the probe is ignored, but its slot must be
        // released so the next caller can probe.
        probe.record_outcome(&facts(Some("GENERAL_INVALID_INPUT")));
        probe.release_capacity();

        assert_eq!(
            breaker.state("cli.ls", ""),
            CircuitBreakerState::HalfOpen,
            "a suppressed probe must not close a circuit real failures opened"
        );
        assert!(breaker.acquire(&view("cli.ls")).is_ok());
    }

    #[test]
    fn test_a_real_failure_during_a_probe_reopens_the_circuit() {
        let clock = Arc::new(TestClock::new());
        let breaker = breaker_with_clock(&clock);
        report_errors(&breaker, "MODULE_TIMEOUT", 10);
        clock.advance(30_000);
        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::HalfOpen);

        let probe = breaker.acquire(&view("cli.ls")).expect("probe admitted");
        probe.record_outcome(&facts(Some("MODULE_TIMEOUT")));
        probe.release_capacity();

        // The probe failure reopens the circuit at the current clock reading,
        // and the recovery window has not elapsed again.
        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Open);
        assert!(breaker.acquire(&view("cli.ls")).is_err());
    }

    #[test]
    fn test_schema_validation_errors_do_not_open_the_circuit() {
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        report_errors(&breaker, "SCHEMA_VALIDATION_ERROR", 10);

        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Closed);
    }

    #[test]
    fn test_acl_denials_do_not_open_the_circuit() {
        // A denied caller must not be able to disable the module for the
        // callers the ACL allows.
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        report_errors(&breaker, "ACL_DENIED", 10);

        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Closed);
    }

    #[test]
    fn test_timeouts_still_open_the_circuit() {
        // The behaviour the breaker exists for has to survive the filter.
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        report_errors(&breaker, "MODULE_TIMEOUT", 10);

        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Open);
        assert_eq!(
            breaker
                .acquire(&view("cli.ls"))
                .expect_err("an open circuit rejects")
                .code,
            ErrorCode::official("CIRCUIT_BREAKER_OPEN")
        );
    }

    #[test]
    fn test_execution_errors_still_open_the_circuit() {
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        report_errors(&breaker, "MODULE_EXECUTE_ERROR", 10);

        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Open);
    }

    #[test]
    fn test_a_pre_dispatch_abort_never_counts() {
        let breaker = HealthOnlyCircuitBreaker::with_defaults();
        for _ in 0..10 {
            let permit = breaker.acquire(&view("cli.ls")).expect("admitted");
            let mut aborted = facts(Some("MODULE_TIMEOUT"));
            aborted.dispatched = false;
            permit.record_outcome(&aborted);
            permit.release_capacity();
        }
        assert_eq!(breaker.state("cli.ls", ""), CircuitBreakerState::Closed);
    }

    #[test]
    fn test_unknown_error_codes_default_to_unhealthy() {
        // A code apcore adds later must keep the breaker protective rather
        // than silently stop counting.
        assert!(!is_caller_fault_code("MODULE_LOAD_ERROR"));
        assert!(!is_caller_fault_code("GENERAL_INTERNAL_ERROR"));
        assert!(is_caller_fault_code("GENERAL_INVALID_INPUT"));
    }
}
