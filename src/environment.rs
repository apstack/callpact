//! Resolve the CallPact environment name and its legacy CallPact alias.

use std::ffi::OsString;

#[derive(Clone, Copy)]
pub(crate) struct Variable {
    pub(crate) preferred: &'static str,
    pub(crate) legacy: &'static str,
}

impl Variable {
    pub(crate) fn get_os(self) -> Option<OsString> {
        std::env::var_os(self.preferred).or_else(|| std::env::var_os(self.legacy))
    }

    pub(crate) fn get(self) -> Option<String> {
        self.get_os()?.into_string().ok()
    }

    /// Select the name passed to clap without changing the process environment.
    pub(crate) fn selected_name(self) -> &'static str {
        if std::env::var_os(self.preferred).is_some() || std::env::var_os(self.legacy).is_none() {
            self.preferred
        } else {
            self.legacy
        }
    }
}

macro_rules! variables {
    ($($(#[$attr:meta])* $name:ident),* $(,)?) => {
        $(
            $(#[$attr])*
            pub(crate) const $name: Variable = Variable {
                preferred: concat!("CALLPACT_", stringify!($name)),
                legacy: concat!("APEXE_", stringify!($name)),
            };
        )*
    };
}

variables!(
    APPROVAL_TIMEOUT_SECONDS,
    AUTH_TOKEN,
    BINDINGS_DIR,
    CACHE_DIR,
    DEFAULT_OVERLAY_REPOSITORY,
    DELEGATION,
    JWT_SECRET,
    LOCAL_TIMEOUT,
    LOG_LEVEL,
    OFFLINE,
    OPENAPI_TOKEN,
    OVERLAY_DIRS,
    REAL_SHELL,
    SCAN_DEPTH,
    SESSION_CWD,
    SESSION_DAEMON,
    SESSION_IDLE_SECONDS,
    SESSION_SOCKET,
    SESSION_STOP,
    SHELL_ALLOW_PATH,
    SHELL_DEPTH,
    SHELL_LOCKED,
    SHIM_DIR,
    #[cfg(test)]
    TEST_CORPUS,
    TIMEOUT,
);
