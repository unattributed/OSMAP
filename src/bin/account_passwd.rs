//! Fixed Rust account-service entry. No config or credential arguments.
fn main() -> std::process::ExitCode {
    let metadata_diagnostic = std::env::args_os().len() == 2
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new("--startup-metadata-diagnostic"));
    let result = if std::env::args_os().len() == 1 || metadata_diagnostic {
        if !metadata_diagnostic
            && std::env::var_os("OSMAP_ACCOUNT_DIAGNOSTICS").as_deref()
                == Some(std::ffi::OsStr::new("1"))
        {
            osmap::account_password_server::diagnostics::start();
        }
        osmap::openbsd::AccountAdmissionSignals::install()
            .map_err(|error| {
                osmap::account_password_fstat::report_signal_setup_failure(&error);
                osmap::account_admission::Error::Unavailable
            })
            .and_then(|signals| {
                if metadata_diagnostic {
                    osmap::account_password_server::run_operator_service_with_metadata_diagnostics(
                        signals.stop_flag(),
                    )
                } else {
                    osmap::account_password_server::run_operator_service(signals.stop_flag())
                }
            })
    } else if std::env::args_os().len() == 2
        && std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new(
                osmap::account_password_fstat::WORKER_ARGUMENT,
            ))
    {
        osmap::account_password_fstat::run_worker()
    } else {
        Err(osmap::account_admission::Error::Invalid)
    };
    if result.is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr().lock(),
            "Account password service unavailable."
        );
        std::process::ExitCode::FAILURE
    }
}
