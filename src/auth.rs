//! Authentication primitives for the first WP3 implementation slice.
//!
//! This module intentionally stops at primary credential handling plus an
//! explicit "MFA required" decision. It does not pretend the user is fully
//! authenticated until a later slice implements factor verification and session
//! issuance.

use std::fmt;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::str;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::config::LogLevel;
use crate::identity::{CanonicalUsername, IdentityValidationError};
use crate::logging::{EventCategory, LogEvent};

/// Conservative maximum length for submitted mailbox identifiers.
pub const DEFAULT_USERNAME_MAX_LEN: usize = 320;

/// Conservative maximum length for submitted passwords.
pub const DEFAULT_PASSWORD_MAX_LEN: usize = 1024;

/// Conservative maximum length for request identifiers in auth audit events.
pub const DEFAULT_REQUEST_ID_MAX_LEN: usize = 128;

/// Conservative maximum length for remote-address strings in auth audit events.
pub const DEFAULT_REMOTE_ADDR_MAX_LEN: usize = 128;

/// Conservative maximum length for user-agent summaries in auth audit events.
pub const DEFAULT_USER_AGENT_MAX_LEN: usize = 512;

/// Conservative maximum length for submitted TOTP codes.
pub const DEFAULT_FACTOR_CODE_MAX_LEN: usize = 16;

/// Conservative timeout for runtime external commands.
pub const DEFAULT_EXTERNAL_COMMAND_TIMEOUT_SECS: u64 = 10;

/// Conservative per-stream output cap for runtime external commands.
pub const DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Minimal bounded environment supplied to external commands.
const SAFE_COMMAND_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin";

/// Password helper's two fixed utility invocations. This is not a web command
/// interface; SQL text and password input are supplied through private stdin.
#[cfg(unix)]
pub(crate) fn password_backend_command(program: &str, args: &[String]) -> io::Result<Command> {
    use crate::account_password_backend::{HASH_ARGS, HASH_PROGRAM, SQL_ARGS, SQL_PROGRAM};
    let hash = program == HASH_PROGRAM
        && args
            .iter()
            .map(String::as_str)
            .eq(HASH_ARGS.iter().copied());
    let sql =
        program == SQL_PROGRAM && args.iter().map(String::as_str).eq(SQL_ARGS.iter().copied());
    let mail = program == HASH_PROGRAM
        && (crate::account_password_mail::fixed_args(args)
            || crate::account_password_mail::fixed_control_args(args)
            || crate::account_password_mail::fixed_stock_args(args, true));
    if !hash && !sql && !mail {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if std::env::current_dir()? != std::path::Path::new("/") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut command = Command::new(if sql { SQL_PROGRAM } else { HASH_PROGRAM });
    command
        .args(args)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C");
    if hash || mail {
        command
            .env("CONFIG_FILE", "/dev/null")
            .env("STATS_WRITER_SOCKET_PATH", "");
    }
    Ok(command)
}

/// Fixed password-service metadata builders share the nonblocking owned-child
/// runner; this constructor never supplies a shell or caller-selected options.
#[cfg(unix)]
pub(crate) fn password_metadata_command(program: &str, args: &[String]) -> io::Result<Command> {
    if program == crate::account_password_mail::PROGRAM
        || !crate::account_password_process::fixed_metadata_args(program, args)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if std::env::current_dir()? != std::path::Path::new("/") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut command = match program {
        "/bin/ps" => Command::new("/bin/ps"),
        "/usr/bin/fstat" => Command::new("/usr/bin/fstat"),
        "/usr/local/sbin/postconf" => Command::new("/usr/local/sbin/postconf"),
        "/usr/local/bin/doveconf" => Command::new("/usr/local/bin/doveconf"),
        "/sbin/pfctl" => Command::new("/sbin/pfctl"),
        _ => return Err(io::ErrorKind::PermissionDenied.into()),
    };
    command
        .args(args)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C");
    Ok(command)
}
#[cfg(unix)]
#[allow(dead_code)] // Retained private FSTAT worker builder; stock starts no observer.
pub(crate) fn password_fstat_worker_command() -> io::Result<Command> {
    if std::env::current_dir()? != std::path::Path::new("/") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut command = Command::new("/usr/local/libexec/osmap/account-passwd");
    command
        .arg(crate::account_password_fstat::WORKER_ARGUMENT)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C");
    Ok(command)
}
#[cfg(all(unix, test))]
pub(crate) fn password_fstat_echo_fixture() -> Command {
    let mut command = Command::new("/bin/cat");
    command
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C");
    command
}

/// Run the fixed command-shape test with the service's pre-seal root cwd.
/// This avoids changing the parallel test process cwd or adding a post-seal
/// child chdir, which would require forbidden ancestor pathname authority.
#[cfg(all(unix, test))]
pub(crate) fn password_command_shape_fixture() -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "--exact",
            "account_password_process::tests::fixed_commands_have_hash_only_isolation_and_no_caller_program",
        ])
        .current_dir("/");
    Ok(command)
}

#[cfg(all(unix, test))]
pub(crate) use tests::{password_metadata_spawn_denied_fixture, password_process_fixture_command};

/// Construct only the operator-mapped public inventory worker invocation.
/// Its caller validates both paths; browser requests cannot supply either path.
#[cfg(unix)]
pub(crate) fn public_inventory_command(
    worker: &std::path::Path,
    home: &std::path::Path,
) -> Command {
    let mut command = Command::new(worker);
    command
        .arg(home)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C")
        .env("GNUPGHOME", home)
        .current_dir(home);
    command
}

/// Fixed account-admission worker; no browser field becomes argv/environment.
#[cfg(unix)]
pub(crate) fn installed_dependencies_command(
    program: &std::path::Path,
) -> std::io::Result<Command> {
    // Only the fixed trusted programs admitted by the OpenBSD resolver may
    // reach the platform loader's inspection interface.
    if !crate::openbsd::dependency_program_allowed(program) {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    if matches!(
        program.to_str(),
        Some("/usr/bin/doas" | "/usr/local/sbin/postdrop")
    ) {
        // OpenBSD ldd cannot exec set-id targets under its execpromises.
        // Validate the actual native dynamic-loader entry before selecting
        // its trace-only interface; a static binary must never reach exec.
        crate::openbsd::validate_privileged_trace_program(program)?;
        return Ok(fixed_privileged_trace_command(program));
    }
    let mut command = Command::new("/usr/bin/ldd");
    command
        .arg(program)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", SAFE_COMMAND_PATH)
        .current_dir("/");
    // Standalone modules lack the executable's Dovecot search context. Keep
    // this fixed protected directory scoped to admitted module traces only;
    // executable inspection retains its original environment.
    if matches!(
        program.parent().and_then(std::path::Path::to_str),
        Some("/usr/local/lib/dovecot" | "/usr/local/lib/dovecot/doveadm")
    ) {
        command.env("LD_LIBRARY_PATH", "/usr/local/lib/dovecot");
    }
    Ok(command)
}

#[cfg(unix)]
fn fixed_privileged_trace_command(program: &std::path::Path) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LD_TRACE_LOADED_OBJECTS", "true")
        .current_dir("/");
    command
}

/// Fixed account-admission worker; no browser field becomes argv/environment.
#[cfg(all(unix, test))]
pub(crate) fn account_admission_command() -> Command {
    let mut command = fixed_account_admission_command();
    command.current_dir("/");
    command
}

/// Admission's confined parent has already established and rechecked `/`.
/// Do not issue a pre-exec chdir requiring recursive read authority for `/`.
#[cfg(unix)]
pub(crate) fn account_admission_inherited_root_command(
    program: &std::path::Path,
) -> std::io::Result<Command> {
    if std::env::current_dir()? != std::path::Path::new("/")
        || program.parent() != Some(std::path::Path::new("/usr/local/bin"))
        || !program.file_name().is_some_and(|name| {
            crate::account_admission_runtime::python_target_name(std::path::Path::new(name))
        })
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let mut command = Command::new(program);
    configure_account_admission(&mut command);
    Ok(command)
}
#[cfg(all(test, unix))]
fn fixed_account_admission_command() -> Command {
    let mut command = Command::new("/usr/local/bin/python3");
    configure_account_admission(&mut command);
    command
}
#[cfg(unix)]
fn configure_account_admission(command: &mut Command) {
    command
        .args([
            "-I",
            "/usr/local/libexec/osmap/account-runtime/account_admission_worker.py",
        ])
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LC_ALL", "C");
}

#[cfg(all(test, unix))]
pub(crate) fn feedback_client_fixture(confirmed: bool) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    let case = if confirmed {
        "rspamd_feedback_helper::tests::fixed_learning_request_sends_only_message_bytes_and_accepts_200"
    } else {
        "rspamd_feedback_helper::tests::two_hundred_without_success_confirmation_is_uncertain"
    };
    command
        .args(["--exact", case, "--test-threads=1"])
        .env("OSMAP_TEST_FEEDBACK_PARENT", std::process::id().to_string());
    command
}

#[cfg(all(test, unix))]
pub(crate) fn admission_root_cwd_fixture_command() -> std::io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env("OSMAP_TEST_ADMISSION_ROOT_CWD_CHILD", "1").args([
        "--exact",
        "account_admission_runtime::tests::inherited_worker_cwd_refuses_changed_root_in_disposable_process",
    ]);
    Ok(command)
}

#[cfg(all(test, target_os = "openbsd"))]
pub(crate) fn admission_parent_native_fixture_command(
    root: &std::path::Path,
    outside: &std::path::Path,
) -> std::io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.env("OSMAP_TEST_ADMISSION_PARENT_NATIVE_CHILD", root)
        .env("OSMAP_TEST_ADMISSION_PARENT_NATIVE_OUTSIDE", outside).args([
            "--exact",
            "account_admission_runtime::tests::native_parent_confinement_preserves_metadata_spawn_and_owned_unlink",
            "--ignored", "--nocapture",
        ]);
    Ok(command)
}

#[cfg(all(test, target_os = "openbsd"))]
pub(crate) fn admission_parent_interpreter_fixture_command() -> std::io::Result<Command> {
    let program = crate::account_admission_runtime::installed_python_program()
        .map_err(std::io::Error::other)?;
    let fixed = account_admission_inherited_root_command(&program)?;
    let mut command = Command::new(fixed.get_program());
    command
        .args([
            "-I",
            "-c",
            "import os; assert os.getcwd() == '/'; print('inherited_root_exec=PASS')",
        ])
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LC_ALL", "C");
    Ok(command)
}

/// Only the reviewed full-factory root stage selects this exact test wrapper;
/// no request account, option or arbitrary program/path enters the command.
#[cfg(all(test, unix))]
pub(crate) fn full_factory_admission_fixture_command(
    stage: &std::path::Path,
) -> std::io::Result<Command> {
    let fixed_stage = stage.parent() == Some(std::path::Path::new("/var/run"))
        && stage
            .file_name()
            .and_then(|v| v.to_str())
            .is_some_and(|name| {
                name.strip_prefix("osmap-primary-root-")
                    .is_some_and(|suffix| {
                        suffix.len() == 16
                            && suffix
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
            });
    if !fixed_stage {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    let program = crate::account_admission_runtime::installed_python_program()
        .map_err(std::io::Error::other)?;
    let mut command = Command::new(program);
    command
        .arg("-I")
        .arg(stage.join("native_factory_admission_worker.py"))
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC");
    Ok(command)
}

/// Fixed synthetic stale-denial protocol fixture, compiled only for unit tests.
/// Callers cannot select an executable, script, argument, or filesystem path.
#[cfg(test)]
pub(crate) fn admission_stale_denial_fixture_command() -> Command {
    let python = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let mut command = Command::new(python);
    command
        .args([
            "-I",
            "-B",
            "-c",
            "import json,sys;f=json.load(sys.stdin);assert f['operation']=='admit';r=dict(schema='osmap-account-admission-worker-v1',account=f['account'],status='rejected' if f['epoch']==0 else 'active',epoch=None if f['epoch']==0 else 1);r.update(changed_at='20261016140432') if f['epoch']==1 else None;print(json.dumps(r))",
        ])
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    command
}

/// Construct the fixed synthetic stored-session fixture process. No browser
/// field, account value, or caller-selected program enters its command line.
#[cfg(all(test, unix))]
pub(crate) fn stored_issuer_fixture_command(worker_root: &std::path::Path) -> Command {
    let python = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/runtime_native_stored_issuer_fixture.py");
    let mut command = Command::new(python);
    command
        .arg("-B")
        .arg(script)
        .env_clear()
        .env("LC_ALL", "C")
        .env("OSMAP_TEST_REAL_WORKER_WITNESS_ROOT", worker_root)
        .current_dir("/");
    command
}

/// Fixed public-only codec fixture, compiled exclusively for unit tests.
/// No environment, shell, browser field or credential selects the executable.
#[cfg(all(test, unix))]
pub(crate) fn mutation_compatibility_fixture(
    input: &[u8],
) -> Result<Vec<u8>, crate::openpgp_crypto::Error> {
    assert!(input.len() <= 16384);
    let engine = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/account_mutation_compatibility_fixture.py");
    let mut command = Command::new(engine);
    command
        .arg("-B")
        .arg(fixture)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    let output = crate::openpgp_crypto_process::run_public_admin(
        command,
        input,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    )?;
    assert!(output.len() <= 16384);
    Ok(output)
}

/// Fixed public-only issuer-continuity fixture, compiled for unit tests only.
#[cfg(all(test, unix))]
pub(crate) fn mutation_continuity_fixture(
    input: &[u8],
) -> Result<Vec<u8>, crate::openpgp_crypto::Error> {
    assert!(input.len() <= 32768);
    let engine = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/account_mutation_continuity_fixture.py");
    let mut command = Command::new(engine);
    command
        .arg("-B")
        .arg(fixture)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    let output = crate::openpgp_crypto_process::run_public_admin(
        command,
        input,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    )?;
    assert!(output.len() <= 32768);
    Ok(output)
}

#[cfg(all(test, unix))]
pub(crate) fn mutation_budget_fixture(
    input: &[u8],
) -> Result<Vec<u8>, crate::openpgp_crypto::Error> {
    assert!(input.len() <= 32768);
    let engine = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/account_mutation_budget_fixture.py");
    let mut command = Command::new(engine);
    command
        .arg("-B")
        .arg(fixture)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    let output = crate::openpgp_crypto_process::run_public_admin(
        command,
        input,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    )?;
    assert!(output.len() <= 32768);
    Ok(output)
}
#[cfg(all(test, unix))]
pub(crate) fn guarded_mutation_fixture(
    input: &[u8],
) -> Result<Vec<u8>, crate::openpgp_crypto::Error> {
    assert!(input.len() <= 32768);
    let engine = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/account_guarded_mutation_fixture.py");
    let mut command = Command::new(engine);
    command
        .arg("-B")
        .arg(fixture)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    crate::openpgp_crypto_process::run_public_admin(
        command,
        input,
        std::time::Instant::now() + std::time::Duration::from_secs(10),
    )
}
#[cfg(all(test, unix))]
pub(crate) fn mutation_sleeper_fixture() -> Command {
    let program = if cfg!(target_os = "openbsd") {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let mut command = Command::new(program);
    command
        .arg("5")
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    command
}

#[cfg(all(test, unix))]
pub(crate) fn mutation_immediate_fixture() -> Command {
    let program = if cfg!(target_os = "openbsd") {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let mut command = Command::new(program);
    command
        .arg("0")
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/");
    command
}

#[cfg(all(test, unix))]
pub(crate) fn inventory_fixture_command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "openpgp_inventory_process::tests::worker_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("OSMAP_INVENTORY_PROCESS_FIXTURE", mode);
    command
}

/// Fixed programs for the isolated native principal libtests only.
#[cfg(all(test, unix))]
pub(crate) enum PrincipalFixtureProgram<'a> {
    Gpg,
    Gpgconf,
    GpgConnectAgent,
    Libtest(&'a std::path::Path),
    CryptoHelper(&'a std::path::Path),
    InventoryHelper(&'a std::path::Path),
    AdminHelper(&'a std::path::Path),
    Probe(&'a std::path::Path),
}
#[cfg(all(test, unix))]
pub(crate) fn principal_fixture_command(
    program: PrincipalFixtureProgram<'_>,
) -> std::io::Result<Command> {
    use std::path::Path;
    let (path, expected) = match program {
        PrincipalFixtureProgram::Gpg => (Path::new("/usr/local/bin/gpg"), None),
        PrincipalFixtureProgram::Gpgconf => (Path::new("/usr/local/bin/gpgconf"), None),
        PrincipalFixtureProgram::GpgConnectAgent => {
            (Path::new("/usr/local/bin/gpg-connect-agent"), None)
        }
        PrincipalFixtureProgram::Libtest(path) => (path, Some("libtest")),
        PrincipalFixtureProgram::CryptoHelper(path) => (path, Some("crypto-helper")),
        PrincipalFixtureProgram::InventoryHelper(path) => (path, Some("inventory-helper")),
        PrincipalFixtureProgram::AdminHelper(path) => (path, Some("admin-helper")),
        PrincipalFixtureProgram::Probe(path) => {
            let name = path.file_name().and_then(|name| name.to_str());
            if !matches!(
                name,
                Some("crypto-probe" | "inventory-probe" | "confinement-probe")
            ) {
                return Err(std::io::ErrorKind::PermissionDenied.into());
            }
            (path, None)
        }
    };
    if !path.is_absolute()
        || expected.is_some_and(|name| path.file_name() != Some(std::ffi::OsStr::new(name)))
    {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    let mut command = Command::new(path);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", SAFE_COMMAND_PATH)
        .current_dir("/");
    Ok(command)
}

/// Only operator-validated worker, engine and account home paths enter here.
/// Operation bytes are sent over stdin, never in command arguments.
#[cfg(unix)]
pub(crate) fn crypto_worker_command(
    worker: &std::path::Path,
    engine: &std::path::Path,
    home: &std::path::Path,
) -> Command {
    let mut command = Command::new(worker);
    command
        .arg(home)
        .arg(engine)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C")
        .env("GNUPGHOME", home)
        .current_dir(home);
    command
}
#[cfg(unix)]
pub(crate) fn personal_crypto_worker_command(
    worker: &std::path::Path,
    engine: &std::path::Path,
    home: &std::path::Path,
) -> Command {
    let mut command = crypto_worker_command(worker, engine, home);
    command
        .arg("--personal")
        .env("OSMAP_PERSONAL_PINENTRY", "loopback");
    command
}
#[cfg(unix)]
pub(crate) enum PersonalAgentCommand {
    Start,
    Stop,
    Pid,
}
#[cfg(unix)]
pub(crate) fn personal_agent_command(
    home: &std::path::Path,
    action: PersonalAgentCommand,
) -> Command {
    let mut command = Command::new(match action {
        PersonalAgentCommand::Start => "/usr/local/bin/gpg-agent",
        PersonalAgentCommand::Stop => "/usr/local/bin/gpgconf",
        PersonalAgentCommand::Pid => "/usr/local/bin/gpg-connect-agent",
    });
    command
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C")
        .env("GNUPGHOME", home)
        .env("HOME", home)
        .current_dir(home);
    match action {
        PersonalAgentCommand::Start => {
            command.args(["--no-options", "--homedir"]).arg(home).args([
                "--pinentry-program",
                "/usr/bin/false",
                "--allow-loopback-pinentry",
                "--no-allow-external-cache",
                "--default-cache-ttl",
                "28800",
                "--max-cache-ttl",
                "28800",
                "--log-file",
                "/dev/null",
                "--daemon",
            ]);
        }
        PersonalAgentCommand::Stop => {
            command
                .arg("--homedir")
                .arg(home)
                .args(["--kill", "gpg-agent"]);
        }
        PersonalAgentCommand::Pid => {
            command
                .arg("--homedir")
                .arg(home)
                .args(["--no-autostart", "GETINFO pid", "/bye"]);
        }
    }
    command
}

#[cfg(all(test, unix))]
pub(crate) fn crypto_fixture_command(mode: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "openpgp_crypto_process::tests::worker_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("OSMAP_CRYPTO_PROCESS_FIXTURE", mode);
    command
}

/// Defines the bounds and mandatory second-factor policy for browser auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticationPolicy {
    pub username_max_len: usize,
    pub password_max_len: usize,
    pub request_id_max_len: usize,
    pub remote_addr_max_len: usize,
    pub user_agent_max_len: usize,
    pub factor_code_max_len: usize,
    pub required_second_factor: RequiredSecondFactor,
}

impl Default for AuthenticationPolicy {
    fn default() -> Self {
        Self {
            username_max_len: DEFAULT_USERNAME_MAX_LEN,
            password_max_len: DEFAULT_PASSWORD_MAX_LEN,
            request_id_max_len: DEFAULT_REQUEST_ID_MAX_LEN,
            remote_addr_max_len: DEFAULT_REMOTE_ADDR_MAX_LEN,
            user_agent_max_len: DEFAULT_USER_AGENT_MAX_LEN,
            factor_code_max_len: DEFAULT_FACTOR_CODE_MAX_LEN,
            required_second_factor: RequiredSecondFactor::Totp,
        }
    }
}

/// The second-factor requirement produced after primary credential acceptance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredSecondFactor {
    Totp,
}

impl RequiredSecondFactor {
    /// Returns the canonical string representation used in logs and docs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
        }
    }
}

/// Carries raw user-submitted credentials after bounded validation.
pub struct CredentialInput {
    username: String,
    password: String,
}

impl CredentialInput {
    /// Validates raw credential input against the authentication policy.
    pub fn new(
        policy: AuthenticationPolicy,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, CredentialValidationError> {
        let username = username.into();
        let password = password.into();

        validate_username(&username, policy.username_max_len)?;
        validate_password(&password, policy.password_max_len)?;

        Ok(Self { username, password })
    }

    /// Returns the validated username for backend verification and logging.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Returns the validated password for backend verification.
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for CredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialInput")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Context attached to an authentication attempt for audit and investigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationContext {
    pub request_id: String,
    pub remote_addr: String,
    pub user_agent: String,
}

impl AuthenticationContext {
    /// Validates the audit context so later auth logs stay bounded and useful.
    pub fn new(
        policy: AuthenticationPolicy,
        request_id: impl Into<String>,
        remote_addr: impl Into<String>,
        user_agent: impl Into<String>,
    ) -> Result<Self, CredentialValidationError> {
        let request_id = request_id.into();
        let remote_addr = remote_addr.into();
        let user_agent = user_agent.into();

        validate_context_field("request_id", &request_id, policy.request_id_max_len, true)?;
        validate_context_field(
            "remote_addr",
            &remote_addr,
            policy.remote_addr_max_len,
            true,
        )?;
        validate_context_field("user_agent", &user_agent, policy.user_agent_max_len, false)?;

        Ok(Self {
            request_id,
            remote_addr,
            user_agent,
        })
    }
}

/// Carries a bounded second-factor code after validation.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondFactorInput {
    code: String,
}

impl std::fmt::Debug for SecondFactorInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondFactorInput")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

impl SecondFactorInput {
    /// Validates a second-factor code against the authentication policy.
    pub fn new(
        policy: AuthenticationPolicy,
        code: impl Into<String>,
    ) -> Result<Self, CredentialValidationError> {
        let code = code.into().trim().to_string();

        validate_factor_code(&code, policy.factor_code_max_len)?;

        Ok(Self { code })
    }

    /// Returns the validated second-factor code.
    pub fn code(&self) -> &str {
        &self.code
    }
}

/// Describes why an auth attempt failed from a user-facing perspective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicFailureReason {
    InvalidCredentials,
    InvalidRequest,
    InvalidSecondFactor,
    TemporarilyUnavailable,
}

impl PublicFailureReason {
    /// Returns the canonical string representation used in logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidSecondFactor => "invalid_second_factor",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// Describes the internal reason used in audit-quality auth logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditFailureReason {
    InputRejected,
    InvalidCredentials,
    InvalidSecondFactor,
    BackendUnavailable,
}

impl AuditFailureReason {
    /// Returns the canonical string representation used in logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InputRejected => "input_rejected",
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidSecondFactor => "invalid_second_factor",
            Self::BackendUnavailable => "backend_unavailable",
        }
    }
}

/// The result of the primary credential check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryAuthVerdict {
    Reject,
    Accept { canonical_username: String },
}

/// Backend failures that should not leak as detailed user-facing auth messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryAuthBackendError {
    pub backend: &'static str,
    pub reason: String,
}

/// A backend capable of validating primary mailbox credentials.
pub trait PrimaryCredentialBackend {
    fn verify_primary(
        &self,
        context: &AuthenticationContext,
        username: &str,
        password: &str,
    ) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError>;
}

/// The decision produced by the current authentication slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthenticationDecision {
    Denied {
        public_reason: PublicFailureReason,
    },
    MfaRequired {
        canonical_username: String,
        second_factor: RequiredSecondFactor,
    },
    AuthenticatedPendingSession {
        canonical_username: String,
    },
}

/// The combined auth decision and audit event emitted by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationOutcome {
    pub decision: AuthenticationDecision,
    pub audit_event: LogEvent,
}

/// Backend failures that should not leak as detailed user-facing factor errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorBackendError {
    pub backend: &'static str,
    pub reason: String,
}

/// The result of checking a second factor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecondFactorVerdict {
    Reject,
    Accept,
}

/// A backend capable of validating the second factor for a canonical user.
pub trait SecondFactorVerifier {
    fn verify_second_factor(
        &self,
        canonical_username: &str,
        factor: RequiredSecondFactor,
        code: &str,
    ) -> Result<SecondFactorVerdict, SecondFactorBackendError>;
}

/// The service responsible for bounded credential handling and primary auth.
pub struct AuthenticationService<B> {
    policy: AuthenticationPolicy,
    backend: B,
}

impl<B> AuthenticationService<B>
where
    B: PrimaryCredentialBackend,
{
    /// Creates a new authentication service around the supplied backend.
    pub fn new(policy: AuthenticationPolicy, backend: B) -> Self {
        Self { policy, backend }
    }

    /// Executes the current auth slice: validate input, verify primary
    /// credentials, and either deny the attempt or require MFA.
    pub fn authenticate(
        &self,
        context: &AuthenticationContext,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> AuthenticationOutcome {
        let credentials = match CredentialInput::new(self.policy, username, password) {
            Ok(credentials) => credentials,
            Err(error) => {
                return AuthenticationOutcome {
                    decision: AuthenticationDecision::Denied {
                        public_reason: PublicFailureReason::InvalidRequest,
                    },
                    audit_event: build_denied_event(
                        context,
                        "<invalid>".to_string(),
                        PublicFailureReason::InvalidRequest,
                        AuditFailureReason::InputRejected,
                        Some(error.as_str().to_string()),
                    ),
                };
            }
        };

        match self
            .backend
            .verify_primary(context, credentials.username(), credentials.password())
        {
            Ok(PrimaryAuthVerdict::Reject) => AuthenticationOutcome {
                decision: AuthenticationDecision::Denied {
                    public_reason: PublicFailureReason::InvalidCredentials,
                },
                audit_event: build_denied_event(
                    context,
                    credentials.username().to_string(),
                    PublicFailureReason::InvalidCredentials,
                    AuditFailureReason::InvalidCredentials,
                    None,
                ),
            },
            Ok(PrimaryAuthVerdict::Accept { canonical_username }) => {
                let canonical_username = match CanonicalUsername::parse(canonical_username) {
                    Ok(canonical_username) => canonical_username.into_string(),
                    Err(error) => {
                        return AuthenticationOutcome {
                            decision: AuthenticationDecision::Denied {
                                public_reason: PublicFailureReason::InvalidRequest,
                            },
                            audit_event: build_denied_event(
                                context,
                                credentials.username().to_string(),
                                PublicFailureReason::InvalidRequest,
                                AuditFailureReason::InputRejected,
                                Some(error.as_str().to_string()),
                            ),
                        };
                    }
                };

                AuthenticationOutcome {
                    decision: AuthenticationDecision::MfaRequired {
                        canonical_username: canonical_username.clone(),
                        second_factor: self.policy.required_second_factor,
                    },
                    audit_event: build_mfa_required_event(
                        context,
                        canonical_username,
                        self.policy.required_second_factor,
                    ),
                }
            }
            Err(error) => AuthenticationOutcome {
                decision: AuthenticationDecision::Denied {
                    public_reason: PublicFailureReason::TemporarilyUnavailable,
                },
                audit_event: build_backend_error_event(
                    context,
                    credentials.username().to_string(),
                    &error,
                ),
            },
        }
    }
}

/// The service responsible for validating the required second factor.
pub struct SecondFactorService<V> {
    policy: AuthenticationPolicy,
    verifier: V,
}

impl<V> SecondFactorService<V>
where
    V: SecondFactorVerifier,
{
    /// Creates a new second-factor service around the supplied verifier.
    pub fn new(policy: AuthenticationPolicy, verifier: V) -> Self {
        Self { policy, verifier }
    }

    /// Verifies the required second factor for a canonical user.
    pub fn verify(
        &self,
        context: &AuthenticationContext,
        canonical_username: impl Into<String>,
        second_factor: RequiredSecondFactor,
        code: impl Into<String>,
    ) -> AuthenticationOutcome {
        let canonical_username = canonical_username.into();
        let canonical_username = match CanonicalUsername::parse(canonical_username) {
            Ok(canonical_username) => canonical_username.into_string(),
            Err(error) => {
                return AuthenticationOutcome {
                    decision: AuthenticationDecision::Denied {
                        public_reason: PublicFailureReason::InvalidRequest,
                    },
                    audit_event: build_factor_denied_event(
                        context,
                        "<invalid>".to_string(),
                        second_factor,
                        PublicFailureReason::InvalidRequest,
                        AuditFailureReason::InputRejected,
                        Some(error.as_str().to_string()),
                    ),
                };
            }
        };
        let factor_input = match SecondFactorInput::new(self.policy, code) {
            Ok(input) => input,
            Err(error) => {
                return AuthenticationOutcome {
                    decision: AuthenticationDecision::Denied {
                        public_reason: PublicFailureReason::InvalidRequest,
                    },
                    audit_event: build_factor_denied_event(
                        context,
                        canonical_username,
                        second_factor,
                        PublicFailureReason::InvalidRequest,
                        AuditFailureReason::InputRejected,
                        Some(error.as_str().to_string()),
                    ),
                };
            }
        };

        match self.verifier.verify_second_factor(
            &canonical_username,
            second_factor,
            factor_input.code(),
        ) {
            Ok(SecondFactorVerdict::Reject) => AuthenticationOutcome {
                decision: AuthenticationDecision::Denied {
                    public_reason: PublicFailureReason::InvalidSecondFactor,
                },
                audit_event: build_factor_denied_event(
                    context,
                    canonical_username,
                    second_factor,
                    PublicFailureReason::InvalidSecondFactor,
                    AuditFailureReason::InvalidSecondFactor,
                    None,
                ),
            },
            Ok(SecondFactorVerdict::Accept) => AuthenticationOutcome {
                decision: AuthenticationDecision::AuthenticatedPendingSession {
                    canonical_username: canonical_username.clone(),
                },
                audit_event: build_factor_accepted_event(
                    context,
                    canonical_username,
                    second_factor,
                ),
            },
            Err(error) => AuthenticationOutcome {
                decision: AuthenticationDecision::Denied {
                    public_reason: PublicFailureReason::TemporarilyUnavailable,
                },
                audit_event: build_factor_backend_error_event(
                    context,
                    canonical_username,
                    second_factor,
                    &error,
                ),
            },
        }
    }
}

/// Provides the command result used by external auth backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecution {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Binary-safe command result for fixed native operations whose stdout is not
/// text (for example an RFC 5322 message fetched from Dovecot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCommandExecution {
    pub status_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Errors that can occur while invoking external auth backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandExecutionError {
    pub reason: String,
}

/// Process-lifecycle result for the fixed folder mutation path. This is never
/// serialized or supplied by a request. Generic adapter errors stay uncertain.
#[derive(Debug)]
pub struct FolderCommandAttempt {
    pub(crate) result: Result<CommandExecution, CommandExecutionError>,
    pub(crate) settled: bool,
}

/// Runs an external command with supplied standard input.
pub trait CommandExecutor {
    fn run_with_stdin_bytes(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
    ) -> Result<CommandExecution, CommandExecutionError>;

    fn run_with_stdin_bytes_timeout(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        _timeout: Duration,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes(program, args, stdin_data)
    }

    fn run_with_stdin_bytes_timeout_and_output_limit(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        _output_max_bytes: usize,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes_timeout(program, args, stdin_data, timeout)
    }

    fn run_with_stdin_bytes_timeout_and_raw_output_limit(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        output_max_bytes: usize,
    ) -> Result<RawCommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes_timeout_and_output_limit(
            program,
            args,
            stdin_data,
            timeout,
            output_max_bytes,
        )
        .map(|result| RawCommandExecution {
            status_code: result.status_code,
            stdout: result.stdout.into_bytes(),
            stderr: result.stderr.into_bytes(),
        })
    }

    fn run_folder_mutation(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        output_max_bytes: usize,
    ) -> FolderCommandAttempt {
        let result = self.run_with_stdin_bytes_timeout_and_output_limit(
            program,
            args,
            stdin_data,
            timeout,
            output_max_bytes,
        );
        FolderCommandAttempt {
            settled: result.is_ok(),
            result,
        }
    }

    fn run_with_stdin(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &str,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes(program, args, stdin_data.as_bytes())
    }

    fn run_with_stdin_timeout(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &str,
        timeout: Duration,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes_timeout(program, args, stdin_data.as_bytes(), timeout)
    }
}

/// Executes external commands via the system process API.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemCommandExecutor;

impl CommandExecutor for SystemCommandExecutor {
    fn run_with_stdin_bytes(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes_timeout(
            program,
            args,
            stdin_data,
            Duration::from_secs(DEFAULT_EXTERNAL_COMMAND_TIMEOUT_SECS),
        )
    }

    fn run_with_stdin_bytes_timeout(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_with_stdin_bytes_timeout_and_output_limit(
            program,
            args,
            stdin_data,
            timeout,
            DEFAULT_EXTERNAL_COMMAND_OUTPUT_MAX_BYTES,
        )
    }

    fn run_with_stdin_bytes_timeout_and_output_limit(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        output_max_bytes: usize,
    ) -> Result<CommandExecution, CommandExecutionError> {
        self.run_folder_mutation(program, args, stdin_data, timeout, output_max_bytes)
            .result
    }

    fn run_with_stdin_bytes_timeout_and_raw_output_limit(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        output_max_bytes: usize,
    ) -> Result<RawCommandExecution, CommandExecutionError> {
        let mut settled = true;
        run_system_command_raw(
            program,
            args,
            stdin_data,
            timeout,
            output_max_bytes,
            &mut settled,
        )
    }

    fn run_folder_mutation(
        &self,
        program: &str,
        args: &[String],
        stdin_data: &[u8],
        timeout: Duration,
        output_max_bytes: usize,
    ) -> FolderCommandAttempt {
        let mut settled = true; // no child exists until spawn succeeds
        let result = run_system_command(
            program,
            args,
            stdin_data,
            timeout,
            output_max_bytes,
            &mut settled,
        );
        FolderCommandAttempt { result, settled }
    }
}

fn run_system_command(
    program: &str,
    args: &[String],
    stdin_data: &[u8],
    timeout: Duration,
    output_max_bytes: usize,
    settled: &mut bool,
) -> Result<CommandExecution, CommandExecutionError> {
    run_system_command_raw(
        program,
        args,
        stdin_data,
        timeout,
        output_max_bytes,
        settled,
    )
    .map(|output| CommandExecution {
        status_code: output.status_code,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn run_system_command_raw(
    program: &str,
    args: &[String],
    stdin_data: &[u8],
    timeout: Duration,
    output_max_bytes: usize,
    settled: &mut bool,
) -> Result<RawCommandExecution, CommandExecutionError> {
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", SAFE_COMMAND_PATH)
        .env("LC_ALL", "C")
        // doveadm emits timezone-less dates. Normalize at the native producer;
        // the authenticated account offset is applied only by presentation.
        .env("TZ", "UTC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| CommandExecutionError {
            reason: format!("failed to spawn command: {error}"),
        })?;
    *settled = false;

    let stdin = child.stdin.take().ok_or_else(|| CommandExecutionError {
        reason: "failed to open command stdin".to_string(),
    })?;
    let stdout = child.stdout.take().ok_or_else(|| CommandExecutionError {
        reason: "failed to open command stdout".to_string(),
    })?;
    let stderr = child.stderr.take().ok_or_else(|| CommandExecutionError {
        reason: "failed to open command stderr".to_string(),
    })?;
    let stdin_data = stdin_data.to_vec();
    let (stdin_tx, stdin_rx) = mpsc::channel();
    thread::spawn(move || {
        let result = write_command_stdin(stdin, &stdin_data)
            .map_err(|error| format!("failed to write command stdin: {error}"));
        let _ = stdin_tx.send(result);
    });

    let stdout_handle = spawn_bounded_output_reader(stdout, output_max_bytes, "stdout");
    let stderr_handle = spawn_bounded_output_reader(stderr, output_max_bytes, "stderr");

    wait_for_command_with_timeout_raw(
        child,
        stdin_rx,
        stdout_handle,
        stderr_handle,
        timeout,
        settled,
    )
}

fn write_command_stdin(mut stdin: std::process::ChildStdin, stdin_data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    stdin.write_all(stdin_data)?;
    stdin.flush()
}

fn wait_for_command_with_timeout_raw(
    mut child: std::process::Child,
    stdin_rx: mpsc::Receiver<Result<(), String>>,
    stdout_handle: thread::JoinHandle<Result<Vec<u8>, CommandExecutionError>>,
    stderr_handle: thread::JoinHandle<Result<Vec<u8>, CommandExecutionError>>,
    timeout: Duration,
    settled: &mut bool,
) -> Result<RawCommandExecution, CommandExecutionError> {
    let deadline = Instant::now() + timeout;
    let mut stdin_result: Option<Result<(), String>> = None;

    loop {
        if stdin_result.is_none() {
            match stdin_rx.try_recv() {
                Ok(result) => stdin_result = Some(result),
                Err(mpsc::TryRecvError::Disconnected) => {
                    stdin_result = Some(Err("stdin writer stopped unexpectedly".to_string()));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        match child.try_wait().map_err(|error| CommandExecutionError {
            reason: format!("failed waiting for command status: {error}"),
        })? {
            Some(_) => break,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let reaped = child.wait().is_ok();
                let stdout_joined = stdout_handle.join().is_ok();
                let stderr_joined = stderr_handle.join().is_ok();
                *settled = reaped && stdout_joined && stderr_joined;
                return Err(CommandExecutionError {
                    reason: format!("command timed out after {} seconds", timeout.as_secs()),
                });
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    }

    let status = child.wait().map_err(|error| CommandExecutionError {
        reason: format!("failed waiting for command status: {error}"),
    })?;

    let input_result = stdin_result.unwrap_or_else(|| {
        stdin_rx
            .recv()
            .unwrap_or_else(|_| Err("stdin writer stopped unexpectedly".to_string()))
    });
    // Inspect both readers after a measured reap even if one reports an I/O
    // refusal. This preserves the lifecycle witness without accepting output.
    let stdout = join_output_reader(stdout_handle, "stdout");
    let stderr = join_output_reader(stderr_handle, "stderr");
    *settled = true;
    match input_result {
        Ok(()) => {}
        Err(reason) => {
            return Err(CommandExecutionError { reason });
        }
    }

    let stdout = stdout?;
    let stderr = stderr?;

    Ok(RawCommandExecution {
        status_code: status_code_or_signal(status),
        stdout,
        stderr,
    })
}

fn spawn_bounded_output_reader<R>(
    reader: R,
    max_bytes: usize,
    stream_name: &'static str,
) -> thread::JoinHandle<Result<Vec<u8>, CommandExecutionError>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || read_bounded_command_output(reader, max_bytes, stream_name))
}

fn read_bounded_command_output<R: Read>(
    mut reader: R,
    max_bytes: usize,
    stream_name: &'static str,
) -> Result<Vec<u8>, CommandExecutionError> {
    let mut output = Vec::new();
    let mut buffer = [0u8; 8192];

    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|error| CommandExecutionError {
                reason: format!("failed reading command {stream_name}: {error}"),
            })?;
        if read == 0 {
            return Ok(output);
        }
        if output.len().saturating_add(read) > max_bytes {
            return Err(CommandExecutionError {
                reason: format!(
                    "command {stream_name} exceeded maximum output length of {max_bytes} bytes"
                ),
            });
        }
        output.extend_from_slice(&buffer[..read]);
    }
}

fn join_output_reader(
    handle: thread::JoinHandle<Result<Vec<u8>, CommandExecutionError>>,
    stream_name: &'static str,
) -> Result<Vec<u8>, CommandExecutionError> {
    handle.join().map_err(|_| CommandExecutionError {
        reason: format!("command {stream_name} reader panicked"),
    })?
}

/// Connects primary credential verification to `doveadm auth test`.
pub struct DoveadmAuthTestBackend<E> {
    command_executor: E,
    doveadm_path: PathBuf,
    auth_socket_path: Option<PathBuf>,
    service: &'static str,
    command_timeout_secs: u64,
}

impl<E> DoveadmAuthTestBackend<E> {
    /// Builds a backend using the supplied command executor.
    pub fn new(
        command_executor: E,
        doveadm_path: impl Into<PathBuf>,
        auth_socket_path: Option<PathBuf>,
        service: &'static str,
    ) -> Self {
        Self {
            command_executor,
            doveadm_path: doveadm_path.into(),
            auth_socket_path,
            service,
            command_timeout_secs: DEFAULT_EXTERNAL_COMMAND_TIMEOUT_SECS,
        }
    }

    /// Caps the external auth command timeout for route-level deadline use.
    pub fn with_command_timeout_secs(mut self, command_timeout_secs: u64) -> Self {
        self.command_timeout_secs = command_timeout_secs;
        self
    }
}

impl<E> PrimaryCredentialBackend for DoveadmAuthTestBackend<E>
where
    E: CommandExecutor,
{
    fn verify_primary(
        &self,
        context: &AuthenticationContext,
        username: &str,
        password: &str,
    ) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError> {
        let mut args = vec![
            "-o".to_string(),
            "stats_writer_socket_path=".to_string(),
            "auth".to_string(),
            "test".to_string(),
        ];

        if let Some(auth_socket_path) = &self.auth_socket_path {
            args.push("-a".to_string());
            args.push(auth_socket_path.display().to_string());
        }

        args.push("-x".to_string());
        args.push(format!("service={}", self.service));

        if !context.remote_addr.is_empty() {
            args.push("-x".to_string());
            args.push(format!("rip={}", context.remote_addr));
        }

        args.push(username.to_string());

        let execution = self
            .command_executor
            .run_with_stdin_timeout(
                self.doveadm_path.to_string_lossy().as_ref(),
                &args,
                &format!("{password}\n"),
                Duration::from_secs(self.command_timeout_secs),
            )
            .map_err(|error| PrimaryAuthBackendError {
                backend: "doveadm-auth-test",
                reason: error.reason,
            })?;

        parse_doveadm_auth_test_output(username, &execution)
    }
}

/// Describes validation failures on bounded auth inputs and audit context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialValidationError {
    EmptyField { field: &'static str },
    TooLong { field: &'static str, max_len: usize },
    ControlCharacter { field: &'static str },
    UnsafeIdentity { field: &'static str },
}

impl CredentialValidationError {
    /// Returns a stable short reason for operator logs.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EmptyField { .. } => "field must not be empty",
            Self::TooLong { .. } => "field exceeded maximum length",
            Self::ControlCharacter { .. } => "field contains control characters",
            Self::UnsafeIdentity { .. } => "field contains unsafe identity syntax",
        }
    }
}

impl From<IdentityValidationError> for CredentialValidationError {
    fn from(error: IdentityValidationError) -> Self {
        match error {
            IdentityValidationError::Empty { field } => Self::EmptyField { field },
            IdentityValidationError::TooLong { field, max_len } => Self::TooLong { field, max_len },
            IdentityValidationError::ControlCharacter { field } => Self::ControlCharacter { field },
            IdentityValidationError::LeadingOrTrailingWhitespace { field }
            | IdentityValidationError::UnsafeSyntax { field } => Self::UnsafeIdentity { field },
        }
    }
}

/// Validates the submitted username.
fn validate_username(value: &str, max_len: usize) -> Result<(), CredentialValidationError> {
    if value.len() > max_len {
        return Err(CredentialValidationError::TooLong {
            field: "username",
            max_len,
        });
    }

    CanonicalUsername::parse(value.to_string())
        .map(|_| ())
        .map_err(Into::into)
}

/// Validates the submitted password without logging or formatting it.
fn validate_password(value: &str, max_len: usize) -> Result<(), CredentialValidationError> {
    if value.is_empty() {
        return Err(CredentialValidationError::EmptyField { field: "password" });
    }

    if value.len() > max_len {
        return Err(CredentialValidationError::TooLong {
            field: "password",
            max_len,
        });
    }

    if value.contains('\0') {
        return Err(CredentialValidationError::ControlCharacter { field: "password" });
    }

    Ok(())
}

/// Validates the submitted second-factor code.
fn validate_factor_code(value: &str, max_len: usize) -> Result<(), CredentialValidationError> {
    if value.is_empty() {
        return Err(CredentialValidationError::EmptyField {
            field: "factor_code",
        });
    }

    if value.len() > max_len {
        return Err(CredentialValidationError::TooLong {
            field: "factor_code",
            max_len,
        });
    }

    if !value.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(CredentialValidationError::ControlCharacter {
            field: "factor_code",
        });
    }

    Ok(())
}

/// Validates audit-context fields so auth events remain bounded and parseable.
fn validate_context_field(
    field: &'static str,
    value: &str,
    max_len: usize,
    required: bool,
) -> Result<(), CredentialValidationError> {
    if required && value.trim().is_empty() {
        return Err(CredentialValidationError::EmptyField { field });
    }

    if value.len() > max_len {
        return Err(CredentialValidationError::TooLong { field, max_len });
    }

    if value.chars().any(char::is_control) {
        return Err(CredentialValidationError::ControlCharacter { field });
    }

    Ok(())
}

/// Builds the audit event for a denied authentication attempt.
fn build_denied_event(
    context: &AuthenticationContext,
    submitted_username: String,
    public_reason: PublicFailureReason,
    audit_reason: AuditFailureReason,
    detail: Option<String>,
) -> LogEvent {
    let mut event = LogEvent::new(
        LogLevel::Warn,
        EventCategory::Auth,
        "login_denied",
        "primary authentication denied",
    )
    .with_field("stage", "primary")
    .with_field("result", "denied")
    .with_field("public_reason", public_reason.as_str())
    .with_field("audit_reason", audit_reason.as_str())
    .with_field("submitted_username", submitted_username)
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone());

    if let Some(detail) = detail {
        event = event.with_field("detail", detail);
    }

    event
}

/// Builds the audit event for a backend failure during authentication.
fn build_backend_error_event(
    context: &AuthenticationContext,
    submitted_username: String,
    error: &PrimaryAuthBackendError,
) -> LogEvent {
    LogEvent::new(
        LogLevel::Error,
        EventCategory::Auth,
        "login_backend_error",
        "primary authentication backend failure",
    )
    .with_field("stage", "primary")
    .with_field("result", "error")
    .with_field(
        "public_reason",
        PublicFailureReason::TemporarilyUnavailable.as_str(),
    )
    .with_field(
        "audit_reason",
        AuditFailureReason::BackendUnavailable.as_str(),
    )
    .with_field("backend", error.backend)
    .with_field("detail", error.reason.clone())
    .with_field("submitted_username", submitted_username)
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone())
}

/// Builds the audit event for a successful primary auth that now requires MFA.
fn build_mfa_required_event(
    context: &AuthenticationContext,
    canonical_username: String,
    second_factor: RequiredSecondFactor,
) -> LogEvent {
    LogEvent::new(
        LogLevel::Info,
        EventCategory::Auth,
        "login_mfa_required",
        "primary authentication accepted, second factor required",
    )
    .with_field("stage", "primary")
    .with_field("result", "mfa_required")
    .with_field("canonical_username", canonical_username)
    .with_field("second_factor", second_factor.as_str())
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone())
}

/// Builds the audit event for a denied second-factor attempt.
fn build_factor_denied_event(
    context: &AuthenticationContext,
    canonical_username: String,
    second_factor: RequiredSecondFactor,
    public_reason: PublicFailureReason,
    audit_reason: AuditFailureReason,
    detail: Option<String>,
) -> LogEvent {
    let mut event = LogEvent::new(
        LogLevel::Warn,
        EventCategory::Auth,
        "second_factor_denied",
        "second factor denied",
    )
    .with_field("stage", "second_factor")
    .with_field("result", "denied")
    .with_field("public_reason", public_reason.as_str())
    .with_field("audit_reason", audit_reason.as_str())
    .with_field("canonical_username", canonical_username)
    .with_field("second_factor", second_factor.as_str())
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone());

    if let Some(detail) = detail {
        event = event.with_field("detail", detail);
    }

    event
}

/// Builds the audit event for a backend failure during second-factor checking.
fn build_factor_backend_error_event(
    context: &AuthenticationContext,
    canonical_username: String,
    second_factor: RequiredSecondFactor,
    error: &SecondFactorBackendError,
) -> LogEvent {
    LogEvent::new(
        LogLevel::Error,
        EventCategory::Auth,
        "second_factor_backend_error",
        "second factor backend failure",
    )
    .with_field("stage", "second_factor")
    .with_field("result", "error")
    .with_field(
        "public_reason",
        PublicFailureReason::TemporarilyUnavailable.as_str(),
    )
    .with_field(
        "audit_reason",
        AuditFailureReason::BackendUnavailable.as_str(),
    )
    .with_field("canonical_username", canonical_username)
    .with_field("second_factor", second_factor.as_str())
    .with_field("backend", error.backend)
    .with_field("detail", error.reason.clone())
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone())
}

/// Builds the audit event for an accepted second-factor check.
fn build_factor_accepted_event(
    context: &AuthenticationContext,
    canonical_username: String,
    second_factor: RequiredSecondFactor,
) -> LogEvent {
    LogEvent::new(
        LogLevel::Info,
        EventCategory::Auth,
        "second_factor_accepted",
        "second factor accepted, session issuance pending",
    )
    .with_field("stage", "second_factor")
    .with_field("result", "accepted")
    .with_field("canonical_username", canonical_username)
    .with_field("second_factor", second_factor.as_str())
    .with_field("request_id", context.request_id.clone())
    .with_field("remote_addr", context.remote_addr.clone())
    .with_field("user_agent", context.user_agent.clone())
}

/// Returns a numeric status code even when the process exited via signal.
fn status_code_or_signal(status: ExitStatus) -> i32 {
    status.code().unwrap_or(-1)
}

/// Parses the result of `doveadm auth test`.
fn parse_doveadm_auth_test_output(
    submitted_username: &str,
    execution: &CommandExecution,
) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError> {
    let combined_output = format!("{}{}", execution.stdout, execution.stderr);

    if execution.status_code == 0 && combined_output.contains("auth succeeded") {
        let canonical_username = extract_doveadm_user_field(&combined_output)
            .unwrap_or_else(|| submitted_username.to_string());
        let canonical_username = CanonicalUsername::parse(canonical_username).map_err(|error| {
            PrimaryAuthBackendError {
                backend: "doveadm-auth-test",
                reason: format!(
                    "invalid canonical username from auth backend: {}",
                    error.as_str()
                ),
            }
        })?;

        return Ok(PrimaryAuthVerdict::Accept {
            canonical_username: canonical_username.into_string(),
        });
    }

    if execution.status_code == 77 || combined_output.contains("auth failed") {
        return Ok(PrimaryAuthVerdict::Reject);
    }

    Err(PrimaryAuthBackendError {
        backend: "doveadm-auth-test",
        // Backend text is untrusted and can contain private auth diagnostics.
        // Audit only numeric status, fixed class and bounded stream byte counts;
        // never native text.
        reason: format!(
            "unexpected doveadm result status={} native_cause={} stdout_bytes={} stderr_bytes={}",
            execution.status_code,
            doveadm_failure_code(&execution.stderr),
            execution.stdout.len(),
            execution.stderr.len()
        ),
    })
}

fn doveadm_failure_code(stderr: &str) -> &'static str {
    for (text, code) in [
        ("Too many open files", "fd_limit"),
        ("Permission denied", "permission"),
        ("No such file or directory", "missing"),
        ("Connection refused", "connection"),
        ("Error in configuration", "configuration"),
    ] {
        if stderr.contains(text) {
            return code;
        }
    }
    "not_observed"
}

/// Extracts the canonical user value from `doveadm auth test` output.
fn extract_doveadm_user_field(output: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("user=")
            .map(|user| user.trim().to_string())
    })
}

/// Fixed actual-worker fixture, unit tests only; all credentials are public.
#[cfg(all(test, unix))]
pub(crate) fn mutation_real_worker_fixture_command(witness: &std::path::Path) -> Command {
    let engine = if cfg!(target_os = "openbsd") {
        "/usr/local/bin/python3"
    } else {
        "/usr/bin/python3"
    };
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("maint/account-runtime/runtime_real_worker_fixture.py");
    let mut command = Command::new(engine);
    command
        .arg("-B")
        .arg(script)
        .env_clear()
        .env("LC_ALL", "C")
        .env("OSMAP_TEST_REAL_WORKER_WITNESS_ROOT", witness)
        .current_dir("/");
    command
}

/// Fixed T04 actors only; the reviewed native boundary preserves the control
/// descriptor and applies the observed nonroot identity without a shell.
#[cfg(all(test, unix))]
pub(crate) fn native_t04_fixture_command(role: u8) -> Result<Command, &'static str> {
    let selector = match role {
        0 => "account_password_server::diagnostic_tests::native_stock_installed_concurrent_mutation_service_entrypoint",
        1 => "http::tests::password_tests::genuine_http_pilot::native_installed_concurrent_issuance_entrypoint",
        2 => "account_password_server::transaction_tests::native_installed_concurrent_replay_transaction",
        _ => return Err("T04_FIXED_ACTOR_ROLE"),
    };
    let mut command = Command::new("/var/run/osmap-installed-t04-web-20261025-01/native-service");
    command
        .args([
            "--exact",
            selector,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .current_dir("/");
    if role == 0 {
        command.env("OSMAP_TEST_NATIVE_MUTATION_GATE_FD", "3");
    }
    if role == 1 {
        command.env("OSMAP_TEST_HTTP_PILOT_FD", "3");
    }
    crate::openbsd::fixture_t04_child_profile(&mut command, role);
    Ok(command)
}

/// Fixed native Serve actor; callers supply only the owned fixture root and port.
#[cfg(all(test, unix, target_os = "openbsd"))]
pub(crate) fn scheduled_serve_fixture_command() -> io::Result<Command> {
    let mut command = Command::new(std::env::current_exe()?);
    command.args(["--exact", "http::http_runtime::scheduled_native_tests::native_confined_serve_scheduled_worker_refuses_unavailable_account", "--ignored", "--nocapture", "--test-threads=1"])
        .env_clear().env("PATH", "/usr/bin:/bin:/usr/local/bin")
        .env("LC_ALL", "C").env("TZ", "UTC").current_dir("/");
    Ok(command)
}

#[cfg(test)]
mod tests {
    /// Fixed directory target refuses through the actual Unix spawn boundary.
    #[cfg(unix)]
    pub(crate) fn password_metadata_spawn_denied_fixture() -> Command {
        let mut command = Command::new("/");
        command.env_clear().env("LC_ALL", "C");
        command
    }

    #[cfg(unix)]
    pub(crate) fn password_process_fixture_command(mode: &str) -> Command {
        let script = match mode {
            "blocked" => "import time; time.sleep(2)",
            "early_eof" => "import os,time; os.close(1); os.close(2); time.sleep(0.05); os._exit(7)",
            "result" => "import os; os.write(1,b'fixed-result\\n'); os.write(2,b'fixed-error\\n'); os._exit(7)",
            _ => panic!("unknown fixed password-process fixture"),
        };
        let engine = if cfg!(target_os = "openbsd") {
            "/usr/local/bin/python3"
        } else {
            "/usr/bin/python3"
        };
        let mut command = Command::new(engine);
        command.args(["-I", "-c", script]);
        command.env_clear().env("LC_ALL", "C");
        command
    }

    use super::*;
    use crate::config::LogFormat;
    use crate::logging::Logger;
    use std::rc::Rc;

    #[cfg(unix)]
    #[test]
    fn installed_dependency_factory_scopes_fixed_dovecot_module_context() {
        use std::collections::BTreeMap;
        use std::ffi::OsString;
        use std::path::Path;

        let base: BTreeMap<OsString, Option<OsString>> = BTreeMap::from([
            ("LC_ALL".into(), Some("C".into())),
            ("PATH".into(), Some(SAFE_COMMAND_PATH.into())),
        ]);
        for (program, module) in [
            ("/usr/bin/fstat", false),
            ("/usr/local/bin/doveadm", false),
            ("/usr/local/bin/doveconf", false),
            ("/usr/local/bin/mariadb", false),
            ("/usr/sbin/sendmail", false),
            ("/usr/sbin/mailwrapper", false),
            ("/usr/local/sbin/sendmail", false),
            ("/usr/local/lib/dovecot/libdovecot-sieve.so.4.0", true),
            ("/usr/local/lib/dovecot/doveadm/lib10_quota_plugin.so", true),
        ] {
            let command = installed_dependencies_command(Path::new(program)).unwrap();
            assert_eq!(command.get_program(), "/usr/bin/ldd");
            assert_eq!(
                command.get_args().collect::<Vec<_>>(),
                vec![Path::new(program)]
            );
            assert_eq!(command.get_current_dir(), Some(Path::new("/")));
            let mut expected = base.clone();
            if module {
                expected.insert(
                    "LD_LIBRARY_PATH".into(),
                    Some("/usr/local/lib/dovecot".into()),
                );
            }
            let actual = command
                .get_envs()
                .map(|(name, value)| (name.to_os_string(), value.map(OsString::from)))
                .collect::<BTreeMap<_, _>>();
            assert_eq!(actual, expected, "{program}");
        }
        for program in [
            "/tmp/libdovecot-sieve.so.4.0",
            "/usr/local/lib/libdovecot-sieve.so.4.0",
            "/usr/local/lib/dovecot/private/libevil.so",
            "/usr/local/lib/dovecot/../libevil.so",
            "/usr/local/lib/dovecot/libevil.so.bad",
            "/usr/local/lib/dovecot/libevil;name.so",
            "/usr/local/lib/dovecot/doveadm/libevil.so.1.bad",
        ] {
            assert_eq!(
                installed_dependencies_command(Path::new(program))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied,
                "{program}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn installed_privileged_trace_factories_have_no_operands_or_inherited_search_paths() {
        use std::collections::BTreeMap;
        use std::ffi::OsString;
        use std::path::Path;
        for program in ["/usr/bin/doas", "/usr/local/sbin/postdrop"] {
            let command = fixed_privileged_trace_command(Path::new(program));
            assert_eq!(command.get_program(), program);
            assert_eq!(command.get_args().len(), 0);
            assert_eq!(command.get_current_dir(), Some(Path::new("/")));
            assert_eq!(
                command
                    .get_envs()
                    .map(|(key, value)| (key.to_os_string(), value.map(OsString::from)))
                    .collect::<BTreeMap<_, _>>(),
                BTreeMap::from([
                    ("LC_ALL".into(), Some("C".into())),
                    ("PATH".into(), Some(SAFE_COMMAND_PATH.into())),
                    ("LD_TRACE_LOADED_OBJECTS".into(), Some("true".into())),
                ]),
                "{program}"
            );
        }
    }

    #[cfg(all(unix, not(target_os = "openbsd")))]
    #[test]
    fn installed_privileged_traces_refuse_other_unix_before_reading_targets() {
        for program in ["/usr/bin/doas", "/usr/local/sbin/postdrop"] {
            assert_eq!(
                installed_dependencies_command(std::path::Path::new(program))
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::Unsupported,
                "{program}"
            );
        }
    }

    struct AcceptingBackend;

    impl PrimaryCredentialBackend for AcceptingBackend {
        fn verify_primary(
            &self,
            _context: &AuthenticationContext,
            username: &str,
            password: &str,
        ) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError> {
            if username == "alice@example.com" && password == "correct horse battery staple" {
                return Ok(PrimaryAuthVerdict::Accept {
                    canonical_username: "alice@example.com".to_string(),
                });
            }

            Ok(PrimaryAuthVerdict::Reject)
        }
    }

    struct FailingBackend;

    impl PrimaryCredentialBackend for FailingBackend {
        fn verify_primary(
            &self,
            _context: &AuthenticationContext,
            _username: &str,
            _password: &str,
        ) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError> {
            Err(PrimaryAuthBackendError {
                backend: "test-backend",
                reason: "backend unavailable".to_string(),
            })
        }
    }

    struct AcceptingSecondFactorVerifier;

    impl SecondFactorVerifier for AcceptingSecondFactorVerifier {
        fn verify_second_factor(
            &self,
            canonical_username: &str,
            factor: RequiredSecondFactor,
            code: &str,
        ) -> Result<SecondFactorVerdict, SecondFactorBackendError> {
            if canonical_username == "alice@example.com"
                && factor == RequiredSecondFactor::Totp
                && code == "123456"
            {
                return Ok(SecondFactorVerdict::Accept);
            }

            Ok(SecondFactorVerdict::Reject)
        }
    }

    struct FailingSecondFactorVerifier;

    impl SecondFactorVerifier for FailingSecondFactorVerifier {
        fn verify_second_factor(
            &self,
            _canonical_username: &str,
            _factor: RequiredSecondFactor,
            _code: &str,
        ) -> Result<SecondFactorVerdict, SecondFactorBackendError> {
            Err(SecondFactorBackendError {
                backend: "test-totp",
                reason: "totp store unavailable".to_string(),
            })
        }
    }

    #[derive(Debug, Clone)]
    struct StubCommandExecutor {
        execution: Result<CommandExecution, CommandExecutionError>,
        program: Option<String>,
        args: Option<Vec<String>>,
        stdin_data: Option<String>,
        timeout_secs: Option<u64>,
    }

    impl StubCommandExecutor {
        fn success(execution: CommandExecution) -> Self {
            Self {
                execution: Ok(execution),
                program: None,
                args: None,
                stdin_data: None,
                timeout_secs: None,
            }
        }
    }

    impl CommandExecutor for Rc<std::cell::RefCell<StubCommandExecutor>> {
        fn run_with_stdin_bytes(
            &self,
            program: &str,
            args: &[String],
            stdin_data: &[u8],
        ) -> Result<CommandExecution, CommandExecutionError> {
            let mut state = self.borrow_mut();
            state.program = Some(program.to_string());
            state.args = Some(args.to_vec());
            state.stdin_data = Some(
                String::from_utf8(stdin_data.to_vec())
                    .expect("auth test stdin should remain valid utf-8"),
            );
            state.execution.clone()
        }

        fn run_with_stdin_bytes_timeout(
            &self,
            program: &str,
            args: &[String],
            stdin_data: &[u8],
            timeout: Duration,
        ) -> Result<CommandExecution, CommandExecutionError> {
            let result = self.run_with_stdin_bytes(program, args, stdin_data);
            self.borrow_mut().timeout_secs = Some(timeout.as_secs());
            result
        }
    }

    fn test_context() -> AuthenticationContext {
        AuthenticationContext::new(
            AuthenticationPolicy::default(),
            "req-123",
            "127.0.0.1",
            "Firefox/Test",
        )
        .expect("test context should be valid")
    }

    #[test]
    fn redacts_password_in_debug_output() {
        let credentials = CredentialInput::new(
            AuthenticationPolicy::default(),
            "alice@example.com",
            "correct horse battery staple",
        )
        .expect("credentials should be valid");

        let debug_output = format!("{credentials:?}");

        assert!(debug_output.contains("<redacted>"));
        assert!(!debug_output.contains("correct horse battery staple"));
    }

    #[test]
    fn redacts_second_factor_in_debug_output() {
        let input = SecondFactorInput::new(AuthenticationPolicy::default(), "123456").unwrap();
        let debug_output = format!("{input:?}");
        assert!(debug_output.contains("REDACTED"));
        assert!(!debug_output.contains("123456"));
    }

    #[test]
    fn unexpected_doveadm_output_is_not_copied_into_audit_reason() {
        for (text, code) in [
            ("unclassified", "not_observed"),
            ("Permission denied", "permission"),
            ("No such file or directory", "missing"),
            ("Too many open files", "fd_limit"),
            ("Connection refused", "connection"),
            ("Error in configuration", "configuration"),
        ] {
            let execution = CommandExecution {
                status_code: 75,
                stdout: "private-auth-field-marker".into(),
                stderr: format!("{text}: private-diagnostic-marker"),
            };
            let error =
                parse_doveadm_auth_test_output("alice@example.com", &execution).unwrap_err();
            assert_eq!(
                error.reason,
                format!(
                    "unexpected doveadm result status=75 native_cause={code} stdout_bytes={} stderr_bytes={}",
                    execution.stdout.len(), execution.stderr.len()
                )
            );
            assert!(!error.reason.contains("private-auth-field-marker"));
            assert!(!error.reason.contains("private-diagnostic-marker"));
        }
    }

    #[test]
    fn rejects_oversized_usernames() {
        let policy = AuthenticationPolicy {
            username_max_len: 5,
            ..AuthenticationPolicy::default()
        };

        let error =
            CredentialInput::new(policy, "alice@example.com", "password").expect_err("must fail");

        assert_eq!(
            error,
            CredentialValidationError::TooLong {
                field: "username",
                max_len: 5,
            }
        );
    }

    #[test]
    fn rejects_non_numeric_factor_codes() {
        let error = SecondFactorInput::new(AuthenticationPolicy::default(), "12a456")
            .expect_err("must fail");

        assert_eq!(
            error,
            CredentialValidationError::ControlCharacter {
                field: "factor_code",
            }
        );
    }

    #[test]
    fn denies_invalid_primary_credentials() {
        let service = AuthenticationService::new(AuthenticationPolicy::default(), AcceptingBackend);

        let outcome = service.authenticate(&test_context(), "alice@example.com", "wrong password");

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::Denied {
                public_reason: PublicFailureReason::InvalidCredentials,
            }
        );
        assert_eq!(outcome.audit_event.category, EventCategory::Auth);
        assert_eq!(outcome.audit_event.action, "login_denied");
        assert_eq!(outcome.audit_event.level, LogLevel::Warn);
    }

    #[test]
    fn requires_mfa_after_primary_credential_acceptance() {
        let service = AuthenticationService::new(AuthenticationPolicy::default(), AcceptingBackend);

        let outcome = service.authenticate(
            &test_context(),
            "alice@example.com",
            "correct horse battery staple",
        );

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::MfaRequired {
                canonical_username: "alice@example.com".to_string(),
                second_factor: RequiredSecondFactor::Totp,
            }
        );
        assert_eq!(outcome.audit_event.action, "login_mfa_required");
    }

    #[test]
    fn second_factor_acceptance_becomes_authenticated_pending_session() {
        let service = SecondFactorService::new(
            AuthenticationPolicy::default(),
            AcceptingSecondFactorVerifier,
        );

        let outcome = service.verify(
            &test_context(),
            "alice@example.com",
            RequiredSecondFactor::Totp,
            "123456",
        );

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::AuthenticatedPendingSession {
                canonical_username: "alice@example.com".to_string(),
            }
        );
        assert_eq!(outcome.audit_event.action, "second_factor_accepted");
    }

    #[test]
    fn second_factor_rejection_is_audited_cleanly() {
        let service = SecondFactorService::new(
            AuthenticationPolicy::default(),
            AcceptingSecondFactorVerifier,
        );

        let outcome = service.verify(
            &test_context(),
            "alice@example.com",
            RequiredSecondFactor::Totp,
            "999999",
        );

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::Denied {
                public_reason: PublicFailureReason::InvalidSecondFactor,
            }
        );
        assert_eq!(outcome.audit_event.action, "second_factor_denied");
    }

    #[test]
    fn second_factor_backend_failures_become_operator_visible_events() {
        let service =
            SecondFactorService::new(AuthenticationPolicy::default(), FailingSecondFactorVerifier);

        let outcome = service.verify(
            &test_context(),
            "alice@example.com",
            RequiredSecondFactor::Totp,
            "123456",
        );

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::Denied {
                public_reason: PublicFailureReason::TemporarilyUnavailable,
            }
        );
        assert_eq!(outcome.audit_event.action, "second_factor_backend_error");
    }

    #[test]
    fn doveadm_backend_uses_stdin_and_contextual_auth_info() {
        let executor = Rc::new(std::cell::RefCell::new(StubCommandExecutor::success(
            CommandExecution {
                status_code: 0,
                stdout:
                    "passdb: alice@example.com auth succeeded\nextra fields:\n  user=alice@example.com\n"
                        .to_string(),
                stderr: String::new(),
            },
        )));
        let backend = DoveadmAuthTestBackend::new(
            executor.clone(),
            "/usr/local/bin/doveadm",
            Some(PathBuf::from("/var/run/dovecot/auth-client")),
            "imap",
        )
        .with_command_timeout_secs(3);

        let verdict = backend
            .verify_primary(
                &test_context(),
                "alice@example.com",
                "correct horse battery staple",
            )
            .expect("backend should succeed");

        assert_eq!(
            verdict,
            PrimaryAuthVerdict::Accept {
                canonical_username: "alice@example.com".to_string(),
            }
        );

        let recorded = executor.borrow();
        assert_eq!(recorded.program.as_deref(), Some("/usr/local/bin/doveadm"));
        assert_eq!(recorded.timeout_secs, Some(3));
        assert_eq!(
            recorded.stdin_data.as_deref(),
            Some("correct horse battery staple\n")
        );
        assert_eq!(
            recorded.args.as_ref().expect("args should be captured"),
            &vec![
                "-o".to_string(),
                "stats_writer_socket_path=".to_string(),
                "auth".to_string(),
                "test".to_string(),
                "-a".to_string(),
                "/var/run/dovecot/auth-client".to_string(),
                "-x".to_string(),
                "service=imap".to_string(),
                "-x".to_string(),
                "rip=127.0.0.1".to_string(),
                "alice@example.com".to_string(),
            ]
        );
    }

    #[test]
    fn doveadm_auth_keeps_shell_shaped_username_as_one_argument_and_password_on_stdin() {
        let hostile_username = "alice@example.com; id $(id) 2>&1";
        let hostile_password = hostile_username
            .replace("alice@example.com", "pw")
            .replace(" 2>&1", "");
        let executor = Rc::new(std::cell::RefCell::new(StubCommandExecutor::success(
            CommandExecution {
                status_code: 0,
                stdout: format!(
                    "passdb: {hostile_username} auth succeeded\nextra fields:\n  user={hostile_username}\n"
                ),
                stderr: String::new(),
            },
        )));
        let backend =
            DoveadmAuthTestBackend::new(executor.clone(), "/usr/local/bin/doveadm", None, "imap");

        let error = backend
            .verify_primary(&test_context(), hostile_username, &hostile_password)
            .expect_err("unsafe canonical username should be rejected");

        assert_eq!(error.backend, "doveadm-auth-test");
        assert!(error.reason.contains("invalid canonical username"));

        let recorded = executor.borrow();
        let args = recorded.args.as_ref().expect("args should be captured");
        assert_eq!(
            args.iter()
                .filter(|arg| arg.contains("alice@example.com"))
                .count(),
            1
        );
        assert_eq!(args.last().map(String::as_str), Some(hostile_username));
        assert!(!args.iter().any(|arg| arg == "id"));
        assert!(!args.iter().any(|arg| arg == "$(id)"));
        let expected_stdin = format!("{hostile_password}\n");
        assert_eq!(
            recorded.stdin_data.as_deref(),
            Some(expected_stdin.as_str())
        );
    }

    #[test]
    fn authentication_rejects_hostile_backend_canonical_username() {
        struct HostileCanonicalBackend;

        impl PrimaryCredentialBackend for HostileCanonicalBackend {
            fn verify_primary(
                &self,
                _context: &AuthenticationContext,
                _username: &str,
                _password: &str,
            ) -> Result<PrimaryAuthVerdict, PrimaryAuthBackendError> {
                Ok(PrimaryAuthVerdict::Accept {
                    canonical_username: "alice@example.test\r\nBcc: attacker@example.test"
                        .to_string(),
                })
            }
        }

        let service =
            AuthenticationService::new(AuthenticationPolicy::default(), HostileCanonicalBackend);

        let submitted_test_credential: String = (0..16).map(|_| char::from(0x78_u8)).collect();
        let outcome = service.authenticate(
            &test_context(),
            "alice@example.test",
            submitted_test_credential.as_str(),
        );

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::Denied {
                public_reason: PublicFailureReason::InvalidRequest,
            }
        );
        assert_eq!(outcome.audit_event.action, "login_denied");
    }

    #[test]
    fn doveadm_failure_exit_is_treated_as_invalid_credentials() {
        let backend = DoveadmAuthTestBackend::new(
            Rc::new(std::cell::RefCell::new(StubCommandExecutor::success(
                CommandExecution {
                    status_code: 77,
                    stdout: String::new(),
                    stderr: "passdb: alice@example.com auth failed\n".to_string(),
                },
            ))),
            "/usr/local/bin/doveadm",
            None,
            "imap",
        );

        let verdict = backend
            .verify_primary(&test_context(), "alice@example.com", "wrong password")
            .expect("invalid credentials should not be treated as backend errors");

        assert_eq!(verdict, PrimaryAuthVerdict::Reject);
    }

    #[test]
    #[cfg(unix)]
    fn system_command_executor_normalizes_native_dates_to_utc() {
        let output = SystemCommandExecutor
            .run_with_stdin_bytes_timeout("/usr/bin/env", &[], b"", Duration::from_secs(2))
            .expect("fixed native command environment");
        assert_eq!(output.status_code, 0);
        let mut lines: Vec<_> = output.stdout.lines().collect();
        lines.sort_unstable();
        let mut expected = vec![
            "LC_ALL=C".to_string(),
            format!("PATH={SAFE_COMMAND_PATH}"),
            "TZ=UTC".to_string(),
        ];
        expected.sort_unstable();
        assert_eq!(lines, expected);
    }

    #[test]
    #[cfg(unix)]
    fn system_command_executor_times_out_slow_command() {
        if !PathBuf::from("/bin/sleep").exists() {
            return;
        }

        let started_at = Instant::now();
        let error = SystemCommandExecutor
            .run_with_stdin_bytes_timeout(
                "/bin/sleep",
                &["2".to_string()],
                b"",
                Duration::from_millis(100),
            )
            .expect_err("slow command must be killed by the timeout");

        assert!(error.reason.contains("command timed out"));
        assert!(
            started_at.elapsed() < Duration::from_secs(2),
            "timeout should return before the command's requested sleep completes"
        );
    }

    #[test]
    #[cfg(unix)]
    fn folder_command_attempt_retains_actual_reap_without_accepting_timeout_or_output() {
        let attempt = SystemCommandExecutor.run_folder_mutation(
            "/bin/sleep",
            &["2".into()],
            b"",
            Duration::from_millis(100),
            64,
        );
        assert!(attempt.settled);
        assert!(attempt
            .result
            .unwrap_err()
            .reason
            .contains("command timed out"));
        let attempt = SystemCommandExecutor.run_folder_mutation(
            "/usr/bin/printf",
            &["123456789".into()],
            b"",
            Duration::from_secs(1),
            4,
        );
        assert!(attempt.settled);
        assert!(attempt
            .result
            .unwrap_err()
            .reason
            .contains("stdout exceeded"));
    }

    #[test]
    #[cfg(unix)]
    fn system_command_executor_rejects_oversized_stdout() {
        if !PathBuf::from("/usr/bin/yes").exists() {
            return;
        }

        let error = SystemCommandExecutor
            .run_with_stdin_bytes_timeout_and_output_limit(
                "/usr/bin/yes",
                &[],
                b"",
                Duration::from_secs(2),
                1024,
            )
            .expect_err("unbounded stdout must be rejected");

        assert!(error
            .reason
            .contains("stdout exceeded maximum output length"));
    }

    #[test]
    fn renders_audit_quality_log_lines_for_second_factor_events() {
        let service = SecondFactorService::new(
            AuthenticationPolicy::default(),
            AcceptingSecondFactorVerifier,
        );
        let logger = Logger::new(LogFormat::Text, LogLevel::Debug);

        let outcome = service.verify(
            &test_context(),
            "alice@example.com",
            RequiredSecondFactor::Totp,
            "123456",
        );
        let rendered = logger.render_with_timestamp(&outcome.audit_event, 888);

        assert_eq!(
            rendered,
            "ts=\"1970-01-01T00:14:48Z\" ts_unix=888 level=info category=auth action=second_factor_accepted msg=\"second factor accepted, session issuance pending\" stage=\"second_factor\" result=\"accepted\" canonical_username=\"alice@example.com\" second_factor=\"totp\" request_id=\"req-123\" remote_addr=\"127.0.0.1\" user_agent=\"Firefox/Test\""
        );
    }

    #[test]
    #[ignore = "requires a host with doveadm configured against a live Dovecot auth surface"]
    fn live_doveadm_backend_rejects_invalid_credentials() {
        if !PathBuf::from("/usr/local/bin/doveadm").exists() {
            return;
        }

        let backend = DoveadmAuthTestBackend::new(
            SystemCommandExecutor,
            "/usr/local/bin/doveadm",
            None,
            "imap",
        );
        let context = AuthenticationContext::new(
            AuthenticationPolicy::default(),
            "live-invalid-auth",
            "127.0.0.1",
            "osmap-live-test",
        )
        .expect("live test context should be valid");

        let verdict = backend
            .verify_primary(&context, "nosuchuser@example.com", "wrongpassword")
            .expect("invalid credentials should be a normal auth rejection");

        assert_eq!(verdict, PrimaryAuthVerdict::Reject);
    }

    #[test]
    fn converts_backend_failures_into_operator_visible_auth_events() {
        let service = AuthenticationService::new(AuthenticationPolicy::default(), FailingBackend);

        let outcome = service.authenticate(&test_context(), "alice@example.com", "anything");

        assert_eq!(
            outcome.decision,
            AuthenticationDecision::Denied {
                public_reason: PublicFailureReason::TemporarilyUnavailable,
            }
        );
        assert_eq!(outcome.audit_event.level, LogLevel::Error);
        assert_eq!(outcome.audit_event.action, "login_backend_error");
    }

    #[test]
    fn rejects_invalid_auth_context() {
        let error = AuthenticationContext::new(
            AuthenticationPolicy {
                request_id_max_len: 4,
                ..AuthenticationPolicy::default()
            },
            "request-123",
            "127.0.0.1",
            "Firefox/Test",
        )
        .expect_err("oversized request ids must fail");

        assert_eq!(
            error,
            CredentialValidationError::TooLong {
                field: "request_id",
                max_len: 4,
            }
        );
    }

    #[test]
    fn produces_audit_quality_log_lines_for_auth_events() {
        let service = AuthenticationService::new(AuthenticationPolicy::default(), AcceptingBackend);
        let logger = Logger::new(LogFormat::Text, LogLevel::Debug);

        let outcome = service.authenticate(
            &test_context(),
            "alice@example.com",
            "correct horse battery staple",
        );
        let rendered = logger.render_with_timestamp(&outcome.audit_event, 777);

        assert_eq!(
            rendered,
            "ts=\"1970-01-01T00:12:57Z\" ts_unix=777 level=info category=auth action=login_mfa_required msg=\"primary authentication accepted, second factor required\" stage=\"primary\" result=\"mfa_required\" canonical_username=\"alice@example.com\" second_factor=\"totp\" request_id=\"req-123\" remote_addr=\"127.0.0.1\" user_agent=\"Firefox/Test\""
        );
    }
}
