//! alizyd.exe on Windows: the `alizyd` service (LocalSystem) and the
//! administrative command line the installer uses.
//!
//! ```text
//! alizyd --service              entry point registered with the SCM
//! alizyd --console              run in the foreground (debugging, as Administrator)
//! alizyd --install-service      register (or update) and configure the service
//! alizyd --uninstall-service    stop and delete the service
//! alizyd --remove-firewall      remove every WFP filter, route and Defender rule Alizy owns
//! alizyd --stop-service         stop the service and wait (upgrades; protection stays)
//! alizyd --add-user ACCOUNT     add DOMAIN\user to the Alizy Users group
//! alizyd --add-console-user     add the account signed in at the console
//! alizyd --console-user         print the account signed in at the console
//! alizyd --probe | --check | --version
//! ```

use super::{accounts, defender, netmon, pipe, route, ssh, wfp, WindowsAdapter};
use crate::auth::Authorizer;
use crate::driver::ssh::{SshDriver, SshEnv};
use crate::driver::wireguard::WireGuardDriver;
use crate::driver::TunnelDriver;
use crate::engine::Engine;
use crate::persist::Persist;
use crate::resolver::Resolver;
use crate::sshcore::SshUser;
use alizy_core::ipc::PIPE_NAME;
use anyhow::{anyhow, bail, Context};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceDependency,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "alizyd";
const DISPLAY_NAME: &str = "Alizy VPN service";
/// Engine interface name on Windows (the WireGuardNT / Wintun adapter alias).
pub const IFACE: &str = "Alizy";
/// LocalSystem and Administrators only.
const STATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

const USAGE: &str = "usage: alizyd --service | --console | --install-service | --uninstall-service | --stop-service
              | --remove-firewall | --add-user ACCOUNT | --add-console-user | --console-user
              | --probe | --check | --version";

pub fn state_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| OsString::from(r"C:\ProgramData"));
    PathBuf::from(base).join("Alizy")
}

fn ssh_runtime() -> PathBuf {
    state_dir().join("ssh")
}

/// State and SSH runtime folders with their DACLs.
fn prepare_dirs() -> anyhow::Result<()> {
    ssh::secure_dir(&state_dir(), STATE_SDDL).context("state folder")?;
    ssh::secure_dir(&ssh_runtime(), ssh::RUNTIME_SDDL).context("SSH runtime folder")?;
    Ok(())
}

/// Logging to `%ProgramData%\Alizy\alizyd.log` (rotated once at 5 MB).
fn init_logging(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("ALIZYD_LOG").unwrap_or_else(|_| "info".into());
    if !to_file {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .init();
        return;
    }
    let path = state_dir().join("alizyd.log");
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 5 * 1024 * 1024) {
        let _ = std::fs::rename(&path, path.with_extension("log.1"));
    }
    match std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(f))
            .init(),
        Err(_) => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
}

/// Bring the daemon up; returns once `stop` resolves and the engine shut down.
/// `ready` is called once protection is applied and the pipe accepts clients.
async fn run(stop: impl std::future::Future<Output = ()>, ready: impl FnOnce()) -> anyhow::Result<()> {
    prepare_dirs()?;
    let dir = state_dir();
    let persist = Persist::new(&dir).with_context(|| format!("state dir {}", dir.display()))?;
    let adapter = WindowsAdapter::new(&dir);
    let mut drivers: Vec<Box<dyn TunnelDriver>> = Vec::new();
    match super::wireguard::WinWg::load() {
        Ok(wg) => drivers.push(Box::new(WireGuardDriver::new(wg))),
        Err(e) => tracing::error!("WireGuard tunnels unavailable: {e}"),
    }
    drivers.push(Box::new(SshDriver::new(
        ssh::WinSsh { runtime: ssh_runtime() },
        SshEnv {
            user: Some(SshUser),
            runtime: ssh_runtime(),
        },
    )));
    tracing::info!("alizyd {} starting", env!("CARGO_PKG_VERSION"));
    let engine = Engine::start(adapter, drivers, persist, Resolver::new(None), IFACE.to_string()).await;

    let auth = Arc::new(Authorizer);
    let (first, attrs) = pipe::bind(PIPE_NAME).context("creating the service pipe (is another alizyd running?)")?;
    tokio::spawn(pipe::serve(PIPE_NAME.to_string(), first, attrs, engine.clone(), auth));
    tracing::info!("listening on {PIPE_NAME}");
    ready();

    let report = tokio::task::spawn_blocking(alizy_core::sysprobe::probe).await?;
    for f in &report.findings {
        match f.severity {
            alizy_core::sysprobe::Severity::Blocker => tracing::error!("{}", f.message),
            alizy_core::sysprobe::Severity::Warning => tracing::warn!("{}", f.message),
            alizy_core::sysprobe::Severity::Info => tracing::info!("{}", f.message),
        }
    }

    let sup = engine.clone();
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(2));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            iv.tick().await;
            sup.tick().await;
        }
    });
    let dns_engine = engine.clone();
    tokio::spawn(async move {
        loop {
            if tokio::time::timeout(Duration::from_secs(60), dns_engine.refresh_split_dns())
                .await
                .is_err()
            {
                tracing::warn!("split-tunnel DNS refresh round exceeded 60 s; continuing next round");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let mut netrx = netmon::spawn(IFACE.to_string());
    let net_engine = engine.clone();
    tokio::spawn(async move {
        while let Some(msg) = netrx.recv().await {
            net_engine.on_network_change(msg).await;
        }
    });

    stop.await;
    engine.shutdown().await;
    Ok(())
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_args: Vec<OsString>) {
    // Secure the state folder before writing the log into it.
    let prepared = prepare_dirs();
    init_logging(true);
    if let Err(e) = prepared {
        tracing::error!("preparing {}: {e:#}", state_dir().display());
    }
    if let Err(e) = service_body() {
        tracing::error!("alizyd service failed: {e:#}");
    }
}

fn status(state: ServiceState, accept: ServiceControlAccept, exit: u32, wait: Duration) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

fn service_body() -> anyhow::Result<()> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx = std::sync::Mutex::new(Some(tx));
    let handle = service_control_handler::register(SERVICE_NAME, move |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            if let Some(t) = tx.lock().unwrap().take() {
                let _ = t.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    handle.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
        Duration::from_secs(30),
    ))?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let h2 = handle;
    let result = rt.block_on(run(
        async {
            let _ = rx.await;
        },
        move || {
            let _ = h2.set_service_status(status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                0,
                Duration::ZERO,
            ));
        },
    ));
    let code = if result.is_ok() { 0 } else { 1 };
    handle.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        code,
        Duration::ZERO,
    ))?;
    result
}

fn install() -> anyhow::Result<()> {
    accounts::ensure_group().map_err(|e| anyhow!(e))?;
    prepare_dirs()?;
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: std::env::current_exe()?,
        launch_arguments: vec!["--service".into()],
        dependencies: vec![
            ServiceDependency::Service("BFE".into()),
            ServiceDependency::Service("nsi".into()),
        ],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let access =
        ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP;
    let svc = match mgr.open_service(SERVICE_NAME, access) {
        // Upgrade: keep the service (and the kill switch it protects), refresh its config.
        Ok(s) => {
            s.change_config(&info)?;
            s
        }
        Err(_) => mgr.create_service(&info, access)?,
    };
    svc.set_description("Applies Alizy's VPN tunnels, kill switch and DNS protection.")?;
    let restart = ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(5),
    };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })?;
    svc.set_failure_actions_on_non_crash_failures(true)?;
    // (Re)start so an upgraded binary takes over at once.
    stop_and_wait(&svc)?;
    svc.start::<&str>(&[])?;
    println!("Service {SERVICE_NAME} installed and started.");
    Ok(())
}

fn stop_and_wait(svc: &windows_service::service::Service) -> anyhow::Result<()> {
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        for _ in 0..75 {
            if svc.query_status()?.current_state == ServiceState::Stopped {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        bail!("the {SERVICE_NAME} service did not stop within 15 seconds");
    }
    Ok(())
}

/// Stop the service and wait (the installer, before replacing files). The
/// kill switch's persistent filters stay in place meanwhile.
fn stop_service() -> anyhow::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        Ok(svc) => stop_and_wait(&svc),
        Err(_) => Ok(()),
    }
}

fn uninstall() -> anyhow::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = match mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(s) => s,
        Err(_) => {
            println!("Service {SERVICE_NAME} is not installed.");
            return Ok(());
        }
    };
    stop_and_wait(&svc)?;
    svc.delete()?;
    println!("Service {SERVICE_NAME} removed.");
    Ok(())
}

fn remove_everything() -> anyhow::Result<()> {
    let mut errors = Vec::new();
    // routes.json is trusted only inside a folder the system controls.
    if let Err(e) = prepare_dirs() {
        errors.push(format!("state folder: {e:#}"));
    }
    if let Err(e) = wfp::remove_all() {
        errors.push(format!("WFP: {e}"));
    }
    if let Err(e) = defender::remove_all() {
        errors.push(format!("Defender rules: {e}"));
    }
    // Recovering the record deletes every route it lists.
    drop(route::Owned::recover(&state_dir()));
    if errors.is_empty() {
        println!("Removed Alizy's firewall filters, routes and inbound rules.");
        Ok(())
    } else {
        bail!(errors.join("; "))
    }
}

fn check() -> i32 {
    use alizy_core::sysprobe::Severity;
    let clean = |s: &str| s.replace(['\t', '\n'], " ");
    let report = alizy_core::sysprobe::probe();
    let mut blocked = false;
    for f in &report.findings {
        let sev = match f.severity {
            Severity::Blocker => {
                blocked = true;
                "blocker"
            }
            Severity::Warning => "warning",
            Severity::Info => "info",
        };
        println!(
            "{sev}\t{}\t{}",
            clean(&f.message),
            clean(f.fix.as_deref().unwrap_or(""))
        );
    }
    if blocked {
        2
    } else {
        0
    }
}

pub fn main() {
    if super::askpass::invoked_as_client() {
        std::process::exit(super::askpass::run_client());
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["--service"] => match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("alizyd: --service is for the Service Control Manager ({e})");
                1
            }
        },
        ["--console"] => {
            init_logging(false);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("runtime");
            match rt.block_on(run(
                async {
                    let _ = tokio::signal::ctrl_c().await;
                },
                || {},
            )) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("alizyd: {e:#}");
                    1
                }
            }
        }
        ["--install-service"] => report(install()),
        ["--uninstall-service"] => report(uninstall()),
        ["--remove-firewall"] => report(remove_everything()),
        ["--stop-service"] => report(stop_service()),
        ["--add-console-user"] => match accounts::console_user() {
            Some(u) => report(accounts::add_member(&u).map_err(|e| anyhow!(e)).map(|()| {
                println!("{u} added to {}.", accounts::GROUP);
            })),
            None => {
                eprintln!("alizyd: nobody is signed in at the console; use --add-user ACCOUNT");
                1
            }
        },
        ["--add-user", account] => report(accounts::add_member(account).map_err(|e| anyhow!(e)).map(|()| {
            println!(
                "{account} added to {}. It takes effect after signing out and back in.",
                accounts::GROUP
            );
        })),
        ["--console-user"] => match accounts::console_user() {
            Some(u) => {
                println!("{u}");
                0
            }
            None => 1,
        },
        ["--probe"] => {
            println!(
                "{}",
                serde_json::to_string_pretty(&alizy_core::sysprobe::probe()).unwrap_or_default()
            );
            0
        }
        ["--check"] => check(),
        ["--version"] => {
            println!("alizyd {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

fn report(r: anyhow::Result<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("alizyd: {e:#}");
            1
        }
    }
}
