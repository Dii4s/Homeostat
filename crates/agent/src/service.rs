//! Intégration au gestionnaire de services Windows.

use crate::config::{AgentConfig, Paths};
use anyhow::{Context, Result};
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "HomeostatAgent";
const DISPLAY_NAME: &str = "Homeostat Agent";

static AS_SERVICE: AtomicBool = AtomicBool::new(false);

/// Ce processus est celui du service.
pub fn running_as_service() -> bool {
    AS_SERVICE.load(Ordering::Relaxed)
}

define_windows_service!(ffi_service_main, service_main);

pub fn run_dispatcher() -> Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).context("dispatcher de service")?;
    Ok(())
}

fn service_main(_args: Vec<OsString>) {
    if let Err(e) = run_service() {
        tracing::error!("service: {e:#}");
    }
}

fn run_service() -> Result<()> {
    AS_SERVICE.store(true, Ordering::Relaxed);
    let paths = Paths::default_for_os();
    let cfg = AgentConfig::load(&paths.config).unwrap_or_default();
    let _guard = crate::init_logging(&paths, &cfg.log_level, false);

    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let handler = move |ctrl| match ctrl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop_tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(SERVICE_NAME, handler)?;
    let set = |state: ServiceState, accept: ServiceControlAccept, code: u32| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    set(
        ServiceState::Running,
        ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        0,
    );

    let rt = tokio::runtime::Runtime::new()?;
    let result = rt.block_on(async move {
        let stop = tokio::task::spawn_blocking(move || {
            let _ = stop_rx.recv();
        });
        tokio::select! {
            r = crate::run_agent(paths) => r,
            _ = stop => { tracing::info!("arrêt du service demandé"); Ok(()) }
        }
    });
    rt.shutdown_timeout(Duration::from_secs(5));
    if let Err(e) = &result {
        tracing::error!("{e:#}");
    }
    set(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if result.is_ok() { 0 } else { 1 },
    );
    result
}

pub fn install() -> Result<()> {
    let mgr = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let exe = std::env::current_exe()?;
    let info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec!["service".into(), "run".into()],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let svc = mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    svc.set_description(
        "Inventaire logiciel et application des mises à jour (Windows Update, winget) — Homeostat",
    )?;
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(120),
            },
        ]),
    })?;
    println!("Service {SERVICE_NAME} installé.");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    )?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        let _ = svc.stop();
        std::thread::sleep(Duration::from_secs(3));
    }
    svc.delete()?;
    println!("Service {SERVICE_NAME} supprimé.");
    Ok(())
}

fn wait_state(svc: &Service, wanted: ServiceState, limit: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        let state = svc.query_status()?.current_state;
        if state == wanted {
            return Ok(());
        }
        anyhow::ensure!(
            start.elapsed() < limit,
            "le service {SERVICE_NAME} est resté dans l'état {state:?}"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

fn open_service(access: ServiceAccess) -> Result<Service> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    Ok(mgr.open_service(SERVICE_NAME, access | ServiceAccess::QUERY_STATUS)?)
}

pub fn stop_and_wait(limit: Duration) -> Result<()> {
    let svc = open_service(ServiceAccess::STOP)?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        // Refusé si le service est déjà en train de s'arrêter : l'attente tranche.
        let _ = svc.stop();
    }
    wait_state(&svc, ServiceState::Stopped, limit)
}

pub fn start_and_wait(limit: Duration) -> Result<()> {
    let svc = open_service(ServiceAccess::START)?;
    if svc.query_status()?.current_state == ServiceState::Stopped {
        svc.start::<&str>(&[])
            .context("démarrage du service refusé par Windows")?;
    }
    wait_state(&svc, ServiceState::Running, limit)
}

pub fn start() -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::START)?;
    svc.start::<&str>(&[])?;
    println!("Service {SERVICE_NAME} démarré.");
    Ok(())
}

pub fn stop() -> Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::STOP)?;
    svc.stop()?;
    println!("Service {SERVICE_NAME} arrêté.");
    Ok(())
}
