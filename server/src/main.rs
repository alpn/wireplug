use clap::Parser;
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
#[cfg(target_os = "openbsd")]
use tokio::time::sleep;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use shared::TmpLogger;
use tokio::net::TcpListener;
use tokio::net::UnixListener;
use tokio::sync::RwLock;

use rustls::pki_types::pem::PemObject;
use tokio_rustls::{TlsAcceptor, rustls};

#[cfg(target_os = "openbsd")]
use openbsd::{pledge, unveil};

use crate::peering::{SharedStorage, Storage};
use crate::relay::SharedRelayManager;
use crate::status::MON_SOCK;

pub mod config;
#[cfg(target_os = "openbsd")]
pub mod lockdown;
pub mod peering;
pub mod relay;
pub mod server;
pub mod status;
pub mod stun;

#[derive(Parser)]
#[command(version, name="wpcod", about="", long_about = None)]
struct Cli {
    #[arg(short, long, help = "do not daemonize")]
    debug: bool,
    #[arg(short, long)]
    monitor: bool,
    #[arg(short, long)]
    test_mode: Option<String>,
}

static LOGGER: TmpLogger = TmpLogger;

async fn start(cli: Cli) -> anyhow::Result<()> {
    #[cfg(target_os = "openbsd")]
    lockdown::step1()?;
    log::set_max_level(log::LevelFilter::Trace);
    log::set_logger(&LOGGER).map_err(|e| anyhow::Error::msg(format!("set_logger(): {e}")))?;
    log::info!("starting wireplug server");

    let config = config::read_from_file()?;
    let cert_path = PathBuf::from_str(&config.cert_path)?;
    let key_path = PathBuf::from_str(&config.key_path)?;

    let cert = CertificateDer::pem_file_iter(&cert_path)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&key_path)?;

    let storage: SharedStorage = Arc::new(RwLock::new(Storage::new()));
    let relay_manager = Arc::new(RwLock::new(relay::RelayManager::new()));
    let server_stats = Arc::new(RwLock::new(server::ServerStats::new()));

    if cli.monitor {
        if let Err(e) = fs::remove_file(MON_SOCK) {
            log::warn!("failed to unlink monitoring socket {}: {e}", MON_SOCK);
        }
        match UnixListener::bind(MON_SOCK) {
            Ok(unix_listener) => {
                fs::set_permissions(MON_SOCK, fs::Permissions::from_mode(0o666))?;
                let s = Arc::clone(&storage);
                let rm = Arc::clone(&relay_manager);
                let ss = Arc::clone(&server_stats);
                tokio::spawn(async move {
                    if let Err(e) = status::start_writer(unix_listener, s, rm, ss).await {
                        log::error!("{e}");
                    }
                });
            }
            Err(e) => {
                log::error!("failed to create monitoring socket {}: {e}", MON_SOCK);
            }
        }
    }

    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let wp_listen_addr = format!("{}:{}", config.wp_listen_on, shared::WIREPLUG_WPCOD_PORT);
    let listener = TcpListener::bind(&wp_listen_addr).await?;

    #[cfg(target_os = "openbsd")]
    {
        // let async tasks schedule before lockdown
        sleep(Duration::from_secs(1)).await;
        lockdown::step2(cli.monitor)?;
    }

    let s = Arc::clone(&storage);
    tokio::spawn(async move {
        loop {
            if let Err(e) = peering::remove_old_records(&s).await {
                log::error!("{e}");
            };
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    for stun_addr in config.stun_listen_on {
        log::info!("spawning STUN service @{stun_addr:?}");
        tokio::spawn(async move {
            let bind_to = format!("{stun_addr}:{}", shared::WIREPLUG_STUN_PORT);
            let Ok(sa) = bind_to.parse::<SocketAddr>() else {
                log::error!("bad address: {bind_to}");
                return;
            };
            stun::start_serving(sa).await;
        });
    }

    log::info!("serving peer discovery @{wp_listen_addr:?}");
    server::serve(
        listener,
        acceptor,
        &storage,
        relay_manager,
        server_stats,
        cli.test_mode,
    )
    .await;

    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("could not build tokio runtime");

    #[cfg(target_os = "openbsd")]
    if !cli.debug {
        if let Err(e) = shared::daemonize() {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }

    if let Err(e) = rt.block_on(start(cli)) {
        eprintln!("fatal: {e}");
        std::process::exit(1);
    }
}
