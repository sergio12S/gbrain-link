mod discovery;
mod link;
mod protocol;
mod state;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use link::{ClientOptions, DeviceSide, HostOptions};
use state::StatePaths;

#[derive(Parser)]
#[command(name = "gbrain-link", version, about)]
struct Cli {
    /// Override the per-user state directory (useful for testing).
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Share a localhost GBRAIN instance over an authenticated encrypted link.
    Host {
        #[arg(long, default_value = "0.0.0.0:43173")]
        listen: SocketAddr,

        #[arg(long, default_value = "http://127.0.0.1:3030")]
        upstream: String,

        #[arg(long)]
        name: Option<String>,

        /// Seconds during which new devices may request pairing.
        #[arg(long, default_value_t = 300)]
        pairing_window: u64,

        /// TESTING ONLY: approve every pairing request without user confirmation.
        #[arg(long, hide = true)]
        auto_approve_pairing: bool,

        #[arg(long)]
        no_discovery: bool,

        /// Remote MCP capability policy. 'agent' blocks vault and command-execution tools.
        #[arg(long, value_enum, default_value_t = Access::Agent)]
        access: Access,
    },

    /// Discover, pair with, and expose a remote GBRAIN as localhost MCP.
    Connect {
        /// Host address. When omitted, the client uses mDNS discovery.
        #[arg(long)]
        target: Option<SocketAddr>,

        #[arg(long, default_value = "127.0.0.1:3032")]
        listen: SocketAddr,

        #[arg(long)]
        name: Option<String>,

        #[arg(long, default_value_t = 3)]
        discovery_timeout: u64,

        /// TESTING ONLY: accept a matching pairing code without prompting.
        #[arg(long, hide = true)]
        auto_approve_pairing: bool,
    },

    /// List GBRAIN Link hosts visible on the current LAN.
    Discover {
        #[arg(long, default_value_t = 3)]
        timeout: u64,
    },

    /// List trusted client or server identities.
    Devices {
        #[arg(value_enum, default_value_t = Side::Clients)]
        side: Side,
    },

    /// Revoke a trusted identity by fingerprint prefix.
    Revoke {
        #[arg(value_enum)]
        side: Side,
        fingerprint: String,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Side {
    Clients,
    Servers,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Access {
    Agent,
    Full,
}

impl From<Side> for DeviceSide {
    fn from(value: Side) -> Self {
        match value {
            Side::Clients => Self::Clients,
            Side::Servers => Self::Servers,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let paths = StatePaths::new(cli.state_dir)?;

    match cli.command {
        Command::Host {
            listen,
            upstream,
            name,
            pairing_window,
            auto_approve_pairing,
            no_discovery,
            access,
        } => {
            link::run_host(HostOptions {
                listen,
                upstream,
                name: name.unwrap_or_else(default_device_name),
                pairing_window: Duration::from_secs(pairing_window),
                auto_approve_pairing,
                discovery: !no_discovery,
                full_access: matches!(access, Access::Full),
                state_paths: paths,
            })
            .await
        }
        Command::Connect {
            target,
            listen,
            name,
            discovery_timeout,
            auto_approve_pairing,
        } => {
            let target = match target {
                Some(target) => target,
                None => {
                    println!("Searching for GBRAIN Link hosts...");
                    let discovered = tokio::task::spawn_blocking(move || {
                        discovery::discover_one(Duration::from_secs(discovery_timeout))
                    })
                    .await??;
                    println!("Found {} at {}", discovered.name, discovered.address);
                    discovered.address
                }
            };
            link::run_client(ClientOptions {
                target,
                listen,
                name: name.unwrap_or_else(default_device_name),
                auto_approve_pairing,
                state_paths: paths,
            })
            .await
        }
        Command::Discover { timeout } => {
            let hosts = tokio::task::spawn_blocking(move || {
                discovery::discover(Duration::from_secs(timeout))
            })
            .await??;
            if hosts.is_empty() {
                println!("No GBRAIN Link hosts found.");
            } else {
                for host in hosts {
                    println!(
                        "{}\t{}\t{}",
                        host.name,
                        host.address,
                        host.device_id.as_deref().unwrap_or("unknown-id")
                    );
                }
            }
            Ok(())
        }
        Command::Devices { side } => {
            let devices = link::list_devices(&paths, side.into())?;
            if devices.is_empty() {
                println!("No trusted devices.");
            } else {
                for device in devices {
                    println!(
                        "{}\t{}\t{}",
                        device.fingerprint, device.name, device.paired_at
                    );
                }
            }
            Ok(())
        }
        Command::Revoke { side, fingerprint } => {
            let count = link::revoke_device(&paths, side.into(), &fingerprint)
                .with_context(|| format!("failed to revoke {fingerprint}"))?;
            if count == 0 {
                anyhow::bail!("no trusted device matches fingerprint prefix {fingerprint}");
            }
            println!("Revoked {count} device(s).");
            Ok(())
        }
    }
}

fn default_device_name() -> String {
    hostname::get()
        .unwrap_or_default()
        .to_string_lossy()
        .trim()
        .to_string()
}
