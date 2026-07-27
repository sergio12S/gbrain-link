use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};

pub const SERVICE_TYPE: &str = "_gbrain-link._tcp.local.";

#[derive(Clone, Debug)]
pub struct DiscoveredHost {
    pub name: String,
    pub address: SocketAddr,
    pub device_id: Option<String>,
}

pub struct Advertisement {
    daemon: ServiceDaemon,
    fullname: String,
}

impl Advertisement {
    pub fn register(instance_name: &str, port: u16, device_id: &str) -> Result<Option<Self>> {
        let ip = match local_ip_address::local_ip() {
            Ok(ip) if !ip.is_loopback() => ip,
            _ => return Ok(None),
        };
        let daemon = ServiceDaemon::new().context("failed to start mDNS daemon")?;
        let host = hostname::get()
            .unwrap_or_default()
            .to_string_lossy()
            .replace(' ', "-");
        let hostname = format!("{}.local.", host.trim_end_matches(".local"));
        let properties = HashMap::from([
            ("v".to_string(), "1".to_string()),
            ("id".to_string(), device_id.to_string()),
        ]);
        let service =
            ServiceInfo::new(SERVICE_TYPE, instance_name, &hostname, ip, port, properties)?;
        let fullname = service.get_fullname().to_string();
        daemon.register(service)?;
        Ok(Some(Self { daemon, fullname }))
    }
}

impl Drop for Advertisement {
    fn drop(&mut self) {
        let _ = self.daemon.unregister(&self.fullname);
        let _ = self.daemon.shutdown();
    }
}

pub fn discover(timeout: Duration) -> Result<Vec<DiscoveredHost>> {
    let daemon = ServiceDaemon::new().context("failed to start mDNS browser")?;
    let receiver = daemon.browse(SERVICE_TYPE)?;
    let deadline = Instant::now() + timeout;
    let mut hosts: Vec<DiscoveredHost> = Vec::new();

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        match receiver.recv_timeout(remaining.min(Duration::from_millis(250))) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let Some(ip) = preferred_address(info.get_addresses()) else {
                    continue;
                };
                let address = SocketAddr::new(ip, info.get_port());
                if hosts.iter().any(|host| host.address == address) {
                    continue;
                }
                hosts.push(DiscoveredHost {
                    name: info
                        .get_fullname()
                        .trim_end_matches(SERVICE_TYPE)
                        .trim_end_matches('.')
                        .to_string(),
                    address,
                    device_id: info.get_property_val_str("id").map(ToOwned::to_owned),
                });
            }
            Ok(_) => {}
            Err(_) => {}
        }
    }

    let _ = daemon.stop_browse(SERVICE_TYPE);
    let _ = daemon.shutdown();
    Ok(hosts)
}

pub fn discover_one(timeout: Duration) -> Result<DiscoveredHost> {
    let mut hosts = discover(timeout)?;
    match hosts.len() {
        0 => bail!(
            "no GBRAIN Link host found; pass --target <ip:port> or verify both devices are on the same LAN"
        ),
        1 => Ok(hosts.remove(0)),
        _ => {
            let choices = hosts
                .iter()
                .map(|host| format!("{} ({})", host.name, host.address))
                .collect::<Vec<_>>()
                .join(", ");
            bail!("multiple GBRAIN Link hosts found: {choices}; select one with --target")
        }
    }
}

fn preferred_address(addresses: &std::collections::HashSet<IpAddr>) -> Option<IpAddr> {
    addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4() && !address.is_loopback())
        .or_else(|| {
            addresses
                .iter()
                .copied()
                .find(|address| !address.is_loopback())
        })
}
