use std::{
    fmt::Display,
    net::{Ipv4Addr, Ipv6Addr},
};

use crate::utils;
use ipnet::IpNet;
use netwatch::{interfaces::HomeRouter, netmon::State};

#[derive(Default, Debug, Clone)]
pub(crate) struct NetInfo {
    pub(crate) home_router: Option<HomeRouter>,
    pub(crate) wan_ipv4: Option<Ipv4Addr>,
    pub(crate) wan_ipv6: Option<Ipv6Addr>,
    pub(crate) lan_addrs: Vec<IpNet>,
    /*
    dns_server: String,
     */
}

impl PartialEq for NetInfo {
    fn eq(&self, other: &Self) -> bool {
        if let (Some(self_router), Some(other_router)) =
            (self.home_router.as_ref(), other.home_router.as_ref())
            && self_router.gateway != other_router.gateway
        {
            return false;
        };
        self.wan_ipv4 == other.wan_ipv4
            && self.wan_ipv6 == other.wan_ipv6
            && self.lan_addrs == other.lan_addrs
    }
}

impl Display for NetInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "\tPublic IPv4: ")?;
        if let Some(ip) = self.wan_ipv4 {
            writeln!(f, "{ip}")?;
        } else {
            writeln!(f, "N/A")?;
        }
        write!(f, "\tPublic IPv6: ")?;
        if let Some(ip) = self.wan_ipv6 {
            writeln!(f, "{ip}")?;
        } else {
            writeln!(f, "N/A")?;
        }
        for l in &self.lan_addrs {
            writeln!(f, "\tLAN IP: {:?}", l)?;
        }
        Ok(())
    }
}
impl NetInfo {
    pub(crate) fn detect(if_name: &str) -> Self {
        let home_router = HomeRouter::new();
        let (mut wan_ipv4, mut wan_ipv6) = innernet_publicip::get_both();
        if wan_ipv4.is_none() && wan_ipv6.is_none() {
            (wan_ipv4, wan_ipv6) = utils::get_ip64_over_https();
            if wan_ipv4.is_some() || wan_ipv6.is_some() {
                log::warn!(
                    "Network: quad9 is unreachable, ip found via HTTPS {:?} / {:?}",
                    wan_ipv4,
                    wan_ipv6
                );
            }
        }
        let mut lan_addrs = match utils::get_lan_addrs(if_name) {
            Ok(v) => v,
            Err(e) => {
                log::warn!("could not get LAN addresses: {e}");
                vec![]
            }
        };
        log::trace!("lan_addrs: {lan_addrs:?}");
        if let Some(default_outbound_local_ip) = home_router.as_ref().and_then(|r| r.my_ip)
            && let Some(i) = lan_addrs
                .iter()
                .position(|addr| addr.addr() == default_outbound_local_ip)
        {
            log::trace!("default_outbound_local_ip: {default_outbound_local_ip:?}");
            lan_addrs.swap(0, i);
        }
        log::trace!("lan_addrs reordered: {lan_addrs:?}");

        NetInfo {
            home_router,
            wan_ipv4,
            wan_ipv6,
            lan_addrs,
        }
    }
    pub(crate) fn online(&self) -> bool {
        self.wan_ipv4.is_some() || self.wan_ipv6.is_some()
    }
    pub(crate) fn offline(&self) -> bool {
        !self.online()
    }
}

pub(crate) struct NetworkState {
    netwatch_state: State,
    current: NetInfo,
    last_online: Option<NetInfo>,
    wg_if_name: String,
}

impl NetworkState {
    pub async fn new(wg_if_name: &str) -> anyhow::Result<Self> {
        let nw_state = State::new().await;
        Ok(Self {
            netwatch_state: nw_state,
            current: NetInfo::default(),
            last_online: None,
            wg_if_name: wg_if_name.to_owned(),
        })
    }
    pub async fn has_endpoint_changed(&mut self, state: Option<netwatch::netmon::State>) -> bool {
        if self.last_online.is_none() && self.update_and_detect_public_ip_change() {
            return true;
        }
        let Some(state) = state else {
            log::warn!("netmon: stream has ended due to underlying actor shutting down");
            self.reset();
            return false;
        };

        let old = std::mem::replace(&mut self.netwatch_state, state);

        /*
        let Some(default_route_interface_name) = self.nw_state.default_route_interface else {
            log::warn!("NetState: no deafult route");
            self.reset();
            return false;
        };
        */

        if self.netwatch_state.is_major_change(&old) {
            log::debug!(
                "NetState: major change detected",
            );
            log::trace!(
                "NetState state: {:?}",
                self.netwatch_state
            );
            if self.update_and_detect_public_ip_change() {
                log::info!("netmon: new public ip");
                return true;
            }
        }
        false
    }
    /// Update current NetInfo, and check if we have a new public IP.
    /// If we went offline, or back online but with the same public IP
    /// as before, this will return `false`
    pub(crate) fn update_and_detect_public_ip_change(&mut self) -> bool {
        self.current = NetInfo::detect(&self.wg_if_name);
        if self.current.offline() {
            log::debug!("netmon: Offline");
            return false;
        }
        log::debug!("netmon: Online");
        let last_online = self.last_online.replace(self.current.clone());
        match last_online {
            Some(last_online) => last_online.wan_ipv4 != self.current.wan_ipv4,
            None => true,
        }
    }

    fn reset(&mut self) {
        self.current = NetInfo::default();
    }

    pub(crate) fn is_online(&self) -> bool {
        self.current.online()
    }
    pub(crate) fn get_current(&self) -> Option<NetInfo> {
        Some(self.current.clone())
    }
}
