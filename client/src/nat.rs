use portmapper::Protocol;
use shared::protocol;
use std::{
    io::Write,
    net::{SocketAddr, ToSocketAddrs},
};

use crate::utils;

#[derive(Clone, Copy, Debug)]
pub(crate) struct PortMapping {
    pub local_port: u16,
    pub public_port: u16,
}

impl PortMapping {
    fn new(local_port: u16, observed_port: u16) -> Self {
        Self {
            local_port,
            public_port: observed_port,
        }
    }
}

#[derive(Debug)]
pub(crate) enum NatKind {
    Easy,
    FixedPortMapping(PortMapping),
    Hard,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum NatHolePunchingState {
    #[default]
    Unknown,
    //NoNat,
    TryPortMapping,
    HasPortMapping(PortMapping),
    Failed,
}

impl NatHolePunchingState {
    pub(crate) fn get_local_port(self) -> Option<u16> {
        if let Self::HasPortMapping(mapping) = self {
            Some(mapping.local_port)
        } else {
            None
        }
    }

    pub(crate) fn get_public_port(self) -> Option<u16> {
        if let Self::HasPortMapping(mapping) = self {
            Some(mapping.public_port)
        } else {
            None
        }
    }

    pub(crate) fn has_work(self) -> bool {
        matches!(self, Self::Unknown | Self::TryPortMapping)
    }

    pub(crate) fn needs_relay(self) -> bool {
        matches!(self, Self::Failed)
    }

    pub(crate) async fn do_work(&mut self) {
        log::trace!("NatHolePunchingState::do_work() start @{self:?}");
        match self {
            Self::Unknown => {
                let new_port = utils::get_random_port();
                let nat = match detect_kind(new_port).await {
                    Ok(nat) => nat,
                    Err(e) => {
                        log::warn!("NatHolePunchingState: NAT detection failed - {e}");
                        return;
                    }
                };
                log::info!("NatHolePunchingState: NAT type is - {nat:?}");
                *self = match nat {
                    NatKind::Easy => Self::HasPortMapping(PortMapping::new(new_port, new_port)),
                    NatKind::FixedPortMapping(port_mapping) => Self::HasPortMapping(port_mapping),
                    NatKind::Hard => Self::TryPortMapping,
                };
            }
            Self::TryPortMapping => {
                let new_port = utils::get_random_port();
                *self = match request_port_mapping(new_port).await {
                    Some(mapped_port) => {
                        Self::HasPortMapping(PortMapping::new(new_port, mapped_port))
                    }
                    None => Self::Failed,
                }
            }
            _ => {
                log::error!("unexpected state");
            }
        }
        log::trace!("NatHolePunchingState::do_work() end @{self:?}");
    }
}

async fn send_stun_request(
    dst: SocketAddr,
    local_port: u16,
) -> Result<protocol::WireplugStunResponse, std::io::Error> {
    let mut buf = Vec::with_capacity(std::mem::size_of::<protocol::WireplugStunRequest>() + 4);

    buf.write_all(&protocol::WIREPLUG_PROTOCOL_MAGIC)?;
    buf.write_all(&protocol::WIREPLUG_PROTOCOL_VERSION)?;

    let request = protocol::WireplugStunRequest::new(local_port);
    buf = postcard::to_extend(&request, buf)
        .map_err(|e| std::io::Error::other(format!("encoding error: {e}")))?;

    let socket = tokio::net::UdpSocket::bind(format!("0.0.0.0:{local_port}")).await?;
    if buf.len() != socket.send_to(&buf, dst).await? {
        return Err(std::io::Error::other("send_stun_request() failed"));
    }

    let mut res = [0u8; 1024];
    let _ = socket.recv(&mut res).await?;
    let response: protocol::WireplugStunResponse = postcard::from_bytes(&res)
        .map_err(|e| std::io::Error::other(format!("encoding error: {e}")))?;

    Ok(response)
}

pub(crate) async fn detect_kind(local_port: u16) -> Result<NatKind, std::io::Error> {
    let stun1 = (shared::WIREPLUG_ORG_STUN1, shared::WIREPLUG_STUN_PORT)
        .to_socket_addrs()?
        .next()
        .expect("could not resolve STUN address");
    let stun2 = (shared::WIREPLUG_ORG_STUN2, shared::WIREPLUG_STUN_PORT)
        .to_socket_addrs()?
        .next()
        .expect("could not resolve STUN address");
    let nat = match (
        send_stun_request(stun1, local_port).await?.result,
        send_stun_request(stun2, local_port).await?.result,
    ) {
        (protocol::WireplugStunResult::SamePort, protocol::WireplugStunResult::SamePort) => {
            NatKind::Easy
        }
        (
            protocol::WireplugStunResult::DifferentPort(port1),
            protocol::WireplugStunResult::DifferentPort(port2),
        ) => {
            if port1 == port2 {
                let observed_port = port1;
                NatKind::FixedPortMapping(PortMapping::new(local_port, observed_port))
            } else {
                NatKind::Hard
            }
        }
        (
            protocol::WireplugStunResult::SamePort,
            protocol::WireplugStunResult::DifferentPort(_),
        )
        | (
            protocol::WireplugStunResult::DifferentPort(_),
            protocol::WireplugStunResult::SamePort,
        ) => {
            return Err(std::io::Error::other("NAT inconsistent result"));
        }
    };
    Ok(nat)
}

async fn request_port_mapping(new_port: u16) -> Option<u16> {
    let cfg = portmapper::Config {
        enable_upnp: false,
        enable_pcp: true,
        enable_nat_pmp: true,
        protocol: Protocol::Udp,
    };

    let pm = portmapper::Client::new(cfg);

    pm.update_local_port(std::num::NonZeroU16::new(new_port).unwrap());

    log::debug!("trying to map udp port {new_port}");

    let mut rx = pm.watch_external_address();
    match rx.changed().await {
        Ok(_) => rx.borrow().map(|mapping| mapping.port()),
        Err(e) => {
            log::error!("error: {e}");
            None
        }
    }
}
