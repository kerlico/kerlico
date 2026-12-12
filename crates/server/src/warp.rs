use std::sync::Arc;
use std::{io, net::{IpAddr, SocketAddr}, time::Duration};

use kerlico_outbound::{BytePipe, PacketDevice};
use kerlico_shared::{Association, OpenError};
use kerlico_wg::{Datagrams, Pipe, Tunnel};

pub struct WarpDevice(pub Arc<Tunnel>);

impl PacketDevice for WarpDevice {
    fn connect_tcp(&self, addr: std::net::SocketAddr) -> Result<Box<dyn BytePipe + Send>, OpenError> {
        let pipe = self.0.connect_tcp(addr).map_err(|_| OpenError::Transport)?;
        Ok(Box::new(WarpPipe { pipe, _tunnel: self.0.clone() }))
    }

    fn connect_udp(&self, addr: std::net::SocketAddr) -> Result<Box<dyn BytePipe + Send>, OpenError> {
        let pipe = self.0.connect_udp(addr).map_err(|_| OpenError::Transport)?;
        Ok(Box::new(WarpPipe { pipe, _tunnel: self.0.clone() }))
    }

    fn supports_udp_associations(&self) -> bool { true }

    fn associate_udp(&self, ipv4: bool) -> Result<Box<dyn Association>, OpenError> {
        let port = self.0.associate_udp(ipv4).map_err(map_io)?;
        Ok(Box::new(WarpAssociation { port, _tunnel: self.0.clone() }))
    }
}

struct WarpAssociation { port: Datagrams, _tunnel: Arc<Tunnel> }

impl Association for WarpAssociation {
    fn send_to(&self, source: SocketAddr, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        kerlico_shared::ignore_udp_refusal(self.try_send_to(source, host, port, payload))
    }
    fn try_send_to(&self, _: SocketAddr, host: &str, port: u16, payload: &[u8]) -> io::Result<()> {
        if self.port.is_closed() { return Err(io::ErrorKind::BrokenPipe.into()); }
        let ip: IpAddr = host.parse().map_err(|_| io::ErrorKind::WouldBlock)?;
        self.port.send_to_any([SocketAddr::new(ip, port)], payload)
    }

    fn recv_for(&self, wait: Duration) -> io::Result<(String, u16, Vec<u8>)> {
        let (source, data) = self.port.recv_for(wait)?;
        Ok((source.ip().to_string(), source.port(), data))
    }

    fn close(&self) { self.port.close(); }
}

struct WarpPipe {
    pipe: Pipe,
    // A replacement device only handles new dials. The old engine exits
    // when its last Tunnel handle goes away.
    _tunnel: Arc<Tunnel>,
}

impl BytePipe for WarpPipe {
    fn read_pipe(&self, buf: &mut [u8]) -> Result<usize, OpenError> {
        self.pipe.read(buf).map_err(map_io)
    }

    fn write_pipe(&self, buf: &[u8]) -> Result<usize, OpenError> {
        self.pipe.write(buf).map_err(|error| match error.kind() {
            io::ErrorKind::InvalidInput => OpenError::Again, // Oversized UDP packet.
            _ => map_io(error),
        })
    }

    fn finish_write(&self) -> Result<bool, OpenError> {
        Ok(self.pipe.finish())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.pipe.local_addr()
    }
}

fn map_io(error: std::io::Error) -> OpenError {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => OpenError::Again,
        _ => OpenError::Transport,
    }
}

pub fn attach(server: &crate::Server, explicit: Option<&str>, dir: &std::path::Path) {
    let Ok(profile) = kerlico_wg::load_profile(explicit, dir) else {
        return;
    };
    let Ok(socket) = kerlico_outbound::open_system_datagram(profile.endpoint, std::time::Duration::from_secs(10)) else {
        return;
    };
    let Ok(tunnel) = Tunnel::spawn(profile, socket) else {
        return;
    };
    server.install_warp_device(Arc::new(WarpDevice(Arc::new(tunnel))));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warp_pipe_keeps_its_engine_after_device_replacement() -> io::Result<()> {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let profile = kerlico_wg::Profile {
            private_key: [7; 32],
            peer_public: [9; 32],
            endpoint: peer.local_addr()?,
            addresses: vec!["10.0.0.2".parse().unwrap()],
            reserved: [0; 3],
            mtu: 1280,
        };
        let device = WarpDevice(Arc::new(Tunnel::spawn(profile, socket)?));
        let engine = Arc::downgrade(&device.0);
        let pipe = device.connect_udp("192.0.2.1:53".parse().unwrap()).unwrap();
        drop(device);
        assert!(engine.upgrade().is_some_and(|tunnel| tunnel.is_running()));
        drop(pipe);
        assert!(engine.upgrade().is_none());
        Ok(())
    }
}
