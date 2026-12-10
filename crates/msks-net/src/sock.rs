//! UDP sockets pinned to a device before bind, so each tap can own
//! the same port (67, 53) on its own address.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{FromRawFd, OwnedFd};

/// Create a UDP socket, set `SO_BROADCAST`, optionally
/// `SO_BINDTODEVICE`, then bind. Returned as a tokio socket.
pub fn bound_udp(addr: SocketAddrV4, device: &str) -> std::io::Result<tokio::net::UdpSocket> {
    // SAFETY: plain libc socket calls on a descriptor we own; the fd is
    // closed by OwnedFd on every error path.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedFd::from_raw_fd(fd);
        let one: libc::c_int = 1;
        let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let p = (&one as *const libc::c_int).cast();
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, p, size) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if !device.is_empty() {
            let dev = std::ffi::CString::new(device)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let n = dev.as_bytes_with_nul().len() as libc::socklen_t;
            if libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                dev.as_ptr().cast(),
                n,
            ) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: addr.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(*addr.ip()).to_be(),
            },
            sin_zero: [0; 8],
        };
        let sl = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        if libc::bind(fd, (&sa as *const libc::sockaddr_in).cast(), sl) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let std_sock = std::net::UdpSocket::from(owned);
        std_sock.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(std_sock)
    }
}

/// `0.0.0.0` helper for the DHCP bind.
pub const ANY: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
