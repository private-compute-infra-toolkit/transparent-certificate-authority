// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Owned stream dialers for vsock in production and loopback TCP in unit tests.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

extern "C" {
    fn pcit_vsock_dial(cid: u32, port: u32, timeout_ms: i32) -> i32;
}

/// Connected byte stream supporting half-close, timeouts, and cloning for relay.
pub trait UpstreamStream: Read + Write + Send + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>
    where
        Self: Sized;
    fn shutdown_write(&self) -> io::Result<()>;
    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

/// Opens fresh upstream proxy connections with a bounded connect timeout.
pub trait StreamDialer: Send + Sync + 'static {
    type Stream: UpstreamStream;
    fn dial(&self, timeout: Duration) -> io::Result<Self::Stream>;
}

/// Owned vsock stream wrapped in UnixStream so Linux stream I/O and RAII close
/// work without exposing Unix-socket address methods.
pub struct VsockStream(UnixStream);

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl UpstreamStream for VsockStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.0.try_clone().map(Self)
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.0.shutdown(Shutdown::Write)
    }

    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)?;
        self.0.set_write_timeout(timeout)
    }
}

/// Dials the parent EC2 host's vsock proxy over AF_VSOCK.
#[derive(Debug, Clone, Copy)]
pub struct VsockDialer {
    cid: u32,
    port: u32,
}

impl VsockDialer {
    pub const fn new(cid: u32, port: u32) -> Self {
        Self { cid, port }
    }
}

impl StreamDialer for VsockDialer {
    type Stream = VsockStream;

    fn dial(&self, timeout: Duration) -> io::Result<Self::Stream> {
        let timeout_ms = i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX);
        // SAFETY: returns either -1 with errno set or an exclusively owned
        // close-on-exec connected AF_VSOCK stream descriptor.
        let fd = unsafe { pcit_vsock_dial(self.cid, self.port, timeout_ms) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: descriptor is valid and exclusively owned by this call.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(VsockStream(UnixStream::from(owned)))
    }
}

impl UpstreamStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        self.try_clone()
    }

    fn shutdown_write(&self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }

    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(timeout)?;
        self.set_write_timeout(timeout)
    }
}

/// Dials a loopback TCP SOCKS5 endpoint for unit and integration tests.
#[derive(Debug, Clone, Copy)]
pub struct TcpDialer {
    addr: SocketAddr,
}

impl TcpDialer {
    pub const fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }
}

impl StreamDialer for TcpDialer {
    type Stream = TcpStream;

    fn dial(&self, timeout: Duration) -> io::Result<Self::Stream> {
        let stream = TcpStream::connect_timeout(&self.addr, timeout)?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}
