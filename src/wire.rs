//! Moving handles between processes over a Unix stream socket.
//!
//! One message: `PBAS`, version, kind, total length, then length-prefixed
//! fields. The kernel handles ride along as SCM_RIGHTS on the first byte.

use crate::sys;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

pub const MOVE: u8 = b'M';
pub const LOAN: u8 = b'L';
/// A moved isolate's worker handles; a `MOVE` of its sandbox follows.
pub const ISOLATE: u8 = b'I';
const MAGIC: &[u8; 4] = b"PBAS";
const VERSION: u8 = 1;
const HEADER: usize = 10;

pub fn send(to: &UnixStream, kind: u8, fields: &[&[u8]], fds: &[RawFd]) -> io::Result<()> {
    let mut body = Vec::new();
    for f in fields {
        body.extend_from_slice(&(f.len() as u32).to_le_bytes());
        body.extend_from_slice(f);
    }
    let mut msg = Vec::with_capacity(HEADER + body.len());
    msg.extend_from_slice(MAGIC);
    msg.push(VERSION);
    msg.push(kind);
    msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
    msg.extend_from_slice(&body);
    let mut sent = sys::send_msg(to.as_raw_fd(), &msg, fds)?;
    while sent < msg.len() {
        sent += sys::send_msg(to.as_raw_fd(), &msg[sent..], &[])?;
    }
    Ok(())
}

pub fn recv(
    from: &UnixStream,
    kind: u8,
    want_fds: usize,
) -> io::Result<(Vec<Vec<u8>>, Vec<OwnedFd>)> {
    let mut buf = vec![0u8; 8192];
    let mut raw = [-1; 4];
    let (n, nfds) = sys::recv_msg(from.as_raw_fd(), &mut buf, &mut raw)?;
    // Own the fds first, so every early return closes them.
    let fds: Vec<OwnedFd> = raw[..nfds]
        .iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(*fd) })
        .collect();
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "peer closed before sending",
        ));
    }
    let mut have = n;
    let mut stream = from;
    while have < HEADER {
        let got = stream.read(&mut buf[have..HEADER])?;
        if got == 0 {
            return Err(bad("short pbas header"));
        }
        have += got;
    }
    if &buf[..4] != MAGIC || buf[4] != VERSION {
        return Err(bad("not a pbas message"));
    }
    if buf[5] != kind {
        let name = |k: u8| match k {
            MOVE => "a moved sandbox",
            LOAN => "a loan",
            ISOLATE => "a moved isolate",
            _ => "an unknown message",
        };
        return Err(bad(&format!(
            "expected {}, got {}",
            name(kind),
            name(buf[5])
        )));
    }
    if fds.len() != want_fds {
        return Err(bad("wrong number of handles"));
    }
    let len = u32::from_le_bytes([buf[6], buf[7], buf[8], buf[9]]) as usize;
    if len > 1 << 20 {
        return Err(bad("pbas message too large"));
    }
    buf.resize(HEADER + len, 0);
    if have < buf.len() {
        stream.read_exact(&mut buf[have..])?;
    }
    let mut fields = Vec::new();
    let mut at = HEADER;
    while at < buf.len() {
        if at + 4 > buf.len() {
            return Err(bad("truncated field"));
        }
        let l = u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]) as usize;
        at += 4;
        if at + l > buf.len() {
            return Err(bad("truncated field"));
        }
        fields.push(buf[at..at + l].to_vec());
        at += l;
    }
    Ok((fields, fds))
}
