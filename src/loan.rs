//! Borrowing a sandbox across processes.
//!
//! The lender keeps a [`Lent`] guard whose lifetime is tied to the
//! `Sandbox` borrow, so the compiler stops the owner from running anything
//! while an exclusive loan is out. The borrower gets a [`Borrow`] in its own
//! process. When the guard drops, the init closes the borrower's channel and
//! kills what it started: the kernel can't take back an fd, but the
//! authority behind it lives in the init, which can.

use crate::proto::*;
use crate::sandbox::{
    chan_err, cpu_usec, gone, parse_u64, poisoned, request, run_on, Inner, Output, Stats,
};
use crate::sys;
use crate::wire;
use std::ffi::OsStr;
use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;

mod sealed {
    pub trait Sealed {}
}

/// Loan modes: [`Shared`] (like `&T`) and [`Exclusive`] (like `&mut T`).
pub trait Mode: sealed::Sealed {
    #[doc(hidden)]
    const TAG: u8;
}

/// Observe only: stats and ping.
pub enum Shared {}
/// Observe and run commands.
pub enum Exclusive {}

impl sealed::Sealed for Shared {}
impl sealed::Sealed for Exclusive {}
impl Mode for Shared {
    const TAG: u8 = MODE_SHARED;
}
impl Mode for Exclusive {
    const TAG: u8 = MODE_EXCLUSIVE;
}

/// The lender's side of a loan. Revokes it on drop.
#[must_use = "dropping the guard revokes the loan at once"]
pub struct Lent<'a, M: Mode> {
    ctl: &'a Mutex<Option<OwnedFd>>,
    id: &'a str,
    loan: LoanId,
    end: Option<OwnedFd>,
    _m: PhantomData<M>,
}

/// A loan's slot in init plus its generation, so a stale guard can't
/// revoke a later loan that reused the slot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LoanId {
    pub slot: u8,
    pub gen: u32,
}

/// Ask init for a new channel in `mode`. Returns its slot and the
/// borrower's end.
pub(crate) fn open_loan(inner: &Inner, mode: u8) -> io::Result<(LoanId, OwnedFd)> {
    let (mine, theirs) = sys::seqpacket_pair()?;
    let guard = inner.ctl.lock().map_err(|_| poisoned())?;
    let fd = guard.as_ref().ok_or_else(gone)?;
    let mut reply = [0u8; 16];
    let n = request(
        fd.as_raw_fd(),
        &[LEND, mode],
        &[theirs.as_raw_fd()],
        &mut reply,
    )?;
    if n < 9 || reply[0] != LEND {
        return Err(io::Error::other("unexpected reply to lend"));
    }
    let id = LoanId {
        slot: i32_le(&reply[1..]) as u8,
        gen: i32_le(&reply[5..]) as u32,
    };
    Ok((id, mine))
}

/// End the loan in `slot`: init closes it and kills the loan's cgroup.
pub(crate) fn revoke(ctl: &Mutex<Option<OwnedFd>>, id: LoanId) {
    if let Ok(guard) = ctl.lock() {
        if let Some(fd) = guard.as_ref() {
            let mut reply = [0u8; 16];
            let g = id.gen.to_le_bytes();
            let _ = request(
                fd.as_raw_fd(),
                &[REVOKE, id.slot, g[0], g[1], g[2], g[3]],
                &[],
                &mut reply,
            );
        }
    }
}

/// Receive a loan of any mode: (mode, channel, sandbox id).
pub(crate) fn recv_any(from: &UnixStream) -> io::Result<(u8, OwnedFd, String)> {
    let (fields, mut fds) = wire::recv(from, wire::LOAN, 1)?;
    if fields.len() != 2 || fields[0].len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad loan message",
        ));
    }
    Ok((
        fields[0][0],
        fds.remove(0),
        String::from_utf8_lossy(&fields[1]).into_owned(),
    ))
}

pub(crate) fn lend<M: Mode>(inner: &Inner, mode: u8) -> io::Result<Lent<'_, M>> {
    debug_assert_eq!(mode, M::TAG);
    let (loan, end) = open_loan(inner, mode)?;
    Ok(Lent {
        ctl: &inner.ctl,
        id: &inner.id,
        loan,
        end: Some(end),
        _m: PhantomData,
    })
}

impl<M: Mode> Lent<'_, M> {
    /// Hand the borrower's end to the process on the other side of `to`.
    /// The guard stays here; the loan lasts until it drops.
    pub fn send(&mut self, to: &UnixStream) -> io::Result<()> {
        let end = self
            .end
            .take()
            .ok_or_else(|| io::Error::other("loan already handed out"))?;
        wire::send(
            to,
            wire::LOAN,
            &[&[M::TAG], self.id.as_bytes()],
            &[end.as_raw_fd()],
        )
    }

    /// Take the borrower's handle in this process, for a thread or a test.
    pub fn take(&mut self) -> io::Result<Borrow<M>> {
        let end = self
            .end
            .take()
            .ok_or_else(|| io::Error::other("loan already handed out"))?;
        Ok(Borrow {
            ctl: end,
            id: self.id.to_string(),
            _m: PhantomData,
        })
    }
}

impl<M: Mode> Drop for Lent<'_, M> {
    fn drop(&mut self) {
        drop(self.end.take());
        revoke(self.ctl, self.loan);
    }
}

/// The borrower's side of a loan, in any process. Works until the lender
/// drops its [`Lent`] guard or the owner drops the sandbox; after that every
/// call fails with `BrokenPipe`.
pub struct Borrow<M: Mode> {
    ctl: OwnedFd,
    id: String,
    _m: PhantomData<M>,
}

impl<M: Mode> Borrow<M> {
    /// Receive a loan sent with [`Lent::send`]. Fails if the mode differs.
    pub fn recv(from: &UnixStream) -> io::Result<Self> {
        let (mode, ctl, id) = recv_any(from)?;
        if mode != M::TAG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "loan mode differs from the requested one",
            ));
        }
        Ok(Borrow {
            ctl,
            id,
            _m: PhantomData,
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Resource use, read by the sandbox's init.
    pub fn stats(&self) -> io::Result<Stats> {
        stats_on(self.ctl.as_raw_fd())
    }

    /// True while the loan is live.
    pub fn alive(&self) -> bool {
        let mut reply = [0u8; 16];
        request(self.ctl.as_raw_fd(), &[PING], &[], &mut reply)
            .map_err(chan_err)
            .is_ok()
    }
}

impl<M: Mode> std::os::fd::AsRawFd for Borrow<M> {
    /// The loan channel, for callers that poll it.
    fn as_raw_fd(&self) -> RawFd {
        self.ctl.as_raw_fd()
    }
}

impl Borrow<Exclusive> {
    /// Run a command, as the owner would. Only an exclusive loan can.
    pub fn run<S: AsRef<OsStr>>(&mut self, argv: &[S]) -> io::Result<Output> {
        run_on(self.ctl.as_raw_fd(), argv)
    }
}

/// Stats over a loan channel, read by init.
pub(crate) fn stats_on(fd: RawFd) -> io::Result<Stats> {
    let mut reply = [0u8; 512];
    let n = request(fd, &[STATS], &[], &mut reply)?;
    let text = String::from_utf8_lossy(&reply[1..n]);
    let mut s = Stats::default();
    let mut parts = text.split_inclusive('\n');
    let mut section = "";
    let mut cpu = String::new();
    for line in &mut parts {
        match line.trim_end() {
            "memory" | "pids" | "cpu" => section = line.trim_end(),
            v => match section {
                "memory" => s.memory_bytes = parse_u64(v.as_bytes()),
                "pids" => s.pids = parse_u64(v.as_bytes()),
                "cpu" => cpu.push_str(line),
                _ => {}
            },
        }
    }
    s.cpu_usec = cpu_usec(cpu.as_bytes());
    Ok(s)
}
