//! Long-lived processes in a sandbox, and event-loop workers on top.
//!
//! [`Sandbox::spawn`](crate::Sandbox::spawn) starts a process and returns
//! at once with its stdin, stdout and stderr. The process runs in a private
//! loan slot of its own: a child cgroup that dies with it. So dropping the
//! [`Proc`] kills the process *and everything it started*, and the sandbox
//! stays usable. A `Proc` borrows the sandbox, so the sandbox can't be
//! dropped or moved while one is alive.
//!
//! [`Worker`] runs untrusted code as an isolated event loop. The guest reads
//! requests from stdin and writes one reply per request to stdout, each
//! framed as a 4-byte little-endian length and then the bytes. The host
//! side treats the guest as hostile: every call has a deadline, replies
//! have a size cap, stderr is drained into a bounded tail, and any breach
//! kills the worker. One call costs a pipe round trip, not a process start.
//!
//! State persists between calls to the same worker; that is what makes it
//! an event loop. Keep work for different tenants in different workers, or
//! different sandboxes.

use crate::loan::{self, LoanId};
use crate::proto::*;
use crate::sandbox::{exec_msg, gone, recv_reply, Inner};
use crate::sys;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A process running in a sandbox. Dropping it kills the process and
/// everything it started.
pub struct Proc<'a> {
    ctl: &'a Mutex<Option<OwnedFd>>,
    loan: Option<LoanId>,
    chan: OwnedFd,
    pid: i32,
    status: Option<i32>,
    /// Write end of the process's stdin. `None` once taken or closed.
    pub stdin: Option<File>,
    /// Read end of its stdout.
    pub stdout: Option<File>,
    /// Read end of its stderr.
    pub stderr: Option<File>,
}

pub(crate) fn spawn<'a, S: AsRef<OsStr>>(inner: &'a Inner, argv: &[S]) -> io::Result<Proc<'a>> {
    let msg = exec_msg(argv)?;
    let (id, chan) = loan::open_loan(inner, MODE_EXCLUSIVE)?;
    // From here, revoking the slot cleans up on any error.
    let mut p = Proc {
        ctl: &inner.ctl,
        loan: Some(id),
        chan,
        pid: 0,
        status: None,
        stdin: None,
        stdout: None,
        stderr: None,
    };
    let (in_r, in_w) = sys::pipe()?;
    let (out_r, out_w) = sys::pipe()?;
    let (err_r, err_w) = sys::pipe()?;
    sys::send_msg(
        p.chan.as_raw_fd(),
        &msg,
        &[in_r.as_raw_fd(), out_w.as_raw_fd(), err_w.as_raw_fd()],
    )?;
    drop((in_r, out_w, err_w));
    let mut reply = [0u8; 64];
    let n = recv_reply(p.chan.as_raw_fd(), &mut reply)?;
    if n >= 5 && reply[0] == ERR {
        return Err(io::Error::from_raw_os_error(i32_le(&reply[1..])));
    }
    if n < 5 || reply[0] != STARTED {
        return Err(io::Error::other("unexpected reply to exec"));
    }
    p.pid = i32_le(&reply[1..]);
    p.stdin = Some(File::from(in_w));
    p.stdout = Some(File::from(out_r));
    p.stderr = Some(File::from(err_r));
    Ok(p)
}

impl Proc<'_> {
    /// Its pid inside the sandbox's pid namespace.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Close stdin and wait for the process to exit. Returns the wait
    /// status, as `Output::status` does.
    pub fn wait(&mut self) -> io::Result<i32> {
        self.stdin = None;
        if let Some(s) = self.status {
            return Ok(s);
        }
        let mut reply = [0u8; 64];
        loop {
            let n = recv_reply(self.chan.as_raw_fd(), &mut reply)?;
            if n == 0 {
                return Err(gone());
            }
            if n >= 5 && reply[0] == EXITED {
                let s = i32_le(&reply[1..]);
                self.status = Some(s);
                return Ok(s);
            }
        }
    }

    /// The exit status if it has exited, without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<i32>> {
        if self.status.is_none() && sys::wait_readable(self.chan.as_raw_fd(), 0) {
            return self.wait().map(Some);
        }
        Ok(self.status)
    }

    /// Kill the process and everything it started.
    pub fn kill(mut self) {
        self.end();
    }

    fn end(&mut self) {
        if let Some(id) = self.loan.take() {
            loan::revoke(self.ctl, id);
        }
    }
}

impl Drop for Proc<'_> {
    fn drop(&mut self) {
        self.end();
    }
}

/// Default cap on one reply: 16 MiB.
pub const MAX_FRAME: usize = 16 << 20;
const STDERR_TAIL: usize = 64 * 1024;

/// An isolated event loop: untrusted code that serves framed requests.
///
/// ```no_run
/// use pbas::{Sandbox, Strict};
/// use std::time::Duration;
/// let sb = Sandbox::<Strict>::new("fn")?;
/// let mut w = sb.worker(&["python3", "-u", "guest.py"])?;
/// let reply = w.call(b"{\"x\": 1}", Duration::from_secs(1))?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct Worker<'a> {
    proc: Option<Proc<'a>>,
    stdin: File,
    stdout: File,
    stderr: File,
    tail: Vec<u8>,
    /// False once the guest closed stderr; it is no longer polled.
    stderr_open: bool,
    max_frame: usize,
}

pub(crate) fn worker<'a, S: AsRef<OsStr>>(inner: &'a Inner, argv: &[S]) -> io::Result<Worker<'a>> {
    let mut p = spawn(inner, argv)?;
    let (stdin, stdout, stderr) = match (p.stdin.take(), p.stdout.take(), p.stderr.take()) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Err(io::Error::other("missing stdio")),
    };
    for f in [stdin.as_raw_fd(), stdout.as_raw_fd(), stderr.as_raw_fd()] {
        nonblocking(f)?;
    }
    Ok(Worker {
        proc: Some(p),
        stdin,
        stdout,
        stderr,
        tail: Vec::new(),
        stderr_open: true,
        max_frame: MAX_FRAME,
    })
}

fn nonblocking(fd: RawFd) -> io::Result<()> {
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if fl < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Worker<'_> {
    /// Cap the size of one reply. A bigger one kills the worker.
    pub fn max_frame(mut self, bytes: usize) -> Self {
        self.max_frame = bytes;
        self
    }

    /// Whether the worker is still running and usable.
    pub fn alive(&mut self) -> bool {
        match self.proc.as_mut() {
            Some(p) => matches!(p.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// The last 64 KiB the guest wrote to stderr.
    pub fn stderr_tail(&self) -> &[u8] {
        &self.tail
    }

    /// Send one request and wait for its reply, up to `timeout`. A timeout,
    /// an oversized reply or the guest closing stdout kills the worker and
    /// returns an error; later calls fail at once.
    pub fn call(&mut self, request: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        if self.proc.is_none() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "worker is dead"));
        }
        let r = self.exchange(request, timeout);
        if r.is_err() {
            self.kill();
        }
        r
    }

    /// Kill the worker and everything it started.
    pub fn kill(&mut self) {
        if let Some(p) = self.proc.take() {
            p.kill();
        }
    }

    fn exchange(&mut self, request: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
        let deadline = Instant::now() + timeout;
        // Bytes waiting before we ask anything mean the guest wrote more
        // than one reply last time; the framing can't be trusted.
        if sys::wait_readable(self.stdout.as_raw_fd(), 0) {
            return Err(bad("guest wrote output nobody asked for"));
        }
        let len = u32::try_from(request.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "request too large"))?;
        let mut out = len.to_le_bytes().to_vec();
        out.extend_from_slice(request);
        let mut sent = 0;
        let mut got: Vec<u8> = Vec::new();
        let mut want: Option<usize> = None;
        let mut chunk = [0u8; 16 * 1024];
        loop {
            if let Some(w) = want {
                if got.len() >= 4 + w {
                    return Ok(got.split_off(4));
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "worker missed its deadline",
                ));
            }
            let mut pfds = [
                pfd(
                    if sent < out.len() {
                        self.stdin.as_raw_fd()
                    } else {
                        -1
                    },
                    libc::POLLOUT,
                ),
                pfd(self.stdout.as_raw_fd(), libc::POLLIN),
                pfd(
                    if self.stderr_open {
                        self.stderr.as_raw_fd()
                    } else {
                        -1
                    },
                    libc::POLLIN,
                ),
            ];
            let ms = left.as_millis().clamp(1, i32::MAX as u128) as i32;
            let r = unsafe { libc::poll(pfds.as_mut_ptr(), 3, ms) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if pfds[0].revents & (libc::POLLOUT | libc::POLLERR | libc::POLLHUP) != 0 {
                match self.stdin.write(&out[sent..]) {
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if pfds[2].revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                // A closed stderr stays readable at EOF; stop polling it, or
                // the loop would spin until the deadline.
                match self.stderr.read(&mut chunk) {
                    Ok(0) => self.stderr_open = false,
                    Ok(n) => {
                        self.tail.extend_from_slice(&chunk[..n]);
                        if self.tail.len() > STDERR_TAIL {
                            self.tail.drain(..self.tail.len() - STDERR_TAIL);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => self.stderr_open = false,
                }
            }
            if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let cap = match want {
                    Some(w) => 4 + w - got.len(),
                    None => 4 - got.len(),
                }
                .min(chunk.len());
                // Read no more than this reply, so a stray extra byte is
                // caught instead of carried into the next call.
                match self.stdout.read(&mut chunk[..cap.max(1)]) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "worker closed stdout",
                        ))
                    }
                    Ok(n) => got.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                if want.is_none() && got.len() >= 4 {
                    let w = u32::from_le_bytes([got[0], got[1], got[2], got[3]]) as usize;
                    if w > self.max_frame {
                        return Err(bad("reply larger than max_frame"));
                    }
                    got.reserve(w);
                    want = Some(w);
                }
            }
        }
    }
}

fn pfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}
