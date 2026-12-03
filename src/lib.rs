//! # pbas: process-based allocated sandboxes
//!
//! Linux sandboxes that follow Rust's ownership model, with isolation
//! expressed as traits.
//!
//! | Rust | pbas |
//! |---|---|
//! | a value has one owner | a [`Sandbox`] has one owner process, holding its only owner channel |
//! | `Drop` frees it | dropping it, or the owner exiting or being SIGKILLed, kills it |
//! | `let b = a;` moves it | [`Sandbox::send`] consumes it and moves it to another process |
//! | `&T` | [`Sandbox::lend`]: a [`Shared`] loan that can only observe |
//! | `&mut T` | [`Sandbox::lend_mut`]: an [`Exclusive`] loan that can run commands |
//! | a borrow ends at its scope | dropping the [`Lent`] guard revokes the loan |
//! | `Send`, `Sync` | [`Offline`], [`ReadOnlyHost`], [`Untrusted`]: facts about the sandbox process |
//! | `Box<dyn Any>::downcast` | [`AnySandbox::downcast`] names a received sandbox's policy |
//!
//! The compiler checks the rules inside a process. The kernel enforces them
//! between processes.
//!
//! ```no_run
//! use pbas::{Sandbox, Strict, Untrusted};
//!
//! // Only a sandbox whose type proves it is offline and can't write the
//! // host may see the key.
//! fn review<P: Untrusted>(sb: &mut Sandbox<P>, key: &str) -> std::io::Result<String> {
//!     let out = sb.run(&["sh", "-c", &format!("echo reviewing with {}", key.len())])?;
//!     Ok(out.text())
//! }
//!
//! let mut sb = Sandbox::<Strict>::new("review")?;
//! println!("{}", review(&mut sb, "sk-...")?);
//! // `sb` drops here: the sandbox and everything in it die.
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! ## What the compiler refuses
//!
//! Using a sandbox after moving it to another process:
//!
//! ```compile_fail,E0382
//! # use pbas::{Sandbox, Strict}; use std::os::unix::net::UnixStream;
//! # fn f(sock: UnixStream) -> std::io::Result<()> {
//! let mut sb = Sandbox::<Strict>::new("a")?;
//! sb.send(&sock)?;
//! sb.run(&["true"])?;
//! # Ok(()) }
//! ```
//!
//! Running a command while an exclusive loan is out:
//!
//! ```compile_fail,E0499
//! # use pbas::{Sandbox, Strict};
//! # fn f() -> std::io::Result<()> {
//! let mut sb = Sandbox::<Strict>::new("a")?;
//! let loan = sb.lend_mut()?;
//! sb.run(&["true"])?;
//! drop(loan);
//! # Ok(()) }
//! ```
//!
//! Running a command through a shared loan:
//!
//! ```compile_fail,E0599
//! # use pbas::{Sandbox, Strict};
//! # fn f() -> std::io::Result<()> {
//! let sb = Sandbox::<Strict>::new("a")?;
//! let mut loan = sb.lend()?;
//! loan.take()?.run(&["true"])?;
//! # Ok(()) }
//! ```
//!
//! Handing a networked sandbox to code that requires [`Untrusted`]:
//!
//! ```compile_fail,E0271
//! # use pbas::{Sandbox, Online, Untrusted};
//! fn review<P: Untrusted>(_: &mut Sandbox<P>) {}
//! # fn f() -> std::io::Result<()> {
//! review(&mut Sandbox::<Online>::new("a")?);
//! # Ok(()) }
//! ```
//!
//! Claiming a trait the policy's kernel configuration doesn't earn:
//!
//! ```compile_fail
//! use pbas::{Policy, HostNet, WorkdirOnly, Offline};
//! struct Liar;
//! impl Policy for Liar { const NAME: &'static str = "liar"; type Net = HostNet; type Fs = WorkdirOnly; }
//! impl Offline for Liar {}
//! ```
//!
//! Copying a sandbox:
//!
//! ```compile_fail,E0599
//! # use pbas::{Sandbox, Strict};
//! # fn f() -> std::io::Result<()> {
//! let sb = Sandbox::<Strict>::new("a")?;
//! let twin = sb.clone();
//! # Ok(()) }
//! ```
//!
//! The same shapes, written correctly, compile:
//!
//! ```no_run
//! # use pbas::{Sandbox, Strict, Untrusted, Borrow, Exclusive}; use std::os::unix::net::UnixStream;
//! # fn f(sock: UnixStream) -> std::io::Result<()> {
//! fn review<P: Untrusted>(_: &mut Sandbox<P>) {}
//! let mut sb = Sandbox::<Strict>::new("a")?;
//! review(&mut sb);
//! {
//!     let mut loan = sb.lend_mut()?;
//!     let mut b: Borrow<Exclusive> = loan.take()?;
//!     b.run(&["true"])?;
//! } // loan revoked here
//! sb.run(&["true"])?;
//! sb.send(&sock)?;
//! # Ok(()) }
//! ```

#![cfg(target_os = "linux")]

pub mod ffi;
mod init;
mod isolate;
mod forksafe;
mod landlock;
mod rootfs;
mod layer;
mod loan;
mod policy;
mod pool;
mod proto;
mod sandbox;
mod seccomp;
mod sys;
mod wire;
mod worker;
mod workspace;
mod zygote;

pub use isolate::{Isolate, IsolatePool, Tenants};
pub use layer::Change;
pub use loan::{Borrow, Exclusive, Lent, Mode, Shared};
pub use policy::{
    fingerprint, FsMode, HostFs, HostNet, NetMode, NoNet, Offline, Online, Policy, ReadOnlyHost,
    Strict, Untrusted, WorkdirOnly,
};
pub use pool::{Pool, PoolStats};
pub use seccomp::{Profile, Runtime};
pub use sandbox::{gc, AnySandbox, Output, Sandbox, Stats};
pub use worker::{Proc, Worker, MAX_FRAME};
pub use workspace::Workspace;
