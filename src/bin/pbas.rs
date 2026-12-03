//! `pbas`: run commands in a sandbox from the shell, and the helper the
//! integration tests use to play a second process.

use pbas::{gc, Online, Policy, Sandbox, Strict};
use std::io::{self, BufRead, Write};
use std::os::unix::net::UnixStream;
use std::process::exit;

const USAGE: &str = "usage:
  pbas run [--net] -- <command>...   run one command in a fresh sandbox
  pbas gc                            remove cgroups left by killed owners
  pbas hold                          (tests) own a sandbox, print its cgroup, wait
  pbas hold-fork [drop]              (tests) own a sandbox, fork without exec, wait
  pbas recv <socket>                 (tests) receive a moved sandbox and use it";

fn run<P: Policy>(argv: &[String]) -> io::Result<i32> {
    let mut sb = Sandbox::<P>::new("run")?;
    let out = sb.run(argv)?;
    io::stdout().write_all(&out.stdout)?;
    io::stderr().write_all(&out.stderr)?;
    Ok(out.status)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("run") => {
            let net = args.iter().take_while(|a| *a != "--").any(|a| a == "--net");
            let Some(dash) = args.iter().position(|a| a == "--") else {
                eprintln!("{USAGE}");
                exit(2)
            };
            let cmd = &args[dash + 1..];
            if net {
                run::<Online>(cmd)
            } else {
                run::<Strict>(cmd)
            }
        }
        Some("gc") => gc().map(|n| {
            println!("removed {n}");
            0
        }),
        Some("hold") => hold(),
        Some("hold-fork") => hold_fork(args.get(1).map(String::as_str) == Some("drop")),
        Some("recv") if args.len() == 2 => recv(&args[1]),
        _ => {
            eprintln!("{USAGE}");
            exit(2)
        }
    };
    match r {
        Ok(code) => exit(code),
        Err(e) => {
            eprintln!("pbas: {e}");
            exit(1)
        }
    }
}

/// Own a sandbox with a background process in it, print its cgroup, then
/// block until killed. The tests SIGKILL this process.
fn hold() -> io::Result<i32> {
    let mut sb = Sandbox::<Strict>::new("hold")?;
    sb.run(&["sh", "-c", "sleep 1000 >/dev/null 2>&1 &"])?;
    println!("{}", sb.cgroup().display());
    io::stdout().flush()?;
    loop {
        std::thread::park();
    }
}

/// Own a sandbox, then fork without exec, so the child has a copy of
/// everything, the owner channel included. Without `drop`, the child just
/// waits and this prints "<cgroup> <child pid>"; the tests SIGKILL this
/// process and expect the sandbox to die anyway. With `drop`, the child
/// drops its copy of the sandbox and exits, and this prints "<cgroup>
/// <status of a command run afterwards>": the copy must not have torn the
/// sandbox down.
fn hold_fork(drop_in_child: bool) -> io::Result<i32> {
    let mut sb = Sandbox::<Strict>::new("holdfork")?;
    sb.run(&["sh", "-c", "sleep 1000 >/dev/null 2>&1 &"])?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        if drop_in_child {
            drop(sb);
            unsafe { libc::_exit(0) }
        }
        loop {
            unsafe { libc::pause() };
        }
    }
    if drop_in_child {
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        let status = sb.run(&["true"]).map(|o| o.status).unwrap_or(-1);
        println!("{} {status}", sb.cgroup().display());
    } else {
        println!("{} {pid}", sb.cgroup().display());
    }
    io::stdout().flush()?;
    loop {
        std::thread::park();
    }
}

/// Receive a moved sandbox, run a command in it, report, then hold it until
/// stdin closes. Exiting drops the sandbox.
fn recv(path: &str) -> io::Result<i32> {
    let sock = UnixStream::connect(path)?;
    let mut sb = Sandbox::<Strict>::recv(&sock)?;
    let out = sb.run(&["sh", "-c", "echo moved into $PBAS_SANDBOX"])?;
    println!("{}", out.text());
    println!("{}", sb.cgroup().display());
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(0)
}
