//! Profile helper: parallel create+run+drop scaling and CPU cost per sandbox.
use pbas::{Sandbox, Strict};
use std::time::Instant;
fn cpu() -> f64 {
    let mut s = 0.0;
    for who in [libc::RUSAGE_SELF, libc::RUSAGE_CHILDREN] {
        let mut r: libc::rusage = unsafe { std::mem::zeroed() };
        unsafe { libc::getrusage(who, &mut r) };
        for t in [r.ru_utime, r.ru_stime] {
            s += t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
        }
    }
    s
}
fn go(workers: usize, per: usize) {
    let (t, c) = (Instant::now(), cpu());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                for _ in 0..per {
                    let mut sb = Sandbox::<Strict>::new("par").unwrap();
                    sb.run(&["true"]).unwrap();
                }
            });
        }
    });
    let n = (workers * per) as f64;
    println!(
        "workers {workers}: {:.0}/s, {:.2} ms cpu per sandbox",
        n / t.elapsed().as_secs_f64(),
        (cpu() - c) * 1000.0 / n
    );
}
fn main() {
    for w in [1, 2, 4, 8] {
        go(w, 40 / w.min(4));
    }
}
