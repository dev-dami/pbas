//! Profile helper: N warm runs of `true` in one sandbox.
use pbas::{Sandbox, Strict};
use std::time::Instant;
fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(200);
    let mut sb = Sandbox::<Strict>::new("warm").unwrap();
    let mut v = Vec::new();
    for _ in 0..n {
        let t = Instant::now();
        sb.run(&["true"]).unwrap();
        v.push(t.elapsed().as_micros());
    }
    v.sort();
    println!(
        "p50 {} us  p95 {} us  min {} us",
        v[n / 2],
        v[n * 95 / 100],
        v[0]
    );
}
