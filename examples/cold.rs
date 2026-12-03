//! Profile helper: create, first run, and drop timed separately.
use pbas::{Sandbox, Strict};
use std::time::Instant;
fn main() {
    let n = 60;
    let (mut a, mut b, mut c) = (vec![], vec![], vec![]);
    for _ in 0..n {
        let t = Instant::now();
        let mut sb = Sandbox::<Strict>::new("cold").unwrap();
        let t1 = Instant::now();
        sb.run(&["true"]).unwrap();
        let t2 = Instant::now();
        drop(sb);
        let t3 = Instant::now();
        a.push((t1 - t).as_micros());
        b.push((t2 - t1).as_micros());
        c.push((t3 - t2).as_micros());
    }
    for (name, v) in [("new", &mut a), ("run", &mut b), ("drop", &mut c)] {
        v.sort();
        println!("{name:5} p50 {:6} us  min {:6} us", v[n / 2], v[0]);
    }
}
