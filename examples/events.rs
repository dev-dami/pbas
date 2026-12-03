//! Cost per event: a warm Worker against exec per event and a sandbox per
//! event. Run as root: cargo run --release --example events
use pbas::{Pool, Sandbox, Strict};
use std::time::{Duration, Instant};

const PY: &str = "import struct,sys\ni,o=sys.stdin.buffer,sys.stdout.buffer\nwhile True:\n h=i.read(4)\n if len(h)<4: break\n r=i.read(struct.unpack('<I',h)[0]).upper()\n o.write(struct.pack('<I',len(r))+r); o.flush()\n";
const JS: &str = "let b=Buffer.alloc(0);process.stdin.on('data',d=>{b=Buffer.concat([b,d]);while(b.length>=4){const n=b.readUInt32LE(0);if(b.length<4+n)break;const r=Buffer.from(b.subarray(4,4+n).toString().toUpperCase());b=b.subarray(4+n);const h=Buffer.alloc(4);h.writeUInt32LE(r.length);process.stdout.write(Buffer.concat([h,r]));}});";

fn stats(name: &str, mut v: Vec<f64>) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q) as usize];
    let total: f64 = v.iter().sum();
    println!(
        "| {name} | {:.3} | {:.3} | {:.0} |",
        p(0.5),
        p(0.95),
        v.len() as f64 / (total / 1000.0)
    );
}

fn time<F: FnMut()>(n: usize, mut f: F) -> Vec<f64> {
    (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1000.0
        })
        .collect()
}

fn main() {
    let t = Duration::from_secs(5);
    println!("| per event | ms p50 | ms p95 | events/s, one at a time |\n|---|---|---|---|");
    let sb = Sandbox::<Strict>::new("ev").unwrap();
    {
        let mut w = sb.worker(&["python3", "-c", PY]).unwrap();
        w.call(b"warm", t).unwrap();
        stats(
            "`Worker::call`, Python guest",
            time(5000, || {
                w.call(b"event payload", t).unwrap();
            }),
        );
        let mut w = sb.worker(&["node", "-e", JS]).unwrap();
        w.call(b"warm", t).unwrap();
        stats(
            "`Worker::call`, Node guest",
            time(5000, || {
                w.call(b"event payload", t).unwrap();
            }),
        );
    }
    let mut sb = sb;
    stats(
        "`run` per event, `true`",
        time(300, || {
            sb.run(&["true"]).unwrap();
        }),
    );
    stats(
        "`run` per event, Python",
        time(100, || {
            sb.run(&["python3", "-c", "print('EVENT')"]).unwrap();
        }),
    );
    let pool = Pool::<Strict>::new("evp", 8).unwrap();
    pool.wait_full(Duration::from_secs(20));
    stats(
        "fresh pooled sandbox per event, Python",
        time(100, || {
            let mut s = pool.alloc().unwrap();
            s.run(&["python3", "-c", "print('EVENT')"]).unwrap();
            pool.free(s);
        }),
    );
}
