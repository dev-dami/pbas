# Cost per event

`cargo run --release --example events`, as root, 6.8.0-151-generic, 4 CPUs, load average 4.12 2.90 2.63 (shared host). The payload is a short string the guest upper-cases.

| per event | ms p50 | ms p95 | events/s, one at a time |
|---|---|---|---|
| `Worker::call`, Python guest | 0.024 | 0.742 | 4288 |
| `Worker::call`, Node guest | 0.043 | 1.243 | 2663 |
| `run` per event, `true` | 3.957 | 27.525 | 109 |
| `run` per event, Python | 42.453 | 162.438 | 16 |
| fresh pooled sandbox per event, Python | 41.934 | 165.085 | 16 |
