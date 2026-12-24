# Local concurrency comparison

Windows, Intel Core i9-10900K, release build, Tokio 1.55.0 with two workers, Python 3.14.7 and psutil 7.2.2. Each cell is the median of three runs. See [raw measurements](comparison.csv).

| Mode | Sessions | Process threads | Working set MiB | Idle CPU % | CPU ms per 5000 pings | p50 us | p99 us | Replace ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| tokio | 1 | 6 | 4.91 | 0 | 203.12 | 48.7 | 64.2 | 0.634 |
| threads | 1 | 5 | 4.58 | 0 | 125 | 46.3 | 61.3 | 0.735 |
| tokio | 10 | 6 | 4.92 | 0 | 203.12 | 49.2 | 66 | 1.999 |
| threads | 10 | 14 | 4.76 | 0 | 140.62 | 49.4 | 66.7 | 2.909 |
| tokio | 100 | 6 | 5.07 | 0 | 187.5 | 50.9 | 75 | 33.908 |
| threads | 100 | 104 | 6.36 | 0 | 187.5 | 52.3 | 67.4 | 24.067 |
| tokio | 1000 | 6 | 6.66 | 0 | 203.12 | 51.5 | 75.5 | 380.43 |
| threads | 1000 | 1004 | 22.61 | 0 | 187.5 | 53.9 | 76.6 | 316.339 |

Each case starts a fresh server. Order reverses in run two. After greeting and warming all connections, the harness samples idle CPU for one second and records server working set and total process threads. Zero means below measurement resolution. Windows CPU accounting is coarse. The PC was also used for build and test work during parts of this experiment.

A single Python caller rotates through connected sockets with one outstanding ping. Times include loopback and client overhead. Replacement measures closing every other connection and opening and greeting replacements sequentially, including client time. All surviving and new sessions must answer another ping. This does not test automatic recovery, parallel throughput, or real network latency.

At ten connections latency was similar and threads used less measured CPU. Tokio keeps thread count steady and reduces memory growth at larger counts. Keep Tokio as the default and use --threaded for comparison only.

## Reproduce in PowerShell

```powershell
cargo build --release --locked
py -m pip install --target target/bench-deps psutil==7.2.2
$env:PYTHONPATH = (Resolve-Path target/bench-deps).Path
py scripts/compare.py
```

The largest threaded case creates 1000 connection threads. Run on a development machine with sufficient resources.
