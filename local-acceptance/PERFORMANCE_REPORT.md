# Local performance measurements

Date/source/status definitions: LOCAL_QA_REPORT.md. **Passed for the modest
measurement; partially supported for browser and resource profiling.**

The probe used the Windows host, the running Docker HTTPS gateway, the actual
recommended model in monitoring mode and synthetic reserved URLs. It never
fetched destinations. Other local QA tasks were running, so these are modest
observations under that background load, not isolated benchmarks or capacity
guarantees. Exact JSON: `test-results/performance.json`; reproduction:
`OMP_NUM_THREADS=2`, `OPENBLAS_NUM_THREADS=2`, then `measure-local.py`.

| Measurement | Samples | Median | P95 | Maximum |
|---|---:|---:|---:|---:|
| HTTPS API, uncached, serial | 20 | 71.939 ms | 78.026 ms | 78.026 ms |
| HTTPS API, cached, serial | 20 | 52.160 ms | 54.904 ms | 54.904 ms |
| HTTPS API, four concurrent clients | 40 | 62.618 ms | 141.180 ms | 177.670 ms |
| Feature extraction, native Windows Python | 50 | 0.371 ms | 0.426 ms | 0.492 ms |
| Loaded model inference, native Windows Python | 50 | 0.354 ms | 0.516 ms | 0.639 ms |
| TreeSHAP contributions, native Windows Python | 50 | 14.688 ms | 16.325 ms | 16.449 ms |

The 40-request concurrent burst completed in 0.737 seconds (54.24 requests/s).
All completed successfully; 20/20 warmed-cache serial requests reported a server
cache hit. This is a small burst, not a sustained office-load forecast. Native
feature/inference/explanation timings are not Docker process timings.

A Docker snapshot during the probe recorded backend memory 729.3 MiB and CPU
0.16%, gateway 17.16 MiB, Redis 5.805 MiB and PostgreSQL 60.64 MiB. These CPU
values are instantaneous samples; peaks, a long CPU profile and per-request
resource attribution were **Not tested**. Later backend memory was about
725.8 MiB. Full Docker snapshots are in test-results/docker-stats.txt.

The bundled-browser low-risk navigation test took 3,001 ms, high-risk warning
340 ms, and suspicious-warning/continue 1,881 ms. These are whole test-case
durations including page/browser work and, for the suspicious case, the existing
loop observation; they are **not isolated extension check latencies**. Actual
installed-Chrome extension latency, lag and network-volume measurements are
**Blocked by the environment** pending manual extension installation.

Interception currently makes a distinct API check per actual click to preserve
history; pointer prefetch may add another record. Warning/block cache hits were
removed deliberately. Existing server caching remains effective. No concurrency
setting or rate limit was relaxed for these measurements.
