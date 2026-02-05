# Table 5 Nitro (vsock, TCP_NODELAY enabled) sanity checks

This directory contains the authoritative `driver.log` outputs and TSV summaries.

Important:
- `driver_bench` reports `samples` (after warmup) and `warmup` separately.
- `qps~` in `driver.log` is computed using **total requests N = samples + warmup** divided by `elapsed_ms`.
- Therefore, reviewer-side sanity check should use N_total (= samples + warmup).

## Sanity table

 flush_every  n_total  elapsed_ms   qps  qps_calc
           1    20000       20919 956.1   956.069
          10    20000       20937 955.2   955.247
         100    20000       21213 942.8   942.818


(Here `qps_calc = n_total / (elapsed_ms/1000)`.)
