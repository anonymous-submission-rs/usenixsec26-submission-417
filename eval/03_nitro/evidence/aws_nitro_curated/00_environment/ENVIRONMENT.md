# Environment (recorded for artifact)

This evidence bundle was collected on an AWS EC2 parent instance with Nitro Enclaves enabled, and a single enclave running `teenode_sim` listening on vsock port `9000`.

## Parent EC2 (as used during evidence collection)

- Region: ap-northeast-1 (Tokyo)
- Instance type: c5.xlarge
- OS: Amazon Linux 2023 (kernel 6.1.x) — see `meta_raw_table5_nitro_2026-02-04.txt`
- `nitro-cli`: 1.4.4 — see the same meta files
- Allocator reservation (expected): 4096 MiB / 2 vCPUs (CPU pool e.g., 1,3)

## Notes for reviewers

- Some meta files show blank `instance_type` / `region` because they were collected via IMDSv2 endpoints without fetching an IMDS token first.
- Timestamps in files are generally in UTC.
