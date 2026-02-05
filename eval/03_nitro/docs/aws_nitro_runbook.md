# AWS Nitro Enclaves runbook (targeted for the paper’s Evaluation)

This is a pragmatic, “do-the-thing” runbook to move the prototype harness
from local TCP mode to **real Nitro Enclaves + vsock + Nitro attestation**.

It is *not* a full production hardening guide.

## Ground rules

Nitro Enclaves are constrained by design:

- **No external network connectivity**
- **No persistent storage**
- Communication with the parent instance is via **vsock**

Operational constraints for *this artifact evaluation*:

- **Do not use** `nitro-cli run-enclave --debug-mode` or `--attach-console` during measurement.
  Those modes can zero/alter PCRs, which breaks PCR-based allowlisting and makes RA claims meaningless.
- **All benchmark runs use 1-based commitment sequence numbers (seq starts at 1).**
  (The harness is intentionally fail-closed if seq monotonicity is violated.)

## Target deployment topology

- **LSP Host (Parent EC2)**
  - Runs: CLN + Bridge + Nitro enclave runtime
  - Stores: Encrypted State Log (host filesystem)
  - Provides: vsock endpoint to the enclave

- **TEE Node (Enclave)**
  - Runs: `teenode_sim` (enclave build)
  - Talks only to parent via vsock
  - Uses `/dev/nsm` to obtain a Nitro **attestation document** (COSE_Sign1)

- **Remote Signer (separate EC2)**
  - Runs: `rs_httpd` (HTTP)
  - Stores: file-backed signer state (`RS_STATE_DIR`)

## Step-by-step

### 1) Provision EC2 instances

Create **two** EC2 instances in the same region/AZ if possible:

1. Parent instance with Nitro Enclaves enabled.
2. Remote Signer instance (plain EC2).

Notes:
- Pick an instance family that supports Nitro Enclaves and enable the feature in the instance settings.

### 2) Build an EIF (enclave image)

On the parent instance (or another Linux builder), build an enclave image file (`.eif`) from a Docker image:

- Use `nitro-cli build-enclave ... --output-file teenode.eif`.
-- Record the returned PCR measurements (PCR0..), because those are what you bind in the signer allowlist.

For the **artifact submission runs**, use a **signed EIF** so PCR8 is stable and can be bound in the allowlist.
(Use `nitro-cli build-enclave ... --private-key ... --signing-certificate ...`.)

### 3) Compute the signer allowlist MSI for this EIF

The prototype signer (`rs_httpd`) derives an allowlistable “MSI” string as:

```
nitro_sha256:SHA256( (pcr_index || pcr_len || pcr_bytes) for PCR0,1,2,8 )
```

Use the helper to compute it (you can copy PCRs from `nitro-cli describe-eif` output):

```bash
python3 eval/03_nitro/scripts/nitro_msi_from_pcrs.py \
  --pcr0 <PCR0_HEX> \
  --pcr1 <PCR1_HEX> \
  --pcr2 <PCR2_HEX> \
  --pcr8 <PCR8_HEX>
```

### 4) Run Remote Signer

On the Remote Signer EC2:

```bash
# Build once (release) and run the binary.
cargo build -p remote-signer --release --features nitro --bins

./target/release/rs_httpd \
  --listen 0.0.0.0:3000 \
  --state-dir /var/lib/remote-signer \
  --allow-msi <nitro_sha256:...>
```

Expose TCP/3000 only to the parent instance’s security group.

### 5) Run enclave + bridge on the parent instance

Start the enclave with `nitro-cli run-enclave ...`.
You will specify a CID (enclave id) and memory size.

Then run `bridge_sim` on the parent.

Build the release binaries on the parent (bridge + driver):

```bash
unset RS_DEBUG
cargo build -p remote-signer --release --features bench --bins
```

**Example:** enclave listens on vsock port 4000 and uses CID 16.

```bash
# On the parent instance
./target/release/bridge_sim \
  --teenode vsock:16:4000 \
  --rs 10.0.0.123:3000 \
  --driver-listen 127.0.0.1:5000 \
  --state-log /var/lib/teenode/state_log.bin \
  --flush-every 10 \
  --retransmit-every 0 \
  --replay-chunk-bytes 65536
```

In the enclave, run:

```bash
# Inside the enclave
./teenode_sim --vsock-port 4000 --msi msi:test --nitro-attestation \
  --delta-bytes 512 --snapshot-bytes 16384 --snapshot-every 50
```

### 6) Collect metrics

Run a load generator on the parent instance (or anywhere that can reach `driver-listen`).

Two options:

1) Python driver (jsonl output):

```bash
python3 eval/03_nitro/tools/driver.py --bridge 127.0.0.1:5000 --n 20000 --warmup 2000 --out run.jsonl
```

2) Rust driver (csv output + built-in summary):

```bash
./target/release/driver_bench \
  --driver 127.0.0.1:5000 --n 20000 --warmup 2000 --out run.csv
```

Collect at minimum:

- Authorization path latency (p50/p95/p99) — `end_to_end_us`
- Breakdown — `teenode_us`, `rs_http_us`, ...
- Persistence cost + write rate — `persist_bytes`, `fsync_*`, `log_total_bytes`
- Recovery time — `recovery_us`

Repeat in two configs:

1. **Non-TEE baseline**: TEENode as normal host process (TCP)
2. **TEE**: TEENode inside enclave (vsock)

The delta is the headline “TEE overhead”.

## What’s still TODO for the full paper prototype

- Replace `teenode_sim` with a real TEENode implementation that is driven by CLN events.
- (Optional) Implement a KMS-gated key bootstrap (today the harness directly verifies the attestation doc at the signer).
- Add an AEAD-protected framing layer (optional; measure separately).
