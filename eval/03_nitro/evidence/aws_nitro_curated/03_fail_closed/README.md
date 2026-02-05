# Fail-closed evidence

These logs demonstrate that the system fails closed (i.e., **does not produce signatures**) under three adversarial / fault scenarios.

In these tests, a `panic` / connection error is acceptable and is interpreted as **fail-closed** evidence (no signature output).

## 1) kill enclave (enclave termination)

- File: `kill_enclave_rejected.log`
- Expected: the client fails to read a full response (e.g., `failed to fill whole buffer`), indicating the signing path is unavailable.

## 2) rollback (delete state.log)

- File: `state_rollback_rejected.log`
- Expected: the client fails closed after the continuity anchor is removed.

## 3) fork / epoch fencing (two bridges compete)

- Winner: `fork_epoch/fork_epoch_winner.log`
  - Expected: completes successfully (contains `samples=`).
- Rejected: `fork_epoch/fork_epoch_rejected.log`
  - Expected: `Connection refused`, showing only one instance is allowed to remain active.

## Reviewer note

These "failure" logs should not be mixed with success logs such as Table 5 performance runs.
