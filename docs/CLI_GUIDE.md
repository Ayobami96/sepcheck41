# sepcheck41 CLI Guide

`sepcheck41` runs deterministic checks for SEP-0041 v0.5.2 using the local Soroban host. [Pinned specification](https://github.com/stellar/stellar-protocol/blob/4db3e802b2929c865a27bd43f2544c979150137d/ecosystem/sep-0041.md) · [Toolchain and setup](REPRODUCIBILITY.md) · [Troubleshooting verdicts and setup](TROUBLESHOOTING.md)

---

## Common options

- `--format json|markdown|sarif` selects the report format. `sarif` is supported by `sac`, `auth`, `compare`, `parity`, and `wasm`.
- `--out <file>` writes the rendered report to a file. By default the report also prints to stdout.
- `--quiet` / `-q` suppresses stdout when a report is written with `--out <file>`. `--quiet` requires `--out`; using it without `--out` prints an error to stderr and exits `2`.
- `<command> --help` or `<command> -h` prints command-specific usage to stderr and exits `0`.
- `sepcheck41 --version` or `sepcheck41 -V` prints the package version and exits `0`.

Machine-readable schemas:

- [Host conformance report](../schemas/host-conformance-report.schema.json)
- [WASM inspection report](../schemas/wasm-inspection-report.schema.json)
- [SAC parity matrix](../schemas/sac-parity-matrix.schema.json)

```bash
cargo run --locked -- sac --format json --out sac-report.json --quiet
```

## Commands

### 1. `sepcheck41 verify` — Flagship Verification Experiment

Runs the host assertions below. Use `bash scripts/verify-all.sh` to also run formatting, Clippy, the Rust tests, the reference WASM build, SARIF export and the defective parity exit check. [Artifact reproduction](EVIDENCE.md#reproduce-the-evidence)

- **Controls:** `StellarAssetContract-v2` (16/16 checks), `ReferenceSep41Token` (single-value/vec events, 16/16), and `MapEventsReferenceToken` (map events, 16/16).
- **Exact failure sets (7 behavioral negative controls):** `DefectiveSep41Token`, `MissingEventsToken`, `WrongEventPayloadToken`, `NegativeAmountToken`, `WrongBalanceMutationToken`, `WrongAllowanceMutationToken`, and `AcceptsPastApproveToken`.
- **Authorization enforcement:** `StellarAssetContract-v2` and `ReferenceSep41Token` pass five checks each with targeted `MockAuth` and no `mock_all_auths`. The separate `MissingAuthToken` mutant must fail exactly those five checks.
- **SAC Parity:** `ReferenceSep41Token` vs SAC v2 (PASS: 2 matches + 2 expected SAC divergences) and `DefectiveSep41Token` vs SAC v2 (FAIL: `UNEXPECTED_DIVERGENCE`).
- **Optional WASM inspection (`--wasm <file.wasm>`):** Validates the module, declared SEP-41 XDR signatures and exported function ABI. The verify gate also requires successful host registration and five read probes on the supplied binary. A constructor requiring arguments yields `INCONCLUSIVE` when the static checks pass.

```bash
cargo run --locked -- verify --format markdown
cargo run --locked -- verify --format json --out verify-host-only.json
bash scripts/verify-all.sh ./target/evidence
cargo run --locked -- verify --wasm target/evidence/reference_token_wasm.wasm --format json
```

Without `--wasm`, the JSON has `external_wasm: null`. Exit `0` means the selected assertions passed. Exit `1` means the selected assertions did not establish a pass, including partial or inconclusive WASM inspection. Exit `2` covers invalid arguments, unreadable input, or report serialization and output errors.

### 2. `sepcheck41 sac` — Live SAC v2 Behavioral Conformance

```bash
cargo run --locked -- sac --format json
cargo run --locked -- sac --format markdown
cargo run --locked -- sac --format sarif --out sac-report.sarif.json
```

### 3. `sepcheck41 auth` — Genuine Authorization Enforcement (No `mock_all_auths`)

Tests missing authorization, wrong signers, and targeted authorization for the exact required owner or spender on `transfer`, `approve`, `transfer_from`, `burn`, and `burn_from`. The suite checks sampled state after rejections.

```bash
cargo run --locked -- auth --format markdown
cargo run --locked -- auth --format json
cargo run --locked -- auth --format sarif --out auth-mutant.sarif.json
```

The authorization SARIF export describes the `MissingAuthToken` mutant.

### 4. `sepcheck41 compare` — Reference vs. Defective Comparative Proof

```bash
cargo run --locked -- compare --format json
cargo run --locked -- compare --format sarif --out compare.sarif.json
```

Exit `0` requires the reference to pass and the mutant to fail exactly `SEP41-ALLOWANCE-BOUNDARY-09`. The SARIF export describes the deliberately defective fixture only. `verify` JSON includes the full set of mutants.

### 5. `sepcheck41 parity` — Dual-Execution SAC v2 vs. Custom Token Parity

```bash
# Positive control (exits 0)
cargo run --locked -- parity --format markdown
cargo run --locked -- parity --format sarif --out parity.sarif.json

# Negative control demonstrating non-zero exit (1) on unexpected divergence
cargo run --locked -- parity --defective --format json
cargo run --locked -- parity --defective --format sarif --out parity-defective.sarif.json
```

Parity SARIF reports unexpected divergences, incomplete scenarios, and execution errors. Expected protocol divergences and matching scenarios produce no findings.

### 6. `sepcheck41 wasm` — External `.wasm` Interface & Live Read Probe

```bash
cargo run --locked -- wasm path/to/token.wasm --format json
cargo run --locked -- wasm path/to/token.wasm --format markdown
cargo run --locked -- wasm path/to/token.wasm --format sarif --out wasm.sarif.json
```

Verdicts emitted: `INTERFACE_VALID`, `INTERFACE_INVALID`, `PARTIAL_VERIFICATION`, `INCONCLUSIVE`, `EXECUTION_ERROR`. Passing `INTERFACE_VALID` proves valid WASM, valid `contractspecv0` SEP-41 signatures, all ten exports with the core WASM ABI, host registration, and five typed read probes — it does **not** claim full stateful behavioral conformance for arbitrary uninitialized WASMs.


WASM SARIF reports validation, missing exports, signature/ABI, registration, and live read probe errors. Constructor-required registration is an inconclusive warning. `INTERFACE_VALID` produces zero findings.

## Use the Rust runner with your integration tests

Add `sepcheck41` from a pinned Git revision or a local path as a dev-dependency alongside `soroban-sdk = "30.0.0"` with the `testutils` feature. Set up your own constructor and funding calls exactly as you do in your contract tests. The CLI has no provisioning profile. [Example using compiled bytecode](EXTERNAL_VALIDATION.md#local-stateful-experiment-on-the-pausable-example)

Provision each suite in a fresh protocol-30 environment (`protocol >= 29`) at ledger 1000. Provide three distinct actor addresses, an owner holding at least 1,000 base units, a zero-balance recipient, and zero initial allowance for the spender. The token must permit the normal unpaused transfers and burns in these scenarios. The behavior runner advances ledger sequence by 51 and mutates balances and allowances. Set up behavior authorization separately, for example with `env.mock_all_auths()` in that test. The authorization runner clears authorization and supplies its own targeted mock entries.

```rust
let behavior = sepcheck41::SorobanHostRunner::run_behavioral_suite(
    &env, "my token", &token_id, &owner, &recipient, &spender,
);
assert!(behavior.all_passed(), "{}", behavior.to_json().unwrap());
```

After repeating provisioning in a fresh environment, use `run_auth_enforcement_suite` with the same arguments. Use `run_behavioral_suite_with_muxed` if the token needs a provisioned classic account for the muxed recipient. Pass a separate recipient carrying a numeric ID. The issuer-burn mode is for a SAC issuer.

To compare your provisioned token directly against a local Stellar Asset Contract v2 on standard transfer, trustline deauthorization, issuer clawback, and allowance expiration, call `SacParityRunner::run_against_custom_contract(&env, "my token", &token_id, &owner)` in a fresh protocol-30 (`protocol >= 29`) environment with `env.mock_all_auths()` and an owner balance of at least 500 base units.

For the detailed scenario expectations, SAC error codes, and expired-allowance diagnostics, see the [SAC parity guide](SAC_PARITY_GUIDE.md). A runnable example that exercises behavioral, authorization, and SAC parity checks against a custom token is available with `cargo run --locked --example custom_token_conformance`.

Check the report verdict before reading per-case results. `HARNESS-EXECUTION` with a `setup:` detail identifies invalid preconditions. An unobservable required read during execution also returns `EXECUTION_ERROR`. A completed case that contradicts its assertion produces a requirement-labelled `FAIL`. Print or save `to_json()` when using the verdict as a CI gate.

For GitHub Actions examples, exit-code handling, and SARIF uploads, see the [CI integration guide](CI_INTEGRATION.md).
