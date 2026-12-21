# SAC Parity Guide

`SacParityRunner` executes the same scenarios against a real Stellar Asset
Contract (SAC) v2 and a custom SEP-41 token in one Soroban `Env`. It is useful
for identifying where the SAC's trustline and issuer features intentionally
go beyond the common SEP-41 token interface. The harness pins the relevant SAC
host errors to `SAC_ALLOWANCE_ERROR = 9` and
`SAC_BALANCE_DEAUTHORIZED = 11`.

## Scenarios and expected outcomes

| Scenario | Expectation | Why |
| --- | --- | --- |
| `standard_transfer` | `MustMatchBothSucceed` (`MATCH`) | A normal transfer is part of SEP-41 behavior; both tokens must transfer the same amount successfully. |
| `deauthorized_trustline_transfer` | `ExpectedSacRejectsCustomSucceeds` (`EXPECTED_DIVERGENCE`) | After the SAC issuer deauthorizes the trustline, the SAC rejects the transfer with its deauthorized-balance error (11). A custom SEP-41 token has no corresponding trustline freeze and succeeds. |
| `issuer_clawback` | `ExpectedSacSucceedsCustomRejects` (`EXPECTED_DIVERGENCE`) | The SAC issuer can claw back tokens and emits the clawback event. A custom SEP-41 token without a SAC `clawback` entrypoint rejects the same call. |
| `allowance_expiry_enforcement` | `MustMatchBothSucceed` (`MATCH`) | Both tokens must allow spending through the expiration ledger, then report zero allowance and reject spending after expiration. The SAC uses allowance error 9 for the expired spend. |

These are classifications, not a blanket claim that SAC and custom-token
behavior is interchangeable. `MustMatchBothSucceed` requires both executions
to succeed. The two `Expected...` modes mark only their documented opposite
outcomes as `EXPECTED_DIVERGENCE`; unexpected outcomes fail
`SacParityMatrix::all_assertions_passed()`.

## Expired-allowance diagnostics

The correct token and SAC both reject a spend after its allowance expires.
When a defective token instead spends after expiration, the custom outcome is
reported as `ParityExecutionOutcome::ExpiredAllowanceSpent`. Its fields capture
the expiration and spend ledger sequences, the allowance the token reported,
the attempted amount, and sender/recipient balances before and after the
spend. For example, an allowance that expires at ledger 520 but is spent at
ledger 521 is evidence of a defect if the sender decreases and recipient
increases by the attempted amount. That outcome is an unexpected divergence,
not a passing match.

## Run parity against a custom token

Use a fresh host environment, with protocol version 29 or later and a starting
ledger in `1..=u32::MAX - 21` so the harness can advance the ledger for the
allowance-boundary scenarios. The custom token must already be registered and
the owner must hold at least 500 base units. This example uses protocol 30,
ledger 1,000, and a 500-unit owner balance:

```rust
use sepcheck41::{ReferenceSep41Token, ReferenceSep41TokenClient, SacParityRunner};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    Address, Env,
};

fn main() {
    let env = Env::default();
    env.ledger().with_mut(|ledger| {
        ledger.protocol_version = 30;
        ledger.sequence_number = 1_000;
    });
    env.mock_all_auths();

    #[allow(deprecated)]
    assert!(env.ledger().protocol_version() >= 29);
    assert!((1..=u32::MAX - 21).contains(&env.ledger().sequence()));

    let owner = Address::generate(&env);
    let token_id = env.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&env, &token_id).mint(&owner, &500);

    let matrix =
        SacParityRunner::run_against_custom_contract(&env, "my token", &token_id, &owner);
    assert!(
        matrix.all_assertions_passed(),
        "unexpected parity outcomes: {:?}",
        matrix.unexpected_failures()
    );
    println!("{}", matrix.to_markdown());
}
```

For a complete runnable example that also runs behavioral and authorization
conformance, see
[`examples/custom_token_conformance.rs`](../examples/custom_token_conformance.rs)
and the [CLI guide](CLI_GUIDE.md).
