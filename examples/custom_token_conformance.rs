use sepcheck41::{
    ReferenceSep41Token, ReferenceSep41TokenClient, SacParityRunner, SorobanHostRunner,
};
use soroban_sdk::{
    testutils::{Address as _, Ledger as _},
    Address, Env,
};

fn main() {
    let behavior_env = Env::default();
    behavior_env.ledger().with_mut(|ledger| {
        ledger.protocol_version = 30;
        ledger.sequence_number = 1_000;
    });
    behavior_env.mock_all_auths();
    let behavior_owner = Address::generate(&behavior_env);
    let behavior_recipient = Address::generate(&behavior_env);
    let behavior_spender = Address::generate(&behavior_env);
    let behavior_token = behavior_env.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&behavior_env, &behavior_token).mint(&behavior_owner, &1_000);
    let behavior = SorobanHostRunner::run_behavioral_suite(
        &behavior_env,
        "ReferenceSep41Token",
        &behavior_token,
        &behavior_owner,
        &behavior_recipient,
        &behavior_spender,
    );
    let behavior_passed = behavior.all_passed();
    println!(
        "Behavioral suite: {:?} ({}/{} checks passed)",
        behavior.verdict,
        behavior.checks.len() - behavior.failed_checks().len(),
        behavior.checks.len()
    );

    let auth_env = Env::default();
    auth_env.ledger().with_mut(|ledger| {
        ledger.protocol_version = 30;
        ledger.sequence_number = 1_000;
    });
    let auth_owner = Address::generate(&auth_env);
    let auth_recipient = Address::generate(&auth_env);
    let auth_spender = Address::generate(&auth_env);
    let auth_token = auth_env.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&auth_env, &auth_token).mint(&auth_owner, &1_000);
    let auth = SorobanHostRunner::run_auth_enforcement_suite(
        &auth_env,
        "ReferenceSep41Token",
        &auth_token,
        &auth_owner,
        &auth_recipient,
        &auth_spender,
    );
    let auth_passed = auth.all_passed();
    println!(
        "Authorization suite: {:?} ({}/{} checks passed)",
        auth.verdict,
        auth.checks.len() - auth.failed_checks().len(),
        auth.checks.len()
    );

    let parity_env = Env::default();
    parity_env.ledger().with_mut(|ledger| {
        ledger.protocol_version = 30;
        ledger.sequence_number = 1_000;
    });
    parity_env.mock_all_auths();
    let parity_owner = Address::generate(&parity_env);
    let parity_token = parity_env.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&parity_env, &parity_token).mint(&parity_owner, &500);
    let parity = SacParityRunner::run_against_custom_contract(
        &parity_env,
        "ReferenceSep41Token",
        &parity_token,
        &parity_owner,
    );
    let parity_passed = parity.all_assertions_passed();
    println!(
        "SAC parity: {} ({} matches, {} expected divergences, {} scenarios)",
        if parity_passed { "PASS" } else { "FAIL" },
        parity.match_count(),
        parity.expected_divergence_count(),
        parity.entries.len()
    );

    if !behavior_passed || !auth_passed || !parity_passed {
        std::process::exit(1);
    }
}
