use sepcheck41::{
    classify_wasm_verdict, MockTokenState, SorobanHostRunner, TokenEventType, TokenRunner,
    WasmInspectionReport, WasmVerificationVerdict,
};

#[test]
fn host_conformance_schema_matches_live_sac_report() {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../schemas/host-conformance-report.schema.json"
    ))
    .unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    let report = SorobanHostRunner::run_against_real_sac();
    let json: serde_json::Value = serde_json::from_str(&report.to_json().unwrap()).unwrap();
    let definitions = &schema["$defs"];
    for (object, definition) in std::iter::once((&json, &schema)).chain(
        json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| (check, &definitions["HostCheckOutcome"])),
    ) {
        let fields = object.as_object().unwrap();
        let required = definition["required"].as_array().unwrap();
        assert_eq!(definition["additionalProperties"], false);
        assert_eq!(fields.len(), required.len());
        for field in required {
            let name = field.as_str().unwrap();
            assert!(fields.contains_key(name), "missing {name}");
            assert!(
                definition["properties"].get(name).is_some(),
                "undefined {name}"
            );
        }
    }
    assert!(!json["checks"].as_array().unwrap().is_empty());
    assert!(definitions["OverallVerdict"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json["verdict"]));
    for check in json["checks"].as_array().unwrap() {
        assert!(definitions["CheckStatus"]["enum"]
            .as_array()
            .unwrap()
            .contains(&check["status"]));
    }
    // Check every enum variant, including statuses absent from a passing live SAC report.
    use sepcheck41::{CheckStatus, OverallVerdict};
    let statuses = [
        CheckStatus::Pass,
        CheckStatus::Fail,
        CheckStatus::Unsupported,
        CheckStatus::Inconclusive,
        CheckStatus::ExecutionError,
    ];
    let verdicts = [
        OverallVerdict::BehaviorPass,
        OverallVerdict::BehaviorFail,
        OverallVerdict::PartialVerification,
        OverallVerdict::Inconclusive,
        OverallVerdict::ExecutionError,
    ];
    assert_eq!(
        definitions["CheckStatus"]["enum"],
        serde_json::to_value(statuses).unwrap()
    );
    assert_eq!(
        definitions["OverallVerdict"]["enum"],
        serde_json::to_value(verdicts).unwrap()
    );
}

#[test]
fn test_real_soroban_host_runner_passes_sac_conformance() {
    let report = SorobanHostRunner::run_against_real_sac();
    assert!(
        report.all_passed(),
        "all 16 SEP-41 host checks should pass on real SAC: {:?}",
        report.failed_checks()
    );
    assert_eq!(report.checks.len(), 16);
    assert!(report.emitted_host_events >= 8);
    let md = report.to_markdown();
    assert!(md.contains("StellarAssetContract-v2"));
    assert!(md.contains("SEP41-ALLOWANCE-BOUNDARY-09"));
    assert!(md.contains("SEP41-BURN-FROM-12"));
    assert!(md.contains("SEP41-MUXED-TRANSFER-16"));
    assert!(report.to_json().unwrap().contains("\"target_name\""));
}

#[test]
fn test_wasm_interface_gate_requires_contractspec_and_all_five_read_probes() {
    let base = WasmInspectionReport {
        path: "token.wasm".to_string(),
        byte_size: 1024,
        wasm_sha256: "00".repeat(32),
        verdict: WasmVerificationVerdict::InterfaceValid,
        scope_note: "interface + read probes only".to_string(),
        valid_wasm_header: true,
        wasm_validation_error: None,
        constructor_input_types: vec![],
        has_contract_spec: true,
        contract_spec_parsed: true,
        spec_functions: vec![],
        spec_signature_errors: vec![],
        exported_functions: vec!["transfer".to_string()],
        missing_sep41_exports: vec![],
        host_registered: true,
        host_registration_error: None,
        live_decimals_probe: Some(7),
        live_read_probes: vec![],
        live_read_probes_passed: 5,
        live_read_probes_total: 5,
    };
    assert!(base.passed_interface_check());

    assert_eq!(
        classify_wasm_verdict(true, false, false, &[], &[], true, false, 5, 5),
        WasmVerificationVerdict::InterfaceInvalid
    );
    assert_eq!(
        classify_wasm_verdict(true, true, true, &[], &[], true, false, 4, 5),
        WasmVerificationVerdict::PartialVerification
    );

    let mut partial = base.clone();
    partial.verdict = WasmVerificationVerdict::PartialVerification;
    assert!(!partial.passed_interface_check());
}

#[test]
fn test_transfer_from_emits_transfer_event_in_mock_runner() {
    let mut state = MockTokenState::new("Test Token", "TST", 7);
    state.balances.insert("ALICE".to_string(), 500);
    TokenRunner::approve(&mut state, "ALICE", "SPENDER", 200, 2000, true).unwrap();
    TokenRunner::transfer_from(&mut state, "SPENDER", "ALICE", "BOB", 120, true).unwrap();

    assert!(state.emitted_events.iter().any(|e| matches!(
        &e.event,
        TokenEventType::Transfer { from, to, amount } if from == "ALICE" && to == "BOB" && *amount == 120
    )));
}

#[test]
fn caller_setup_errors_return_structured_reports_before_mutation() {
    use sepcheck41::{OverallVerdict, ReferenceSep41Token, ReferenceSep41TokenClient};
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        Address, Env,
    };

    let env = Env::default();
    env.ledger().with_mut(|l| l.sequence_number = 1000);
    let owner = Address::generate(&env);
    let recipient = Address::generate(&env);
    let spender = Address::generate(&env);
    let missing = Address::generate(&env);
    let id = env.register(ReferenceSep41Token, ());
    for (target, detail) in [
        (&missing, "setup balance(owner)"),
        (&id, "need owner >= 1000"),
    ] {
        for run in [
            SorobanHostRunner::run_behavioral_suite,
            SorobanHostRunner::run_auth_enforcement_suite,
        ] {
            let report = run(
                &env,
                "provisioned token",
                target,
                &owner,
                &recipient,
                &spender,
            );
            assert_eq!(report.verdict, OverallVerdict::ExecutionError);
            assert_eq!(report.checks.len(), 1);
            assert!(report.checks[0].detail.contains(detail), "{report:?}");
            assert!(!report.all_passed());
        }
    }

    ReferenceSep41TokenClient::new(&env, &id).mint(&owner, &1000);
    let report = SorobanHostRunner::run_behavioral_suite_with_muxed(
        &env,
        "provisioned token",
        &id,
        &owner,
        &recipient,
        &spender,
        &recipient.clone().into(),
        true,
    );
    assert_eq!(report.verdict, OverallVerdict::ExecutionError);
    assert!(report.checks[0].detail.contains("must carry an ID"));
    assert_eq!(
        ReferenceSep41TokenClient::new(&env, &id).balance(&owner),
        1000
    );
    assert_eq!(env.ledger().sequence(), 1000);
}

#[test]
fn validate_setup_rejects_precondition_failures_without_mutation() {
    use sepcheck41::{
        HostConformanceReport, OverallVerdict, ReferenceSep41Token, ReferenceSep41TokenClient,
    };
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _, MuxedAddress as _},
        Address, Env, MuxedAddress,
    };

    fn assert_setup_error(report: HostConformanceReport) {
        assert_eq!(report.verdict, OverallVerdict::ExecutionError, "{report:?}");
        assert_eq!(report.checks.len(), 1, "{report:?}");
        assert_eq!(
            report.checks[0].requirement_id, "HARNESS-EXECUTION",
            "{report:?}"
        );
        assert!(!report.all_passed(), "{report:?}");
    }

    fn assert_unchanged(
        env: &Env,
        client: &ReferenceSep41TokenClient<'_>,
        owner: &Address,
        recipient: &Address,
        spender: &Address,
        initial: (i128, i128, i128, u32),
    ) {
        assert_eq!(client.balance(owner), initial.0);
        assert_eq!(client.balance(recipient), initial.1);
        assert_eq!(client.allowance(owner, spender), initial.2);
        assert_eq!(env.ledger().sequence(), initial.3);
    }

    for runner in ["behavioral", "authorization"] {
        for duplicate in 0..3 {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger()
                .with_mut(|ledger| ledger.sequence_number = 1_000);
            let owner = Address::generate(&env);
            let recipient = if duplicate == 0 {
                owner.clone()
            } else {
                Address::generate(&env)
            };
            let spender = match duplicate {
                1 => owner.clone(),
                2 => recipient.clone(),
                _ => Address::generate(&env),
            };
            let token_id = env.register(ReferenceSep41Token, ());
            let client = ReferenceSep41TokenClient::new(&env, &token_id);
            client.mint(&owner, &1_000);
            let initial = (
                client.balance(&owner),
                client.balance(&recipient),
                client.allowance(&owner, &spender),
                env.ledger().sequence(),
            );

            let report = if runner == "behavioral" {
                SorobanHostRunner::run_behavioral_suite(
                    &env,
                    "duplicate actors",
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            } else {
                SorobanHostRunner::run_auth_enforcement_suite(
                    &env,
                    "duplicate actors",
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            };
            assert_setup_error(report);
            assert_unchanged(&env, &client, &owner, &recipient, &spender, initial);
        }

        for invalid_ledger in [0, u32::MAX - 50] {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger()
                .with_mut(|ledger| ledger.sequence_number = 1_000);
            let owner = Address::generate(&env);
            let recipient = Address::generate(&env);
            let spender = Address::generate(&env);
            let token_id = env.register(ReferenceSep41Token, ());
            let client = ReferenceSep41TokenClient::new(&env, &token_id);
            client.mint(&owner, &1_000);
            let initial = (
                client.balance(&owner),
                client.balance(&recipient),
                client.allowance(&owner, &spender),
                env.ledger().sequence(),
            );
            env.ledger()
                .with_mut(|ledger| ledger.sequence_number = invalid_ledger);

            let report = if runner == "behavioral" {
                SorobanHostRunner::run_behavioral_suite(
                    &env,
                    "invalid ledger",
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            } else {
                SorobanHostRunner::run_auth_enforcement_suite(
                    &env,
                    "invalid ledger",
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            };
            assert_setup_error(report);
            assert_eq!(env.ledger().sequence(), invalid_ledger);
            env.ledger()
                .with_mut(|ledger| ledger.sequence_number = initial.3);
            assert_unchanged(&env, &client, &owner, &recipient, &spender, initial);
        }

        for invalid_state in ["recipient balance", "initial allowance"] {
            let env = Env::default();
            env.mock_all_auths();
            env.ledger()
                .with_mut(|ledger| ledger.sequence_number = 1_000);
            let owner = Address::generate(&env);
            let recipient = Address::generate(&env);
            let spender = Address::generate(&env);
            let token_id = env.register(ReferenceSep41Token, ());
            let client = ReferenceSep41TokenClient::new(&env, &token_id);
            client.mint(&owner, &1_000);
            if invalid_state == "recipient balance" {
                client.mint(&recipient, &1);
            } else {
                client.approve(&owner, &spender, &1, &1_050);
            }
            let initial = (
                client.balance(&owner),
                client.balance(&recipient),
                client.allowance(&owner, &spender),
                env.ledger().sequence(),
            );

            let report = if runner == "behavioral" {
                SorobanHostRunner::run_behavioral_suite(
                    &env,
                    invalid_state,
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            } else {
                SorobanHostRunner::run_auth_enforcement_suite(
                    &env,
                    invalid_state,
                    &token_id,
                    &owner,
                    &recipient,
                    &spender,
                )
            };
            assert_setup_error(report);
            assert_unchanged(&env, &client, &owner, &recipient, &spender, initial);
        }
    }

    for colliding_actor in 0..3 {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger()
            .with_mut(|ledger| ledger.sequence_number = 1_000);
        let owner = Address::generate(&env);
        let recipient = Address::generate(&env);
        let spender = Address::generate(&env);
        let token_id = env.register(ReferenceSep41Token, ());
        let client = ReferenceSep41TokenClient::new(&env, &token_id);
        client.mint(&owner, &1_000);
        let colliding_address = match colliding_actor {
            0 => owner.clone(),
            1 => recipient.clone(),
            _ => spender.clone(),
        };
        let muxed_recipient = MuxedAddress::new(colliding_address, 42);
        let initial = (
            client.balance(&owner),
            client.balance(&recipient),
            client.allowance(&owner, &spender),
            env.ledger().sequence(),
        );

        let report = SorobanHostRunner::run_behavioral_suite_with_muxed(
            &env,
            "muxed actor collision",
            &token_id,
            &owner,
            &recipient,
            &spender,
            &muxed_recipient,
            true,
        );
        assert_setup_error(report);
        assert_unchanged(&env, &client, &owner, &recipient, &spender, initial);
    }
}

#[test]
fn auth_suite_overrides_prior_mock_all_auths_and_still_catches_missing_auth() {
    use sepcheck41::{
        MissingAuthToken, MissingAuthTokenClient, OverallVerdict, ReferenceSep41Token,
        ReferenceSep41TokenClient,
    };
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        Address, Env,
    };

    let env_ok = Env::default();
    env_ok.mock_all_auths();
    env_ok.ledger().with_mut(|l| l.sequence_number = 1000);
    let alice = Address::generate(&env_ok);
    let bob = Address::generate(&env_ok);
    let spender = Address::generate(&env_ok);
    let ok_id = env_ok.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&env_ok, &ok_id).mint(&alice, &1_000);
    let ok_report = SorobanHostRunner::run_auth_enforcement_suite(
        &env_ok,
        "ReferenceAfterMockAllAuths",
        &ok_id,
        &alice,
        &bob,
        &spender,
    );
    assert!(ok_report.all_passed(), "{ok_report:?}");

    let env_bug = Env::default();
    env_bug.mock_all_auths();
    env_bug.ledger().with_mut(|l| l.sequence_number = 1000);
    let b_alice = Address::generate(&env_bug);
    let b_bob = Address::generate(&env_bug);
    let b_spender = Address::generate(&env_bug);
    let bug_id = env_bug.register(MissingAuthToken, ());
    MissingAuthTokenClient::new(&env_bug, &bug_id).mint(&b_alice, &1_000);
    let bug_report = SorobanHostRunner::run_auth_enforcement_suite(
        &env_bug,
        "MissingAuthAfterMockAllAuths",
        &bug_id,
        &b_alice,
        &b_bob,
        &b_spender,
    );
    assert_eq!(bug_report.verdict, OverallVerdict::BehaviorFail);
    assert_eq!(bug_report.failed_checks().len(), 5, "{bug_report:?}");
}

mod panic_style_token {
    use soroban_sdk::{
        contract, contractimpl, contracttype, Address, Env, IntoVal, Map, MuxedAddress, String,
        Symbol, Val,
    };

    #[contracttype]
    #[derive(Clone)]
    enum Key {
        Bal(Address),
        Allow(Address, Address),
    }

    #[contracttype]
    #[derive(Clone)]
    struct Allowance {
        amount: i128,
        expiration_ledger: u32,
    }

    #[contract]
    pub struct PanicStyleToken;

    #[contractimpl]
    #[allow(deprecated)]
    impl PanicStyleToken {
        pub fn mint(env: Env, to: Address, amount: i128) {
            assert!(amount >= 0, "negative amount");
            let cur = Self::balance(env.clone(), to.clone());
            env.storage()
                .persistent()
                .set(&Key::Bal(to), &(cur + amount));
        }

        pub fn balance(env: Env, id: Address) -> i128 {
            env.storage().persistent().get(&Key::Bal(id)).unwrap_or(0)
        }

        pub fn allowance(env: Env, from: Address, spender: Address) -> i128 {
            match env
                .storage()
                .persistent()
                .get::<_, Allowance>(&Key::Allow(from, spender))
            {
                Some(a) if a.expiration_ledger >= env.ledger().sequence() => a.amount,
                _ => 0,
            }
        }

        pub fn approve(
            env: Env,
            from: Address,
            spender: Address,
            amount: i128,
            live_until_ledger: u32,
        ) {
            from.require_auth();
            assert!(amount >= 0, "negative amount");
            assert!(
                amount == 0 || live_until_ledger >= env.ledger().sequence(),
                "past live_until_ledger"
            );
            env.storage().persistent().set(
                &Key::Allow(from.clone(), spender.clone()),
                &Allowance {
                    amount,
                    expiration_ledger: live_until_ledger,
                },
            );
            env.events().publish(
                (Symbol::new(&env, "approve"), from, spender),
                (amount, live_until_ledger),
            );
        }

        pub fn transfer(env: Env, from: Address, to: MuxedAddress, amount: i128) {
            from.require_auth();
            assert!(amount >= 0, "negative amount");
            let fb = Self::balance(env.clone(), from.clone());
            assert!(fb >= amount, "insufficient balance");
            let to_addr = to.address();
            let to_id = to.id();
            env.storage()
                .persistent()
                .set(&Key::Bal(from.clone()), &(fb - amount));
            let tb = Self::balance(env.clone(), to_addr.clone());
            env.storage()
                .persistent()
                .set(&Key::Bal(to_addr.clone()), &(tb + amount));
            let topics = (Symbol::new(&env, "transfer"), from, to_addr);
            if let Some(id) = to_id {
                let mut map: Map<Symbol, Val> = Map::new(&env);
                map.set(Symbol::new(&env, "amount"), amount.into_val(&env));
                map.set(Symbol::new(&env, "to_muxed_id"), id.into_val(&env));
                env.events().publish(topics, map);
            } else {
                env.events().publish(topics, amount);
            }
        }

        pub fn transfer_from(env: Env, spender: Address, from: Address, to: Address, amount: i128) {
            spender.require_auth();
            assert!(amount >= 0, "negative amount");
            let allowed = Self::allowance(env.clone(), from.clone(), spender.clone());
            assert!(allowed >= amount, "insufficient allowance");
            if amount > 0 {
                let entry: Allowance = env
                    .storage()
                    .persistent()
                    .get(&Key::Allow(from.clone(), spender.clone()))
                    .unwrap();
                env.storage().persistent().set(
                    &Key::Allow(from.clone(), spender),
                    &Allowance {
                        amount: allowed - amount,
                        expiration_ledger: entry.expiration_ledger,
                    },
                );
            }
            let fb = Self::balance(env.clone(), from.clone());
            assert!(fb >= amount, "insufficient balance");
            env.storage()
                .persistent()
                .set(&Key::Bal(from.clone()), &(fb - amount));
            let tb = Self::balance(env.clone(), to.clone());
            env.storage()
                .persistent()
                .set(&Key::Bal(to.clone()), &(tb + amount));
            env.events()
                .publish((Symbol::new(&env, "transfer"), from, to), amount);
        }

        pub fn burn(env: Env, from: Address, amount: i128) {
            from.require_auth();
            assert!(amount >= 0, "negative amount");
            let fb = Self::balance(env.clone(), from.clone());
            assert!(fb >= amount, "insufficient balance");
            env.storage()
                .persistent()
                .set(&Key::Bal(from.clone()), &(fb - amount));
            env.events()
                .publish((Symbol::new(&env, "burn"), from), amount);
        }

        pub fn burn_from(env: Env, spender: Address, from: Address, amount: i128) {
            spender.require_auth();
            assert!(amount >= 0, "negative amount");
            let allowed = Self::allowance(env.clone(), from.clone(), spender.clone());
            assert!(allowed >= amount, "insufficient allowance");
            if amount > 0 {
                let entry: Allowance = env
                    .storage()
                    .persistent()
                    .get(&Key::Allow(from.clone(), spender.clone()))
                    .unwrap();
                env.storage().persistent().set(
                    &Key::Allow(from.clone(), spender),
                    &Allowance {
                        amount: allowed - amount,
                        expiration_ledger: entry.expiration_ledger,
                    },
                );
            }
            let fb = Self::balance(env.clone(), from.clone());
            assert!(fb >= amount, "insufficient balance");
            env.storage()
                .persistent()
                .set(&Key::Bal(from.clone()), &(fb - amount));
            env.events()
                .publish((Symbol::new(&env, "burn"), from), amount);
        }

        pub fn decimals(_env: Env) -> u32 {
            7
        }

        pub fn name(env: Env) -> String {
            String::from_str(&env, "Panic Style Token")
        }

        pub fn symbol(env: Env) -> String {
            String::from_str(&env, "PST")
        }
    }
}

#[test]
fn panic_style_sep41_token_passes_behavioral_and_auth_suites() {
    use panic_style_token::{PanicStyleToken, PanicStyleTokenClient};
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        Address, Env,
    };

    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.sequence_number = 1000);
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let spender = Address::generate(&env);
    let id = env.register(PanicStyleToken, ());
    PanicStyleTokenClient::new(&env, &id).mint(&alice, &1_000);
    let behavior = SorobanHostRunner::run_behavioral_suite(
        &env,
        "PanicStyleToken",
        &id,
        &alice,
        &bob,
        &spender,
    );
    assert!(
        behavior.all_passed(),
        "panic-style SEP-41 token should pass all 16 behavioral checks: {:?}",
        behavior.failed_checks()
    );

    let env_auth = Env::default();
    env_auth.ledger().with_mut(|l| l.sequence_number = 1000);
    let a_alice = Address::generate(&env_auth);
    let a_bob = Address::generate(&env_auth);
    let a_spender = Address::generate(&env_auth);
    let a_id = env_auth.register(PanicStyleToken, ());
    PanicStyleTokenClient::new(&env_auth, &a_id).mint(&a_alice, &1_000);
    let auth = SorobanHostRunner::run_auth_enforcement_suite(
        &env_auth,
        "PanicStyleToken",
        &a_id,
        &a_alice,
        &a_bob,
        &a_spender,
    );
    assert!(
        auth.all_passed(),
        "panic-style SEP-41 token should pass all 5 auth checks: {:?}",
        auth.failed_checks()
    );
}

#[test]
fn behavioral_suite_without_mock_all_auths_fails_closed() {
    use sepcheck41::{OverallVerdict, ReferenceSep41Token, ReferenceSep41TokenClient};
    use soroban_sdk::{
        testutils::{Address as _, Ledger as _},
        Address, Env,
    };

    let env = Env::default();
    env.ledger().with_mut(|l| l.sequence_number = 1000);
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let spender = Address::generate(&env);
    let id = env.register(ReferenceSep41Token, ());
    ReferenceSep41TokenClient::new(&env, &id).mint(&alice, &1_000);

    // Deliberately omit env.mock_all_auths(): positive checks must fail and verdict must be BehaviorFail
    let report = SorobanHostRunner::run_behavioral_suite(
        &env,
        "UnmockedReferenceToken",
        &id,
        &alice,
        &bob,
        &spender,
    );
    assert_eq!(report.verdict, OverallVerdict::BehaviorFail);
    assert!(!report.all_passed());
    assert!(report.failed_checks().len() >= 10);
}
