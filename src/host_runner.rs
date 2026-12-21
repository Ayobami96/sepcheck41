use crate::sep41_events::{
    contract_events_for, validate_approve_event, validate_burn_event, validate_transfer_event,
};
use serde::{Deserialize, Serialize};
use soroban_sdk::{
    testutils::{
        Address as _, AuthorizedFunction, Events, Ledger, MockAuth, MockAuthInvoke,
        MuxedAddress as _,
    },
    token::{Client as TokenClient, StellarAssetClient},
    Address, Env, IntoVal, MuxedAddress, Symbol, Val,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    Unsupported,
    Inconclusive,
    ExecutionError,
}

impl std::fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Unsupported => "UNSUPPORTED",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::ExecutionError => "EXECUTION_ERROR",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OverallVerdict {
    BehaviorPass,
    BehaviorFail,
    PartialVerification,
    Inconclusive,
    ExecutionError,
}

impl std::fmt::Display for OverallVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BehaviorPass => "BEHAVIOR_PASS",
            Self::BehaviorFail => "BEHAVIOR_FAIL",
            Self::PartialVerification => "PARTIAL_VERIFICATION",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::ExecutionError => "EXECUTION_ERROR",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCheckOutcome {
    pub requirement_id: String,
    pub spec_ref: String,
    pub status: CheckStatus,
    pub passed: bool,
    pub detail: String,
}

impl HostCheckOutcome {
    pub fn pass(requirement_id: &str, spec_ref: &str, detail: impl Into<String>) -> Self {
        Self {
            requirement_id: requirement_id.to_string(),
            spec_ref: spec_ref.to_string(),
            status: CheckStatus::Pass,
            passed: true,
            detail: detail.into(),
        }
    }

    pub fn fail(requirement_id: &str, spec_ref: &str, detail: impl Into<String>) -> Self {
        Self {
            requirement_id: requirement_id.to_string(),
            spec_ref: spec_ref.to_string(),
            status: CheckStatus::Fail,
            passed: false,
            detail: detail.into(),
        }
    }

    pub fn inconclusive(requirement_id: &str, spec_ref: &str, detail: impl Into<String>) -> Self {
        Self {
            requirement_id: requirement_id.to_string(),
            spec_ref: spec_ref.to_string(),
            status: CheckStatus::Inconclusive,
            passed: false,
            detail: detail.into(),
        }
    }

    pub fn unsupported(requirement_id: &str, spec_ref: &str, detail: impl Into<String>) -> Self {
        Self {
            requirement_id: requirement_id.to_string(),
            spec_ref: spec_ref.to_string(),
            status: CheckStatus::Unsupported,
            passed: false,
            detail: detail.into(),
        }
    }

    fn event_error(
        requirement_id: &str,
        spec_ref: &str,
        error: crate::sep41_events::EventError,
    ) -> Self {
        use crate::sep41_events::EventError;
        let status = match &error {
            EventError::Invalid(_) => CheckStatus::Fail,
            EventError::Unsupported(_) => CheckStatus::Unsupported,
            EventError::Inconclusive(_) => CheckStatus::Inconclusive,
        };
        Self {
            requirement_id: requirement_id.into(),
            spec_ref: spec_ref.into(),
            status,
            passed: false,
            detail: error.to_string(),
        }
    }

    pub fn execution_error(
        requirement_id: &str,
        spec_ref: &str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            requirement_id: requirement_id.to_string(),
            spec_ref: spec_ref.to_string(),
            status: CheckStatus::ExecutionError,
            passed: false,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostConformanceReport {
    pub target_name: String,
    pub suite_kind: String,
    pub verdict: OverallVerdict,
    pub checks: Vec<HostCheckOutcome>,
    pub emitted_host_events: usize,
}

impl HostConformanceReport {
    pub fn from_checks(
        target_name: impl Into<String>,
        suite_kind: impl Into<String>,
        checks: Vec<HostCheckOutcome>,
        emitted_host_events: usize,
    ) -> Self {
        let verdict = classify_verdict(&checks);
        Self {
            target_name: target_name.into(),
            suite_kind: suite_kind.into(),
            verdict,
            checks,
            emitted_host_events,
        }
    }

    pub fn all_passed(&self) -> bool {
        self.verdict == OverallVerdict::BehaviorPass
            && classify_verdict(&self.checks) == OverallVerdict::BehaviorPass
    }

    pub fn failed_checks(&self) -> Vec<&HostCheckOutcome> {
        self.checks
            .iter()
            .filter(|c| c.status != CheckStatus::Pass)
            .collect()
    }

    pub fn passed_checks(&self) -> Vec<&HostCheckOutcome> {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass && c.passed)
            .collect()
    }

    pub fn check_count(&self) -> usize {
        self.checks.len()
    }

    pub fn passed_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|check| check.status == CheckStatus::Pass && check.passed)
            .count()
    }

    pub fn failed_count(&self) -> usize {
        self.checks.len().saturating_sub(self.passed_count())
    }

    pub fn summary_line(&self) -> String {
        format!(
            "{} [{}] {:?}: {}/{} passed",
            self.target_name,
            self.suite_kind,
            self.verdict,
            self.passed_count(),
            self.checks.len()
        )
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "# SEP-41 Host Conformance Report: {}\n\n- **Suite:** {}\n- **Verdict:** {:?}\n- **Status:** {}\n- **Host Events Emitted:** {}\n\n| Requirement | Spec Ref | Status | Detail |\n| :--- | :--- | :---: | :--- |\n",
            self.target_name,
            self.suite_kind,
            self.verdict,
            if self.all_passed() { "PASS" } else { "FAIL" },
            self.emitted_host_events
        );
        for c in &self.checks {
            out.push_str(&format!(
                "| `{}` | `{}` | `{:?}` | {} |\n",
                c.requirement_id, c.spec_ref, c.status, c.detail
            ));
        }
        out
    }

    pub fn to_sarif(&self) -> Result<String, serde_json::Error> {
        let results: Vec<serde_json::Value> = self
            .checks
            .iter()
            .filter(|c| c.status != CheckStatus::Pass)
            .map(|c| {
                serde_json::json!({
                    "ruleId": c.requirement_id,
                    "level": "error",
                    "message": { "text": format!("[{}] {}", c.spec_ref, c.detail) }
                })
            })
            .collect();
        let rules: Vec<serde_json::Value> = self
            .checks
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.requirement_id,
                    "shortDescription": { "text": format!("{} ({})", c.detail, c.spec_ref) }
                })
            })
            .collect();
        crate::sarif::render(rules, results)
    }
}

pub fn classify_verdict(checks: &[HostCheckOutcome]) -> OverallVerdict {
    if checks.is_empty() {
        return OverallVerdict::Inconclusive;
    }
    if checks
        .iter()
        .any(|c| c.passed != (c.status == CheckStatus::Pass))
    {
        return OverallVerdict::ExecutionError;
    }
    if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        return OverallVerdict::BehaviorFail;
    }
    if checks
        .iter()
        .any(|c| c.status == CheckStatus::ExecutionError)
    {
        return OverallVerdict::ExecutionError;
    }
    if checks.iter().any(|c| c.status == CheckStatus::Inconclusive) {
        return OverallVerdict::Inconclusive;
    }
    if checks.iter().any(|c| c.status == CheckStatus::Unsupported) {
        return OverallVerdict::PartialVerification;
    }
    OverallVerdict::BehaviorPass
}

type Invocation<T, Conversion = soroban_sdk::ConversionError> =
    Result<Result<T, Conversion>, Result<soroban_sdk::Error, soroban_sdk::InvokeError>>;

fn read_amount(method: &str, result: Invocation<i128, soroban_sdk::Error>) -> Result<i128, String> {
    match result {
        Ok(Ok(amount)) if amount >= 0 => Ok(amount),
        other => Err(format!(
            "{method} did not return a nonnegative amount: {other:?}"
        )),
    }
}

pub(crate) fn contract_rejected(result: &Invocation<()>) -> bool {
    use soroban_sdk::{
        xdr::{ScErrorCode, ScErrorType},
        InvokeError,
    };
    match result {
        Err(Ok(error)) => {
            error.is_type(ScErrorType::Contract)
                || (error.is_type(ScErrorType::WasmVm) && error.is_code(ScErrorCode::InvalidAction))
                || (error.is_type(ScErrorType::Context)
                    && error.is_code(ScErrorCode::InvalidAction))
        }
        Err(Err(InvokeError::Abort)) => true,
        _ => false,
    }
}

fn checked_host_report(
    target: &str,
    suite: &str,
    run: impl FnOnce() -> Result<HostConformanceReport, String>,
) -> HostConformanceReport {
    run().unwrap_or_else(|detail| {
        HostConformanceReport::from_checks(
            target,
            suite,
            vec![HostCheckOutcome::execution_error(
                "HARNESS-EXECUTION",
                "sepcheck41",
                detail,
            )],
            0,
        )
    })
}

fn validate_setup(
    env: &Env,
    client: &TokenClient,
    alice: &Address,
    bob: &Address,
    spender: &Address,
) -> Result<(i128, i128), String> {
    #[allow(deprecated)]
    let protocol = env.ledger().protocol_version();
    let ledger = env.ledger().sequence();
    if protocol < 29 || !(1..=u32::MAX - 76).contains(&ledger) {
        return Err(format!("setup: need protocol >= 29 and room to advance from ledger {ledger}; got protocol {protocol}"));
    }
    if alice == bob || alice == spender || bob == spender {
        return Err("setup: owner, recipient and spender must be distinct".into());
    }
    let owner = read_amount("setup balance(owner)", client.try_balance(alice))?;
    let recipient = read_amount("setup balance(recipient)", client.try_balance(bob))?;
    let allowance = read_amount("setup allowance", client.try_allowance(alice, spender))?;
    if owner < 1_000 || recipient != 0 || allowance != 0 {
        return Err(format!("setup: need owner >= 1000, recipient = 0 and allowance = 0; got ({owner}, {recipient}, {allowance})"));
    }
    Ok((owner, recipient))
}

fn exact_root_auth(
    env: &Env,
    result: Invocation<()>,
    signer: &Address,
    token: &Address,
    method: &str,
    args: soroban_sdk::Vec<Val>,
) -> bool {
    matches!(result, Ok(Ok(())))
        && matches!(env.auths().as_slice(), [(address, invocation)]
        if address == signer && invocation.sub_invocations.is_empty()
            && invocation.function == AuthorizedFunction::Contract((
                token.clone(), Symbol::new(env, method), args,
            )))
}

fn is_auth_rejection(result: Invocation<()>) -> bool {
    use soroban_sdk::xdr::{ScErrorCode, ScErrorType};
    matches!(result, Err(Ok(error))
        if error.is_type(ScErrorType::Auth)
            || (error.is_type(ScErrorType::Context) && error.is_code(ScErrorCode::InvalidAction)))
}

/// Real Soroban host behavioral conformance runner for SEP-41 tokens.
/// Executes live contract invocations inside `soroban_sdk::Env` and inspects
/// actual host state mutations, allowance expiration boundaries, emitted SEP-41
/// events (both single-value/vec and map formats), and authorization enforcement.
pub struct SorobanHostRunner;

impl SorobanHostRunner {
    /// Run the 16-check SEP-41 v0.5.2 behavioral conformance suite against a deployed token.
    ///
    /// Precondition: `alice` has balance >= 1_000, `bob` has balance == 0, and `env` has
    /// appropriate authorization configured for behavioral checks. For genuine authorization
    /// enforcement checks without `mock_all_auths()`, call `run_auth_enforcement_suite`.
    pub fn run_behavioral_suite(
        env: &Env,
        target_name: &str,
        token_id: &Address,
        alice: &Address,
        bob: &Address,
        spender: &Address,
    ) -> HostConformanceReport {
        let muxed_recipient = MuxedAddress::generate(env);
        Self::run_behavioral_suite_with_muxed(
            env,
            target_name,
            token_id,
            alice,
            bob,
            spender,
            &muxed_recipient,
            true,
        )
    }

    /// Run the 16-check SEP-41 v0.5.2 behavioral conformance suite with an explicit
    /// `MuxedAddress` recipient. Set `expect_muxed_recipient_credit = false` only when
    /// targeting a Stellar Asset Contract issuer account (whose liability balance remains 0
    /// under CAP-46-6 when tokens are returned to the issuer).
    #[allow(clippy::too_many_arguments)]
    pub fn run_behavioral_suite_with_muxed(
        env: &Env,
        target_name: &str,
        token_id: &Address,
        alice: &Address,
        bob: &Address,
        spender: &Address,
        muxed_recipient: &MuxedAddress,
        expect_muxed_recipient_credit: bool,
    ) -> HostConformanceReport {
        checked_host_report(target_name, "behavioral", || {
            Self::execute_behavioral(
                env,
                target_name,
                token_id,
                alice,
                bob,
                spender,
                muxed_recipient,
                expect_muxed_recipient_credit,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_behavioral(
        env: &Env,
        target_name: &str,
        token_id: &Address,
        alice: &Address,
        bob: &Address,
        spender: &Address,
        muxed_recipient: &MuxedAddress,
        expect_muxed_recipient_credit: bool,
    ) -> Result<HostConformanceReport, String> {
        let client = TokenClient::new(env, token_id);
        let balance = |address| read_amount("balance", client.try_balance(address));
        let allowance = || read_amount("allowance", client.try_allowance(alice, spender));
        let mut checks = Vec::new();
        let mut total_events: usize = 0;

        // 1. SEP41-TRANSFER-01: Direct transfer mutates balances and emits SEP-41 transfer event
        let (start_alice, start_bob) = validate_setup(env, &client, alice, bob, spender)?;
        let muxed_base = muxed_recipient.address();
        let muxed_id = muxed_recipient
            .id()
            .ok_or("setup: muxed recipient must carry an ID")?;
        if &muxed_base == alice || &muxed_base == bob || &muxed_base == spender {
            return Err("setup: muxed base must be separate from the scenario actors".into());
        }
        let tx_res = client.try_transfer(alice, bob, &100);
        let tx_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += tx_events.len();
        let check1 = match tx_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-TRANSFER-01",
                "SEP-41#transfer",
                format!("direct transfer unexpectedly failed: {other:?}"),
            ),
            _ => {
                let end_alice = balance(alice)?;
                let end_bob = balance(bob)?;
                if end_alice != start_alice - 100 || start_bob.checked_add(100) != Some(end_bob) {
                    HostCheckOutcome::fail(
                        "SEP41-TRANSFER-01",
                        "SEP-41#transfer",
                        format!(
                            "balance mismatch after transfer(100): alice {start_alice}->{end_alice}, bob {start_bob}->{end_bob}"
                        ),
                    )
                } else {
                    match validate_transfer_event(env, &tx_events, alice, bob, 100, None) {
                        Ok(ev) => HostCheckOutcome::pass(
                            "SEP41-TRANSFER-01",
                            "SEP-41#transfer",
                            format!(
                                "direct transfer updated balances accurately and emitted valid {:?} transfer event",
                                ev.format
                            ),
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-TRANSFER-01",
                            "SEP-41#transfer-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check1);

        // 2. SEP41-TRANSFER-ZERO-02: Zero-amount transfer preserves balances and emits transfer event
        let pre_a = balance(alice)?;
        let pre_b = balance(bob)?;
        let zero_res = client.try_transfer(alice, bob, &0);
        let zero_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += zero_events.len();
        let check2 = match zero_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-TRANSFER-ZERO-02",
                "SEP-41#transfer",
                format!("zero-amount transfer failed: {other:?}"),
            ),
            _ => {
                if balance(alice)? != pre_a || balance(bob)? != pre_b {
                    HostCheckOutcome::fail(
                        "SEP41-TRANSFER-ZERO-02",
                        "SEP-41#transfer",
                        "zero-amount transfer mutated balances",
                    )
                } else {
                    match validate_transfer_event(env, &zero_events, alice, bob, 0, None) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-TRANSFER-ZERO-02",
                            "SEP-41#transfer",
                            "zero-amount transfer preserved balances and emitted valid transfer(0) event",
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-TRANSFER-ZERO-02",
                            "SEP-41#transfer-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check2);

        // 3. SEP41-TRANSFER-SELF-03: Self-transfer preserves balance and emits transfer event
        let pre_self = balance(alice)?;
        let self_res = client.try_transfer(alice, alice, &25);
        let self_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += self_events.len();
        let check3 = match self_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-TRANSFER-SELF-03",
                "SEP-41#transfer",
                format!("self-transfer failed: {other:?}"),
            ),
            _ => {
                let post_self = balance(alice)?;
                if post_self != pre_self {
                    HostCheckOutcome::fail(
                        "SEP41-TRANSFER-SELF-03",
                        "SEP-41#transfer",
                        format!("self-transfer mutated balance: {pre_self} -> {post_self}"),
                    )
                } else {
                    match validate_transfer_event(env, &self_events, alice, alice, 25, None) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-TRANSFER-SELF-03",
                            "SEP-41#transfer",
                            "self-transfer preserved sender balance and emitted valid transfer event",
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-TRANSFER-SELF-03",
                            "SEP-41#transfer-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check3);

        // 4. SEP41-APPROVE-04: Approve records allowance and emits SEP-41 approve event
        let exp_ledger = env.ledger().sequence() + 50;
        let app_res = client.try_approve(alice, spender, &250, &exp_ledger);
        let app_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += app_events.len();
        let check4 = match app_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-APPROVE-04",
                "SEP-41#approve",
                format!("approve(250, {exp_ledger}) failed: {other:?}"),
            ),
            _ => {
                let allowed = allowance()?;
                if allowed != 250 {
                    HostCheckOutcome::fail(
                        "SEP41-APPROVE-04",
                        "SEP-41#approve",
                        format!("allowance returned {allowed}, expected 250"),
                    )
                } else {
                    match validate_approve_event(env, &app_events, alice, spender, 250, exp_ledger)
                    {
                        Ok(ev) => HostCheckOutcome::pass(
                            "SEP41-APPROVE-04",
                            "SEP-41#approve",
                            format!(
                                "approve recorded allowance=250 until ledger {exp_ledger} and emitted valid {:?} approve event",
                                ev.format
                            ),
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-APPROVE-04",
                            "SEP-41#approve-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check4);

        // 5. SEP41-APPROVE-OVERWRITE-05: Approve overwrites (does not add); amount=0 with past ledger revokes
        let past_ledger = env.ledger().sequence().saturating_sub(1);
        let overwrite_ok = matches!(
            client.try_approve(alice, spender, &300, &exp_ledger),
            Ok(Ok(()))
        ) && allowance()? == 300;
        let revoke_ok = matches!(
            client.try_approve(alice, spender, &0, &past_ledger),
            Ok(Ok(()))
        ) && allowance()? == 0;
        // Restore allowance to 250 for subsequent transfer_from checks
        let restore_ok = matches!(
            client.try_approve(alice, spender, &250, &exp_ledger),
            Ok(Ok(()))
        ) && allowance()? == 250;
        checks.push(if overwrite_ok && revoke_ok && restore_ok {
            HostCheckOutcome::pass(
                "SEP41-APPROVE-OVERWRITE-05",
                "SEP-41#approve",
                "approve overwrites prior allowance and allows amount=0 revocation with past live_until_ledger",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-APPROVE-OVERWRITE-05",
                "SEP-41#approve",
                format!(
                    "approve overwrite/revocation failed (overwrite_ok={overwrite_ok}, revoke_ok={revoke_ok}, restore_ok={restore_ok})"
                ),
            )
        });

        // 6. SEP41-APPROVE-PAST-LEDGER-06: Approve with amount > 0 and live_until_ledger < current_ledger must fail
        let pre_past_allowance = allowance()?;
        let past_res = client.try_approve(alice, spender, &50, &past_ledger);
        let post_past_allowance = allowance()?;
        if matches!(past_res, Ok(Ok(()))) {
            // Restore allowance so downstream transfer_from checks remain isolated from this defect.
            let _ = client.try_approve(alice, spender, &250, &exp_ledger);
        }
        checks.push(if contract_rejected(&past_res) && post_past_allowance == pre_past_allowance {
            HostCheckOutcome::pass(
                "SEP41-APPROVE-PAST-LEDGER-06",
                "SEP-41#approve",
                "approve with amount > 0 and live_until_ledger < current_ledger rejected without mutating allowance",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-APPROVE-PAST-LEDGER-06",
                "SEP-41#approve",
                format!(
                    "expected rejection for past live_until_ledger={past_ledger} (result={past_res:?}, rejected={}, allowance {pre_past_allowance}->{post_past_allowance})",
                    contract_rejected(&past_res)
                ),
            )
        });

        // 7. SEP41-APPROVE-NEGATIVE-07: Negative approve amount must fail without mutating allowance
        let pre_neg_app = allowance()?;
        let neg_app_res = client.try_approve(alice, spender, &-10, &exp_ledger);
        let post_neg_app = allowance()?;
        checks.push(if contract_rejected(&neg_app_res) && post_neg_app == pre_neg_app {
            HostCheckOutcome::pass(
                "SEP41-APPROVE-NEGATIVE-07",
                "SEP-41#approve",
                "negative approve amount rejected without mutating allowance",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-APPROVE-NEGATIVE-07",
                "SEP-41#approve",
                format!(
                    "negative approve was not rejected cleanly (rejected={}, allowance {pre_neg_app}->{post_neg_app})",
                    contract_rejected(&neg_app_res)
                ),
            )
        });

        // 8. SEP41-TRANSFER-FROM-08: transfer_from updates balances, decrements allowance, emits transfer event
        let pre_tf_alice = balance(alice)?;
        let pre_tf_bob = balance(bob)?;
        let tf_res = client.try_transfer_from(spender, alice, bob, &150);
        let tf_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += tf_events.len();
        let check8 = match tf_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-TRANSFER-FROM-08",
                "SEP-41#transfer_from",
                format!("transfer_from(150) failed: {other:?}"),
            ),
            _ => {
                let rem_allow = allowance()?;
                let bal_ok = pre_tf_alice.checked_sub(150) == Some(balance(alice)?)
                    && pre_tf_bob.checked_add(150) == Some(balance(bob)?);
                if !bal_ok || rem_allow != 100 {
                    HostCheckOutcome::fail(
                        "SEP41-TRANSFER-FROM-08",
                        "SEP-41#transfer_from",
                        format!(
                            "transfer_from state mismatch: bal_ok={bal_ok}, remaining_allowance={rem_allow} (expected 100)"
                        ),
                    )
                } else {
                    match validate_transfer_event(env, &tf_events, alice, bob, 150, None) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-TRANSFER-FROM-08",
                            "SEP-41#transfer_from",
                            "transfer_from updated balances, decremented allowance to 100, and emitted valid transfer event",
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-TRANSFER-FROM-08",
                            "SEP-41#transfer-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check8);

        // 9. SEP41-ALLOWANCE-BOUNDARY-09: Exact expiration ledger boundary
        // At ledger == exp_ledger: allowance must STILL be valid (100) and spendable (spend 20 -> 80).
        // At ledger == exp_ledger + 1: allowance must return 0 AND transfer_from must FAIL.
        env.ledger().with_mut(|l| l.sequence_number = exp_ledger);
        let at_boundary_allow = allowance()?;
        let live_before = (balance(alice)?, balance(bob)?);
        let live_spend = client.try_transfer_from(spender, alice, bob, &20);
        let live_after = (balance(alice)?, balance(bob)?);
        let at_boundary_spend_ok = matches!(live_spend, Ok(Ok(())))
            && allowance()? == 80
            && live_before.0.checked_sub(20) == Some(live_after.0)
            && live_before.1.checked_add(20) == Some(live_after.1);

        env.ledger()
            .with_mut(|l| l.sequence_number = exp_ledger + 1);
        let expired_allow = allowance()?;
        let before_expired = (balance(alice)?, balance(bob)?);
        let expired_spend = client.try_transfer_from(spender, alice, bob, &10);
        let after_expired = (balance(alice)?, balance(bob)?);
        let expired_spend_rejected = contract_rejected(&expired_spend)
            && before_expired == after_expired
            && allowance()? == 0;
        checks.push(
            if at_boundary_allow == 100
                && at_boundary_spend_ok
                && expired_allow == 0
                && expired_spend_rejected
            {
                HostCheckOutcome::pass(
                    "SEP41-ALLOWANCE-BOUNDARY-09",
                    "SEP-41#allowance",
                    format!(
                        "allowance valid at ledger=={exp_ledger} (100->80) and expired at ledger=={} (allowance=0, transfer_from rejected)",
                        exp_ledger + 1
                    ),
                )
            } else {
                HostCheckOutcome::fail(
                    "SEP41-ALLOWANCE-BOUNDARY-09",
                    "SEP-41#allowance",
                    format!(
                        "allowance expiry boundary violated: at_boundary_allow={at_boundary_allow}, at_boundary_spend_ok={at_boundary_spend_ok}, expired_allow={expired_allow}, expired_spend_rejected={expired_spend_rejected}, expired_spend={expired_spend:?}, balances={before_expired:?}->{after_expired:?}"
                    ),
                )
            },
        );

        // 10. SEP41-INSUFFICIENT-ALLOWANCE-10: transfer_from exceeding allowance fails & preserves state
        let fresh_exp = env.ledger().sequence() + 25;
        let approval = client.try_approve(alice, spender, &30, &fresh_exp);
        let prepared = matches!(approval, Ok(Ok(()))) && allowance()? == 30;
        let pre_ia_alice = balance(alice)?;
        let pre_ia_bob = balance(bob)?;
        let over_allow_res = client.try_transfer_from(spender, alice, bob, &31);
        let state_preserved =
            balance(alice)? == pre_ia_alice && balance(bob)? == pre_ia_bob && allowance()? == 30;
        checks.push(if prepared && contract_rejected(&over_allow_res) && state_preserved {
            HostCheckOutcome::pass(
                "SEP41-INSUFFICIENT-ALLOWANCE-10",
                "SEP-41#transfer_from",
                "transfer_from exceeding allowance rejected without mutating balances or allowance",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-INSUFFICIENT-ALLOWANCE-10",
                "SEP-41#transfer_from",
                format!(
                    "overspending allowance not properly rejected (approval={approval:?}, spend={over_allow_res:?}, rejected={}, state_preserved={state_preserved})",
                    contract_rejected(&over_allow_res)
                ),
            )
        });

        // 11. SEP41-BURN-11: burn decrements balance and emits SEP-41 burn event
        let pre_burn = balance(bob)?;
        let burn_res = client.try_burn(bob, &50);
        let burn_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += burn_events.len();
        let check11 = match burn_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-BURN-11",
                "SEP-41#burn",
                format!("burn(50) failed: {other:?}"),
            ),
            _ => {
                if balance(bob)? != pre_burn - 50 {
                    HostCheckOutcome::fail(
                        "SEP41-BURN-11",
                        "SEP-41#burn",
                        format!(
                            "burn balance mismatch: expected {}, got {}",
                            pre_burn - 50,
                            balance(bob)?
                        ),
                    )
                } else {
                    match validate_burn_event(env, &burn_events, bob, 50) {
                        Ok(ev) => HostCheckOutcome::pass(
                            "SEP41-BURN-11",
                            "SEP-41#burn",
                            format!(
                                "burn decremented holder balance and emitted valid {:?} burn event",
                                ev.format
                            ),
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-BURN-11",
                            "SEP-41#burn-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check11);

        // 12. SEP41-BURN-FROM-12: burn_from decrements balance & allowance and emits SEP-41 burn event
        let burn_exp = env.ledger().sequence() + 25;
        let approval = client.try_approve(alice, spender, &40, &burn_exp);
        let prepared = matches!(approval, Ok(Ok(()))) && allowance()? == 40;
        let pre_bf_alice = balance(alice)?;
        let bf_res = client.try_burn_from(spender, alice, &25);
        let bf_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += bf_events.len();
        let check12 = match bf_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-BURN-FROM-12",
                "SEP-41#burn_from",
                format!("burn_from(25) failed: {other:?}"),
            ),
            _ => {
                let bal_ok = pre_bf_alice.checked_sub(25) == Some(balance(alice)?);
                let allow_ok = allowance()? == 15;
                if !prepared || !bal_ok || !allow_ok {
                    HostCheckOutcome::fail(
                        "SEP41-BURN-FROM-12",
                        "SEP-41#burn_from",
                        format!("burn_from state mismatch: approval={approval:?}, bal_ok={bal_ok}, allow_ok={allow_ok}"),
                    )
                } else {
                    match validate_burn_event(env, &bf_events, alice, 25) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-BURN-FROM-12",
                            "SEP-41#burn_from",
                            "burn_from decremented balance & allowance and emitted valid burn event",
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-BURN-FROM-12",
                            "SEP-41#burn-event",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check12);

        // 13. SEP41-NEGATIVE-AMOUNT-13: Negative amounts rejected across transfer, transfer_from, burn, burn_from
        let pre_neg_a = balance(alice)?;
        let pre_neg_b = balance(bob)?;
        let pre_neg_allowance = allowance()?;
        let neg_tx = contract_rejected(&client.try_transfer(alice, bob, &-1));
        let neg_tf = contract_rejected(&client.try_transfer_from(spender, alice, bob, &-1));
        let neg_burn = contract_rejected(&client.try_burn(alice, &-1));
        let neg_bf = contract_rejected(&client.try_burn_from(spender, alice, &-1));
        let neg_state_ok = balance(alice)? == pre_neg_a
            && balance(bob)? == pre_neg_b
            && allowance()? == pre_neg_allowance;
        checks.push(if neg_tx && neg_tf && neg_burn && neg_bf && neg_state_ok {
            HostCheckOutcome::pass(
                "SEP41-NEGATIVE-AMOUNT-13",
                "SEP-41#amounts",
                "negative amounts rejected on transfer, transfer_from, burn, and burn_from without mutating balances",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-NEGATIVE-AMOUNT-13",
                "SEP-41#amounts",
                format!(
                    "negative amount rejection failed (tx={neg_tx}, tf={neg_tf}, burn={neg_burn}, bf={neg_bf}, state_ok={neg_state_ok})"
                ),
            )
        });

        // 14. SEP41-INSUFFICIENT-BALANCE-14: Over-balance transfer and burn rejected without mutating state
        let pre_ov_a = balance(alice)?;
        let pre_ov_b = balance(bob)?;
        let over_amount = pre_ov_a
            .checked_add(1)
            .ok_or("cannot construct an over-balance amount")?;
        let over_tx = contract_rejected(&client.try_transfer(alice, bob, &over_amount));
        let over_burn = contract_rejected(&client.try_burn(alice, &over_amount));
        // Approve more than alice's balance, then verify transfer_from and burn_from still fail on insufficient balance
        let big_exp = env.ledger().sequence() + 25;
        let approval = client.try_approve(alice, spender, &over_amount, &big_exp);
        let prepared = matches!(approval, Ok(Ok(()))) && allowance()? == over_amount;
        let over_tf =
            contract_rejected(&client.try_transfer_from(spender, alice, bob, &over_amount));
        let over_bf = contract_rejected(&client.try_burn_from(spender, alice, &over_amount));
        let over_state_ok =
            balance(alice)? == pre_ov_a && balance(bob)? == pre_ov_b && allowance()? == over_amount;
        checks.push(if prepared && over_tx && over_burn && over_tf && over_bf && over_state_ok {
            HostCheckOutcome::pass(
                "SEP41-INSUFFICIENT-BALANCE-14",
                "SEP-41#balances",
                "over-balance transfer, transfer_from, burn, and burn_from rejected without mutating balances or allowance",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-INSUFFICIENT-BALANCE-14",
                "SEP-41#balances",
                format!(
                    "insufficient-balance rejection failed (approval={approval:?}, tx={over_tx}, burn={over_burn}, tf={over_tf}, bf={over_bf}, state_ok={over_state_ok})"
                ),
            )
        });

        // 15. SEP41-METADATA-15: Token metadata queries return declared types (u32, String, String)
        let dec = client.try_decimals().ok().and_then(|r| r.ok());
        let name = client.try_name().ok().and_then(|r| r.ok());
        let sym = client.try_symbol().ok().and_then(|r| r.ok());
        checks.push(
            if let (Some(decimals), Some(_), Some(_)) = (dec, name, sym) {
                HostCheckOutcome::pass(
                    "SEP41-METADATA-15",
                    "SEP-41#metadata",
                    format!("decimals={decimals}, name and symbol returned String"),
                )
            } else {
                HostCheckOutcome::fail(
                    "SEP41-METADATA-15",
                    "SEP-41#metadata",
                    "decimals, name, or symbol did not return the declared type",
                )
            },
        );

        // 16. SEP41-MUXED-TRANSFER-16: MuxedAddress transfer debits sender, credits non-issuer recipient, and emits to_muxed_id
        let pre_mux_a = balance(alice)?;
        let pre_mux_b = client.try_balance(&muxed_base).ok().and_then(|r| r.ok());
        let mux_res = client.try_transfer(alice, muxed_recipient, &15);
        let mux_events = contract_events_for(env, env.events().all().events(), token_id);
        total_events += mux_events.len();
        let check16 = match mux_res {
            other if !matches!(other, Ok(Ok(()))) => HostCheckOutcome::fail(
                "SEP41-MUXED-TRANSFER-16",
                "SEP-41#transfer-muxed",
                format!("transfer to MuxedAddress failed: {other:?}"),
            ),
            _ => {
                let alice_debited = pre_mux_a.checked_sub(15) == Some(balance(alice)?);
                let recipient_ok = if !expect_muxed_recipient_credit {
                    true
                } else {
                    match pre_mux_b {
                        Some(pre_b) => pre_b.checked_add(15) == Some(balance(&muxed_base)?),
                        None => false,
                    }
                };
                if !alice_debited || !recipient_ok {
                    HostCheckOutcome::fail(
                        "SEP41-MUXED-TRANSFER-16",
                        "SEP-41#transfer-muxed",
                        "muxed transfer did not update sender/recipient balances accurately",
                    )
                } else if !expect_muxed_recipient_credit {
                    // CAP-46-6 SAC issuer transfer burns the issued asset and emits a SEP-41 burn event
                    match validate_burn_event(env, &mux_events, alice, 15) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-MUXED-TRANSFER-16",
                            "SEP-41#transfer-muxed",
                            format!(
                                "SAC accepted MuxedAddress(id={muxed_id}) transfer to issuer, debited sender, and emitted CAP-46-6 burn event"
                            ),
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-MUXED-TRANSFER-16",
                            "SEP-41#transfer-muxed",
                            reason,
                        ),
                    }
                } else {
                    match validate_transfer_event(
                        env,
                        &mux_events,
                        alice,
                        &muxed_base,
                        15,
                        Some(muxed_id),
                    ) {
                        Ok(_) => HostCheckOutcome::pass(
                            "SEP41-MUXED-TRANSFER-16",
                            "SEP-41#transfer-muxed",
                            format!(
                                "muxed transfer credited underlying address and emitted map event with to_muxed_id={muxed_id}"
                            ),
                        ),
                        Err(reason) => HostCheckOutcome::event_error(
                            "SEP41-MUXED-TRANSFER-16",
                            "SEP-41#transfer-muxed",
                            reason,
                        ),
                    }
                }
            }
        };
        checks.push(check16);

        Ok(HostConformanceReport::from_checks(
            target_name,
            "behavioral",
            checks,
            total_events,
        ))
    }

    /// Genuine authorization-enforcement suite that NEVER uses `env.mock_all_auths()`.
    ///
    /// For every mutating SEP-41 operation (`transfer`, `approve`, `transfer_from`, `burn`,
    /// `burn_from`), verifies:
    /// 1. Missing authorization (`set_auths(&[])`) is REJECTED without mutating state.
    /// 2. Wrong signer authorization is REJECTED without mutating state.
    /// 3. Exact required signer authorization (`mock_auths` for the specific call) SUCCEEDS.
    pub fn run_auth_enforcement_suite(
        env: &Env,
        target_name: &str,
        token_id: &Address,
        alice: &Address,
        bob: &Address,
        spender: &Address,
    ) -> HostConformanceReport {
        checked_host_report(target_name, "auth-enforcement", || {
            Self::execute_auth(env, target_name, token_id, alice, bob, spender)
        })
    }

    fn execute_auth(
        env: &Env,
        target_name: &str,
        token_id: &Address,
        alice: &Address,
        bob: &Address,
        spender: &Address,
    ) -> Result<HostConformanceReport, String> {
        let client = TokenClient::new(env, token_id);
        let balance = |address| read_amount("balance", client.try_balance(address));
        let allowance = || read_amount("allowance", client.try_allowance(alice, spender));
        env.set_auths(&[]);
        validate_setup(env, &client, alice, bob, spender)?;
        let state = || -> Result<_, String> { Ok((balance(alice)?, balance(bob)?, allowance()?)) };
        let mut checks = Vec::new();
        let mut total_events = 0;

        // 1. transfer auth: requires `from` (alice), rejects no-auth and wrong signer (bob)
        let pre_a = balance(alice)?;
        let pre_b = balance(bob)?;
        let before_rejections = state()?;
        env.set_auths(&[]);
        let no_auth_err = is_auth_rejection(client.try_transfer(alice, bob, &10));

        let no_auth_preserved = state()? == before_rejections;
        let wrong_signer_err = is_auth_rejection(
            client
                .mock_auths(&[MockAuth {
                    address: bob,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "transfer",
                        args: (alice, MuxedAddress::from(bob), 10i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_transfer(alice, bob, &10),
        );

        let wrong_signer_preserved = state()? == before_rejections;
        let valid_auth_ok = exact_root_auth(
            env,
            client
                .mock_auths(&[MockAuth {
                    address: alice,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "transfer",
                        args: (alice, MuxedAddress::from(bob), 10i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_transfer(alice, bob, &10),
            alice,
            token_id,
            "transfer",
            (alice, MuxedAddress::from(bob), 10i128).into_val(env),
        );
        total_events += contract_events_for(env, env.events().all().events(), token_id).len();
        let valid_auth_ok =
            valid_auth_ok && balance(alice)? == pre_a - 10 && balance(bob)? == pre_b + 10;

        checks.push(
            if no_auth_err && no_auth_preserved && wrong_signer_err && wrong_signer_preserved && valid_auth_ok {
                HostCheckOutcome::pass(
                    "SEP41-AUTH-TRANSFER-01",
                    "SEP-41#transfer-auth",
                    "transfer rejected missing auth and wrong signer, succeeded with exact owner auth",
                )
            } else {
                HostCheckOutcome::fail(
                    "SEP41-AUTH-TRANSFER-01",
                    "SEP-41#transfer-auth",
                    format!(
                        "transfer auth enforcement failed (no_auth_err={no_auth_err}, preserved={no_auth_preserved}, wrong_signer_err={wrong_signer_err}, wrong_signer_preserved={wrong_signer_preserved}, valid_auth_ok={valid_auth_ok})"
                    ),
                )
            },
        );

        // 2. approve auth: requires `from` (alice), rejects no-auth and wrong signer (spender)
        let exp = env.ledger().sequence() + 50;
        let before_rejections = state()?;
        env.set_auths(&[]);
        let no_auth_err = is_auth_rejection(client.try_approve(alice, spender, &100, &exp));
        let no_auth_preserved = state()? == before_rejections;
        let wrong_signer_err = is_auth_rejection(
            client
                .mock_auths(&[MockAuth {
                    address: spender,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "approve",
                        args: (alice, spender, 100i128, exp).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_approve(alice, spender, &100, &exp),
        );
        let wrong_signer_preserved = state()? == before_rejections;
        let valid_auth_ok = exact_root_auth(
            env,
            client
                .mock_auths(&[MockAuth {
                    address: alice,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "approve",
                        args: (alice, spender, 100i128, exp).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_approve(alice, spender, &100, &exp),
            alice,
            token_id,
            "approve",
            (alice, spender, 100i128, exp).into_val(env),
        );
        total_events += contract_events_for(env, env.events().all().events(), token_id).len();
        let valid_auth_ok = valid_auth_ok && allowance()? == 100;

        checks.push(if no_auth_err && no_auth_preserved && wrong_signer_err && wrong_signer_preserved && valid_auth_ok {
            HostCheckOutcome::pass(
                "SEP41-AUTH-APPROVE-02",
                "SEP-41#approve-auth",
                "approve rejected missing auth and wrong signer, succeeded with exact owner auth",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-AUTH-APPROVE-02",
                "SEP-41#approve-auth",
                format!(
                    "approve auth enforcement failed (no_auth_err={no_auth_err}, no_auth_preserved={no_auth_preserved}, wrong_signer_err={wrong_signer_err}, wrong_signer_preserved={wrong_signer_preserved}, valid_auth_ok={valid_auth_ok})"
                ),
            )
        });

        // 3. transfer_from auth: requires `spender`, rejects no-auth and token owner (alice)
        let pre_tf_a = balance(alice)?;
        let pre_tf_b = balance(bob)?;
        let pre_tf_allow = allowance()?;
        let before_rejections = state()?;
        env.set_auths(&[]);
        let no_auth_err = is_auth_rejection(client.try_transfer_from(spender, alice, bob, &30));
        let no_auth_preserved = state()? == before_rejections;
        let wrong_signer_err = is_auth_rejection(
            client
                .mock_auths(&[MockAuth {
                    address: alice,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "transfer_from",
                        args: (spender, alice, bob, 30i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_transfer_from(spender, alice, bob, &30),
        );
        let wrong_signer_preserved = state()? == before_rejections;
        let valid_auth_ok = exact_root_auth(
            env,
            client
                .mock_auths(&[MockAuth {
                    address: spender,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "transfer_from",
                        args: (spender, alice, bob, 30i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_transfer_from(spender, alice, bob, &30),
            spender,
            token_id,
            "transfer_from",
            (spender, alice, bob, 30i128).into_val(env),
        );
        total_events += contract_events_for(env, env.events().all().events(), token_id).len();
        let valid_auth_ok = valid_auth_ok
            && balance(alice)? == pre_tf_a - 30
            && balance(bob)? == pre_tf_b + 30
            && allowance()? == pre_tf_allow - 30;

        checks.push(if no_auth_err && no_auth_preserved && wrong_signer_err && wrong_signer_preserved && valid_auth_ok {
            HostCheckOutcome::pass(
                "SEP41-AUTH-TRANSFER-FROM-03",
                "SEP-41#transfer_from-auth",
                "transfer_from rejected missing auth and owner-instead-of-spender signer, succeeded with spender auth",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-AUTH-TRANSFER-FROM-03",
                "SEP-41#transfer_from-auth",
                format!(
                    "transfer_from auth enforcement failed (no_auth_err={no_auth_err}, no_auth_preserved={no_auth_preserved}, wrong_signer_err={wrong_signer_err}, wrong_signer_preserved={wrong_signer_preserved}, valid_auth_ok={valid_auth_ok})"
                ),
            )
        });

        // 4. burn auth: requires `from` (alice), rejects no-auth and wrong signer (bob)
        let pre_burn_a = balance(alice)?;
        let before_rejections = state()?;
        env.set_auths(&[]);
        let no_auth_err = is_auth_rejection(client.try_burn(alice, &10));
        let no_auth_preserved = state()? == before_rejections;
        let wrong_signer_err = is_auth_rejection(
            client
                .mock_auths(&[MockAuth {
                    address: bob,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "burn",
                        args: (alice, 10i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_burn(alice, &10),
        );
        let wrong_signer_preserved = state()? == before_rejections;
        let valid_auth_ok = exact_root_auth(
            env,
            client
                .mock_auths(&[MockAuth {
                    address: alice,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "burn",
                        args: (alice, 10i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_burn(alice, &10),
            alice,
            token_id,
            "burn",
            (alice, 10i128).into_val(env),
        );
        total_events += contract_events_for(env, env.events().all().events(), token_id).len();
        let valid_auth_ok = valid_auth_ok && balance(alice)? == pre_burn_a - 10;

        checks.push(if no_auth_err && no_auth_preserved && wrong_signer_err && wrong_signer_preserved && valid_auth_ok {
            HostCheckOutcome::pass(
                "SEP41-AUTH-BURN-04",
                "SEP-41#burn-auth",
                "burn rejected missing auth and wrong signer, succeeded with exact owner auth",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-AUTH-BURN-04",
                "SEP-41#burn-auth",
                format!(
                    "burn auth enforcement failed (no_auth_err={no_auth_err}, no_auth_preserved={no_auth_preserved}, wrong_signer_err={wrong_signer_err}, wrong_signer_preserved={wrong_signer_preserved}, valid_auth_ok={valid_auth_ok})"
                ),
            )
        });

        // 5. burn_from auth: requires `spender`, rejects no-auth and owner (alice)
        let pre_bf_a = balance(alice)?;
        let pre_bf_allow = allowance()?;
        let before_rejections = state()?;
        env.set_auths(&[]);
        let no_auth_err = is_auth_rejection(client.try_burn_from(spender, alice, &20));
        let no_auth_preserved = state()? == before_rejections;
        let wrong_signer_err = is_auth_rejection(
            client
                .mock_auths(&[MockAuth {
                    address: alice,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "burn_from",
                        args: (spender, alice, 20i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_burn_from(spender, alice, &20),
        );
        let wrong_signer_preserved = state()? == before_rejections;
        let valid_auth_ok = exact_root_auth(
            env,
            client
                .mock_auths(&[MockAuth {
                    address: spender,
                    invoke: &MockAuthInvoke {
                        contract: token_id,
                        fn_name: "burn_from",
                        args: (spender, alice, 20i128).into_val(env),
                        sub_invokes: &[],
                    },
                }])
                .try_burn_from(spender, alice, &20),
            spender,
            token_id,
            "burn_from",
            (spender, alice, 20i128).into_val(env),
        );
        total_events += contract_events_for(env, env.events().all().events(), token_id).len();
        let valid_auth_ok =
            valid_auth_ok && balance(alice)? == pre_bf_a - 20 && allowance()? == pre_bf_allow - 20;

        checks.push(if no_auth_err && no_auth_preserved && wrong_signer_err && wrong_signer_preserved && valid_auth_ok {
            HostCheckOutcome::pass(
                "SEP41-AUTH-BURN-FROM-05",
                "SEP-41#burn_from-auth",
                "burn_from rejected missing auth and owner-instead-of-spender signer, succeeded with spender auth",
            )
        } else {
            HostCheckOutcome::fail(
                "SEP41-AUTH-BURN-FROM-05",
                "SEP-41#burn_from-auth",
                format!(
                    "burn_from auth enforcement failed (no_auth_err={no_auth_err}, no_auth_preserved={no_auth_preserved}, wrong_signer_err={wrong_signer_err}, wrong_signer_preserved={wrong_signer_preserved}, valid_auth_ok={valid_auth_ok})"
                ),
            )
        });

        Ok(HostConformanceReport::from_checks(
            target_name,
            "auth-enforcement",
            checks,
            total_events,
        ))
    }

    /// Instantiate a real Stellar Asset Contract v2 and run the 16-check behavioral suite.
    pub fn run_against_real_sac() -> HostConformanceReport {
        let env = Env::default();
        env.mock_all_auths();
        env.ledger().with_mut(|l| l.sequence_number = 1000);

        let issuer = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(issuer);
        let token_id = sac.address();
        let admin_client = StellarAssetClient::new(&env, &token_id);

        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let spender = Address::generate(&env);
        // Use the SAC's initialized classic G... issuer account as the base for the MuxedAddress
        // because arbitrary G... accounts lack classic trustline ledger entries in the in-memory host.
        let muxed_recipient = MuxedAddress::new(sac.issuer().address(), 42_041u64);
        admin_client.mint(&alice, &1_000);

        Self::run_behavioral_suite_with_muxed(
            &env,
            "StellarAssetContract-v2",
            &token_id,
            &alice,
            &bob,
            &spender,
            &muxed_recipient,
            false,
        )
    }

    /// Run genuine authorization-enforcement checks (NO `mock_all_auths`) against a real SAC v2.
    pub fn run_auth_enforcement_against_real_sac() -> HostConformanceReport {
        let env = Env::default();
        env.ledger().with_mut(|l| l.sequence_number = 1000);

        let issuer = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(issuer.clone());
        let token_id = sac.address();
        let admin_client = StellarAssetClient::new(&env, &token_id);

        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let spender = Address::generate(&env);

        // Mint using explicit issuer auth only (never mock_all_auths)
        admin_client
            .mock_auths(&[MockAuth {
                address: &issuer,
                invoke: &MockAuthInvoke {
                    contract: &token_id,
                    fn_name: "mint",
                    args: (&alice, 1_000i128).into_val(&env),
                    sub_invokes: &[],
                },
            }])
            .mint(&alice, &1_000);

        Self::run_auth_enforcement_suite(
            &env,
            "StellarAssetContract-v2",
            &token_id,
            &alice,
            &bob,
            &spender,
        )
    }

    /// Run genuine authorization-enforcement checks (NO `mock_all_auths`) against `ReferenceSep41Token`.
    pub fn run_auth_enforcement_against_reference() -> HostConformanceReport {
        let env = Env::default();
        env.ledger().with_mut(|l| l.sequence_number = 1000);

        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let spender = Address::generate(&env);

        let ref_id = env.register(crate::fixture_tokens::ReferenceSep41Token, ());
        crate::fixture_tokens::ReferenceSep41TokenClient::new(&env, &ref_id).mint(&alice, &1_000);

        Self::run_auth_enforcement_suite(
            &env,
            "ReferenceSep41Token",
            &ref_id,
            &alice,
            &bob,
            &spender,
        )
    }

    /// Run genuine authorization-enforcement checks against `MissingAuthToken` (expected to FAIL all 5 auth checks).
    pub fn run_auth_enforcement_against_missing_auth_mutant() -> HostConformanceReport {
        let env = Env::default();
        env.ledger().with_mut(|l| l.sequence_number = 1000);

        let alice = Address::generate(&env);
        let bob = Address::generate(&env);
        let spender = Address::generate(&env);

        let bug_id = env.register(crate::fixture_tokens::MissingAuthToken, ());
        crate::fixture_tokens::MissingAuthTokenClient::new(&env, &bug_id).mint(&alice, &1_000);

        Self::run_auth_enforcement_suite(&env, "MissingAuthToken", &bug_id, &alice, &bob, &spender)
    }

    /// Execute both the conforming `ReferenceSep41Token` and isolated-defect `DefectiveSep41Token`
    /// in isolated Soroban host environments to prove falsifiable behavioral detection.
    pub fn run_comparative_reference_vs_defective() -> (HostConformanceReport, HostConformanceReport)
    {
        let env_ref = Env::default();
        env_ref.mock_all_auths();
        env_ref.ledger().with_mut(|l| l.sequence_number = 1000);
        let r_alice = Address::generate(&env_ref);
        let r_bob = Address::generate(&env_ref);
        let r_spender = Address::generate(&env_ref);
        let ref_id = env_ref.register(crate::fixture_tokens::ReferenceSep41Token, ());
        crate::fixture_tokens::ReferenceSep41TokenClient::new(&env_ref, &ref_id)
            .mint(&r_alice, &1_000);
        let ref_rep = Self::run_behavioral_suite(
            &env_ref,
            "ReferenceSep41Token",
            &ref_id,
            &r_alice,
            &r_bob,
            &r_spender,
        );

        let env_bug = Env::default();
        env_bug.mock_all_auths();
        env_bug.ledger().with_mut(|l| l.sequence_number = 1000);
        let b_alice = Address::generate(&env_bug);
        let b_bob = Address::generate(&env_bug);
        let b_spender = Address::generate(&env_bug);
        let bug_id = env_bug.register(crate::fixture_tokens::DefectiveSep41Token, ());
        crate::fixture_tokens::DefectiveSep41TokenClient::new(&env_bug, &bug_id)
            .mint(&b_alice, &1_000);
        let bug_rep = Self::run_behavioral_suite(
            &env_bug,
            "DefectiveSep41Token",
            &bug_id,
            &b_alice,
            &b_bob,
            &b_spender,
        );

        (ref_rep, bug_rep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_and_verdict_display_match_serialized_json_for_every_variant() {
        for (status, expected) in [
            (CheckStatus::Pass, "PASS"),
            (CheckStatus::Fail, "FAIL"),
            (CheckStatus::Unsupported, "UNSUPPORTED"),
            (CheckStatus::Inconclusive, "INCONCLUSIVE"),
            (CheckStatus::ExecutionError, "EXECUTION_ERROR"),
        ] {
            let json = serde_json::to_value(status).unwrap();
            assert_eq!(status.to_string(), expected);
            assert_eq!(status.to_string(), json.as_str().unwrap());
        }

        for (verdict, expected) in [
            (OverallVerdict::BehaviorPass, "BEHAVIOR_PASS"),
            (OverallVerdict::BehaviorFail, "BEHAVIOR_FAIL"),
            (OverallVerdict::PartialVerification, "PARTIAL_VERIFICATION"),
            (OverallVerdict::Inconclusive, "INCONCLUSIVE"),
            (OverallVerdict::ExecutionError, "EXECUTION_ERROR"),
        ] {
            let json = serde_json::to_value(verdict).unwrap();
            assert_eq!(verdict.to_string(), expected);
            assert_eq!(verdict.to_string(), json.as_str().unwrap());
        }
    }

    #[test]
    fn inconclusive_and_unsupported_constructors_set_all_fields() {
        let inconclusive = HostCheckOutcome::inconclusive(
            "SEP41-INCONCLUSIVE",
            "SEP-41#balance",
            "probe could not complete",
        );
        assert_eq!(inconclusive.status, CheckStatus::Inconclusive);
        assert!(!inconclusive.passed);
        assert_eq!(inconclusive.requirement_id, "SEP41-INCONCLUSIVE");
        assert_eq!(inconclusive.spec_ref, "SEP-41#balance");
        assert_eq!(inconclusive.detail, "probe could not complete");

        let unsupported = HostCheckOutcome::unsupported(
            "SEP41-UNSUPPORTED",
            "SEP-41#transfer",
            String::from("host does not support this case"),
        );
        assert_eq!(unsupported.status, CheckStatus::Unsupported);
        assert!(!unsupported.passed);
        assert_eq!(unsupported.requirement_id, "SEP41-UNSUPPORTED");
        assert_eq!(unsupported.spec_ref, "SEP-41#transfer");
        assert_eq!(unsupported.detail, "host does not support this case");
    }

    #[test]
    fn rejects_unrelated_errors_as_auth_evidence() {
        use soroban_sdk::{
            xdr::{ScErrorCode, ScErrorType},
            Error,
        };
        assert!(is_auth_rejection(Err(Ok(Error::from_type_and_code(
            ScErrorType::Auth,
            ScErrorCode::InvalidAction
        )))));
        assert!(!is_auth_rejection(Err(Ok(Error::from_contract_error(9)))));
        assert!(!is_auth_rejection(Ok(Ok(()))));
    }

    #[test]
    fn contract_rejected_accepts_contract_errors_and_traps_but_rejects_unrelated_host_errors() {
        use soroban_sdk::{
            xdr::{ScErrorCode, ScErrorType},
            ConversionError, Error, InvokeError,
        };
        assert!(contract_rejected(&Err(Ok(Error::from_contract_error(1)))));
        assert!(contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::WasmVm,
            ScErrorCode::InvalidAction
        )))));
        assert!(contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::Context,
            ScErrorCode::InvalidAction
        )))));
        assert!(contract_rejected(&Err(Err(InvokeError::Abort))));

        assert!(!contract_rejected(&Ok(Ok(()))));
        assert!(!contract_rejected(&Ok(Err(ConversionError))));
        assert!(!contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::Auth,
            ScErrorCode::InvalidAction
        )))));
        assert!(!contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::Context,
            ScErrorCode::InternalError
        )))));
        assert!(!contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::Budget,
            ScErrorCode::ExceededLimit
        )))));
        assert!(!contract_rejected(&Err(Ok(Error::from_type_and_code(
            ScErrorType::Storage,
            ScErrorCode::MissingValue
        )))));
    }

    #[test]
    fn classify_verdict_covers_empty_integrity_and_precedence_rules() {
        assert_eq!(classify_verdict(&[]), OverallVerdict::Inconclusive);

        let inconsistent_pass = HostCheckOutcome {
            requirement_id: "integrity-pass".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Pass,
            passed: false,
            detail: "passed false with Pass status".into(),
        };
        assert_eq!(
            classify_verdict(&[inconsistent_pass]),
            OverallVerdict::ExecutionError
        );

        let inconsistent_fail = HostCheckOutcome {
            requirement_id: "integrity-fail".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Fail,
            passed: true,
            detail: "passed true with Fail status".into(),
        };
        assert_eq!(
            classify_verdict(&[inconsistent_fail]),
            OverallVerdict::ExecutionError
        );

        let inconclusive = HostCheckOutcome {
            requirement_id: "inconclusive".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Inconclusive,
            passed: false,
            detail: "indeterminate".into(),
        };
        let unsupported = HostCheckOutcome {
            requirement_id: "unsupported".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Unsupported,
            passed: false,
            detail: "unsupported".into(),
        };

        assert_eq!(
            classify_verdict(&[
                HostCheckOutcome::pass("pass", "test", "ok"),
                inconclusive.clone(),
                unsupported.clone(),
                HostCheckOutcome::execution_error("error", "test", "host error"),
                HostCheckOutcome::fail("fail", "test", "failed"),
            ]),
            OverallVerdict::BehaviorFail
        );
        assert_eq!(
            classify_verdict(&[
                HostCheckOutcome::execution_error("error", "test", "host error"),
                inconclusive.clone(),
                unsupported.clone(),
            ]),
            OverallVerdict::ExecutionError
        );
        assert_eq!(
            classify_verdict(&[inconclusive, unsupported]),
            OverallVerdict::Inconclusive
        );
        assert_eq!(
            classify_verdict(&[
                HostCheckOutcome::pass("pass-1", "test", "ok"),
                HostCheckOutcome::pass("pass-2", "test", "ok"),
            ]),
            OverallVerdict::BehaviorPass
        );

        let unsupported_only = [HostCheckOutcome {
            requirement_id: "unsupported".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Unsupported,
            passed: false,
            detail: "unsupported".into(),
        }];
        assert_eq!(
            classify_verdict(&unsupported_only),
            OverallVerdict::PartialVerification
        );
    }

    #[test]
    fn all_passed_rejects_manually_tampered_passing_verdict() {
        let mut report = HostConformanceReport::from_checks(
            "test",
            "behavior",
            vec![HostCheckOutcome::pass("pass", "test", "ok")],
            0,
        );
        assert!(report.all_passed());

        report.verdict = OverallVerdict::BehaviorPass;
        report.checks = vec![HostCheckOutcome::fail("fail", "test", "failed")];
        assert!(!report.all_passed());

        report.checks = vec![HostCheckOutcome::pass("pass", "test", "ok")];
        report.verdict = OverallVerdict::BehaviorFail;
        assert!(!report.all_passed());
    }

    #[test]
    fn passed_checks_and_check_count_cover_empty_all_passing_mixed_and_malformed() {
        let empty = HostConformanceReport::from_checks("empty", "test", vec![], 0);
        assert_eq!(empty.check_count(), 0);
        assert!(empty.passed_checks().is_empty());

        let passing = HostConformanceReport::from_checks(
            "all",
            "auth",
            vec![
                HostCheckOutcome::pass("a", "test", "ok"),
                HostCheckOutcome::pass("b", "test", "ok"),
            ],
            0,
        );
        assert_eq!(passing.check_count(), 2);
        assert_eq!(passing.passed_checks().len(), 2);
        assert_eq!(passing.passed_checks().len(), passing.passed_count());

        let malformed = HostCheckOutcome {
            requirement_id: "malformed".into(),
            spec_ref: "test".into(),
            status: CheckStatus::Pass,
            passed: false,
            detail: "Pass status but passed flag is false".into(),
        };
        let mixed = HostConformanceReport::from_checks(
            "mixed",
            "behavior",
            vec![
                HostCheckOutcome::pass("pass", "test", "ok"),
                HostCheckOutcome::fail("fail", "test", "bad"),
                malformed,
            ],
            0,
        );
        assert_eq!(mixed.check_count(), 3);
        let passed = mixed.passed_checks();
        assert_eq!(passed.len(), 1);
        assert_eq!(passed[0].requirement_id, "pass");
        assert_eq!(passed.len(), mixed.passed_count());
    }

    #[test]
    fn report_count_and_summary_helpers_cover_empty_mixed_and_passing() {
        let empty = HostConformanceReport::from_checks("empty", "test", vec![], 0);
        assert_eq!(empty.passed_count(), 0);
        assert_eq!(empty.failed_count(), 0);
        assert!(empty.summary_line().contains("0/0 passed"));

        let mixed = HostConformanceReport::from_checks(
            "mixed",
            "behavior",
            vec![
                HostCheckOutcome::pass("pass", "test", "ok"),
                HostCheckOutcome::fail("fail", "test", "bad"),
            ],
            0,
        );
        assert_eq!(mixed.passed_count(), 1);
        assert_eq!(mixed.failed_count(), 1);
        assert!(mixed.summary_line().contains("mixed [behavior]"));
        assert!(mixed.summary_line().contains("1/2 passed"));

        let passing = HostConformanceReport::from_checks(
            "all",
            "auth",
            vec![
                HostCheckOutcome::pass("a", "test", "ok"),
                HostCheckOutcome::pass("b", "test", "ok"),
            ],
            0,
        );
        assert_eq!(passing.passed_count(), 2);
        assert_eq!(passing.failed_count(), 0);
        assert!(passing.summary_line().contains("2/2 passed"));
    }
}
