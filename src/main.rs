use sepcheck41::host_runner::{CheckStatus, HostConformanceReport, OverallVerdict};
use sepcheck41::{
    inspect_external_wasm_file, AcceptsPastApproveToken, AcceptsPastApproveTokenClient,
    DefectiveSep41Token, DefectiveSep41TokenClient, MapEventsReferenceToken,
    MapEventsReferenceTokenClient, MissingEventsToken, MissingEventsTokenClient,
    NegativeAmountToken, NegativeAmountTokenClient, SacParityRunner, SorobanHostRunner,
    WrongAllowanceMutationToken, WrongAllowanceMutationTokenClient, WrongBalanceMutationToken,
    WrongBalanceMutationTokenClient, WrongEventPayloadToken, WrongEventPayloadTokenClient,
};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    Address, Env,
};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

#[derive(Debug)]
struct CliOpts<'a> {
    format: &'a str,
    out_path: Option<&'a str>,
    defective: bool,
    wasm_path: Option<&'a str>,
    quiet: bool,
}

fn print_usage() {
    eprintln!(
        "Usage: sepcheck41 <command> [options]

Commands:
  verify [--wasm <file.wasm>] [--format json|markdown] [--out <file>] [--quiet|-q]
      Run the complete flagship verification experiment (controls, isolated defects,
      genuine authorization enforcement, SAC parity assertions, and optional external WASM)
  sac [--format json|markdown|sarif] [--out <file>] [--quiet|-q]
      Run 16-check live SEP-41 behavioral conformance suite against a real SAC v2
  auth [--format json|markdown|sarif] [--out <file>] [--quiet|-q]
      Run genuine authorization-enforcement suite (no mock_all_auths) against SAC v2,
      ReferenceSep41Token, and negative-control MissingAuthToken
  compare [--format json|markdown|sarif] [--out <file>] [--quiet|-q]
      Compare conforming ReferenceSep41Token vs isolated-defect DefectiveSep41Token
  parity [--defective] [--format json|markdown|sarif] [--out <file>] [--quiet|-q]
      Run dual-execution SAC v2 vs custom SEP-41 parity matrix and assert expected outcomes
  wasm <file.wasm> [--format json|markdown|sarif] [--out <file>] [--quiet|-q]
      Inspect an external .wasm binary for SEP-41 contractspecv0 signatures, exports,
      Soroban host registration, and 5 live read-only probes

Use --quiet (-q) with --out <file> to write the report to the file and suppress stdout.
Use <command> --help to see command-specific usage.
Use --version or -V to print the version.
"
    );
}

fn print_subcommand_usage(command: &str) {
    let usage = match command {
        "verify" => "Usage: sepcheck41 verify [--wasm <file.wasm>] [--format json|markdown] [--out <file>] [--quiet|-q]

Run the complete flagship verification experiment (controls, isolated defects,
genuine authorization enforcement, SAC parity assertions, and optional external WASM).

Exit codes: 0 = verification passed, 1 = verification failed or incomplete, 2 = invalid arguments or I/O error.",
        "sac" => "Usage: sepcheck41 sac [--format json|markdown|sarif] [--out <file>] [--quiet|-q]

Run the 16-check live SEP-41 behavioral conformance suite against a real SAC v2.

Exit codes: 0 = all checks passed, 1 = conformance failure, 2 = invalid arguments or I/O error.",
        "auth" => "Usage: sepcheck41 auth [--format json|markdown|sarif] [--out <file>] [--quiet|-q]

Run the genuine authorization-enforcement suite against SAC v2, ReferenceSep41Token,
and the negative-control MissingAuthToken.

Exit codes: 0 = authorization enforcement verified, 1 = verification failed, 2 = invalid arguments or I/O error.",
        "compare" => "Usage: sepcheck41 compare [--format json|markdown|sarif] [--out <file>] [--quiet|-q]

Compare conforming ReferenceSep41Token with isolated-defect DefectiveSep41Token.

Exit codes: 0 = expected divergence proven, 1 = unexpected result, 2 = invalid arguments or I/O error.",
        "parity" => "Usage: sepcheck41 parity [--defective] [--format json|markdown|sarif] [--out <file>] [--quiet|-q]

Run the dual-execution SAC v2 vs custom SEP-41 parity matrix and assert expected outcomes.

Exit codes: 0 = all assertions passed, 1 = unexpected divergence, 2 = invalid arguments or I/O error.",
        "wasm" => "Usage: sepcheck41 wasm <file.wasm> [--format json|markdown|sarif] [--out <file>] [--quiet|-q]

Inspect an external .wasm binary for SEP-41 contractspecv0 signatures, exports,
Soroban host registration, and live read-only probes.

Exit codes: 0 = interface valid, 1 = inspection did not pass, 2 = invalid arguments or I/O error.",
        _ => return,
    };
    eprintln!("{usage}");
}

fn parse_opts(
    args: &[String],
    allow_sarif: bool,
    allow_defective: bool,
    allow_wasm_opt: bool,
) -> Result<CliOpts<'_>, String> {
    let mut format = "json";
    let mut out_path = None;
    let mut defective = false;
    let mut wasm_path = None;
    let mut quiet = false;
    let mut format_seen = false;
    let mut out_seen = false;
    let mut wasm_seen = false;
    let mut defective_seen = false;
    let mut quiet_seen = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                if i + 1 >= args.len() {
                    return Err("--format requires a value".to_string());
                }
                if format_seen {
                    return Err("duplicate option: --format".to_string());
                }
                let value = args[i + 1].as_str();
                if value.trim().is_empty() || value.starts_with('-') {
                    return Err(
                        "--format requires a non-empty value not starting with '-'".to_string()
                    );
                }
                format_seen = true;
                format = value;
                i += 2;
            }
            "--out" => {
                if i + 1 >= args.len() {
                    return Err("--out requires a file path".to_string());
                }
                if out_seen {
                    return Err("duplicate option: --out".to_string());
                }
                let value = args[i + 1].as_str();
                if value.trim().is_empty() || value.starts_with('-') {
                    return Err(
                        "--out requires a non-empty file path not starting with '-'".to_string()
                    );
                }
                out_seen = true;
                out_path = Some(value);
                i += 2;
            }
            "--defective" if allow_defective => {
                if defective_seen {
                    return Err("duplicate option: --defective".to_string());
                }
                defective_seen = true;
                defective = true;
                i += 1;
            }
            "--wasm" if allow_wasm_opt => {
                if i + 1 >= args.len() {
                    return Err("--wasm requires a file path".to_string());
                }
                if wasm_seen {
                    return Err("duplicate option: --wasm".to_string());
                }
                let value = args[i + 1].as_str();
                if value.trim().is_empty() || value.starts_with('-') {
                    return Err(
                        "--wasm requires a non-empty file path not starting with '-'".to_string(),
                    );
                }
                wasm_seen = true;
                wasm_path = Some(value);
                i += 2;
            }
            "--quiet" | "-q" => {
                if quiet_seen {
                    return Err("duplicate option: --quiet".to_string());
                }
                quiet_seen = true;
                quiet = true;
                i += 1;
            }
            other => return Err(format!("unexpected option: {other}")),
        }
    }
    let valid = format == "json" || format == "markdown" || (allow_sarif && format == "sarif");
    if !valid {
        return Err(format!("unsupported format '{format}'"));
    }
    if quiet && out_path.is_none() {
        return Err("--quiet requires --out <file>".to_string());
    }
    Ok(CliOpts {
        format,
        out_path,
        defective,
        wasm_path,
        quiet,
    })
}

fn emit_output(
    rendered: Result<String, serde_json::Error>,
    out_path: Option<&str>,
    quiet: bool,
) -> Result<(), String> {
    let content = rendered.map_err(|e| format!("failed to serialize report: {e}"))?;
    if let Some(p) = out_path {
        let path = Path::new(p);
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create parent directory for {p}: {e}"))?;
        }
        fs::write(p, format!("{content}\n"))
            .map_err(|e| format!("failed to write report to {p}: {e}"))?;
    }
    if !quiet {
        use std::io::Write;
        writeln!(std::io::stdout().lock(), "{content}")
            .map_err(|e| format!("failed to write report to stdout: {e}"))?;
    }
    Ok(())
}

const AUTH_REQUIREMENTS: &[&str] = &[
    "SEP41-AUTH-TRANSFER-01",
    "SEP41-AUTH-APPROVE-02",
    "SEP41-AUTH-TRANSFER-FROM-03",
    "SEP41-AUTH-BURN-04",
    "SEP41-AUTH-BURN-FROM-05",
];

fn exact_mutant_failures(
    report: &HostConformanceReport,
    control: &HostConformanceReport,
    expected: &[&str],
) -> bool {
    let control_ids: BTreeSet<_> = control
        .checks
        .iter()
        .map(|c| c.requirement_id.as_str())
        .collect();
    let actual_ids: BTreeSet<_> = report
        .checks
        .iter()
        .map(|c| c.requirement_id.as_str())
        .collect();
    let expected_count = expected.len();
    let expected: BTreeSet<_> = expected.iter().copied().collect();
    let actual: BTreeSet<_> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .map(|c| c.requirement_id.as_str())
        .collect();
    expected.len() == expected_count
        && control_ids.len() == control.checks.len()
        && control
            .checks
            .iter()
            .all(|check| check.status == CheckStatus::Pass && check.passed)
        && !expected.is_empty()
        && control.all_passed()
        && report.verdict == OverallVerdict::BehaviorFail
        && report.suite_kind == control.suite_kind
        && actual_ids == control_ids
        && actual_ids.len() == report.checks.len()
        && report.checks.iter().all(|c| match c.status {
            CheckStatus::Pass => c.passed,
            CheckStatus::Fail => !c.passed,
            _ => false,
        })
        && actual == expected
}

fn run_isolated_mutant_check<F>(
    name: &str,
    control: &HostConformanceReport,
    expected: &[&str],
    register_and_mint: F,
) -> serde_json::Value
where
    F: FnOnce(&Env, &Address) -> Address,
{
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.sequence_number = 1000);
    let alice = Address::generate(&env);
    let bob = Address::generate(&env);
    let spender = Address::generate(&env);
    let id = register_and_mint(&env, &alice);
    let report = SorobanHostRunner::run_behavioral_suite(&env, name, &id, &alice, &bob, &spender);
    let diagnostics = report.failed_checks();
    let failed_ids: Vec<_> = diagnostics
        .iter()
        .filter(|check| check.status == CheckStatus::Fail)
        .map(|check| &check.requirement_id)
        .collect();
    serde_json::json!({
        "target_name": name,
        "expected_failed_requirements": expected,
        "actual_failed_requirements": failed_ids,
        "diagnostics": diagnostics,
        "verdict": report.verdict,
        "defect_caught": exact_mutant_failures(&report, control, expected)
    })
}

fn run_flagship_verify(opts: &CliOpts<'_>) -> ExitCode {
    // 1. Controls
    let sac_report = SorobanHostRunner::run_against_real_sac();
    let (ref_report, _) = SorobanHostRunner::run_comparative_reference_vs_defective();

    let env_map = Env::default();
    env_map.mock_all_auths();
    env_map.ledger().with_mut(|l| l.sequence_number = 1000);
    let m_alice = Address::generate(&env_map);
    let m_bob = Address::generate(&env_map);
    let m_spender = Address::generate(&env_map);
    let map_id = env_map.register(MapEventsReferenceToken, ());
    MapEventsReferenceTokenClient::new(&env_map, &map_id).mint(&m_alice, &1_000);
    let map_report = SorobanHostRunner::run_behavioral_suite(
        &env_map,
        "MapEventsReferenceToken",
        &map_id,
        &m_alice,
        &m_bob,
        &m_spender,
    );

    // 2. Isolated deliberate defects
    let mutants = vec![
        run_isolated_mutant_check(
            "DefectiveSep41Token",
            &ref_report,
            &["SEP41-ALLOWANCE-BOUNDARY-09"],
            |env, alice| {
                let id = env.register(DefectiveSep41Token, ());
                DefectiveSep41TokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "MissingEventsToken",
            &ref_report,
            &[
                "SEP41-TRANSFER-01",
                "SEP41-TRANSFER-ZERO-02",
                "SEP41-TRANSFER-SELF-03",
                "SEP41-APPROVE-04",
                "SEP41-TRANSFER-FROM-08",
                "SEP41-BURN-11",
                "SEP41-BURN-FROM-12",
                "SEP41-MUXED-TRANSFER-16",
            ],
            |env, alice| {
                let id = env.register(MissingEventsToken, ());
                MissingEventsTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "WrongEventPayloadToken",
            &ref_report,
            &[
                "SEP41-TRANSFER-01",
                "SEP41-TRANSFER-ZERO-02",
                "SEP41-TRANSFER-SELF-03",
                "SEP41-TRANSFER-FROM-08",
                "SEP41-MUXED-TRANSFER-16",
            ],
            |env, alice| {
                let id = env.register(WrongEventPayloadToken, ());
                WrongEventPayloadTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "NegativeAmountToken",
            &ref_report,
            &["SEP41-NEGATIVE-AMOUNT-13"],
            |env, alice| {
                let id = env.register(NegativeAmountToken, ());
                NegativeAmountTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "WrongBalanceMutationToken",
            &ref_report,
            &[
                "SEP41-TRANSFER-01",
                "SEP41-TRANSFER-SELF-03",
                "SEP41-MUXED-TRANSFER-16",
            ],
            |env, alice| {
                let id = env.register(WrongBalanceMutationToken, ());
                WrongBalanceMutationTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "WrongAllowanceMutationToken",
            &ref_report,
            &["SEP41-TRANSFER-FROM-08", "SEP41-ALLOWANCE-BOUNDARY-09"],
            |env, alice| {
                let id = env.register(WrongAllowanceMutationToken, ());
                WrongAllowanceMutationTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
        run_isolated_mutant_check(
            "AcceptsPastApproveToken",
            &ref_report,
            &["SEP41-APPROVE-PAST-LEDGER-06"],
            |env, alice| {
                let id = env.register(AcceptsPastApproveToken, ());
                AcceptsPastApproveTokenClient::new(env, &id).mint(alice, &1_000);
                id
            },
        ),
    ];

    // 3. Genuine authorization enforcement (NO mock_all_auths)
    let auth_sac = SorobanHostRunner::run_auth_enforcement_against_real_sac();
    let auth_ref = SorobanHostRunner::run_auth_enforcement_against_reference();
    let auth_missing = SorobanHostRunner::run_auth_enforcement_against_missing_auth_mutant();

    // 4. SAC parity (positive + negative)
    let parity_ref = SacParityRunner::run_real_sac_parity_matrix();
    let parity_def = SacParityRunner::run_sac_parity_against_defective();

    // 5. Optional external WASM inspection
    let wasm_report = if let Some(p) = opts.wasm_path {
        match inspect_external_wasm_file(Path::new(p)) {
            Ok(r) => Some(r),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let controls_ok = sac_report.all_passed() && ref_report.all_passed() && map_report.all_passed();
    let defects_caught = mutants
        .iter()
        .filter(|m| m["defect_caught"] == true)
        .count();
    let defect_count = mutants.len();
    let defects_ok = mutants
        .iter()
        .all(|m| m["defect_caught"].as_bool() == Some(true));
    let auth_ok =
        auth_sac.all_passed() && exact_mutant_failures(&auth_missing, &auth_ref, AUTH_REQUIREMENTS);
    let parity_ok = parity_ref.all_assertions_passed()
        && matches!(parity_def.unexpected_failures().as_slice(), [entry] if
            entry.scenario == "allowance_expiry_enforcement"
                && entry.status == sepcheck41::ParityStatus::UnexpectedDivergence
                && entry.sac_outcome == sepcheck41::ParityExecutionOutcome::Succeeded
                && matches!(&entry.custom_outcome,
                    sepcheck41::ParityExecutionOutcome::ExpiredAllowanceSpent {
                        expiration_ledger, spend_ledger, reported_allowance: 90, amount: 10,
                        sender_before, sender_after, recipient_before, recipient_after,
                    } if expiration_ledger.checked_add(1) == Some(*spend_ledger)
                        && sender_before.checked_sub(10) == Some(*sender_after)
                        && recipient_before.checked_add(10) == Some(*recipient_after)));
    let wasm_ok = wasm_report
        .as_ref()
        .map(|r| r.passed_interface_check())
        .unwrap_or(true);
    let overall_passed = controls_ok && defects_ok && auth_ok && parity_ok && wasm_ok;

    let payload = serde_json::json!({
        "tool": "sepcheck41",
        "version": env!("CARGO_PKG_VERSION"),
        "overall_passed": overall_passed,
        "summary": {
            "controls_passed": controls_ok,
            "isolated_defects_caught": defects_ok,
            "authorization_enforcement_verified": auth_ok,
            "sac_parity_verified": parity_ok,
            "external_wasm_interface_verified": wasm_report.as_ref().map(|r| r.passed_interface_check())
        },
        "controls": {
            "sac_v2": sac_report,
            "reference_vec_events": ref_report,
            "reference_map_events": map_report
        },
        "isolated_defects": mutants,
        "authorization": {
            "sac_v2": auth_sac,
            "reference": auth_ref,
            "missing_auth_mutant": auth_missing
        },
        "parity": {
            "reference_vs_sac": parity_ref,
            "defective_vs_sac": parity_def
        },
        "external_wasm": wasm_report
    });

    let rendered = if opts.format == "markdown" {
        Ok(format!(
            "# sepcheck41 Flagship Verification Report\n\n- **Overall Passed:** {}\n- **Controls (SAC v2, Ref Vec, Ref Map):** {}\n- **Behavioral Negative Controls Matched ({}/{}):** {}\n- **Genuine Authorization Enforcement (SAC, Ref, MissingAuth mutant):** {}\n- **SAC Parity (Reference PASS + Defective FAIL):** {}\n- **External WASM:** {}\n",
            overall_passed,
            controls_ok,
            defects_caught,
            defect_count,
            defects_ok,
            auth_ok,
            parity_ok,
            wasm_report
                .as_ref()
                .map(|r| format!("{:?} (sha256={})", r.verdict, r.wasm_sha256))
                .unwrap_or_else(|| "not supplied".to_string())
        ))
    } else {
        serde_json::to_string_pretty(&payload)
    };

    if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }

    if overall_passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("sepcheck41 {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let command = args[0].as_str();
    if matches!(
        command,
        "verify" | "sac" | "auth" | "compare" | "parity" | "wasm"
    ) && args[1..].iter().any(|a| a == "--help" || a == "-h")
    {
        print_subcommand_usage(command);
        return ExitCode::SUCCESS;
    }

    match command {
        "verify" => {
            let opts = match parse_opts(&args[1..], false, false, true) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            run_flagship_verify(&opts)
        }
        "sac" => {
            let opts = match parse_opts(&args[1..], true, false, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let report = SorobanHostRunner::run_against_real_sac();
            let rendered = match opts.format {
                "markdown" => Ok(report.to_markdown()),
                "sarif" => report.to_sarif(),
                _ => report.to_json(),
            };
            if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
            if report.all_passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "auth" => {
            let opts = match parse_opts(&args[1..], true, false, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let sac_auth = SorobanHostRunner::run_auth_enforcement_against_real_sac();
            let ref_auth = SorobanHostRunner::run_auth_enforcement_against_reference();
            let missing_auth =
                SorobanHostRunner::run_auth_enforcement_against_missing_auth_mutant();
            let passed = sac_auth.all_passed()
                && exact_mutant_failures(&missing_auth, &ref_auth, AUTH_REQUIREMENTS);
            let rendered = match opts.format {
                "markdown" => Ok(format!(
                    "{}\n---\n\n{}\n---\n\n{}",
                    sac_auth.to_markdown(),
                    ref_auth.to_markdown(),
                    missing_auth.to_markdown()
                )),
                "sarif" => missing_auth.to_sarif(),
                _ => serde_json::to_string_pretty(&serde_json::json!({
                    "sac_v2": sac_auth,
                    "reference": ref_auth,
                    "missing_auth_mutant": missing_auth,
                    "auth_enforcement_proven": passed
                })),
            };
            if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "compare" => {
            let opts = match parse_opts(&args[1..], true, false, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let (ref_report, def_report) =
                SorobanHostRunner::run_comparative_reference_vs_defective();
            let rendered = match opts.format {
                "markdown" => Ok(format!(
                    "{}\n---\n\n{}",
                    ref_report.to_markdown(),
                    def_report.to_markdown()
                )),
                "sarif" => def_report.to_sarif(),
                _ => {
                    let combined = serde_json::json!({
                        "reference": ref_report,
                        "defective": def_report,
                        "falsifiable_divergence_proven": exact_mutant_failures(&def_report, &ref_report, &["SEP41-ALLOWANCE-BOUNDARY-09"])
                    });
                    serde_json::to_string_pretty(&combined)
                }
            };
            if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
            if exact_mutant_failures(&def_report, &ref_report, &["SEP41-ALLOWANCE-BOUNDARY-09"]) {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "parity" => {
            let opts = match parse_opts(&args[1..], true, true, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let matrix = if opts.defective {
                SacParityRunner::run_sac_parity_against_defective()
            } else {
                SacParityRunner::run_real_sac_parity_matrix()
            };
            let rendered = match opts.format {
                "markdown" => Ok(matrix.to_markdown()),
                "sarif" => matrix.to_sarif(),
                _ => matrix.to_json(),
            };
            if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
            if matrix.all_assertions_passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        "wasm" => {
            if args.len() < 2 {
                eprintln!("error: wasm subcommand requires <file.wasm>");
                return ExitCode::from(2);
            }
            let wasm_path = Path::new(&args[1]);
            let opts = match parse_opts(&args[2..], true, false, false) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match inspect_external_wasm_file(wasm_path) {
                Ok(report) => {
                    let rendered = match opts.format {
                        "markdown" => Ok(report.to_markdown()),
                        "sarif" => report.to_sarif(),
                        _ => report.to_json(),
                    };
                    if let Err(e) = emit_output(rendered, opts.out_path, opts.quiet) {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                    if report.passed_interface_check() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(2)
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod mutant_tests {
    use super::*;
    use sepcheck41::host_runner::HostCheckOutcome;
    #[test]
    fn requires_exact_and_complete_mutant_results() {
        let pass = |id| HostCheckOutcome::pass(id, "", "");
        let fail = |id| HostCheckOutcome::fail(id, "", "");
        let report = |checks| HostConformanceReport::from_checks("fixture", "behavior", checks, 0);
        let control = report(vec![pass("a"), pass("b")]);
        let check = |checks| exact_mutant_failures(&report(checks), &control, &["a"]);
        assert!(check(vec![fail("a"), pass("b")]));
        assert!(!check(vec![fail("a"), fail("b")]));
        assert!(!check(vec![pass("a"), pass("b")]));
        assert!(!check(vec![pass("a"), fail("b")]));
        assert!(!check(vec![fail("a")]));
        assert!(!check(vec![fail("a"), pass("a")]));
        let mut malformed = fail("a");
        malformed.passed = true;
        assert!(!check(vec![malformed, pass("b")]));
    }
}

#[cfg(test)]
mod cli_opt_tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parse_opts_uses_defaults() {
        let opts = parse_opts(&[], true, true, true).unwrap();
        assert_eq!(opts.format, "json");
        assert_eq!(opts.out_path, None);
        assert!(!opts.defective);
        assert_eq!(opts.wasm_path, None);
        assert!(!opts.quiet);
    }

    #[test]
    fn parse_opts_rejects_missing_option_values() {
        let format_err = parse_opts(&args(&["--format"]), true, true, true).unwrap_err();
        assert_eq!(format_err, "--format requires a value");
        let out_err = parse_opts(&args(&["--out"]), true, true, true).unwrap_err();
        assert_eq!(out_err, "--out requires a file path");
        let wasm_err = parse_opts(&args(&["--wasm"]), true, true, true).unwrap_err();
        assert_eq!(wasm_err, "--wasm requires a file path");
    }

    #[test]
    fn parse_opts_rejects_disallowed_options() {
        let sarif_err = parse_opts(&args(&["--format", "sarif"]), false, true, true).unwrap_err();
        assert_eq!(sarif_err, "unsupported format 'sarif'");
        let defective_err = parse_opts(&args(&["--defective"]), true, false, true).unwrap_err();
        assert_eq!(defective_err, "unexpected option: --defective");
        let wasm_err = parse_opts(&args(&["--wasm", "token.wasm"]), true, true, false).unwrap_err();
        assert_eq!(wasm_err, "unexpected option: --wasm");
        let unknown_err = parse_opts(&args(&["--bogus"]), true, true, true).unwrap_err();
        assert_eq!(unknown_err, "unexpected option: --bogus");
    }

    #[test]
    fn parse_opts_accepts_quiet_with_out_and_rejects_it_without_out() {
        let quiet_args = args(&["--out", "report.json", "--quiet"]);
        let opts = parse_opts(&quiet_args, true, true, true).unwrap();
        assert_eq!(opts.out_path, Some("report.json"));
        assert!(opts.quiet);

        let short_args = args(&["--out", "report.json", "-q"]);
        let short = parse_opts(&short_args, true, true, true).unwrap();
        assert!(short.quiet);

        let err = parse_opts(&args(&["--quiet"]), true, true, true).unwrap_err();
        assert_eq!(err, "--quiet requires --out <file>");
    }

    #[test]
    fn parse_opts_rejects_duplicates_and_invalid_values() {
        assert_eq!(
            parse_opts(
                &args(&["--format", "json", "--format", "markdown"]),
                true,
                true,
                true
            )
            .unwrap_err(),
            "duplicate option: --format"
        );
        assert_eq!(
            parse_opts(
                &args(&["--out", "a.json", "--out", "b.json"]),
                true,
                true,
                true
            )
            .unwrap_err(),
            "duplicate option: --out"
        );
        assert_eq!(
            parse_opts(
                &args(&["--wasm", "a.wasm", "--wasm", "b.wasm"]),
                true,
                true,
                true
            )
            .unwrap_err(),
            "duplicate option: --wasm"
        );
        assert_eq!(
            parse_opts(&args(&["--defective", "--defective"]), true, true, true).unwrap_err(),
            "duplicate option: --defective"
        );
        assert!(parse_opts(&args(&["--format", ""]), true, true, true).is_err());
        assert!(parse_opts(&args(&["--out", "--format"]), true, true, true).is_err());
        assert!(parse_opts(&args(&["--wasm", "-token.wasm"]), true, true, true).is_err());
    }

    #[test]
    fn parse_opts_accepts_single_valid_option_occurrences() {
        let argv = args(&[
            "--format",
            "markdown",
            "--out",
            "report.json",
            "--wasm",
            "token.wasm",
            "--defective",
        ]);
        let opts = parse_opts(&argv, true, true, true).unwrap();
        assert_eq!(opts.format, "markdown");
        assert_eq!(opts.out_path, Some("report.json"));
        assert_eq!(opts.wasm_path, Some("token.wasm"));
        assert!(opts.defective);
    }

    #[test]
    fn quiet_duplicate_flags_are_rejected() {
        let err = parse_opts(&args(&["--quiet", "--quiet"]), true, true, true).unwrap_err();
        assert_eq!(err, "duplicate option: --quiet");
        let err = parse_opts(&args(&["-q", "-q"]), true, true, true).unwrap_err();
        assert_eq!(err, "duplicate option: --quiet");
        let err = parse_opts(&args(&["-q", "--quiet"]), true, true, true).unwrap_err();
        assert_eq!(err, "duplicate option: --quiet");
    }
}
