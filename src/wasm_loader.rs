use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soroban_sdk::{
    testutils::{Address as _, Ledger},
    token::Client as TokenClient,
    xdr::{Limited, Limits, ReadXdr, ScSpecEntry, ScSpecFunctionV0, ScSpecTypeDef},
    Address, Env,
};
use std::fs;
use std::io::Cursor;
use std::path::Path;

use wasmparser::{ExternalKind, Parser, Payload, ValType, Validator};

use ScSpecTypeDef::{Address as SpecAddress, MuxedAddress, String as SpecString, I128, U32};

// SEP-0041 v0.5.2, using the SDK's empty output vector for Rust `()`.
const SEP41_SIGNATURES: &[(&str, &[ScSpecTypeDef], &[ScSpecTypeDef])] = &[
    ("allowance", &[SpecAddress, SpecAddress], &[I128]),
    ("approve", &[SpecAddress, SpecAddress, I128, U32], &[]),
    ("balance", &[SpecAddress], &[I128]),
    ("transfer", &[SpecAddress, MuxedAddress, I128], &[]),
    (
        "transfer_from",
        &[SpecAddress, SpecAddress, SpecAddress, I128],
        &[],
    ),
    ("burn", &[SpecAddress, I128], &[]),
    ("burn_from", &[SpecAddress, SpecAddress, I128], &[]),
    ("decimals", &[], &[U32]),
    ("name", &[], &[SpecString]),
    ("symbol", &[], &[SpecString]),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WasmVerificationVerdict {
    /// Valid WASM, `contractspecv0` parsed with valid SEP-41 function signatures/arities,
    /// all 10 required exports, registered in Soroban host, and 5/5 read probes passed.
    /// Does NOT imply full stateful behavioral conformance.
    InterfaceValid,
    /// Invalid WASM header, missing `contractspecv0`, missing required SEP-41 exports,
    /// or incompatible `contractspecv0` function signatures/arities.
    InterfaceInvalid,
    /// Valid interface metadata and host registration succeeded, but one or more live
    /// read probes failed (e.g. contract requires initialization/constructor setup).
    PartialVerification,
    /// Valid WASM/exports, but host registration could not be completed without constructor args.
    Inconclusive,
    /// Soroban host rejected module registration or panicked unexpectedly.
    ExecutionError,
}

impl std::fmt::Display for WasmVerificationVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InterfaceValid => "INTERFACE_VALID",
            Self::InterfaceInvalid => "INTERFACE_INVALID",
            Self::PartialVerification => "PARTIAL_VERIFICATION",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::ExecutionError => "EXECUTION_ERROR",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSpecFunction {
    pub name: String,
    pub input_count: usize,
    pub input_types: Vec<String>,
    pub output_types: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveReadProbeResult {
    pub probe: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmInspectionReport {
    pub path: String,
    pub byte_size: usize,
    pub wasm_sha256: String,
    pub verdict: WasmVerificationVerdict,
    pub scope_note: String,
    pub valid_wasm_header: bool,
    pub wasm_validation_error: Option<String>,
    pub constructor_input_types: Vec<String>,
    pub has_contract_spec: bool,
    pub contract_spec_parsed: bool,
    pub spec_functions: Vec<ParsedSpecFunction>,
    pub spec_signature_errors: Vec<String>,
    pub exported_functions: Vec<String>,
    pub missing_sep41_exports: Vec<String>,
    pub host_registered: bool,
    pub host_registration_error: Option<String>,
    pub live_decimals_probe: Option<u32>,
    pub live_read_probes: Vec<LiveReadProbeResult>,
    pub live_read_probes_passed: usize,
    pub live_read_probes_total: usize,
}

impl WasmInspectionReport {
    /// Strict interface-probe gate: returns true ONLY when verdict is `InterfaceValid`
    /// (valid WASM header, valid `contractspecv0` signatures, all 10 SEP-41 exports,
    /// Soroban host registration, AND 5/5 live read probes).
    /// Passing this gate does NOT prove full stateful SEP-41 behavioral conformance.
    pub fn passed_interface_check(&self) -> bool {
        self.verdict == WasmVerificationVerdict::InterfaceValid
    }

    pub fn failed_probes(&self) -> Vec<&LiveReadProbeResult> {
        self.live_read_probes
            .iter()
            .filter(|probe| !probe.passed)
            .collect()
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Export interface inspection findings as SARIF 2.1.0.
    pub fn to_sarif(&self) -> Result<String, serde_json::Error> {
        const VALIDATION: &str = "SEP41-WASM-VALIDATION";
        const EXPORT: &str = "SEP41-WASM-MISSING-EXPORT";
        const SIGNATURE: &str = "SEP41-WASM-SIGNATURE";
        const REGISTRATION: &str = "SEP41-WASM-HOST-REGISTRATION";
        const PROBE: &str = "SEP41-WASM-LIVE-PROBE";
        let rules = [
            (VALIDATION, "WebAssembly module validation"),
            (EXPORT, "Required SEP-41 function exports"),
            (SIGNATURE, "SEP-41 contractspecv0 and WASM ABI signatures"),
            (REGISTRATION, "Soroban host registration"),
            (PROBE, "Live read probe"),
        ]
        .into_iter()
        .map(|(id, description)| {
            serde_json::json!({ "id": id, "shortDescription": { "text": description } })
        })
        .collect();

        let mut results = Vec::new();
        let mut finding = |rule_id: &str, level: &str, detail: &str| {
            results.push(serde_json::json!({
                "ruleId": rule_id,
                "level": level,
                "message": { "text": format!("{}: {detail}", self.path) }
            }));
        };
        if let Some(error) = &self.wasm_validation_error {
            finding(VALIDATION, "error", error);
        }
        for export in &self.missing_sep41_exports {
            finding(EXPORT, "error", &format!("Missing SEP-41 export: {export}"));
        }
        for error in &self.spec_signature_errors {
            finding(SIGNATURE, "error", error);
        }
        if let Some(error) = &self.host_registration_error {
            let level = if self.verdict == WasmVerificationVerdict::Inconclusive {
                "warning"
            } else {
                "error"
            };
            finding(REGISTRATION, level, error);
        }
        for probe in self.live_read_probes.iter().filter(|probe| !probe.passed) {
            finding(
                PROBE,
                "error",
                &format!("{}: {}", probe.probe, probe.detail),
            );
        }
        crate::sarif::render(rules, results)
    }

    pub fn to_markdown(&self) -> String {
        let mut out = format!(
            "# SEP-41 External WASM Inspection: {}\n\n- **Verdict:** `{:?}`\n- **SHA-256:** `{}`\n- **Size:** {} bytes\n- **Valid WASM Header:** {}\n- **WASM Validation Error:** {}\n- **Has `contractspecv0`:** {} (parsed: {})\n- **Registered in Soroban Host:** {}\n- **Registration Detail:** {}\n- **Constructor Arguments:** {:?}\n- **Live Read Probes Passed:** {}/{}\n- **Missing SEP-41 Exports:** {}\n- **Spec Signature Errors:** {}\n- **Scope Note:** {}\n",
            self.path,
            self.verdict,
            self.wasm_sha256,
            self.byte_size,
            self.valid_wasm_header,
            self.wasm_validation_error.as_deref().unwrap_or("none"),
            self.has_contract_spec,
            self.contract_spec_parsed,
            self.host_registered,
            self.host_registration_error.as_deref().unwrap_or("none"),
            self.constructor_input_types,
            self.live_read_probes_passed,
            self.live_read_probes_total,
            if self.missing_sep41_exports.is_empty() {
                "none".to_string()
            } else {
                self.missing_sep41_exports.join(", ")
            },
            if self.spec_signature_errors.is_empty() {
                "none".to_string()
            } else {
                self.spec_signature_errors.join("; ")
            },
            self.scope_note
        );
        if !self.live_read_probes.is_empty() {
            out.push_str("\n| Probe | Status | Detail |\n| :--- | :---: | :--- |\n");
            for probe in &self.live_read_probes {
                out.push_str(&format!(
                    "| `{}` | `{}` | {} |\n",
                    probe.probe,
                    if probe.passed { "PASS" } else { "FAIL" },
                    probe.detail
                ));
            }
        }
        out
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn type_label(t: &ScSpecTypeDef) -> String {
    format!("{t:?}")
}

fn parse_contractspec_v0(payload: &[u8]) -> Result<Vec<ScSpecFunctionV0>, String> {
    let mut cursor = Cursor::new(payload);
    let mut funcs = Vec::new();
    while (cursor.position() as usize) < payload.len() {
        let mut limited = Limited::new(
            &mut cursor,
            Limits {
                depth: 64,
                len: payload.len(),
            },
        );
        let entry = ScSpecEntry::read_xdr(&mut limited)
            .map_err(|e| format!("failed to decode contractspecv0 XDR: {e}"))?;
        if let ScSpecEntry::FunctionV0(f) = entry {
            funcs.push(f);
        }
    }
    Ok(funcs)
}

fn validate_sep41_spec_signatures(funcs: &[ScSpecFunctionV0]) -> Vec<String> {
    let mut errors = Vec::new();
    for &(name, expected_inputs, expected_outputs) in SEP41_SIGNATURES {
        let mut definitions = funcs
            .iter()
            .filter(|f| f.name.to_utf8_string_lossy() == name);
        let Some(function) = definitions.next() else {
            errors.push(format!("missing '{name}' in contractspecv0"));
            continue;
        };
        if definitions.next().is_some() {
            errors.push(format!("duplicate '{name}' in contractspecv0"));
        }
        let inputs: Vec<_> = function.inputs.iter().map(|input| &input.type_).collect();
        if !inputs.iter().copied().eq(expected_inputs) {
            errors.push(format!(
                "'{name}' inputs {inputs:?}, expected {expected_inputs:?}"
            ));
        }
        if function.outputs.as_slice() != expected_outputs {
            errors.push(format!(
                "'{name}' outputs {:?}, expected {expected_outputs:?}",
                function.outputs.as_slice()
            ));
        }
    }
    errors
}

/// Classify an external WASM inspection result into an explicit, honest verdict category.
#[allow(clippy::too_many_arguments)]
pub fn classify_wasm_verdict(
    valid_wasm_header: bool,
    has_contract_spec: bool,
    contract_spec_parsed: bool,
    missing_sep41_exports: &[String],
    spec_signature_errors: &[String],
    host_registered: bool,
    has_constructor: bool,
    live_read_probes_passed: usize,
    live_read_probes_total: usize,
) -> WasmVerificationVerdict {
    if !valid_wasm_header
        || !has_contract_spec
        || !contract_spec_parsed
        || !missing_sep41_exports.is_empty()
        || !spec_signature_errors.is_empty()
    {
        return WasmVerificationVerdict::InterfaceInvalid;
    }
    if !host_registered {
        return if has_constructor {
            WasmVerificationVerdict::Inconclusive
        } else {
            WasmVerificationVerdict::ExecutionError
        };
    }
    if live_read_probes_total == 5 && live_read_probes_passed == live_read_probes_total {
        WasmVerificationVerdict::InterfaceValid
    } else {
        WasmVerificationVerdict::PartialVerification
    }
}

/// Inspect an external `.wasm` binary from disk: validate WASM header/sections,
/// decode `contractspecv0` XDR signatures, check SEP-41 exported functions,
/// register inside `soroban_sdk::Env`, and run 5 live read-only probes.
pub fn inspect_external_wasm_file(path: &Path) -> Result<WasmInspectionReport, String> {
    let wasm_bytes = fs::read(path)
        .map_err(|e| format!("failed to read wasm file {}: {}", path.display(), e))?;
    Ok(inspect_external_wasm_bytes(
        &path.display().to_string(),
        &wasm_bytes,
    ))
}

pub fn inspect_external_wasm_bytes(label: &str, wasm_bytes: &[u8]) -> WasmInspectionReport {
    let wasm_sha256 = sha256_hex(wasm_bytes);
    let scope_note = "External WASM inspection verifies WASM validity, contractspecv0 SEP-41 signatures, required exports and their WASM ABI, Soroban host registration, and 5 read-only probes (decimals, name, symbol, balance, allowance). It does NOT verify stateful mutation conformance for arbitrary uninitialized WASMs.".to_string();

    let valid_wasm_header = wasm_bytes.starts_with(b"\0asm\x01\0\0\0");
    let mut report = WasmInspectionReport {
        path: label.to_string(),
        byte_size: wasm_bytes.len(),
        wasm_sha256,
        verdict: WasmVerificationVerdict::InterfaceInvalid,
        scope_note,
        valid_wasm_header,
        wasm_validation_error: None,
        constructor_input_types: Vec::new(),
        has_contract_spec: false,
        contract_spec_parsed: false,
        spec_functions: Vec::new(),
        spec_signature_errors: Vec::new(),
        exported_functions: Vec::new(),
        missing_sep41_exports: Vec::new(),
        host_registered: false,
        host_registration_error: None,
        live_decimals_probe: None,
        live_read_probes: Vec::new(),
        live_read_probes_passed: 0,
        live_read_probes_total: 5,
    };
    let mut functions = Vec::new();
    let mut exports_by_name = std::collections::BTreeMap::new();
    let sections = Parser::new(0)
        .parse_all(wasm_bytes)
        .try_for_each(|section| {
            match section? {
                Payload::CustomSection(section) if section.name() == "contractspecv0" => {
                    report.has_contract_spec = true;
                    match parse_contractspec_v0(section.data()) {
                        Ok(entries) => functions.extend(entries),
                        Err(error) => report.spec_signature_errors.push(error),
                    }
                }
                Payload::ExportSection(exports) => {
                    for export in exports {
                        let export = export?;
                        if export.kind == ExternalKind::Func {
                            report.exported_functions.push(export.name.to_owned());
                            exports_by_name.insert(export.name.to_owned(), export.index);
                        }
                    }
                }
                _ => {}
            }
            Ok::<_, wasmparser::BinaryReaderError>(())
        });
    let module_types = if !valid_wasm_header {
        report.wasm_validation_error = Some("invalid WebAssembly magic/version header".into());
        None
    } else {
        match sections.and_then(|()| Validator::new().validate_all(wasm_bytes)) {
            Ok(types) => Some(types),
            Err(error) => {
                report.wasm_validation_error = Some(error.to_string());
                None
            }
        }
    };
    report.missing_sep41_exports = SEP41_SIGNATURES
        .iter()
        .map(|&(name, _, _)| name)
        .filter(|name| {
            !report
                .exported_functions
                .iter()
                .any(|export| export == name)
        })
        .map(str::to_owned)
        .collect();
    report.contract_spec_parsed =
        report.has_contract_spec && report.spec_signature_errors.is_empty();
    if report.contract_spec_parsed {
        report.spec_signature_errors = validate_sep41_spec_signatures(&functions);
        report.spec_functions = functions
            .iter()
            .map(|f| ParsedSpecFunction {
                name: f.name.to_utf8_string_lossy(),
                input_count: f.inputs.len(),
                input_types: f.inputs.iter().map(|i| type_label(&i.type_)).collect(),
                output_types: f.outputs.iter().map(type_label).collect(),
            })
            .collect();
        if let Some(constructor) = report
            .spec_functions
            .iter()
            .find(|f| f.name == "__constructor")
        {
            report.constructor_input_types = constructor.input_types.clone();
        }
    } else if !report.has_contract_spec {
        report
            .spec_signature_errors
            .push("missing contractspecv0 custom section".into());
    }
    if let Some(types) = module_types {
        let expected_exports = SEP41_SIGNATURES
            .iter()
            .map(|(name, inputs, _)| (*name, inputs.len()));
        for (name, arity) in expected_exports {
            let Some(&index) = exports_by_name.get(name) else {
                continue;
            };
            let function = types
                .get(types.core_function_at(index))
                .unwrap()
                .unwrap_func();
            // The host ABI encodes each Soroban value as a single i64, including Void.
            if function.params() != &[ValType::I64; 4][..arity]
                || function.results() != [ValType::I64]
            {
                report.spec_signature_errors.push(format!(
                    "{name}: exported WASM function must take {arity} i64 values and return one i64"
                ));
            }
        }
    }
    if report.wasm_validation_error.is_some()
        || !report.spec_signature_errors.is_empty()
        || !report.missing_sep41_exports.is_empty()
    {
        return report;
    }
    if !report.constructor_input_types.is_empty() {
        report.verdict = WasmVerificationVerdict::Inconclusive;
        report.host_registration_error =
            Some("constructor arguments required; host registration was skipped".into());
        return report;
    }

    let reg_result = std::panic::catch_unwind(|| {
        let env = Env::default();
        env.ledger().with_mut(|l| l.sequence_number = 1000);
        let contract_id: Address = env.register(wasm_bytes, ());
        let client = TokenClient::new(&env, &contract_id);
        let probe_a = Address::generate(&env);
        let probe_b = Address::generate(&env);

        let mut probes = Vec::with_capacity(5);
        let decimals = client.try_decimals().ok().and_then(|res| res.ok());
        probes.push(LiveReadProbeResult {
            probe: "decimals".to_string(),
            passed: decimals.is_some(),
            detail: match decimals {
                Some(d) => format!("returned {d}"),
                None => "call failed or contract uninitialized".to_string(),
            },
        });

        let name_ok = client.try_name().ok().and_then(|r| r.ok()).is_some();
        probes.push(LiveReadProbeResult {
            probe: "name".to_string(),
            passed: name_ok,
            detail: if name_ok {
                "returned String".to_string()
            } else {
                "call failed or contract uninitialized".to_string()
            },
        });

        let sym_ok = client.try_symbol().ok().and_then(|r| r.ok()).is_some();
        probes.push(LiveReadProbeResult {
            probe: "symbol".to_string(),
            passed: sym_ok,
            detail: if sym_ok {
                "returned String".to_string()
            } else {
                "call failed or contract uninitialized".to_string()
            },
        });

        let bal_res = client.try_balance(&probe_a).ok().and_then(|r| r.ok());
        probes.push(LiveReadProbeResult {
            probe: "balance".to_string(),
            passed: bal_res.is_some(),
            detail: match bal_res {
                Some(b) => format!("returned {b}"),
                None => "call failed".to_string(),
            },
        });

        let allow_res = client
            .try_allowance(&probe_a, &probe_b)
            .ok()
            .and_then(|r| r.ok());
        probes.push(LiveReadProbeResult {
            probe: "allowance".to_string(),
            passed: allow_res.is_some(),
            detail: match allow_res {
                Some(a) => format!("returned {a}"),
                None => "call failed".to_string(),
            },
        });

        let passed = probes.iter().filter(|p| p.passed).count();
        (decimals, probes, passed)
    });

    match reg_result {
        Ok((decimals, probes, passed)) => {
            report.host_registered = true;
            report.live_decimals_probe = decimals;
            report.live_read_probes = probes;
            report.live_read_probes_passed = passed;
        }
        Err(error) => {
            let detail = error
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| error.downcast_ref::<&str>().copied())
                .unwrap_or("Soroban host rejected registration or could not execute a read probe");
            report.host_registration_error = Some(detail.to_owned());
        }
    }
    report.verdict = classify_wasm_verdict(
        report.valid_wasm_header,
        report.has_contract_spec,
        report.contract_spec_parsed,
        &report.missing_sep41_exports,
        &report.spec_signature_errors,
        report.host_registered,
        false,
        report.live_read_probes_passed,
        report.live_read_probes_total,
    );
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_display_matches_serialized_json_for_every_variant() {
        for verdict in [
            WasmVerificationVerdict::InterfaceValid,
            WasmVerificationVerdict::InterfaceInvalid,
            WasmVerificationVerdict::PartialVerification,
            WasmVerificationVerdict::Inconclusive,
            WasmVerificationVerdict::ExecutionError,
        ] {
            let json = serde_json::to_value(verdict).unwrap();
            assert_eq!(verdict.to_string(), json.as_str().unwrap());
        }
    }

    #[test]
    fn wasm_sarif_reports_valid_and_malformed_modules() {
        let valid = inspect_external_wasm_bytes(
            "reference.wasm",
            include_bytes!("../tests/fixtures/reference_token.wasm"),
        );
        assert_eq!(
            valid.verdict,
            WasmVerificationVerdict::InterfaceValid,
            "{valid:?}"
        );
        let sarif: serde_json::Value = serde_json::from_str(&valid.to_sarif().unwrap()).unwrap();
        assert_eq!(sarif["$schema"], "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json");
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "sepcheck41");
        assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());

        let invalid = inspect_external_wasm_bytes("malformed.wasm", b"invalid wasm");
        let sarif: serde_json::Value = serde_json::from_str(&invalid.to_sarif().unwrap()).unwrap();
        let run = &sarif["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let results = run["results"].as_array().unwrap();
        for id in [
            "SEP41-WASM-VALIDATION",
            "SEP41-WASM-MISSING-EXPORT",
            "SEP41-WASM-SIGNATURE",
        ] {
            assert!(rules.iter().any(|rule| rule["id"] == id));
            assert!(results.iter().any(|result| result["ruleId"] == id));
        }
        assert!(results.iter().all(|result| result["level"] == "error"));
    }

    #[test]
    fn wasm_sarif_maps_registration_and_read_probe_failures() {
        let mut report = inspect_external_wasm_bytes(
            "reference.wasm",
            include_bytes!("../tests/fixtures/reference_token.wasm"),
        );
        report.verdict = WasmVerificationVerdict::PartialVerification;
        report.live_read_probes[0].passed = false;
        report.live_read_probes[0].detail = "read failed".into();
        report.live_read_probes_passed -= 1;
        let sarif: serde_json::Value = serde_json::from_str(&report.to_sarif().unwrap()).unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "SEP41-WASM-LIVE-PROBE");
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("decimals: read failed"));

        report.host_registered = false;
        report.live_read_probes.clear();
        report.live_read_probes_passed = 0;
        report.verdict = WasmVerificationVerdict::ExecutionError;
        report.host_registration_error = Some("registration failed".into());
        let sarif: serde_json::Value = serde_json::from_str(&report.to_sarif().unwrap()).unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "SEP41-WASM-HOST-REGISTRATION");
        assert_eq!(results[0]["level"], "error");

        report.verdict = WasmVerificationVerdict::Inconclusive;
        report.constructor_input_types = vec!["I128".into()];
        report.host_registration_error = Some("constructor arguments required".into());
        let sarif: serde_json::Value = serde_json::from_str(&report.to_sarif().unwrap()).unwrap();
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["ruleId"], "SEP41-WASM-HOST-REGISTRATION");
        assert_eq!(results[0]["level"], "warning");
    }

    #[test]
    fn wasm_report_schema_is_valid_json_and_covers_required_fields() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../schemas/wasm-inspection-report.schema.json"
        ))
        .unwrap();
        let required = schema["required"].as_array().unwrap();
        assert_eq!(required.len(), 20);
        let report = inspect_external_wasm_bytes("empty.wasm", &[]);
        let json = serde_json::to_value(report).unwrap();
        for field in required {
            assert!(json.get(field.as_str().unwrap()).is_some());
        }
        assert!(schema["properties"]["verdict"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "INTERFACE_INVALID"));
    }

    fn reference_signatures() -> Vec<ScSpecFunctionV0> {
        use soroban_sdk::xdr::{ScSpecFunctionInputV0, ScSymbol};
        SEP41_SIGNATURES
            .iter()
            .map(|&(name, inputs, outputs)| ScSpecFunctionV0 {
                name: ScSymbol(name.try_into().unwrap()),
                inputs: inputs
                    .iter()
                    .map(|ty| ScSpecFunctionInputV0 {
                        type_: ty.clone(),
                        ..Default::default()
                    })
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
                outputs: outputs.to_vec().try_into().unwrap(),
                ..Default::default()
            })
            .collect()
    }

    #[test]
    fn signatures_reject_wrong_arity_types_missing_and_duplicate_functions() {
        use soroban_sdk::xdr::ScSpecFunctionInputV0;
        let definitions = reference_signatures();
        assert!(validate_sep41_spec_signatures(&definitions).is_empty());
        for (index, (_, inputs, outputs)) in SEP41_SIGNATURES.iter().enumerate() {
            let mut changed = definitions.clone();
            changed.remove(index);
            assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            changed = definitions.clone();
            changed.push(definitions[index].clone());
            assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            changed = definitions.clone();
            changed[index].outputs = if outputs.is_empty() {
                vec![U32]
            } else {
                vec![]
            }
            .try_into()
            .unwrap();
            assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            changed[index].outputs = vec![ScSpecTypeDef::Bool].try_into().unwrap();
            assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            changed = definitions.clone();
            let mut args = changed[index].inputs.to_vec();
            args.push(ScSpecFunctionInputV0::default());
            changed[index].inputs = args.try_into().unwrap();
            assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            for arg in 0..inputs.len() {
                let mut args = definitions[index].inputs.to_vec();
                args[arg].type_ = ScSpecTypeDef::Bool;
                changed[index].inputs = args.try_into().unwrap();
                assert!(!validate_sep41_spec_signatures(&changed).is_empty());
            }
        }
    }

    #[test]
    fn constructor_inputs_are_reported_before_probes() {
        use soroban_sdk::xdr::{ScSpecFunctionInputV0, ScSymbol, WriteXdr};
        let mut definitions = reference_signatures();
        definitions.push(ScSpecFunctionV0 {
            name: ScSymbol("__constructor".try_into().unwrap()),
            inputs: vec![ScSpecFunctionInputV0 {
                type_: I128,
                ..Default::default()
            }]
            .try_into()
            .unwrap(),
            ..Default::default()
        });
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        let mut types = vec![5];
        for arity in 0..=4 {
            types.extend([0x60, arity]);
            types.extend(vec![0x7e; arity as usize]);
            types.extend([1, 0x7e]);
        }
        section(&mut module, 1, &types);
        let mut functions = vec![11];
        functions.extend(definitions.iter().map(|f| f.inputs.len() as u8));
        section(&mut module, 3, &functions);
        let mut exports = vec![11];
        for (index, function) in definitions.iter().enumerate() {
            let name = function.name.0.as_slice();
            exports.push(name.len().try_into().unwrap());
            exports.extend_from_slice(name);
            exports.extend_from_slice(&[0, index as u8]);
        }
        fn section(module: &mut Vec<u8>, kind: u8, payload: &[u8]) {
            module.push(kind);
            let mut remaining = payload.len();
            while remaining >= 128 {
                module.push((remaining as u8 & 127) | 128);
                remaining >>= 7;
            }
            module.push(remaining as u8);
            module.extend_from_slice(payload);
        }
        section(&mut module, 7, &exports);
        let mut code = vec![11];
        code.extend([4, 0, 0x42, 0, 0x0b].repeat(11));
        section(&mut module, 10, &code);
        let missing_spec = inspect_external_wasm_bytes("no-spec", &module);
        assert_eq!(
            missing_spec.verdict,
            WasmVerificationVerdict::InterfaceInvalid
        );
        assert!(!missing_spec.has_contract_spec);
        let mut spec = b"\x0econtractspecv0".to_vec();
        for function in definitions {
            spec.extend(
                ScSpecEntry::FunctionV0(function)
                    .to_xdr(Limits::none())
                    .unwrap(),
            );
        }
        section(&mut module, 0, &spec);
        let report = inspect_external_wasm_bytes("constructor", &module);
        assert_eq!(
            report.verdict,
            WasmVerificationVerdict::Inconclusive,
            "{report:?}"
        );
        assert_eq!(report.constructor_input_types, ["I128"]);
        assert!(!report.host_registered);
        assert!(report.live_read_probes.is_empty());

        // Same XDR, but allowance now exports a function of arity zero.
        functions[1] = 0;
        let mut wrong = b"\0asm\x01\0\0\0".to_vec();
        section(&mut wrong, 1, &types);
        section(&mut wrong, 3, &functions);
        section(&mut wrong, 7, &exports);
        section(&mut wrong, 10, &code);
        section(&mut wrong, 0, &spec);
        let report = inspect_external_wasm_bytes("wrong export", &wrong);
        assert_eq!(report.verdict, WasmVerificationVerdict::InterfaceInvalid);
        assert!(report
            .spec_signature_errors
            .iter()
            .any(|e| e.starts_with("allowance: exported WASM")));
    }

    #[test]
    fn classifies_verdict_categories_honestly() {
        assert_eq!(
            classify_wasm_verdict(true, true, true, &[], &[], true, false, 5, 5),
            WasmVerificationVerdict::InterfaceValid
        );
        assert_eq!(
            classify_wasm_verdict(true, true, true, &[], &[], true, false, 3, 5),
            WasmVerificationVerdict::PartialVerification
        );
        assert_eq!(
            classify_wasm_verdict(true, true, true, &[], &[], false, true, 0, 5),
            WasmVerificationVerdict::Inconclusive
        );
        assert_eq!(
            classify_wasm_verdict(true, true, true, &[], &[], false, false, 0, 5),
            WasmVerificationVerdict::ExecutionError
        );
        assert_eq!(
            classify_wasm_verdict(
                true,
                true,
                true,
                &[],
                &["balance signature mismatch".into()],
                true,
                false,
                5,
                5
            ),
            WasmVerificationVerdict::InterfaceInvalid
        );
    }

    #[test]
    fn malformed_wasm_returns_structured_report_without_panicking() {
        let report = inspect_external_wasm_bytes("bad.wasm", b"not wasm");
        assert_eq!(report.verdict, WasmVerificationVerdict::InterfaceInvalid);
        assert!(!report.valid_wasm_header);
        assert!(report.wasm_validation_error.is_some());
        assert_eq!(report.wasm_sha256.len(), 64);
    }

    #[test]
    fn invalid_module_with_valid_header_is_rejected_before_host_registration() {
        let report = inspect_external_wasm_bytes("truncated.wasm", b"\0asm\x01\0\0\0\x01\x05\x01");
        assert_eq!(report.verdict, WasmVerificationVerdict::InterfaceInvalid);
        assert!(report.wasm_validation_error.is_some());
        assert!(!report.host_registered);
    }

    #[test]
    fn markdown_live_probe_table_is_optional() {
        let mut report = WasmInspectionReport {
            path: "contract.wasm".into(),
            byte_size: 123,
            wasm_sha256: "abc123".into(),
            verdict: WasmVerificationVerdict::PartialVerification,
            scope_note: "test scope".into(),
            valid_wasm_header: true,
            wasm_validation_error: None,
            constructor_input_types: Vec::new(),
            has_contract_spec: true,
            contract_spec_parsed: true,
            spec_functions: Vec::new(),
            spec_signature_errors: vec!["signature error".into()],
            exported_functions: Vec::new(),
            missing_sep41_exports: vec!["balance".into(), "allowance".into()],
            host_registered: true,
            host_registration_error: None,
            live_decimals_probe: Some(18),
            live_read_probes: vec![LiveReadProbeResult {
                probe: "decimals".into(),
                passed: true,
                detail: "returned 18".into(),
            }],
            live_read_probes_passed: 1,
            live_read_probes_total: 5,
        };
        let markdown = report.to_markdown();
        assert!(markdown.contains("- **Verdict:** `PartialVerification`"));
        assert!(markdown.contains("- **SHA-256:** `abc123`"));
        assert!(markdown.contains("- **Size:** 123 bytes"));
        assert!(markdown.contains("- **Missing SEP-41 Exports:** balance, allowance"));
        assert!(markdown.contains("- **Spec Signature Errors:** signature error"));
        assert!(markdown.contains("| `decimals` | `PASS` | returned 18 |"));
        report.live_read_probes.clear();
        report.missing_sep41_exports.clear();
        report.spec_signature_errors.clear();
        let markdown = report.to_markdown();
        assert!(!markdown.contains("| Probe | Status | Detail |"));
        assert!(markdown.contains("- **Missing SEP-41 Exports:** none"));
        assert!(markdown.contains("- **Spec Signature Errors:** none"));
    }

    #[test]
    fn non_function_contract_spec_entries_are_skipped() {
        use soroban_sdk::xdr::{ScSpecUdtErrorEnumV0, ScSpecUdtStructV0, StringM, WriteXdr};
        let functions = reference_signatures();
        let entries = [
            ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
                doc: StringM::default(),
                lib: StringM::default(),
                name: "TokenData".try_into().unwrap(),
                fields: Vec::new().try_into().unwrap(),
            }),
            ScSpecEntry::UdtErrorEnumV0(ScSpecUdtErrorEnumV0 {
                doc: StringM::default(),
                lib: StringM::default(),
                name: "TokenError".try_into().unwrap(),
                cases: Vec::new().try_into().unwrap(),
            }),
        ];
        let mut payload = Vec::new();
        for entry in entries {
            payload.extend(entry.to_xdr(Limits::none()).unwrap());
        }
        for function in &functions {
            payload.extend(
                ScSpecEntry::FunctionV0(function.clone())
                    .to_xdr(Limits::none())
                    .unwrap(),
            );
        }
        let parsed = parse_contractspec_v0(&payload).unwrap();
        assert_eq!(parsed.len(), 10);
        assert!(validate_sep41_spec_signatures(&parsed).is_empty());
    }

    #[test]
    fn corrupt_contract_spec_is_interface_invalid() {
        fn section(module: &mut Vec<u8>, kind: u8, payload: &[u8]) {
            module.push(kind);
            let mut remaining = payload.len();
            while remaining >= 128 {
                module.push((remaining as u8 & 127) | 128);
                remaining >>= 7;
            }
            module.push(remaining as u8);
            module.extend_from_slice(payload);
        }
        let mut module = b"\0asm\x01\0\0\0".to_vec();
        section(&mut module, 0, b"\x0econtractspecv0\x01\x02\x03");
        let report = inspect_external_wasm_bytes("corrupt.wasm", &module);
        assert_eq!(report.verdict, WasmVerificationVerdict::InterfaceInvalid);
        assert!(report.has_contract_spec);
        assert!(!report.contract_spec_parsed);
        assert!(report
            .spec_signature_errors
            .iter()
            .any(|error| error.contains("failed to decode contractspecv0 XDR")));
    }

    #[test]
    fn external_file_missing_and_empty_file_are_handled() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing.wasm");
        let error = inspect_external_wasm_file(&missing).unwrap_err();
        assert!(error.contains(&missing.display().to_string()));

        let empty = dir.path().join("empty.wasm");
        fs::write(&empty, []).unwrap();
        let report = inspect_external_wasm_file(&empty).unwrap();
        assert_eq!(report.verdict, WasmVerificationVerdict::InterfaceInvalid);
        assert_eq!(report.byte_size, 0);
        assert!(!report.valid_wasm_header);
        assert_eq!(
            report.wasm_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn verdict_rejects_each_interface_flag_and_partial_probe_totals() {
        assert_eq!(
            classify_wasm_verdict(false, true, true, &[], &[], true, false, 5, 5),
            WasmVerificationVerdict::InterfaceInvalid
        );
        assert_eq!(
            classify_wasm_verdict(true, false, true, &[], &[], true, false, 5, 5),
            WasmVerificationVerdict::InterfaceInvalid
        );
        assert_eq!(
            classify_wasm_verdict(true, true, false, &[], &[], true, false, 5, 5),
            WasmVerificationVerdict::InterfaceInvalid
        );
        assert_eq!(
            classify_wasm_verdict(
                true,
                true,
                true,
                &["balance".into()],
                &[],
                true,
                false,
                5,
                5
            ),
            WasmVerificationVerdict::InterfaceInvalid
        );
        assert_eq!(
            classify_wasm_verdict(true, true, true, &[], &[], true, false, 4, 4),
            WasmVerificationVerdict::PartialVerification
        );
    }

    fn probe(name: &str, passed: bool) -> LiveReadProbeResult {
        LiveReadProbeResult {
            probe: name.into(),
            passed,
            detail: if passed { "ok".into() } else { "failed".into() },
        }
    }

    #[test]
    fn failed_probes_covers_empty_all_passing_and_partially_failing() {
        let mut report = inspect_external_wasm_bytes("empty.wasm", &[]);
        assert!(report.live_read_probes.is_empty());
        assert!(report.failed_probes().is_empty());

        report.live_read_probes = vec![probe("decimals", true), probe("name", true)];
        assert!(report.failed_probes().is_empty());

        report.live_read_probes = vec![
            probe("decimals", true),
            probe("balance", false),
            probe("name", true),
            probe("symbol", false),
        ];
        let failed = report.failed_probes();
        assert_eq!(failed.len(), 2);
        assert_eq!(failed[0].probe, "balance");
        assert_eq!(failed[1].probe, "symbol");
        assert!(failed.iter().all(|probe| !probe.passed));
    }

    #[test]
    fn wasm_report_json_round_trips() {
        let report = inspect_external_wasm_bytes("empty.wasm", &[]);
        let json = report.to_json().unwrap();
        let decoded: WasmInspectionReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, report);
    }
}
