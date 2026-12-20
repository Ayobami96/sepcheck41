use serde::{Deserialize, Serialize};
use soroban_sdk::{
    xdr::{
        ContractEvent, ContractEventBody, ContractEventType, ContractId, Int128Parts, ScAddress,
        ScVal,
    },
    Address, Env, IntoVal, TryFromVal, Val,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDataFormat {
    SingleValueOrVec,
    Map,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sep41EventKind {
    Approve,
    Transfer,
    Burn,
    Mint,
    Clawback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSep41Event {
    pub kind: Sep41EventKind,
    pub format: EventDataFormat,
    pub amount: i128,
    pub live_until_ledger: Option<u32>,
    pub has_muxed_id: bool,
    pub muxed_id_u64: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum EventError {
    #[error("{0}")]
    Invalid(String),
    #[error("unsupported event data: {0}")]
    Unsupported(String),
    #[error("ambiguous event evidence: {0}")]
    Inconclusive(String),
}

fn require_unique_event(
    events: &[ContractEvent],
    name: &str,
    addresses: &[&ScVal],
) -> Result<(), EventError> {
    let count = events
        .iter()
        .filter(|event| {
            let ContractEventBody::V0(body) = &event.body;
            let topics = body.topics.as_slice();
            event.type_ == ContractEventType::Contract
                && topics
                    .first()
                    .is_some_and(|topic| scval_is_symbol(topic, name))
                && topics
                    .iter()
                    .skip(1)
                    .take(addresses.len())
                    .eq(addresses.iter().copied())
        })
        .count();
    if count > 1 {
        return Err(EventError::Inconclusive(format!(
            "{count} matching {name} events"
        )));
    }
    Ok(())
}

fn scval_to_i128(val: &ScVal) -> Option<i128> {
    match val {
        ScVal::I128(Int128Parts { hi, lo }) => Some(((*hi as i128) << 64) | (*lo as u128 as i128)),
        _ => None,
    }
}

fn scval_to_u32(val: &ScVal) -> Option<u32> {
    match val {
        ScVal::U32(v) => Some(*v),
        _ => None,
    }
}

fn scval_is_symbol(val: &ScVal, expected: &str) -> bool {
    match val {
        ScVal::Symbol(sym) => sym.0.as_slice() == expected.as_bytes(),
        _ => false,
    }
}

fn map_lookup<'a>(entries: &'a [soroban_sdk::xdr::ScMapEntry], key: &str) -> Option<&'a ScVal> {
    entries.iter().find_map(|entry| {
        if scval_is_symbol(&entry.key, key) {
            Some(&entry.val)
        } else {
            None
        }
    })
}

fn muxed_id(value: Option<&ScVal>) -> Result<(bool, Option<u64>), EventError> {
    match value {
        None | Some(ScVal::Void) => Ok((false, None)),
        Some(ScVal::U64(id)) => Ok((true, Some(*id))),
        Some(ScVal::String(_)) => Ok((true, None)),
        Some(ScVal::Bytes(bytes)) if bytes.len() == 32 => Ok((true, None)),
        _ => Err(EventError::Invalid(
            "to_muxed_id must be void, u64, String or BytesN<32>".into(),
        )),
    }
}

fn address_to_scval(env: &Env, addr: &Address) -> ScVal {
    let val: Val = addr.into_val(env);
    ScVal::try_from_val(env, &val).expect("Address converts to ScVal")
}

fn address_to_contract_id(env: &Env, contract_id: &Address) -> Option<ContractId> {
    match address_to_scval(env, contract_id) {
        ScVal::Address(ScAddress::Contract(cid)) => Some(cid),
        _ => None,
    }
}

/// Filter host events emitted by `contract_id` in the most recent invocation.
pub fn contract_events_for(
    env: &Env,
    events: &[ContractEvent],
    contract_id: &Address,
) -> Vec<ContractEvent> {
    let Some(target_hash) = address_to_contract_id(env, contract_id) else {
        return Vec::new();
    };
    events
        .iter()
        .filter(|e| {
            e.type_ == ContractEventType::Contract && e.contract_id.as_ref() == Some(&target_hash)
        })
        .cloned()
        .collect()
}

/// Validate and parse a SEP-41 `approve` event against SEP-41 v0.5.2.
///
/// Topics: `["approve", from: Address, spender: Address, ...]` (additional topics allowed)
/// Data:
/// - Vec format: `[amount: i128, live_until_ledger: u32]`
/// - Map format: `{ amount: i128, live_until_ledger: u32, ... }`
pub fn validate_approve_event(
    env: &Env,
    events: &[ContractEvent],
    from: &Address,
    spender: &Address,
    expected_amount: i128,
    expected_live_until: u32,
) -> Result<ParsedSep41Event, EventError> {
    let expected_from = address_to_scval(env, from);
    let expected_spender = address_to_scval(env, spender);
    require_unique_event(events, "approve", &[&expected_from, &expected_spender])?;

    let mut diagnostics = Vec::new();
    for event in events
        .iter()
        .filter(|event| event.type_ == ContractEventType::Contract)
    {
        let ContractEventBody::V0(v0) = &event.body;
        let topics = v0.topics.as_slice();
        if topics.len() < 3 || !scval_is_symbol(&topics[0], "approve") {
            continue;
        }
        if topics[1] != expected_from || topics[2] != expected_spender {
            diagnostics
                .push("approve event topics had mismatched from/spender addresses".to_string());
            continue;
        }
        match &v0.data {
            ScVal::Vec(Some(vec)) => {
                let slice = vec.as_slice();
                if slice.len() != 2 {
                    diagnostics.push(format!(
                        "approve vec payload had {} elements, expected 2",
                        slice.len()
                    ));
                    continue;
                }
                let amount = scval_to_i128(&slice[0]);
                let live_until = scval_to_u32(&slice[1]);
                if amount == Some(expected_amount) && live_until == Some(expected_live_until) {
                    return Ok(ParsedSep41Event {
                        kind: Sep41EventKind::Approve,
                        format: EventDataFormat::SingleValueOrVec,
                        amount: expected_amount,
                        live_until_ledger: Some(expected_live_until),
                        has_muxed_id: false,
                        muxed_id_u64: None,
                    });
                }
                diagnostics.push(format!(
                    "approve vec payload mismatch: got amount={amount:?}, live_until={live_until:?}; expected amount={expected_amount}, live_until={expected_live_until}"
                ));
            }
            ScVal::Map(Some(map)) => {
                let entries = map.as_slice();
                if entries
                    .iter()
                    .any(|entry| !matches!(entry.key, ScVal::Symbol(_)))
                {
                    return Err(EventError::Invalid("event map keys must be symbols".into()));
                }
                let amount = map_lookup(entries, "amount").and_then(scval_to_i128);
                let live_until = map_lookup(entries, "live_until_ledger").and_then(scval_to_u32);
                if amount == Some(expected_amount) && live_until == Some(expected_live_until) {
                    return Ok(ParsedSep41Event {
                        kind: Sep41EventKind::Approve,
                        format: EventDataFormat::Map,
                        amount: expected_amount,
                        live_until_ledger: Some(expected_live_until),
                        has_muxed_id: false,
                        muxed_id_u64: None,
                    });
                }
                diagnostics.push(format!(
                    "approve map payload mismatch: got amount={amount:?}, live_until_ledger={live_until:?}; expected amount={expected_amount}, live_until_ledger={expected_live_until}"
                ));
            }
            other => {
                return Err(EventError::Unsupported(format!(
                    "approve event had unsupported data shape: {other:?}"
                )));
            }
        }
    }

    if diagnostics.is_empty() {
        Err(EventError::Invalid(format!(
            "missing SEP-41 'approve' event (observed {} contract events)",
            events.len()
        )))
    } else {
        Err(EventError::Invalid(diagnostics.join("; ")))
    }
}

/// Validate and parse a SEP-41 `transfer` event against SEP-41 v0.5.2.
///
/// Topics: `["transfer", from: Address, to: Address, ...]`
/// Data:
/// - Single-value format: `amount: i128`
/// - Map format: `{ amount: i128, to_muxed_id?: u64 | String | BytesN<32> | Void, ... }`
pub fn validate_transfer_event(
    env: &Env,
    events: &[ContractEvent],
    from: &Address,
    to: &Address,
    expected_amount: i128,
    expected_muxed_id: Option<u64>,
) -> Result<ParsedSep41Event, EventError> {
    let expected_from = address_to_scval(env, from);
    let expected_to = address_to_scval(env, to);
    require_unique_event(events, "transfer", &[&expected_from, &expected_to])?;

    let mut diagnostics = Vec::new();
    for event in events
        .iter()
        .filter(|event| event.type_ == ContractEventType::Contract)
    {
        let ContractEventBody::V0(v0) = &event.body;
        let topics = v0.topics.as_slice();
        if topics.len() < 3 || !scval_is_symbol(&topics[0], "transfer") {
            continue;
        }
        if topics[1] != expected_from || topics[2] != expected_to {
            diagnostics.push("transfer event topics had mismatched from/to addresses".to_string());
            continue;
        }
        match &v0.data {
            ScVal::I128(_) => {
                let amount = scval_to_i128(&v0.data);
                if expected_muxed_id.is_some() {
                    diagnostics.push(
                        "muxed transfer emitted single-value i128 payload instead of map with to_muxed_id"
                            .to_string(),
                    );
                    continue;
                }
                if amount == Some(expected_amount) {
                    return Ok(ParsedSep41Event {
                        kind: Sep41EventKind::Transfer,
                        format: EventDataFormat::SingleValueOrVec,
                        amount: expected_amount,
                        live_until_ledger: None,
                        has_muxed_id: false,
                        muxed_id_u64: None,
                    });
                }
                diagnostics.push(format!(
                    "transfer event amount mismatch: got {amount:?}, expected {expected_amount}"
                ));
            }
            ScVal::Map(Some(map)) => {
                let entries = map.as_slice();
                if entries
                    .iter()
                    .any(|entry| !matches!(entry.key, ScVal::Symbol(_)))
                {
                    return Err(EventError::Invalid("event map keys must be symbols".into()));
                }
                let amount = map_lookup(entries, "amount").and_then(scval_to_i128);
                let (has_muxed, muxed_u64) = muxed_id(map_lookup(entries, "to_muxed_id"))?;
                if amount != Some(expected_amount) {
                    diagnostics.push(format!(
                        "transfer map amount mismatch: got {amount:?}, expected {expected_amount}"
                    ));
                    continue;
                }
                if let Some(req_id) = expected_muxed_id {
                    if muxed_u64 != Some(req_id) {
                        diagnostics.push(format!(
                            "transfer map to_muxed_id mismatch: got {muxed_u64:?}, expected Some({req_id})"
                        ));
                        continue;
                    }
                } else if has_muxed {
                    diagnostics.push(
                        "ordinary transfer map must omit to_muxed_id or set it to void".into(),
                    );
                    continue;
                }
                return Ok(ParsedSep41Event {
                    kind: Sep41EventKind::Transfer,
                    format: EventDataFormat::Map,
                    amount: expected_amount,
                    live_until_ledger: None,
                    has_muxed_id: has_muxed,
                    muxed_id_u64: muxed_u64,
                });
            }
            other => {
                return Err(EventError::Unsupported(format!(
                    "transfer event had unsupported data shape: {other:?}"
                )));
            }
        }
    }

    if diagnostics.is_empty() {
        Err(EventError::Invalid(format!(
            "missing SEP-41 'transfer' event (observed {} contract events)",
            events.len()
        )))
    } else {
        Err(EventError::Invalid(diagnostics.join("; ")))
    }
}

/// Validate and parse a SEP-41 `burn` event against SEP-41 v0.5.2.
///
/// Topics: `["burn", from: Address, ...]`
/// Data: `amount: i128` OR `{ amount: i128, ... }`
pub fn validate_burn_event(
    env: &Env,
    events: &[ContractEvent],
    from: &Address,
    expected_amount: i128,
) -> Result<ParsedSep41Event, EventError> {
    validate_single_address_amount_event(
        env,
        events,
        "burn",
        Sep41EventKind::Burn,
        from,
        expected_amount,
    )
}

/// Validate and parse a SEP-41 `mint` event against SEP-41 v0.5.2.
///
/// Topics: `["mint", to: Address, ...]`
/// Data: `amount: i128` OR `{ amount: i128, to_muxed_id?: ..., ... }`
pub fn validate_mint_event(
    env: &Env,
    events: &[ContractEvent],
    to: &Address,
    expected_amount: i128,
) -> Result<ParsedSep41Event, EventError> {
    validate_single_address_amount_event(
        env,
        events,
        "mint",
        Sep41EventKind::Mint,
        to,
        expected_amount,
    )
}

/// Validate and parse a SEP-41 `clawback` event against SEP-41 v0.5.2.
///
/// Topics: `["clawback", from: Address, ...]`
/// Data: `amount: i128` OR `{ amount: i128, ... }`
/// SEP-41 v0.4.1+: No separate `burn` or `transfer` event may be emitted alongside `clawback`.
pub fn validate_clawback_event(
    env: &Env,
    events: &[ContractEvent],
    from: &Address,
    expected_amount: i128,
) -> Result<ParsedSep41Event, EventError> {
    for event in events
        .iter()
        .filter(|event| event.type_ == ContractEventType::Contract)
    {
        let ContractEventBody::V0(v0) = &event.body;
        if let Some(first) = v0.topics.as_slice().first() {
            if scval_is_symbol(first, "burn") || scval_is_symbol(first, "transfer") {
                return Err(EventError::Invalid(
                    "SEP-41 violation: clawback emitted a concurrent 'burn' or 'transfer' event"
                        .to_string(),
                ));
            }
        }
    }
    validate_single_address_amount_event(
        env,
        events,
        "clawback",
        Sep41EventKind::Clawback,
        from,
        expected_amount,
    )
}

fn validate_single_address_amount_event(
    env: &Env,
    events: &[ContractEvent],
    topic_name: &str,
    kind: Sep41EventKind,
    addr: &Address,
    expected_amount: i128,
) -> Result<ParsedSep41Event, EventError> {
    let expected_addr = address_to_scval(env, addr);
    require_unique_event(events, topic_name, &[&expected_addr])?;
    let mut diagnostics = Vec::new();

    for event in events
        .iter()
        .filter(|event| event.type_ == ContractEventType::Contract)
    {
        let ContractEventBody::V0(v0) = &event.body;
        let topics = v0.topics.as_slice();
        if topics.len() < 2 || !scval_is_symbol(&topics[0], topic_name) {
            continue;
        }
        if topics[1] != expected_addr {
            diagnostics.push(format!("{topic_name} event topic address mismatch"));
            continue;
        }
        match &v0.data {
            ScVal::I128(_) => {
                let amount = scval_to_i128(&v0.data);
                if amount == Some(expected_amount) {
                    return Ok(ParsedSep41Event {
                        kind,
                        format: EventDataFormat::SingleValueOrVec,
                        amount: expected_amount,
                        live_until_ledger: None,
                        has_muxed_id: false,
                        muxed_id_u64: None,
                    });
                }
                diagnostics.push(format!(
                    "{topic_name} event amount mismatch: got {amount:?}, expected {expected_amount}"
                ));
            }
            ScVal::Map(Some(map)) => {
                let entries = map.as_slice();
                if entries
                    .iter()
                    .any(|entry| !matches!(entry.key, ScVal::Symbol(_)))
                {
                    return Err(EventError::Invalid("event map keys must be symbols".into()));
                }
                let amount = map_lookup(entries, "amount").and_then(scval_to_i128);
                let (has_muxed, muxed_u64) = if kind == Sep41EventKind::Mint {
                    muxed_id(map_lookup(entries, "to_muxed_id"))?
                } else {
                    (false, None)
                };
                if amount == Some(expected_amount) {
                    return Ok(ParsedSep41Event {
                        kind,
                        format: EventDataFormat::Map,
                        amount: expected_amount,
                        live_until_ledger: None,
                        has_muxed_id: has_muxed,
                        muxed_id_u64: muxed_u64,
                    });
                }
                diagnostics.push(format!(
                    "{topic_name} map amount mismatch: got {amount:?}, expected {expected_amount}"
                ));
            }
            other => {
                return Err(EventError::Unsupported(format!(
                    "{topic_name} event had unsupported data shape: {other:?}"
                )));
            }
        }
    }

    if diagnostics.is_empty() {
        Err(EventError::Invalid(format!(
            "missing SEP-41 '{topic_name}' event (observed {} contract events)",
            events.len()
        )))
    } else {
        Err(EventError::Invalid(diagnostics.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::{
        testutils::{Address as _, Events},
        token::StellarAssetClient,
        xdr::{ContractEventType, ContractEventV0, ScMapEntry, ScString, ScSymbol},
        Env,
    };

    fn transfer_event(
        env: &Env,
        from: &Address,
        to: &Address,
        muxed_id: Option<ScVal>,
    ) -> ContractEvent {
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));
        let mut entries = vec![ScMapEntry {
            key: symbol("amount"),
            val: ScVal::I128(Int128Parts { hi: 0, lo: 42 }),
        }];
        if let Some(val) = muxed_id {
            entries.push(ScMapEntry {
                key: symbol("to_muxed_id"),
                val,
            });
        }
        ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![
                    symbol("transfer"),
                    address_to_scval(env, from),
                    address_to_scval(env, to),
                ]
                .try_into()
                .unwrap(),
                data: ScVal::Map(Some(entries.try_into().unwrap())),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn target_filter_excludes_other_contracts_and_system_events() {
        let env = Env::default();
        let from = Address::generate(&env);
        let to = Address::generate(&env);
        let target = Address::generate(&env);
        let mut event = transfer_event(&env, &from, &to, None);
        event.contract_id = address_to_contract_id(&env, &target);
        let mut other = event.clone();
        other.contract_id = address_to_contract_id(&env, &to);
        let mut system = event.clone();
        system.type_ = ContractEventType::System;
        assert!(matches!(
            validate_transfer_event(&env, std::slice::from_ref(&system), &from, &to, 42, None),
            Err(EventError::Invalid(_))
        ));
        let observed = contract_events_for(&env, &[other, system, event.clone()], &target);
        assert_eq!(observed, [event]);
    }

    #[test]
    fn ordinary_transfer_accepts_only_absent_or_void_muxed_id() {
        let env = Env::default();
        let from = Address::generate(&env);
        let to = Address::generate(&env);
        let validate = |id| {
            let event = transfer_event(&env, &from, &to, id);
            validate_transfer_event(&env, &[event], &from, &to, 42, None)
        };

        for id in [None, Some(ScVal::Void)] {
            let parsed = validate(id).expect("ordinary transfer without a muxed ID must pass");
            assert!(!parsed.has_muxed_id);
            assert_eq!(parsed.muxed_id_u64, None);
        }
        for id in [
            ScVal::U64(0),
            ScVal::String(ScString("memo".try_into().unwrap())),
            ScVal::Bytes(vec![0u8; 32].try_into().unwrap()),
        ] {
            let result = validate(Some(id.clone()));
            assert!(
                matches!(result, Err(EventError::Invalid(_))),
                "unexpected muxed ID {id:?} must make the event invalid: {result:?}"
            );
        }
    }

    #[test]
    fn muxed_transfer_requires_the_expected_id() {
        let env = Env::default();
        let from = Address::generate(&env);
        let to = Address::generate(&env);
        let validate = |id| {
            let event = transfer_event(&env, &from, &to, id);
            validate_transfer_event(&env, &[event], &from, &to, 42, Some(7))
        };

        let parsed = validate(Some(ScVal::U64(7))).expect("matching muxed ID must pass");
        assert!(parsed.has_muxed_id);
        assert_eq!(parsed.muxed_id_u64, Some(7));

        for id in [Some(ScVal::U64(8)), None, Some(ScVal::Void)] {
            let result = validate(id.clone());
            assert!(
                matches!(result, Err(EventError::Invalid(_))),
                "absent or mismatched muxed ID {id:?} must make the event invalid: {result:?}"
            );
        }
    }

    #[test]
    fn approve_data_and_topics_are_checked_independently() {
        use soroban_sdk::xdr::{ContractEventV0, ScMapEntry, ScSymbol};
        let env = Env::default();
        let owner = Address::generate(&env);
        let spender = Address::generate(&env);
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));
        let amount = ScVal::I128(Int128Parts { hi: 0, lo: 42 });
        let topics = vec![
            symbol("approve"),
            address_to_scval(&env, &owner),
            address_to_scval(&env, &spender),
            symbol("extra"),
        ];
        let entry = |name: &str, val| ScMapEntry {
            key: symbol(name),
            val,
        };
        let check = |data, topics: Vec<ScVal>| {
            let event = ContractEvent {
                type_: ContractEventType::Contract,
                body: ContractEventBody::V0(ContractEventV0 {
                    data,
                    topics: topics.try_into().unwrap(),
                }),
                ..Default::default()
            };
            validate_approve_event(&env, &[event], &owner, &spender, 42, 150)
        };
        let vector = ScVal::Vec(Some(
            vec![amount.clone(), ScVal::U32(150)].try_into().unwrap(),
        ));
        assert!(check(vector.clone(), topics.clone()).is_ok());
        let mut wrong = topics.clone();
        wrong.swap(1, 2);
        assert!(matches!(check(vector, wrong), Err(EventError::Invalid(_))));
        let map = |entries: Vec<ScMapEntry>| ScVal::Map(Some(entries.try_into().unwrap()));
        let expiry = entry("live_until_ledger", ScVal::U32(150));
        assert!(check(
            map(vec![
                entry("amount", amount.clone()),
                entry("extra", ScVal::Void),
                expiry.clone()
            ]),
            topics.clone()
        )
        .is_ok());
        assert!(matches!(
            check(map(vec![expiry.clone()]), topics.clone()),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            check(
                map(vec![entry("amount", ScVal::U32(42)), expiry.clone()]),
                topics.clone()
            ),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            check(
                map(vec![
                    entry("amount", ScVal::I128(Int128Parts { hi: 0, lo: 41 })),
                    expiry
                ]),
                topics.clone()
            ),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            check(ScVal::Void, topics),
            Err(EventError::Unsupported(_))
        ));
        assert!(muxed_id(Some(&ScVal::U32(7))).is_err());
        assert_eq!(muxed_id(Some(&ScVal::U64(7))).unwrap(), (true, Some(7)));
        assert!(muxed_id(Some(&ScVal::Bytes(vec![0u8; 31].try_into().unwrap()))).is_err());
        assert!(muxed_id(Some(&ScVal::Bytes(vec![0u8; 32].try_into().unwrap()))).is_ok());
    }

    #[test]
    fn burn_negative_field_cases_are_invalid() {
        let env = Env::default();
        let from = Address::generate(&env);
        let other = Address::generate(&env);
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));
        let i128_val = |value| ScVal::I128(Int128Parts { hi: 0, lo: value });
        let event = |topics, data| ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 { topics, data }),
            ..Default::default()
        };

        assert!(matches!(
            validate_burn_event(
                &env,
                &[event(
                    vec![symbol("burn"), address_to_scval(&env, &other)]
                        .try_into()
                        .unwrap(),
                    i128_val(42),
                )],
                &from,
                42,
            ),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            validate_burn_event(
                &env,
                &[event(
                    vec![symbol("burn"), address_to_scval(&env, &from)]
                        .try_into()
                        .unwrap(),
                    i128_val(41),
                )],
                &from,
                42,
            ),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            validate_burn_event(
                &env,
                &[event(
                    vec![symbol("burn")].try_into().unwrap(),
                    i128_val(42),
                )],
                &from,
                42,
            ),
            Err(EventError::Invalid(_))
        ));
        let missing_amount = ScVal::Map(Some(
            vec![ScMapEntry {
                key: symbol("other"),
                val: i128_val(42),
            }]
            .try_into()
            .unwrap(),
        ));
        assert!(matches!(
            validate_burn_event(
                &env,
                &[event(
                    vec![symbol("burn"), address_to_scval(&env, &from)]
                        .try_into()
                        .unwrap(),
                    missing_amount,
                )],
                &from,
                42,
            ),
            Err(EventError::Invalid(_))
        ));
    }

    #[test]
    fn clawback_rejects_concurrent_burn_or_transfer() {
        let env = Env::default();
        let from = Address::generate(&env);
        let to = Address::generate(&env);
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));
        let clawback = ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![symbol("clawback"), address_to_scval(&env, &from)]
                    .try_into()
                    .unwrap(),
                data: ScVal::I128(Int128Parts { hi: 0, lo: 120 }),
            }),
            ..Default::default()
        };
        let concurrent = |name: &str| ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![symbol(name), address_to_scval(&env, &from)]
                    .try_into()
                    .unwrap(),
                data: ScVal::I128(Int128Parts { hi: 0, lo: 120 }),
            }),
            ..Default::default()
        };

        assert!(matches!(
            validate_clawback_event(&env, &[clawback.clone(), concurrent("burn")], &from, 120,),
            Err(EventError::Invalid(_))
        ));
        assert!(matches!(
            validate_clawback_event(
                &env,
                &[clawback, transfer_event(&env, &from, &to, None)],
                &from,
                120,
            ),
            Err(EventError::Invalid(_))
        ));
    }

    #[test]
    fn duplicate_matching_events_are_inconclusive() {
        let env = Env::default();
        let from = Address::generate(&env);
        let spender = Address::generate(&env);
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));

        let transfer = transfer_event(&env, &from, &spender, None);
        assert!(matches!(
            validate_transfer_event(
                &env,
                &[transfer.clone(), transfer],
                &from,
                &spender,
                42,
                None,
            ),
            Err(EventError::Inconclusive(_))
        ));

        let approve = ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![
                    symbol("approve"),
                    address_to_scval(&env, &from),
                    address_to_scval(&env, &spender),
                ]
                .try_into()
                .unwrap(),
                data: ScVal::Vec(Some(
                    vec![ScVal::I128(Int128Parts { hi: 0, lo: 42 }), ScVal::U32(150)]
                        .try_into()
                        .unwrap(),
                )),
            }),
            ..Default::default()
        };
        assert!(matches!(
            validate_approve_event(&env, &[approve.clone(), approve], &from, &spender, 42, 150),
            Err(EventError::Inconclusive(_))
        ));

        let single_address_event = |name: &str, address: &Address| ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![symbol(name), address_to_scval(&env, address)]
                    .try_into()
                    .unwrap(),
                data: ScVal::I128(Int128Parts { hi: 0, lo: 42 }),
            }),
            ..Default::default()
        };

        let burn = single_address_event("burn", &from);
        assert!(matches!(
            validate_burn_event(&env, &[burn.clone(), burn], &from, 42),
            Err(EventError::Inconclusive(_))
        ));

        let mint = single_address_event("mint", &spender);
        assert!(matches!(
            validate_mint_event(&env, &[mint.clone(), mint], &spender, 42),
            Err(EventError::Inconclusive(_))
        ));

        let clawback = single_address_event("clawback", &from);
        assert!(matches!(
            validate_clawback_event(&env, &[clawback.clone(), clawback], &from, 42),
            Err(EventError::Inconclusive(_))
        ));
    }

    #[test]
    fn non_symbol_map_keys_and_unsupported_payload_shapes_are_rejected() {
        let env = Env::default();
        let from = Address::generate(&env);
        let to = Address::generate(&env);

        let mut transfer = transfer_event(&env, &from, &to, None);
        let ContractEventBody::V0(body) = &mut transfer.body;
        body.data = ScVal::Map(Some(
            vec![ScMapEntry {
                key: ScVal::U32(1),
                val: ScVal::I128(Int128Parts { hi: 0, lo: 42 }),
            }]
            .try_into()
            .unwrap(),
        ));
        assert!(matches!(
            validate_transfer_event(&env, &[transfer], &from, &to, 42, None),
            Err(EventError::Invalid(_))
        ));

        let unsupported = |name: &str, address: &Address| ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: vec![
                    ScVal::Symbol(ScSymbol(name.try_into().unwrap())),
                    address_to_scval(&env, address),
                ]
                .try_into()
                .unwrap(),
                data: ScVal::Bool(true),
            }),
            ..Default::default()
        };

        let burn = unsupported("burn", &from);
        assert!(matches!(
            validate_burn_event(&env, &[burn], &from, 42),
            Err(EventError::Unsupported(_))
        ));

        let mint = unsupported("mint", &to);
        assert!(matches!(
            validate_mint_event(&env, &[mint], &to, 42),
            Err(EventError::Unsupported(_))
        ));

        let mut transfer = unsupported("transfer", &from);
        let ContractEventBody::V0(body) = &mut transfer.body;
        let mut topics = body.topics.to_vec();
        topics.push(address_to_scval(&env, &to));
        body.topics = topics.try_into().unwrap();
        assert!(matches!(
            validate_transfer_event(&env, &[transfer], &from, &to, 42, None),
            Err(EventError::Unsupported(_))
        ));
    }

    #[test]
    fn validates_real_sac_mint_and_clawback_events() {
        let env = Env::default();
        env.mock_all_auths();
        let issuer = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(issuer);
        sac.issuer()
            .set_flag(soroban_sdk::testutils::IssuerFlags::RevocableFlag);
        sac.issuer()
            .set_flag(soroban_sdk::testutils::IssuerFlags::ClawbackEnabledFlag);
        let token_id = sac.address();
        let admin = StellarAssetClient::new(&env, &token_id);
        let alice = Address::generate(&env);

        admin.mint(&alice, &500);
        let mint_events = contract_events_for(&env, env.events().all().events(), &token_id);
        let parsed_mint = validate_mint_event(&env, &mint_events, &alice, 500)
            .expect("SAC mint must emit valid SEP-41 mint event");
        assert_eq!(parsed_mint.kind, Sep41EventKind::Mint);
        assert_eq!(parsed_mint.amount, 500);

        admin.clawback(&alice, &120);
        let claw_events = contract_events_for(&env, env.events().all().events(), &token_id);
        let parsed_claw = validate_clawback_event(&env, &claw_events, &alice, 120)
            .expect("SAC clawback must emit valid SEP-41 clawback event without burn/transfer");
        assert_eq!(parsed_claw.kind, Sep41EventKind::Clawback);
        assert_eq!(parsed_claw.amount, 120);
    }

    #[test]
    fn issue95_contract_events_for_filters_contract_and_target() {
        let env = Env::default();
        let target = Address::generate(&env);
        let other_contract = Address::generate(&env);
        let account = Address::generate(&env);
        let from = Address::generate(&env);
        let to = Address::generate(&env);

        let mut matching = transfer_event(&env, &from, &to, None);
        matching.contract_id = address_to_contract_id(&env, &target);
        let mut other = matching.clone();
        other.contract_id = address_to_contract_id(&env, &other_contract);
        let mut system = matching.clone();
        system.type_ = ContractEventType::System;
        let mut diagnostic = matching.clone();
        diagnostic.type_ = ContractEventType::Diagnostic;
        let mut none_contract = matching.clone();
        none_contract.contract_id = None;

        let events = [other, system, diagnostic, none_contract, matching.clone()];
        let observed = contract_events_for(&env, &events, &target);
        assert_eq!(observed, vec![matching]);

        let observed = contract_events_for(&env, &events, &account);
        assert!(observed.is_empty());
    }

    #[test]
    fn issue96_validate_clawback_event_negative_paths() {
        use soroban_sdk::xdr::{ContractEventV0, ScMapEntry, ScSymbol};
        let env = Env::default();
        let from = Address::generate(&env);
        let other = Address::generate(&env);
        let symbol = |name: &str| ScVal::Symbol(ScSymbol(name.try_into().unwrap()));
        let entry = |name: &str, val| ScMapEntry {
            key: symbol(name),
            val,
        };
        let amount = ScVal::I128(Int128Parts { hi: 0, lo: 42 });
        let expected_amount = 42i128;

        let make_event = |topics: Vec<ScVal>, data: ScVal| ContractEvent {
            type_: ContractEventType::Contract,
            body: ContractEventBody::V0(ContractEventV0 {
                topics: topics.try_into().unwrap(),
                data,
            }),
            ..Default::default()
        };

        let topics = vec![symbol("clawback"), address_to_scval(&env, &from)];

        let wrong_address_event = make_event(
            vec![symbol("clawback"), address_to_scval(&env, &other)],
            amount.clone(),
        );
        assert!(matches!(
            validate_clawback_event(&env, &[wrong_address_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let wrong_amount_event =
            make_event(topics.clone(), ScVal::I128(Int128Parts { hi: 0, lo: 41 }));
        assert!(matches!(
            validate_clawback_event(&env, &[wrong_amount_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let wrong_map_amount_event = make_event(
            topics.clone(),
            ScVal::Map(Some(
                vec![entry("amount", ScVal::I128(Int128Parts { hi: 0, lo: 41 }))]
                    .try_into()
                    .unwrap(),
            )),
        );
        assert!(matches!(
            validate_clawback_event(&env, &[wrong_map_amount_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let missing_topic_event = make_event(vec![symbol("clawback")], amount.clone());
        assert!(matches!(
            validate_clawback_event(&env, &[missing_topic_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let missing_amount_event = make_event(
            topics.clone(),
            ScVal::Map(Some(
                vec![entry("other", amount.clone())].try_into().unwrap(),
            )),
        );
        assert!(matches!(
            validate_clawback_event(&env, &[missing_amount_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let non_symbol_key_event = make_event(
            topics.clone(),
            ScVal::Map(Some(
                vec![ScMapEntry {
                    key: ScVal::I128(Int128Parts { hi: 0, lo: 1 }),
                    val: amount.clone(),
                }]
                .try_into()
                .unwrap(),
            )),
        );
        assert!(matches!(
            validate_clawback_event(&env, &[non_symbol_key_event], &from, expected_amount),
            Err(EventError::Invalid(_))
        ));

        let unsupported_event = make_event(topics.clone(), ScVal::Bool(true));
        assert!(matches!(
            validate_clawback_event(&env, &[unsupported_event], &from, expected_amount),
            Err(EventError::Unsupported(_))
        ));

        let valid_map_event = make_event(
            topics,
            ScVal::Map(Some(vec![entry("amount", amount)].try_into().unwrap())),
        );
        let parsed = validate_clawback_event(&env, &[valid_map_event], &from, expected_amount)
            .expect("valid clawback map payload must pass");
        assert_eq!(parsed.format, EventDataFormat::Map);
    }
}
