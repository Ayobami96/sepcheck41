use crate::types::{AllowanceEntry, MockTokenState};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    #[error("Missing authorization from account '{0}'")]
    Unauthorized(String),

    #[error("Insufficient balance for account '{account}': requested {requested}, available {available}")]
    InsufficientBalance {
        account: String,
        requested: i128,
        available: i128,
    },

    #[error("Insufficient allowance for spender '{spender}' from '{from}': requested {requested}, allowed {allowed}")]
    InsufficientAllowance {
        spender: String,
        from: String,
        requested: i128,
        allowed: i128,
    },

    #[error("Allowance expired at ledger {expiration}, current ledger {current}")]
    AllowanceExpired { expiration: u32, current: u32 },

    #[error("Negative transfer amount {0} disallowed")]
    NegativeAmount(i128),

    #[error("Supply invariant violation: total supply {expected} does not equal sum of balances {actual}")]
    SupplyInvariantViolation { expected: i128, actual: i128 },

    #[error("Allowance invariant violation: negative allowance for ({from}, {spender}): {amount}")]
    NegativeAllowance {
        from: String,
        spender: String,
        amount: i128,
    },

    #[error(
        "Allowance expiration {expiration} exceeds maximum permitted ledger horizon {max_allowed}"
    )]
    AllowanceExpirationExceeded { expiration: u32, max_allowed: u32 },
}

pub struct TokenRunner;

impl TokenRunner {
    pub fn validate_allowance_ttl(
        expiration: u32,
        current_ledger: u32,
        max_duration_ledgers: u32,
    ) -> Result<(), TokenError> {
        let max_allowed = current_ledger.saturating_add(max_duration_ledgers);
        if expiration > max_allowed {
            return Err(TokenError::AllowanceExpirationExceeded {
                expiration,
                max_allowed,
            });
        }
        Ok(())
    }

    pub fn verify_zero_transfer_conservation(initial_balance: i128, final_balance: i128) -> bool {
        initial_balance == final_balance
    }
    pub fn transfer(
        state: &mut MockTokenState,
        from: &str,
        to: &str,
        amount: i128,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !authorized {
            return Err(TokenError::Unauthorized(from.to_string()));
        }

        let from_bal = state.balances.get(from).copied().unwrap_or(0);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance {
                account: from.to_string(),
                requested: amount,
                available: from_bal,
            });
        }

        *state.balances.entry(from.to_string()).or_insert(0) -= amount;
        *state.balances.entry(to.to_string()).or_insert(0) += amount;
        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Transfer {
                from: from.to_string(),
                to: to.to_string(),
                amount,
            },
        });
        Ok(())
    }

    pub fn approve(
        state: &mut MockTokenState,
        from: &str,
        spender: &str,
        amount: i128,
        expiration_ledger: u32,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !authorized {
            return Err(TokenError::Unauthorized(from.to_string()));
        }

        state.allowances.insert(
            (from.to_string(), spender.to_string()),
            AllowanceEntry {
                from: from.to_string(),
                spender: spender.to_string(),
                amount,
                expiration_ledger,
            },
        );
        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Approve {
                from: from.to_string(),
                spender: spender.to_string(),
                amount,
                expiration_ledger,
            },
        });
        Ok(())
    }

    pub fn transfer_from(
        state: &mut MockTokenState,
        spender: &str,
        from: &str,
        to: &str,
        amount: i128,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !authorized {
            return Err(TokenError::Unauthorized(spender.to_string()));
        }

        let key = (from.to_string(), spender.to_string());
        let allowance = state.allowances.get(&key).cloned().ok_or_else(|| {
            TokenError::InsufficientAllowance {
                spender: spender.to_string(),
                from: from.to_string(),
                requested: amount,
                allowed: 0,
            }
        })?;

        if allowance.expiration_ledger < state.current_ledger {
            return Err(TokenError::AllowanceExpired {
                expiration: allowance.expiration_ledger,
                current: state.current_ledger,
            });
        }

        if allowance.amount < amount {
            return Err(TokenError::InsufficientAllowance {
                spender: spender.to_string(),
                from: from.to_string(),
                requested: amount,
                allowed: allowance.amount,
            });
        }

        let from_bal = state.balances.get(from).copied().unwrap_or(0);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance {
                account: from.to_string(),
                requested: amount,
                available: from_bal,
            });
        }

        // Deduct balance and allowance
        *state.balances.entry(from.to_string()).or_insert(0) -= amount;
        *state.balances.entry(to.to_string()).or_insert(0) += amount;
        state.allowances.get_mut(&key).unwrap().amount -= amount;
        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Transfer {
                from: from.to_string(),
                to: to.to_string(),
                amount,
            },
        });

        Ok(())
    }

    pub fn burn(
        state: &mut MockTokenState,
        from: &str,
        amount: i128,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !authorized {
            return Err(TokenError::Unauthorized(from.to_string()));
        }

        let from_bal = state.balances.get(from).copied().unwrap_or(0);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance {
                account: from.to_string(),
                requested: amount,
                available: from_bal,
            });
        }

        *state.balances.entry(from.to_string()).or_insert(0) -= amount;
        state.total_supply -= amount;
        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Burn {
                from: from.to_string(),
                amount,
            },
        });
        Ok(())
    }

    pub fn burn_from(
        state: &mut MockTokenState,
        spender: &str,
        from: &str,
        amount: i128,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !authorized {
            return Err(TokenError::Unauthorized(spender.to_string()));
        }

        let key = (from.to_string(), spender.to_string());
        let allowance = state.allowances.get(&key).cloned().ok_or_else(|| {
            TokenError::InsufficientAllowance {
                spender: spender.to_string(),
                from: from.to_string(),
                requested: amount,
                allowed: 0,
            }
        })?;

        if allowance.expiration_ledger < state.current_ledger {
            return Err(TokenError::AllowanceExpired {
                expiration: allowance.expiration_ledger,
                current: state.current_ledger,
            });
        }

        if allowance.amount < amount {
            return Err(TokenError::InsufficientAllowance {
                spender: spender.to_string(),
                from: from.to_string(),
                requested: amount,
                allowed: allowance.amount,
            });
        }

        let from_bal = state.balances.get(from).copied().unwrap_or(0);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance {
                account: from.to_string(),
                requested: amount,
                available: from_bal,
            });
        }

        *state.balances.entry(from.to_string()).or_insert(0) -= amount;
        state.total_supply -= amount;
        state.allowances.get_mut(&key).unwrap().amount -= amount;
        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Burn {
                from: from.to_string(),
                amount,
            },
        });

        Ok(())
    }

    pub fn verify_supply_invariant(state: &MockTokenState) -> Result<(), TokenError> {
        let sum = state.total_balance_sum();
        if sum != state.total_supply {
            Err(TokenError::SupplyInvariantViolation {
                expected: state.total_supply,
                actual: sum,
            })
        } else {
            Ok(())
        }
    }

    pub fn decimals(state: &MockTokenState) -> u32 {
        state.metadata.as_ref().map(|m| m.decimal).unwrap_or(7)
    }

    pub fn name(state: &MockTokenState) -> String {
        state
            .metadata
            .as_ref()
            .map(|m| m.name.clone())
            .unwrap_or_default()
    }

    pub fn symbol(state: &MockTokenState) -> String {
        state
            .metadata
            .as_ref()
            .map(|m| m.symbol.clone())
            .unwrap_or_default()
    }

    pub fn batch_transfer(
        state: &mut MockTokenState,
        transfers: &[(&str, &str, i128)],
        authorized: bool,
    ) -> Result<(), TokenError> {
        let mut snapshot = state.clone();
        for &(from, to, amount) in transfers {
            Self::transfer(&mut snapshot, from, to, amount, authorized)?;
        }
        *state = snapshot;
        Ok(())
    }

    pub fn clawback(
        state: &mut MockTokenState,
        admin: &str,
        from: &str,
        amount: i128,
        is_admin_authorized: bool,
    ) -> Result<(), TokenError> {
        if amount < 0 {
            return Err(TokenError::NegativeAmount(amount));
        }
        if !is_admin_authorized {
            return Err(TokenError::Unauthorized(admin.to_string()));
        }

        let from_bal = state.balances.get(from).copied().unwrap_or(0);
        if from_bal < amount {
            return Err(TokenError::InsufficientBalance {
                account: from.to_string(),
                requested: amount,
                available: from_bal,
            });
        }

        state.balances.insert(from.to_string(), from_bal - amount);
        state.total_supply -= amount;

        state.emitted_events.push(crate::events::EmittedTokenEvent {
            ledger: state.current_ledger,
            event: crate::events::TokenEventType::Clawback {
                admin: admin.to_string(),
                from: from.to_string(),
                amount,
            },
        });

        Ok(())
    }

    pub fn reset_allowance(
        state: &mut MockTokenState,
        from: &str,
        spender: &str,
        authorized: bool,
    ) -> Result<(), TokenError> {
        if !authorized {
            return Err(TokenError::Unauthorized(from.to_string()));
        }
        let key = (from.to_string(), spender.to_string());
        if let Some(entry) = state.allowances.get_mut(&key) {
            entry.amount = 0;
        }
        Ok(())
    }

    /// Verifies all registered allowances remain strictly non-negative.
    pub fn verify_allowance_invariants(state: &MockTokenState) -> Result<(), TokenError> {
        for ((from, spender), entry) in &state.allowances {
            if entry.amount < 0 {
                return Err(TokenError::NegativeAllowance {
                    from: from.clone(),
                    spender: spender.clone(),
                    amount: entry.amount,
                });
            }
        }
        Ok(())
    }

    /// Verifies that total_supply matches the sum of all account balances.
    pub fn verify_supply_invariants(state: &MockTokenState) -> Result<(), TokenError> {
        Self::verify_supply_invariant(state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EmittedTokenEvent, TokenEventType};

    #[test]
    fn burn_from_emits_burn_event_on_success_and_not_on_failure() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.current_ledger = 1234;
        state.mint("ALICE", 1_000);
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 500, 1500, true)
            .expect("approve should succeed");
        let events_after_approve = state.emitted_events.len();

        TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 200, true)
            .expect("burn_from should succeed");
        assert_eq!(state.emitted_events.len(), events_after_approve + 1);
        assert_eq!(
            state.emitted_events.last(),
            Some(&EmittedTokenEvent {
                ledger: 1234,
                event: TokenEventType::Burn {
                    from: "ALICE".to_string(),
                    amount: 200,
                },
            })
        );

        let events_before_failures = state.emitted_events.len();
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", -1, true),
            Err(TokenError::NegativeAmount(-1))
        );
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 50, false),
            Err(TokenError::Unauthorized("SPENDER".to_string()))
        );
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 400, true),
            Err(TokenError::InsufficientAllowance {
                spender: "SPENDER".to_string(),
                from: "ALICE".to_string(),
                requested: 400,
                allowed: 300,
            })
        );
        state.current_ledger = 1501;
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 10, true),
            Err(TokenError::AllowanceExpired {
                expiration: 1500,
                current: 1501,
            })
        );
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 2_000, 2000, true)
            .expect("approve should succeed");
        let events_before_insufficient_balance = state.emitted_events.len();
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 1_000, true),
            Err(TokenError::InsufficientBalance {
                account: "ALICE".to_string(),
                requested: 1_000,
                available: 800,
            })
        );

        assert_eq!(
            state.emitted_events.len(),
            events_before_insufficient_balance
        );
        assert_eq!(
            events_before_insufficient_balance,
            events_before_failures + 1
        );
    }

    #[test]
    fn approve_rejects_negative_amount_and_allows_zero() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);

        let err = TokenRunner::approve(&mut state, "ALICE", "SPENDER", -1, 1500, true)
            .expect_err("negative approval must fail");
        assert_eq!(err, TokenError::NegativeAmount(-1));
        assert!(state.allowances.is_empty());
        assert!(state.emitted_events.is_empty());

        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 0, 1500, true)
            .expect("zero-amount approval must succeed");
        assert_eq!(
            state
                .allowances
                .get(&("ALICE".to_string(), "SPENDER".to_string())),
            Some(&AllowanceEntry {
                from: "ALICE".to_string(),
                spender: "SPENDER".to_string(),
                amount: 0,
                expiration_ledger: 1500,
            })
        );
        assert_eq!(
            state.emitted_events,
            vec![EmittedTokenEvent {
                ledger: state.current_ledger,
                event: TokenEventType::Approve {
                    from: "ALICE".to_string(),
                    spender: "SPENDER".to_string(),
                    amount: 0,
                    expiration_ledger: 1500,
                },
            }]
        );
    }

    #[test]
    fn reset_allowance_zeroes_existing_allowance_when_authorized() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 500, 1500, true)
            .expect("approve should succeed");

        assert_eq!(
            TokenRunner::reset_allowance(&mut state, "ALICE", "SPENDER", true),
            Ok(())
        );
        assert_eq!(
            state
                .allowances
                .get(&("ALICE".to_string(), "SPENDER".to_string())),
            Some(&AllowanceEntry {
                from: "ALICE".to_string(),
                spender: "SPENDER".to_string(),
                amount: 0,
                expiration_ledger: 1500,
            })
        );
    }

    #[test]
    fn reset_allowance_is_noop_without_existing_allowance() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);

        assert_eq!(
            TokenRunner::reset_allowance(&mut state, "ALICE", "SPENDER", true),
            Ok(())
        );
        assert!(state.allowances.is_empty());
    }

    #[test]
    fn reset_allowance_rejects_unauthorized_without_modifying_allowance() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 500, 1500, true)
            .expect("approve should succeed");

        assert_eq!(
            TokenRunner::reset_allowance(&mut state, "ALICE", "SPENDER", false),
            Err(TokenError::Unauthorized("ALICE".to_string()))
        );
        assert_eq!(
            state
                .allowances
                .get(&("ALICE".to_string(), "SPENDER".to_string()))
                .map(|entry| entry.amount),
            Some(500)
        );
    }

    #[test]
    fn verify_allowance_invariants_accepts_zero_and_positive_allowances() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        assert_eq!(TokenRunner::verify_allowance_invariants(&state), Ok(()));

        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 0, 1500, true)
            .expect("zero approve should succeed");
        TokenRunner::approve(&mut state, "BOB", "SPENDER", 250, 1500, true)
            .expect("positive approve should succeed");
        assert_eq!(TokenRunner::verify_allowance_invariants(&state), Ok(()));
    }

    #[test]
    fn verify_allowance_invariants_rejects_negative_allowance() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.allowances.insert(
            ("ALICE".to_string(), "SPENDER".to_string()),
            AllowanceEntry {
                from: "ALICE".to_string(),
                spender: "SPENDER".to_string(),
                amount: -1,
                expiration_ledger: 1500,
            },
        );

        assert_eq!(
            TokenRunner::verify_allowance_invariants(&state),
            Err(TokenError::NegativeAllowance {
                from: "ALICE".to_string(),
                spender: "SPENDER".to_string(),
                amount: -1,
            })
        );
    }

    #[test]
    fn verify_supply_invariants_agrees_with_verify_supply_invariant() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.mint("ALICE", 600);
        state.mint("BOB", 400);

        assert_eq!(TokenRunner::verify_supply_invariant(&state), Ok(()));
        assert_eq!(
            TokenRunner::verify_supply_invariants(&state),
            TokenRunner::verify_supply_invariant(&state)
        );

        state.total_supply = 1_250;
        let expected_over = Err(TokenError::SupplyInvariantViolation {
            expected: 1_250,
            actual: 1_000,
        });
        assert_eq!(TokenRunner::verify_supply_invariant(&state), expected_over);
        assert_eq!(TokenRunner::verify_supply_invariants(&state), expected_over);

        state.total_supply = 750;
        let expected_under = Err(TokenError::SupplyInvariantViolation {
            expected: 750,
            actual: 1_000,
        });
        assert_eq!(TokenRunner::verify_supply_invariant(&state), expected_under);
        assert_eq!(
            TokenRunner::verify_supply_invariants(&state),
            expected_under
        );
    }

    #[test]
    fn metadata_getters_return_defaults_and_configured_values() {
        let default_state = MockTokenState::default();
        assert_eq!(TokenRunner::decimals(&default_state), 7);
        assert_eq!(TokenRunner::name(&default_state), "");
        assert_eq!(TokenRunner::symbol(&default_state), "");

        let configured_state = MockTokenState::new("USD Coin", "USDC", 6);
        assert_eq!(TokenRunner::decimals(&configured_state), 6);
        assert_eq!(TokenRunner::name(&configured_state), "USD Coin");
        assert_eq!(TokenRunner::symbol(&configured_state), "USDC");
    }

    #[test]
    fn validate_allowance_ttl_exact_boundary_and_u32_max_saturation() {
        let current_ledger = 1_000;
        let max_duration_ledgers = 500;
        let max_allowed = current_ledger + max_duration_ledgers;

        assert_eq!(
            TokenRunner::validate_allowance_ttl(max_allowed, current_ledger, max_duration_ledgers),
            Ok(())
        );
        assert_eq!(
            TokenRunner::validate_allowance_ttl(
                max_allowed + 1,
                current_ledger,
                max_duration_ledgers,
            ),
            Err(TokenError::AllowanceExpirationExceeded {
                expiration: max_allowed + 1,
                max_allowed,
            })
        );

        assert_eq!(
            TokenRunner::validate_allowance_ttl(u32::MAX, u32::MAX - 10, 100),
            Ok(())
        );

        assert_eq!(
            TokenRunner::validate_allowance_ttl(current_ledger, current_ledger, 0),
            Ok(())
        );
        assert_eq!(
            TokenRunner::validate_allowance_ttl(current_ledger + 1, current_ledger, 0),
            Err(TokenError::AllowanceExpirationExceeded {
                expiration: current_ledger + 1,
                max_allowed: current_ledger,
            })
        );
    }

    #[test]
    fn transfer_and_transfer_from_error_paths_preserve_state() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.current_ledger = 100;
        state.mint("ALICE", 50);
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 200, 500, true)
            .expect("approve should succeed");

        let balances_before = state.balances.clone();
        let allowances_before = state.allowances.clone();
        let supply_before = state.total_supply;
        let events_before = state.emitted_events.len();

        // transfer failure branches
        assert_eq!(
            TokenRunner::transfer(&mut state, "ALICE", "BOB", -10, true),
            Err(TokenError::NegativeAmount(-10))
        );
        assert_eq!(
            TokenRunner::transfer(&mut state, "ALICE", "BOB", 51, true),
            Err(TokenError::InsufficientBalance {
                account: "ALICE".to_string(),
                requested: 51,
                available: 50,
            })
        );
        assert_eq!(
            TokenRunner::transfer(&mut state, "UNFUNDED", "BOB", 1, true),
            Err(TokenError::InsufficientBalance {
                account: "UNFUNDED".to_string(),
                requested: 1,
                available: 0,
            })
        );

        // transfer_from failure branches
        assert_eq!(
            TokenRunner::transfer_from(&mut state, "SPENDER", "ALICE", "BOB", -5, true),
            Err(TokenError::NegativeAmount(-5))
        );
        assert_eq!(
            TokenRunner::transfer_from(&mut state, "SPENDER", "ALICE", "BOB", 10, false),
            Err(TokenError::Unauthorized("SPENDER".to_string()))
        );
        assert_eq!(
            TokenRunner::transfer_from(&mut state, "OTHER_SPENDER", "ALICE", "BOB", 10, true),
            Err(TokenError::InsufficientAllowance {
                spender: "OTHER_SPENDER".to_string(),
                from: "ALICE".to_string(),
                requested: 10,
                allowed: 0,
            })
        );
        assert_eq!(
            TokenRunner::transfer_from(&mut state, "SPENDER", "ALICE", "BOB", 100, true),
            Err(TokenError::InsufficientBalance {
                account: "ALICE".to_string(),
                requested: 100,
                available: 50,
            })
        );

        assert_eq!(state.balances, balances_before);
        assert_eq!(state.allowances, allowances_before);
        assert_eq!(state.total_supply, supply_before);
        assert_eq!(state.emitted_events.len(), events_before);
    }

    #[test]
    fn burn_from_error_paths_preserve_state() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.current_ledger = 200;
        state.mint("ALICE", 500);
        TokenRunner::approve(&mut state, "ALICE", "SPENDER", 1_000, 300, true)
            .expect("approve should succeed");

        let balances_before = state.balances.clone();
        let allowances_before = state.allowances.clone();
        let supply_before = state.total_supply;
        let events_before = state.emitted_events.len();

        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", -1, true),
            Err(TokenError::NegativeAmount(-1))
        );
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 50, false),
            Err(TokenError::Unauthorized("SPENDER".to_string()))
        );
        assert_eq!(
            TokenRunner::burn_from(&mut state, "NO_ALLOWANCE", "ALICE", 50, true),
            Err(TokenError::InsufficientAllowance {
                spender: "NO_ALLOWANCE".to_string(),
                from: "ALICE".to_string(),
                requested: 50,
                allowed: 0,
            })
        );
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 600, true),
            Err(TokenError::InsufficientBalance {
                account: "ALICE".to_string(),
                requested: 600,
                available: 500,
            })
        );

        state.current_ledger = 301;
        assert_eq!(
            TokenRunner::burn_from(&mut state, "SPENDER", "ALICE", 10, true),
            Err(TokenError::AllowanceExpired {
                expiration: 300,
                current: 301,
            })
        );

        assert_eq!(state.balances, balances_before);
        assert_eq!(state.allowances, allowances_before);
        assert_eq!(state.total_supply, supply_before);
        assert_eq!(state.emitted_events.len(), events_before);
    }

    #[test]
    fn clawback_negative_insufficient_and_zero_amount_behavior() {
        let mut state = MockTokenState::new("Native Token", "NTK", 7);
        state.current_ledger = 42;
        state.mint("ALICE", 250);

        let balances_before = state.balances.clone();
        let supply_before = state.total_supply;
        let events_before = state.emitted_events.len();

        assert_eq!(
            TokenRunner::clawback(&mut state, "ADMIN", "ALICE", -1, true),
            Err(TokenError::NegativeAmount(-1))
        );
        assert_eq!(
            TokenRunner::clawback(&mut state, "ADMIN", "ALICE", 300, true),
            Err(TokenError::InsufficientBalance {
                account: "ALICE".to_string(),
                requested: 300,
                available: 250,
            })
        );
        assert_eq!(state.balances, balances_before);
        assert_eq!(state.total_supply, supply_before);
        assert_eq!(state.emitted_events.len(), events_before);

        assert_eq!(
            TokenRunner::clawback(&mut state, "ADMIN", "ALICE", 0, true),
            Ok(())
        );
        assert_eq!(state.balances, balances_before);
        assert_eq!(state.total_supply, supply_before);
        assert_eq!(state.emitted_events.len(), events_before + 1);
        assert_eq!(
            state.emitted_events.last(),
            Some(&EmittedTokenEvent {
                ledger: 42,
                event: TokenEventType::Clawback {
                    admin: "ADMIN".to_string(),
                    from: "ALICE".to_string(),
                    amount: 0,
                },
            })
        );
    }
}
