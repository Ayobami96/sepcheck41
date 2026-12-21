use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenMetadata {
    pub decimal: u32,
    pub name: String,
    pub symbol: String,
}

impl TokenMetadata {
    pub fn format_scaled(&self, raw_amount: i128) -> String {
        if self.decimal == 0 {
            return raw_amount.to_string();
        }
        let factor = 10i128.pow(self.decimal);
        let absolute = raw_amount.unsigned_abs();
        let whole = absolute / factor as u128;
        let frac = absolute % factor as u128;
        let sign = if raw_amount.is_negative() { "-" } else { "" };
        format!(
            "{}{}.{:0width$}",
            sign,
            whole,
            frac,
            width = self.decimal as usize
        )
    }

    pub fn validate_symbol_format(symbol: &str) -> Result<(), &'static str> {
        if symbol.is_empty() || symbol.len() > 12 {
            return Err("Symbol length must be between 1 and 12 characters");
        }
        if !symbol
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err("Symbol must contain only ASCII alphanumeric or underscore characters");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowanceEntry {
    pub from: String,
    pub spender: String,
    pub amount: i128,
    pub expiration_ledger: u32,
}

#[cfg(test)]
mod tests {
    use super::TokenMetadata;

    fn metadata(decimal: u32) -> TokenMetadata {
        TokenMetadata {
            decimal,
            name: "Test".to_string(),
            symbol: "TEST".to_string(),
        }
    }

    #[test]
    fn format_scaled_preserves_sign_and_zero_decimal_formatting() {
        let metadata = self::metadata(7);
        assert_eq!(metadata.format_scaled(15_000_000), "1.5000000");
        assert_eq!(metadata.format_scaled(0), "0.0000000");
        assert_eq!(metadata.format_scaled(-5), "-0.0000005");
        assert_eq!(metadata.format_scaled(-15_000_000), "-1.5000000");

        let zero = self::metadata(0);
        assert_eq!(zero.format_scaled(42), "42");
        assert_eq!(zero.format_scaled(-42), "-42");
        assert_eq!(zero.format_scaled(0), "0");
    }

    #[test]
    fn validate_symbol_format_boundary_and_character_rules() {
        for valid in ["A", "ABCDEFGHIJKL", "USD2", "A_B_1"] {
            assert!(
                TokenMetadata::validate_symbol_format(valid).is_ok(),
                "expected valid symbol: {valid}"
            );
        }

        for invalid in ["", "ABCDEFGHIJKLM", "USD C", "USD-C", "EUR€"] {
            assert!(
                TokenMetadata::validate_symbol_format(invalid).is_err(),
                "expected invalid symbol: {invalid}"
            );
        }
    }

    #[test]
    fn mock_token_state_initializes_expected_defaults() {
        let state = super::MockTokenState::new("Test", "TST", 7);

        assert_eq!(state.current_ledger, 1000);
        assert_eq!(state.total_supply, 0);
        assert!(state.balances.is_empty());
        assert!(state.allowances.is_empty());
        assert!(state.emitted_events.is_empty());

        let metadata = state.metadata.as_ref().unwrap();
        assert_eq!(metadata.name, "Test");
        assert_eq!(metadata.symbol, "TST");
        assert_eq!(metadata.decimal, 7);
    }

    #[test]
    fn mint_updates_balance_and_total_supply_for_positive_amounts() {
        let mut state = super::MockTokenState::new("Test", "TST", 7);

        state.mint("alice", 25);
        state.mint("alice", 10);
        state.mint("bob", 7);

        assert_eq!(state.balances.get("alice"), Some(&35));
        assert_eq!(state.balances.get("bob"), Some(&7));
        assert_eq!(state.total_supply, 42);
    }

    #[test]
    fn mint_ignores_zero_and_negative_amounts() {
        let mut state = super::MockTokenState::new("Test", "TST", 7);

        state.mint("alice", 0);
        state.mint("bob", -1);
        state.mint("carol", -100);

        assert!(state.balances.is_empty());
        assert_eq!(state.total_supply, 0);
    }

    #[test]
    fn total_balance_sum_sums_all_accounts_and_is_zero_when_empty() {
        let mut state = super::MockTokenState::new("Test", "TST", 7);
        assert_eq!(state.total_balance_sum(), 0);

        state.mint("alice", 10);
        state.mint("bob", 25);
        state.mint("carol", 5);

        assert_eq!(state.total_balance_sum(), 40);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MockTokenState {
    pub metadata: Option<TokenMetadata>,
    pub total_supply: i128,
    pub balances: std::collections::HashMap<String, i128>,
    pub allowances: std::collections::HashMap<(String, String), AllowanceEntry>,
    pub emitted_events: Vec<crate::events::EmittedTokenEvent>,
    pub current_ledger: u32,
}

impl MockTokenState {
    pub fn new(name: impl Into<String>, symbol: impl Into<String>, decimal: u32) -> Self {
        Self {
            metadata: Some(TokenMetadata {
                name: name.into(),
                symbol: symbol.into(),
                decimal,
            }),
            total_supply: 0,
            balances: std::collections::HashMap::new(),
            allowances: std::collections::HashMap::new(),
            emitted_events: Vec::new(),
            current_ledger: 1000,
        }
    }

    pub fn mint(&mut self, account: impl Into<String>, amount: i128) {
        if amount > 0 {
            *self.balances.entry(account.into()).or_insert(0) += amount;
            self.total_supply += amount;
        }
    }

    pub fn total_balance_sum(&self) -> i128 {
        self.balances.values().copied().sum()
    }
}
