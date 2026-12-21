#![no_std]

use soroban_sdk::{
    contract, contractimpl, contracttype, Address, Env, IntoVal, Map, MuxedAddress, String, Symbol,
    Val,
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
pub struct ReferenceTokenWasm;

#[contractimpl]
impl ReferenceTokenWasm {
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

    #[allow(deprecated)]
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
            "live_until_ledger less than current ledger"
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

    #[allow(deprecated)]
    pub fn transfer(env: Env, from: Address, to: MuxedAddress, amount: i128) {
        from.require_auth();
        assert!(amount >= 0, "negative amount");
        let fb = Self::balance(env.clone(), from.clone());
        assert!(fb >= amount, "insufficient balance");
        let to_addr = to.address();
        let to_muxed_id = to.id();
        env.storage()
            .persistent()
            .set(&Key::Bal(from.clone()), &(fb - amount));
        let tb = Self::balance(env.clone(), to_addr.clone());
        env.storage()
            .persistent()
            .set(&Key::Bal(to_addr.clone()), &(tb + amount));
        let topics = (Symbol::new(&env, "transfer"), from, to_addr);
        if let Some(id) = to_muxed_id {
            let mut map: Map<Symbol, Val> = Map::new(&env);
            map.set(Symbol::new(&env, "amount"), amount.into_val(&env));
            map.set(Symbol::new(&env, "to_muxed_id"), id.into_val(&env));
            env.events().publish(topics, map);
        } else {
            env.events().publish(topics, amount);
        }
    }

    #[allow(deprecated)]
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

    #[allow(deprecated)]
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

    #[allow(deprecated)]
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
        String::from_str(&env, "Reference WASM SEP-41")
    }

    pub fn symbol(env: Env) -> String {
        String::from_str(&env, "RWASM")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soroban_sdk::testutils::{Address as _, Ledger as _};

    fn setup() -> (Env, ReferenceTokenWasmClient<'static>) {
        let env = Env::default();
        let contract_id = env.register(ReferenceTokenWasm, ());
        let client = ReferenceTokenWasmClient::new(&env, &contract_id);
        (env, client)
    }

    #[test]
    fn metadata_and_initial_balances_match_defaults() {
        let (env, client) = setup();
        let alice = Address::generate(&env);
        let spender = Address::generate(&env);

        assert_eq!(client.decimals(), 7);
        assert_eq!(
            client.name(),
            String::from_str(&env, "Reference WASM SEP-41")
        );
        assert_eq!(client.symbol(), String::from_str(&env, "RWASM"));
        assert_eq!(client.balance(&alice), 0);
        assert_eq!(client.allowance(&alice, &spender), 0);
    }

    #[test]
    fn approve_respects_live_until_ledger_boundary() {
        let (env, client) = setup();
        env.mock_all_auths();
        env.ledger().set_sequence_number(10);

        let alice = Address::generate(&env);
        let spender = Address::generate(&env);

        client.approve(&alice, &spender, &250, &15);

        env.ledger().set_sequence_number(15);
        assert_eq!(client.allowance(&alice, &spender), 250);

        env.ledger().set_sequence_number(16);
        assert_eq!(client.allowance(&alice, &spender), 0);
    }

    #[test]
    #[should_panic(expected = "negative amount")]
    fn approve_rejects_negative_amount() {
        let (env, client) = setup();
        env.mock_all_auths();
        let alice = Address::generate(&env);
        let spender = Address::generate(&env);
        client.approve(&alice, &spender, &-1, &10);
    }

    #[test]
    #[should_panic(expected = "live_until_ledger less than current ledger")]
    fn approve_rejects_past_live_until_ledger_for_positive_amount() {
        let (env, client) = setup();
        env.mock_all_auths();
        env.ledger().set_sequence_number(20);
        let alice = Address::generate(&env);
        let spender = Address::generate(&env);
        client.approve(&alice, &spender, &100, &19);
    }
}
