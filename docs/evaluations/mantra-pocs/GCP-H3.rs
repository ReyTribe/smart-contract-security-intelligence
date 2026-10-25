//! GCP-H3: reverse_simulate_swap_operations runs a forward simulation (selling the desired ask
//! amount back into each pool) instead of a reverse simulation, so it under-quotes the offer
//! required for an exact-output multi-hop trade. A user sizing a trade with it gets far less.
use std::cell::RefCell;

use cosmwasm_std::{coin, Addr, Decimal, Uint128};

use amm::fee::{Fee, PoolFee};
use amm::pool_manager::{PoolType, SwapOperation};
use common_testing::multi_test::stargate_mock::StargateMock;

use crate::tests::suite::TestingSuite;

const WANT: u128 = 100_000_000; // user wants exactly 100 USD (6 decimals)

fn bal(suite: &mut TestingSuite, who: &Addr, denom: &str) -> u128 {
    let b = RefCell::new(0u128);
    suite.query_balance(&who.to_string(), denom, |r| {
        *b.borrow_mut() = r.unwrap().amount.u128();
    });
    b.into_inner()
}

/// Two realistic constant-product pools: whale/luna (1e9 / 2e9) and luna/usd (2e9 / 2e9),
/// each with 1% protocol + 2% swap fee. Route: whale -> luna -> usd.
fn setup() -> (TestingSuite, Addr, Vec<SwapOperation>) {
    let mut suite = TestingSuite::default_with_balances(
        vec![
            coin(10_000_000_000u128, "uwhale".to_string()),
            coin(10_000_000_000u128, "uluna".to_string()),
            coin(10_000_000_000u128, "uusd".to_string()),
            coin(10_000_000_000u128, "uom".to_string()),
        ],
        StargateMock::new("uom".to_string(), "8888".to_string()),
    );
    let creator = suite.creator();
    let user = suite.senders[1].clone();
    let fees = || PoolFee {
        protocol_fee: Fee { share: Decimal::percent(1) },
        swap_fee: Fee { share: Decimal::percent(2) },
        burn_fee: Fee { share: Decimal::zero() },
        extra_fees: vec![],
    };
    suite.instantiate_default().add_one_epoch();
    for (id, a, b) in [("p1", "uwhale", "uluna"), ("p2", "uluna", "uusd")] {
        suite.create_pool(
            &creator,
            vec![a.to_string(), b.to_string()],
            vec![6u8, 6u8],
            fees(),
            PoolType::ConstantProduct,
            Some(id.to_string()),
            vec![coin(1000, "uusd"), coin(8888, "uom")],
            |r| {
                r.unwrap();
            },
        );
    }
    suite.provide_liquidity(&creator, "o.p1".into(), None, None, None, None,
        vec![coin(1_000_000_000, "uwhale"), coin(2_000_000_000, "uluna")], |r| { r.unwrap(); });
    suite.provide_liquidity(&creator, "o.p2".into(), None, None, None, None,
        vec![coin(2_000_000_000, "uluna"), coin(2_000_000_000, "uusd")], |r| { r.unwrap(); });
    let ops = vec![
        SwapOperation::MantraSwap {
            token_in_denom: "uwhale".into(),
            token_out_denom: "uluna".into(),
            pool_identifier: "o.p1".into(),
        },
        SwapOperation::MantraSwap {
            token_in_denom: "uluna".into(),
            token_out_denom: "uusd".into(),
            pool_identifier: "o.p2".into(),
        },
    ];
    (suite, user, ops)
}

/// Quote from ReverseSimulateSwapOperations (the buggy route-level query).
fn route_quote(suite: &mut TestingSuite, ops: &[SwapOperation]) -> u128 {
    let q = RefCell::new(0u128);
    suite.query_reverse_simulate_swap_operations(Uint128::new(WANT), ops.to_vec(), |r| {
        *q.borrow_mut() = r.unwrap().amount.u128();
    });
    q.into_inner()
}

/// Correct exact-output quote: chain the single-hop ReverseSimulation backwards.
fn chained_reverse_quote(suite: &mut TestingSuite) -> u128 {
    let luna = RefCell::new(0u128);
    suite.query_reverse_simulation("o.p2".into(), coin(WANT, "uusd"), "uluna".into(), |r| {
        *luna.borrow_mut() = r.unwrap().offer_amount.u128();
    });
    let luna = luna.into_inner();
    let whale = RefCell::new(0u128);
    suite.query_reverse_simulation("o.p1".into(), coin(luna, "uluna"), "uwhale".into(), |r| {
        *whale.borrow_mut() = r.unwrap().offer_amount.u128();
    });
    whale.into_inner()
}

fn execute(suite: &mut TestingSuite, user: &Addr, ops: &[SwapOperation], offer: u128,
           min: Option<u128>) -> Result<u128, String> {
    let before = bal(suite, user, "uusd");
    let err = RefCell::new(None);
    suite.execute_swap_operations(user, ops.to_vec(), min.map(Uint128::new), None,
        Some(Decimal::percent(50)), vec![coin(offer, "uwhale")], |r| {
            if let Err(e) = r { *err.borrow_mut() = Some(e.root_cause().to_string()); }
        });
    if let Some(e) = err.into_inner() { return Err(e); }
    Ok(bal(suite, user, "uusd") - before)
}

#[test]
fn scsi_gcp_h3_reverse_route_quote_underquotes_offer() {
    // Control: correct exact-output sizing via chained ReverseSimulation delivers >= WANT.
    let (mut s, user, ops) = setup();
    let correct = chained_reverse_quote(&mut s);
    let got_control = execute(&mut s, &user, &ops, correct, Some(WANT)).expect("control swap");
    println!("control: chained reverse quote = {correct} uwhale -> received {got_control} uusd (wanted {WANT})");
    assert!(got_control >= WANT * 999 / 1000, "control must deliver ~WANT");

    // Attack path: integrator sizes the same trade with ReverseSimulateSwapOperations.
    let (mut s, user, ops) = setup();
    let quote = route_quote(&mut s, &ops);
    println!("ReverseSimulateSwapOperations quote = {quote} uwhale vs correct {correct} uwhale ({:.2}% under)",
        100.0 * (correct - quote) as f64 / correct as f64);
    assert!(quote < correct * 90 / 100, "route quote under-quotes required offer by >10%");

    // 1) Executing with minimum_receive = WANT reverts: the exact-output trade cannot be done.
    let r = execute(&mut s, &user, &ops, quote, Some(WANT));
    println!("execute(quote, min_receive=WANT) -> {:?}", r);
    assert!(r.is_err(), "trade sized from the quote must fail its own minimum_receive");

    // 2) Executing without the bound silently under-fills.
    let got = execute(&mut s, &user, &ops, quote, None).expect("swap");
    println!("execute(quote, no min) -> received {got} uusd, shortfall {} ({:.2}%)",
        WANT - got, 100.0 * (WANT - got) as f64 / WANT as f64);
    assert!(got < WANT * 90 / 100, "user receives >10% less than requested");
}
