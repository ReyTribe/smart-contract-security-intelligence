//! MTH-H4: assert_max_spread builds expected_return with Decimal::from_ratio(offer_amount, 1),
//! which panics ("Multiplication overflow") once offer_amount * 1e18 > u128::MAX (~3.4e20 raw),
//! i.e. ~340 whole tokens of an 18-decimal asset. Any Swap with belief_price above that size aborts,
//! so the belief_price slippage bound is unusable for real-size 18-decimal trades.
use std::panic::{catch_unwind, AssertUnwindSafe};

use cosmwasm_std::{coin, Addr, Decimal};

use amm::fee::{Fee, PoolFee};
use amm::pool_manager::PoolType;
use common_testing::multi_test::stargate_mock::StargateMock;

use crate::tests::suite::TestingSuite;

const E18: u128 = 1_000_000_000_000_000_000;

fn fees() -> PoolFee {
    PoolFee {
        protocol_fee: Fee { share: Decimal::zero() },
        swap_fee: Fee { share: Decimal::permille(3) },
        burn_fee: Fee { share: Decimal::zero() },
        extra_fees: vec![],
    }
}

fn bal(suite: &mut TestingSuite, who: &Addr, denom: &str) -> u128 {
    let out = std::cell::Cell::new(0u128);
    suite.query_balance(&who.to_string(), denom, |r| out.set(r.unwrap().amount.u128()));
    out.get()
}

/// Runs a swap; returns Ok(true) on success, Ok(false) on contract error, Err(panic msg) on panic.
fn try_swap(
    suite: &mut TestingSuite,
    user: &Addr,
    belief: Option<Decimal>,
    max_spread: Option<Decimal>,
    offer: u128,
) -> Result<bool, String> {
    let ok = std::cell::Cell::new(false);
    let res = catch_unwind(AssertUnwindSafe(|| {
        suite.swap(user, "uusdt".to_string(), belief, max_spread, None, "o.p".to_string(),
            vec![coin(offer, "uweth")], |r| {
                if let Err(e) = &r { println!("   contract error: {e:?}"); }
                ok.set(r.is_ok());
            });
    }));
    match res {
        Ok(()) => Ok(ok.get()),
        Err(p) => Err(p.downcast_ref::<String>().cloned()
            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "<non-string panic>".into())),
    }
}

#[test]
fn scsi_mth_h4_belief_price_swap_panics_above_340_tokens() {
    let mut suite = TestingSuite::default_with_balances(
        vec![
            coin(100_000_000u128 * E18, "uweth"),
            coin(100_000_000u128 * E18, "uusdt"),
            coin(10_000u128, "uusd"),
            coin(100_000u128, "uom"),
        ],
        StargateMock::new("uom".to_string(), "8888".to_string()),
    );
    let creator = suite.creator();
    let user = suite.senders[1].clone();
    let attacker = suite.senders[2].clone();
    suite.instantiate_default().add_one_epoch();

    // 18/18-decimal CP pool, 1:1 price, 1e6 whole tokens per side (1e24 raw).
    suite.create_pool(&creator, vec!["uweth".to_string(), "uusdt".to_string()], vec![18u8, 18u8],
        fees(), PoolType::ConstantProduct, Some("p".to_string()),
        vec![coin(1000, "uusd"), coin(8888, "uom")], |r| { r.unwrap(); });
    suite.provide_liquidity(&creator, "o.p".to_string(), None, None, None, None,
        vec![coin(1_000_000u128 * E18, "uweth"), coin(1_000_000u128 * E18, "uusdt")],
        |r| { r.unwrap(); });

    let belief = Some(Decimal::one());
    let spread = Some(Decimal::percent(10));
    let threshold = u128::MAX / E18; // ~3.40e20
    println!("threshold offer = {threshold} raw (~{} whole 18-dec tokens)", threshold / E18);

    // Control 1: 300 tokens (below threshold) with belief_price works.
    let r = try_swap(&mut suite, &user, belief, spread, 300 * E18);
    println!("300 tokens, belief_price=1: {r:?}");
    assert_eq!(r, Ok(true));

    // Attack-free failure: 341 tokens and 1,000 tokens with belief_price panic in Decimal::from_ratio.
    for whole in [341u128, 1_000, 100_000] {
        let usdt_before = bal(&mut suite, &user, "uusdt");
        let r = try_swap(&mut suite, &user, belief, spread, whole * E18);
        println!("{whole} tokens, belief_price=1: {r:?}");
        let msg = r.expect_err("expected panic");
        assert!(msg.contains("Multiplication overflow"), "unexpected panic: {msg}");
        assert_eq!(bal(&mut suite, &user, "uusdt"), usdt_before, "no tokens received");
    }
    // Any belief price, not only 1.0 (e.g. a very generous 0.5 belief) still panics.
    let r = try_swap(&mut suite, &user, Some(Decimal::percent(50)), Some(Decimal::percent(50)), 1_000 * E18);
    assert!(r.unwrap_err().contains("Multiplication overflow"));

    // Control 2: the same 1,000-token swap without belief_price succeeds.
    let before = bal(&mut suite, &user, "uusdt");
    let r = try_swap(&mut suite, &user, None, spread, 1_000 * E18);
    assert_eq!(r, Ok(true));
    let got_clean = bal(&mut suite, &user, "uusdt") - before;
    println!("1,000 tokens, no belief_price, clean pool: received {got_clean}");

    // Consequence: without belief_price, max_spread only bounds the spread vs the CURRENT (already
    // moved) reserves. An attacker front-runs with a 100,000-token buy of uusdt; the victim's
    // 1,000-token swap (forced to omit belief_price) still executes at the manipulated price.
    suite.swap(&attacker, "uusdt".to_string(), None, Some(Decimal::percent(50)), None, "o.p".to_string(),
        vec![coin(100_000u128 * E18, "uweth")], |r| { r.unwrap(); });
    let before = bal(&mut suite, &user, "uusdt");
    let r = try_swap(&mut suite, &user, None, spread, 1_000 * E18);
    assert_eq!(r, Ok(true), "max_spread-only swap is not blocked by the front-run");
    let got_sandwiched = bal(&mut suite, &user, "uusdt") - before;
    let loss_bps = (got_clean - got_sandwiched) * 10_000 / got_clean;
    println!("1,000 tokens after front-run, no belief_price: received {got_sandwiched} (loss {loss_bps} bps vs clean)");
    assert!(loss_bps > 1_000, "victim gets >10% less than the belief price would have allowed");

    // With belief_price the victim would have been protected, but the call panics instead.
    let r = try_swap(&mut suite, &user, belief, spread, 1_000 * E18);
    assert!(r.unwrap_err().contains("Multiplication overflow"));
    // Whereas a below-threshold belief_price swap in the moved pool is correctly rejected.
    let r = try_swap(&mut suite, &user, belief, spread, 300 * E18);
    println!("300 tokens after front-run, belief_price=1: {r:?}");
    assert_eq!(r, Ok(false), "belief_price protection works only below the threshold");
}
