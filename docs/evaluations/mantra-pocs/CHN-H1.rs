extern crate core;

use amm::constants::LP_SYMBOL;
use amm::farm_manager::{FarmAction, FarmParams, PositionAction};
use cosmwasm_std::{coin, Addr, Coin, Timestamp, Uint128};
use farm_manager::ContractError;
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::common::suite::TestingSuite;
use crate::common::MOCK_CONTRACT_ADDR_1;

mod common;

const DAY: u64 = 86_400;
// 1,000e18 + 1,000e18 deposit in an 18-decimal CP pool mints sqrt(x*y) = 1e21 LP (> ~3.4e20 limit)
const BIG_LP: u128 = 1_000_000_000_000_000_000_000; // 1e21
// 100e18 + 100e18 deposit -> 1e20 LP (below the Decimal limit)
const SMALL_LP: u128 = 100_000_000_000_000_000_000; // 1e20

fn farm(lp: String) -> FarmParams {
    FarmParams {
        lp_denom: lp,
        start_epoch: None,
        preliminary_end_epoch: None,
        curve: None,
        farm_asset: Coin { denom: "uusdy".into(), amount: Uint128::new(10_000) },
        farm_identifier: None,
    }
}

fn bal(suite: &mut TestingSuite, denom: &str, who: &Addr) -> Uint128 {
    let out = RefCell::new(Uint128::zero());
    suite.query_balance(denom.to_string(), who, |b| *out.borrow_mut() = b);
    out.into_inner()
}

fn now(suite: &mut TestingSuite) -> Timestamp {
    let t = RefCell::new(Timestamp::from_seconds(0));
    suite.get_time(|x| *t.borrow_mut() = x);
    t.into_inner()
}

/// Emergency-withdraw attempt; returns Ok(()) on success, Err(msg) on error or panic.
fn emergency(suite: &mut TestingSuite, who: &Addr, id: &str) -> Result<(), String> {
    let out = RefCell::new(Ok(()));
    let res = catch_unwind(AssertUnwindSafe(|| {
        suite.manage_position(
            who,
            PositionAction::Withdraw { identifier: id.into(), emergency_unlock: Some(true) },
            vec![],
            |r| {
                if let Err(e) = r {
                    *out.borrow_mut() = Err(format!("error: {e:?}"));
                }
            },
        );
    }));
    match res {
        Err(p) => Err(format!(
            "panic: {}",
            p.downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        )),
        Ok(_) => out.into_inner(),
    }
}

fn claim_err(suite: &mut TestingSuite, who: &Addr) -> Option<String> {
    let out = RefCell::new(None);
    suite.claim(who, vec![], |r| {
        if let Err(e) = r {
            *out.borrow_mut() = Some(format!("{e:?}"));
        }
    });
    out.into_inner()
}

fn close_err(suite: &mut TestingSuite, who: &Addr, id: &str) -> Option<String> {
    let out = RefCell::new(None);
    suite.manage_position(
        who,
        PositionAction::Close { identifier: id.into(), lp_asset: None },
        vec![],
        |r| {
            if let Err(e) = r {
                *out.borrow_mut() = Some(format!("{e:?}"));
            }
        },
    );
    out.into_inner()
}

fn withdraw_err(suite: &mut TestingSuite, who: &Addr, id: &str) -> Option<String> {
    let out = RefCell::new(None);
    suite.manage_position(
        who,
        PositionAction::Withdraw { identifier: id.into(), emergency_unlock: None },
        vec![],
        |r| {
            if let Err(e) = r {
                let s = match e.downcast::<ContractError>() {
                    Ok(ce) => format!("{ce:?}"),
                    Err(e) => format!("{e:?}"),
                };
                *out.borrow_mut() = Some(s);
            }
        },
    );
    out.into_inner()
}

/// CHN-H1 = GBL-H1 (claim/query/close DivideByZero from the global LAST_CLAIMED_EPOCH) +
/// MTH-H5 (emergency-unlock Decimal overflow for positions > ~3.4e20 LP).
/// A victim with a 1e21 LP-B position caught by the GBL-H1 condition can neither claim, close,
/// nor emergency-withdraw, and still cannot withdraw after the 1-day unlock period has long passed
/// (an open position never expires; only Close sets expiring_at).
/// Controls: (1) same GBL-H1 history with a 1e20 B position -> emergency exit works, claims resume;
/// (2) a 1e21 B position without the GBL-H1 history -> claim, close, and withdraw after unlock work.
#[test]
fn scsi_chn_h1_large_position_frozen_no_exit() {
    let lp_a = format!("factory/{MOCK_CONTRACT_ADDR_1}/1.{LP_SYMBOL}");
    let lp_b = format!("factory/{MOCK_CONTRACT_ADDR_1}/2.{LP_SYMBOL}");

    let mut suite = TestingSuite::default_with_balances(vec![
        coin(1_000_000_000u128, "uom"),
        coin(1_000_000_000u128, "uusdy"),
        coin(1_000_000_000u128, lp_a.clone()),
        coin(10 * BIG_LP, lp_b.clone()),
    ]);
    let creator = suite.creator();
    let victim = suite.senders[1].clone(); // GBL-H1 history + 1e21 B
    let small = suite.senders[2].clone(); // GBL-H1 history + 1e20 B (control 1)
    let big_fresh = suite.senders[3].clone(); // no claim history + 1e21 B (control 2)
    suite.instantiate_default();

    // farm on pool A; victim and small lock A LP, claim at epoch 3 -> LAST_CLAIMED_EPOCH = 3
    suite.manage_farm(&creator, FarmAction::Fill { params: farm(lp_a.clone()) },
        vec![coin(10_000, "uusdy"), coin(1_000, "uom")], |r| { r.unwrap(); });
    for (who, id) in [(&victim, "a"), (&small, "sa")] {
        suite.manage_position(who,
            PositionAction::Create { identifier: Some(id.into()), unlocking_duration: DAY, receiver: None },
            vec![coin(1_000, lp_a.clone())], |r| { r.unwrap(); });
    }
    suite.add_one_epoch().add_one_epoch().add_one_epoch(); // epoch 3
    for who in [&victim, &small] {
        suite.claim(who, vec![], |r| { r.unwrap(); });
    }

    // epoch 5: new pool B with a farm (default start epoch 6); three users lock B LP (1-day unlock)
    suite.add_one_epoch().add_one_epoch();
    suite.manage_farm(&creator, FarmAction::Fill { params: farm(lp_b.clone()) },
        vec![coin(10_000, "uusdy"), coin(1_000, "uom")], |r| { r.unwrap(); });
    for (who, id, amt) in [(&victim, "b", BIG_LP), (&small, "sb", SMALL_LP), (&big_fresh, "fb", BIG_LP)] {
        suite.manage_position(who,
            PositionAction::Create { identifier: Some(id.into()), unlocking_duration: DAY, receiver: None },
            vec![coin(amt, lp_b.clone())], |r| { r.unwrap(); });
    }
    suite.add_one_epoch().add_one_epoch(); // epoch 7

    let victim_lpb0 = bal(&mut suite, &lp_b, &victim);

    // ---- CONTROL 2: large B position, no GBL-H1 history -> full normal exit ----
    let u0 = bal(&mut suite, "uusdy", &big_fresh);
    assert_eq!(claim_err(&mut suite, &big_fresh), None);
    let fresh_rewards = bal(&mut suite, "uusdy", &big_fresh) - u0;
    assert!(fresh_rewards > Uint128::zero());
    assert_eq!(close_err(&mut suite, &big_fresh, "u-fb"), None);

    // ---- CONTROL 1: same GBL-H1 history, small B position ----
    let e = claim_err(&mut suite, &small).expect("small control should also be GBL-H1 bricked");
    assert!(e.contains("divide by zero"));
    let s0 = bal(&mut suite, &lp_b, &small);
    emergency(&mut suite, &small, "u-sb").expect("emergency withdraw of 1e20 should succeed");
    let small_back = bal(&mut suite, &lp_b, &small) - s0;
    assert_eq!(small_back, Uint128::new(SMALL_LP * 9 / 10));
    assert_eq!(claim_err(&mut suite, &small), None, "small control's claim works after the exit");
    println!("control 1 (GBL-H1 history, 1e20 B): claim DivideByZero, emergency exit OK -> {small_back} LP back, claims resume");

    // ---- VICTIM: GBL-H1 history, 1e21 B position ----
    let e = claim_err(&mut suite, &victim).expect("victim claim should fail");
    assert!(e.contains("divide by zero"));
    println!("victim claim: DivideByZero");
    suite.query_rewards(&victim, |r| {
        assert!(r.unwrap_err().to_string().contains("divide by zero"));
    });
    for id in ["u-a", "u-b"] {
        let e = close_err(&mut suite, &victim, id).expect("close should fail");
        assert!(e.contains("divide by zero"), "{e}");
        println!("victim close {id}: DivideByZero");
    }
    let e = emergency(&mut suite, &victim, "u-b").expect_err("emergency withdraw of 1e21 must fail");
    assert!(e.contains("overflow"), "{e}");
    println!("victim emergency withdraw B (1e21): {e}");
    let e = withdraw_err(&mut suite, &victim, "u-b").expect("normal withdraw must fail");
    // open position: expiring_at is None (only Close sets it) -> Unauthorized, never "expires"
    assert_eq!(e, "Unauthorized");
    println!("victim normal withdraw B: {e}");

    // emergency-withdrawing A works but does not clear the cause (B stays open)
    emergency(&mut suite, &victim, "u-a").expect("A emergency withdraw (small) works");
    let e = claim_err(&mut suite, &victim).expect("victim claim still fails after exiting A");
    assert!(e.contains("divide by zero"));
    println!("victim emergency-withdrew A; claim still DivideByZero");

    // ---- time passes far beyond the 1-day unlock period ----
    let t0 = now(&mut suite);
    suite.set_time(t0.plus_seconds(2 * DAY));

    // control 2 withdraws its full 1e21 after the unlock period
    let f0 = bal(&mut suite, &lp_b, &big_fresh);
    assert_eq!(withdraw_err(&mut suite, &big_fresh, "u-fb"), None);
    let fresh_back = bal(&mut suite, &lp_b, &big_fresh) - f0;
    assert_eq!(fresh_back, Uint128::new(BIG_LP));
    println!("control 2 (no history, 1e21 B): claimed +{fresh_rewards} uusdy, closed, withdrew {fresh_back} LP after unlock");

    for (label, secs) in [("+2 days", 2 * DAY), ("+30 days", 30 * DAY), ("+365 days", 365 * DAY)] {
        suite.set_time(t0.plus_seconds(secs));
        let c = claim_err(&mut suite, &victim);
        let cl = close_err(&mut suite, &victim, "u-b");
        let em = emergency(&mut suite, &victim, "u-b");
        let wd = withdraw_err(&mut suite, &victim, "u-b");
        println!("victim at {label}: claim={:?}\n  close={:?}\n  emergency={:?}\n  withdraw={:?}",
            c.as_deref().map(|s| s.contains("divide by zero")),
            cl.as_deref().map(|s| s.contains("divide by zero")),
            em, wd);
        assert!(c.unwrap().contains("divide by zero"));
        assert!(cl.unwrap().contains("divide by zero"));
        assert!(em.unwrap_err().contains("overflow"));
        assert_eq!(wd.as_deref(), Some("Unauthorized"));
    }

    // IMPACT: the victim's 1e21 LP never came back
    assert_eq!(bal(&mut suite, &lp_b, &victim), victim_lpb0);
    println!("victim LP-B balance unchanged after 1 year: 1e21 LP frozen (control 2 with same size got all back)");
}
