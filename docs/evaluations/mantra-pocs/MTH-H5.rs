extern crate core;

use amm::constants::LP_SYMBOL;
use amm::farm_manager::{FarmAction, FarmParams, PositionAction};
use cosmwasm_std::{coin, Addr, Coin, Uint128};
use farm_manager::ContractError;
use std::cell::RefCell;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::common::suite::TestingSuite;
use crate::common::MOCK_CONTRACT_ADDR_1;

mod common;

const ONE_YEAR: u64 = 31_556_926;
// 1,000e18 + 1,000e18 deposit in an 18-decimal CP pool mints sqrt(x*y) = 1e21 LP
const BIG_LP: u128 = 1_000_000_000_000_000_000_000; // 1e21
// a 100e18 + 100e18 deposit mints 1e20 LP (below the ~3.4e20 Decimal limit)
const SMALL_LP: u128 = 100_000_000_000_000_000_000; // 1e20

fn bal(suite: &mut TestingSuite, denom: &str, who: &Addr) -> Uint128 {
    let out = RefCell::new(Uint128::zero());
    suite.query_balance(denom.to_string(), who, |b| *out.borrow_mut() = b);
    out.into_inner()
}

/// MTH-H5: emergency unlock computes Decimal::from_ratio(lp_amount, 1), which overflows u128
/// atomics (amount * 1e18) once lp_amount > ~3.4e20. Positions of 18-decimal pools above a few
/// hundred whole LP can never be emergency-unlocked and stay locked until expiry (up to 1 year).
#[test]
fn scsi_mth_h5_emergency_unlock_overflow_locks_large_positions() {
    let lp = format!("factory/{MOCK_CONTRACT_ADDR_1}/1.{LP_SYMBOL}");
    let mut suite = TestingSuite::default_with_balances(vec![
        coin(1_000_000_000u128, "uom"),
        coin(1_000_000_000u128, "uusdy"),
        coin(10 * BIG_LP, lp.clone()),
    ]);
    let creator = suite.creator();
    let victim = suite.senders[1].clone();
    let control = suite.senders[2].clone();
    suite.instantiate_default();
    let fee_collector = suite.fee_collector_addr.clone();

    // a farm exists on the LP denom (so the owner-commission path is also exercised)
    suite.manage_farm(
        &creator,
        FarmAction::Fill {
            params: FarmParams {
                lp_denom: lp.clone(),
                start_epoch: None,
                preliminary_end_epoch: None,
                curve: None,
                farm_asset: Coin { denom: "uusdy".into(), amount: Uint128::new(10_000) },
                farm_identifier: None,
            },
        },
        vec![coin(10_000, "uusdy"), coin(1_000, "uom")],
        |r| {
            r.unwrap();
        },
    );

    // both lock for one year
    for (who, id, amt) in [(&control, "small", SMALL_LP), (&victim, "big", BIG_LP)] {
        suite.manage_position(
            who,
            PositionAction::Create {
                identifier: Some(id.into()),
                unlocking_duration: ONE_YEAR,
                receiver: None,
            },
            vec![coin(amt, lp.clone())],
            |r| {
                r.unwrap();
            },
        );
    }
    suite.add_one_epoch().add_one_epoch();

    // CONTROL: 1e20 LP position emergency-unlocks fine, pays 10% penalty, gets 90% back
    let c0 = bal(&mut suite, &lp, &control);
    let fc0 = bal(&mut suite, &lp, &fee_collector);
    suite.manage_position(
        &control,
        PositionAction::Withdraw { identifier: "u-small".into(), emergency_unlock: Some(true) },
        vec![],
        |r| {
            r.unwrap();
        },
    );
    let control_back = bal(&mut suite, &lp, &control) - c0;
    let fc_gain = bal(&mut suite, &lp, &fee_collector) - fc0;
    println!("control (1e20 LP): emergency unlock OK, got back {control_back} LP, fee collector +{fc_gain}");
    assert_eq!(control_back, Uint128::new(SMALL_LP * 9 / 10));

    // VICTIM: 1e21 LP position -> emergency unlock panics with multiplication overflow,
    // both while the position is open and after it has been closed (unlock period running)
    let v0 = bal(&mut suite, &lp, &victim);
    let try_emergency = |suite: &mut TestingSuite, label: &str| {
        let res = catch_unwind(AssertUnwindSafe(|| {
            suite.manage_position(
                &victim,
                PositionAction::Withdraw { identifier: "u-big".into(), emergency_unlock: Some(true) },
                vec![],
                |r| {
                    assert!(r.is_err(), "emergency unlock unexpectedly succeeded");
                },
            );
        }));
        let msg = match &res {
            Err(p) => p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default(),
            Ok(_) => "returned Err (no panic)".to_string(),
        };
        println!("victim (1e21 LP) emergency unlock [{label}]: {msg}");
        assert!(res.is_err() && msg.contains("overflow"), "expected overflow panic");
    };
    try_emergency(&mut suite, "open position, attempt 1");
    try_emergency(&mut suite, "open position, attempt 2");

    // victim claims, then closes the position instead -> starts the 1-year unlock;
    // still cannot exit early
    suite.claim(&victim, vec![], |r| {
        r.unwrap();
    });
    suite.manage_position(
        &victim,
        PositionAction::Close { identifier: "u-big".into(), lp_asset: None },
        vec![],
        |r| {
            r.unwrap();
        },
    );
    try_emergency(&mut suite, "closed position");
    suite.manage_position(
        &victim,
        PositionAction::Withdraw { identifier: "u-big".into(), emergency_unlock: None },
        vec![],
        |r| {
            let e = r.unwrap_err().downcast::<ContractError>().unwrap();
            println!("victim normal withdraw before expiry: {e:?}");
            assert!(matches!(e, ContractError::PositionNotExpired));
        },
    );
    assert_eq!(bal(&mut suite, &lp, &victim), v0);
    println!("victim LP balance unchanged ({v0}); 1e21 LP locked");

    // only after the full year passes can the victim get the LP back
    let t = RefCell::new(cosmwasm_std::Timestamp::from_seconds(0));
    suite.get_time(|x| *t.borrow_mut() = x);
    let t = t.into_inner();
    suite.set_time(t.plus_seconds(ONE_YEAR / 2));
    try_emergency(&mut suite, "half a year later");
    suite.set_time(t.plus_seconds(ONE_YEAR + 1));
    suite.manage_position(
        &victim,
        PositionAction::Withdraw { identifier: "u-big".into(), emergency_unlock: None },
        vec![],
        |r| {
            r.unwrap();
        },
    );
    let back = bal(&mut suite, &lp, &victim) - v0;
    println!("victim withdraws {back} LP only after {ONE_YEAR}s");
    assert_eq!(back, Uint128::new(BIG_LP));
}
