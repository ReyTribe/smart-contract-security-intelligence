extern crate core;

use amm::constants::LP_SYMBOL;
use amm::farm_manager::{FarmAction, FarmParams, PositionAction, RewardsResponse};
use cosmwasm_std::{coin, Addr, Coin, Uint128};
use std::cell::RefCell;

use crate::common::suite::TestingSuite;
use crate::common::MOCK_CONTRACT_ADDR_1;

mod common;

fn farm(lp: String) -> FarmParams {
    FarmParams {
        lp_denom: lp,
        start_epoch: None,
        preliminary_end_epoch: None,
        curve: None,
        farm_asset: Coin {
            denom: "uusdy".into(),
            amount: Uint128::new(10_000),
        },
        farm_identifier: None,
    }
}

fn bal(suite: &mut TestingSuite, denom: &str, who: &Addr) -> Uint128 {
    let out = RefCell::new(Uint128::zero());
    suite.query_balance(denom.to_string(), who, |b| *out.borrow_mut() = b);
    out.into_inner()
}

/// GBL-H1: LAST_CLAIMED_EPOCH is a single value per address, shared across LP denoms.
/// victim and control have the identical history on pool A (lock at epoch 0, claim at epoch 3).
/// At epoch 5 a farm on new pool B is created; the victim (and a fresh user) lock B LP.
/// From then on the victim cannot claim (A or B), query rewards, or close its A position,
/// permanently; the control (who did not enter B) and the fresh user (who never claimed) can.
/// The victim's only exit is emergency-withdrawing B, paying the penalty and forfeiting B rewards.
#[test]
fn scsi_gbl_h1_global_last_claimed_epoch_bricks_claims() {
    let lp_a = format!("factory/{MOCK_CONTRACT_ADDR_1}/1.{LP_SYMBOL}");
    let lp_b = format!("factory/{MOCK_CONTRACT_ADDR_1}/2.{LP_SYMBOL}");

    let mut suite = TestingSuite::default_with_balances(vec![
        coin(1_000_000_000u128, "uom"),
        coin(1_000_000_000u128, "uusdy"),
        coin(1_000_000_000u128, lp_a.clone()),
        coin(1_000_000_000u128, lp_b.clone()),
    ]);
    let creator = suite.creator();
    let victim = suite.senders[1].clone();
    let fresh = suite.senders[2].clone();
    let control = suite.senders[3].clone();
    suite.instantiate_default();

    // farm on pool A
    suite.manage_farm(
        &creator,
        FarmAction::Fill { params: farm(lp_a.clone()) },
        vec![coin(10_000, "uusdy"), coin(1_000, "uom")],
        |r| {
            r.unwrap();
        },
    );
    for (who, id) in [(&victim, "a"), (&control, "ca")] {
        suite.manage_position(
            who,
            PositionAction::Create {
                identifier: Some(id.into()),
                unlocking_duration: 86_400,
                receiver: None,
            },
            vec![coin(1_000, lp_a.clone())],
            |r| {
                r.unwrap();
            },
        );
    }

    suite.add_one_epoch().add_one_epoch().add_one_epoch(); // epoch 3
    // both claim A once -> LAST_CLAIMED_EPOCH = 3 for both
    for who in [&victim, &control] {
        suite.claim(who, vec![], |r| {
            r.unwrap();
        });
    }

    suite.add_one_epoch().add_one_epoch(); // epoch 5
    // a new pool B launches with a farm (default start = epoch 6); victim + fresh user lock B LP
    suite.manage_farm(
        &creator,
        FarmAction::Fill { params: farm(lp_b.clone()) },
        vec![coin(10_000, "uusdy"), coin(1_000, "uom")],
        |r| {
            r.unwrap();
        },
    );
    for (who, id) in [(&victim, "b"), (&fresh, "bf")] {
        suite.manage_position(
            who,
            PositionAction::Create {
                identifier: Some(id.into()),
                unlocking_duration: 86_400,
                receiver: None,
            },
            vec![coin(1_000, lp_b.clone())],
            |r| {
                r.unwrap();
            },
        );
    }

    suite.add_one_epoch().add_one_epoch(); // epoch 7

    // CONTROL: same A history, no B position -> claim works and pays A rewards for epochs 4..7
    let c0 = bal(&mut suite, "uusdy", &control);
    suite.claim(&control, vec![], |r| {
        r.unwrap();
    });
    let control_gain = bal(&mut suite, "uusdy", &control) - c0;
    println!("control A claim at epoch 7: +{control_gain} uusdy");
    assert!(control_gain > Uint128::zero());

    // CONTROL 2: fresh user (never claimed) claims its B rewards fine
    let f0 = bal(&mut suite, "uusdy", &fresh);
    suite.claim(&fresh, vec![], |r| {
        r.unwrap();
    });
    let fresh_gain = bal(&mut suite, "uusdy", &fresh) - f0;
    println!("fresh user B claim at epoch 7: +{fresh_gain} uusdy");
    assert!(fresh_gain > Uint128::zero());

    // ATTACK RESULT: victim cannot claim, query, or close
    let v0 = bal(&mut suite, "uusdy", &victim);
    suite.claim(&victim, vec![], |r| {
        let e = r.unwrap_err();
        println!("victim claim: {:?}", e.root_cause().to_string());
        assert!(format!("{e:?}").contains("divide by zero"));
    });
    suite.query_rewards(&victim, |r| {
        let e = r.unwrap_err();
        println!("victim query_rewards: {e}");
        assert!(e.to_string().contains("divide by zero"));
    });
    suite.manage_position(
        &victim,
        PositionAction::Close { identifier: "u-a".into(), lp_asset: None },
        vec![],
        |r| {
            let e = r.unwrap_err();
            println!("victim close A: {:?}", e.root_cause().to_string());
            assert!(format!("{e:?}").contains("divide by zero"));
        },
    );
    assert_eq!(bal(&mut suite, "uusdy", &victim), v0);

    // permanent: 10 epochs later, still bricked; control keeps claiming
    for _ in 0..10 {
        suite.add_one_epoch();
    }
    suite.claim(&victim, vec![], |r| {
        assert!(format!("{:?}", r.unwrap_err()).contains("divide by zero"));
    });
    suite.claim(&control, vec![], |r| {
        r.unwrap();
    });
    let control_total = bal(&mut suite, "uusdy", &control) - c0;
    println!("epoch 17: victim still bricked; control total A rewards since epoch 3 claim: {control_total}");

    // only exit: emergency-withdraw the B position (penalty, B rewards forfeited)
    let lpb0 = bal(&mut suite, &lp_b, &victim);
    suite.manage_position(
        &victim,
        PositionAction::Withdraw { identifier: "u-b".into(), emergency_unlock: Some(true) },
        vec![],
        |r| {
            r.unwrap();
        },
    );
    let lpb_back = bal(&mut suite, &lp_b, &victim) - lpb0;
    println!("victim emergency-withdrew B: got back {lpb_back} of 1000 LP (penalty {})", 1000 - lpb_back.u128());
    assert!(lpb_back < Uint128::new(1_000));

    // now the victim can claim again, but only A; B rewards for epochs 6..17 are lost
    let v1 = bal(&mut suite, "uusdy", &victim);
    suite.claim(&victim, vec![], |r| {
        r.unwrap();
    });
    let victim_gain = bal(&mut suite, "uusdy", &victim) - v1;
    println!("victim claim after emergency exit: +{victim_gain} uusdy (A only); fresh user's B claim was +{fresh_gain} by epoch 7");
}
