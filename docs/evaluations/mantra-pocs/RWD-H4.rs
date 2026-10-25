// SCSI PoC RWD-H4: emergency-unlock penalty self-refund via a throw-away farm on the same LP denom.
extern crate core;

use std::cell::Cell;

use amm::constants::LP_SYMBOL;
use amm::farm_manager::{FarmAction, FarmParams, PositionAction};
use cosmwasm_std::{coin, Addr, Coin, Uint128};

use crate::common::suite::TestingSuite;
use crate::common::MOCK_CONTRACT_ADDR_1;

mod common;

const START: u128 = 1_000_000_000;
const STAKE: u128 = 100_000_000;
const ONE_YEAR: u64 = 31_556_926;

fn fill(lp: &str, start: u64, end: u64, amount: u128, id: &str) -> FarmAction {
    FarmAction::Fill {
        params: FarmParams {
            lp_denom: lp.to_string(),
            start_epoch: Some(start),
            preliminary_end_epoch: Some(end),
            curve: None,
            farm_asset: Coin { denom: "uusdy".to_string(), amount: Uint128::new(amount) },
            farm_identifier: Some(id.to_string()),
        },
    }
}

fn bal(suite: &mut TestingSuite, denom: &str, who: &Addr) -> u128 {
    let c = Cell::new(0u128);
    suite.query_balance(denom.to_string(), who, |b| c.set(b.u128()));
    c.get()
}

struct Outcome {
    alice_lp_loss: u128,
    alice_uusdy_delta: i128,
    alice_uom_spent: u128,
    honest_owner_lp_gain: u128,
    fee_collector_lp_gain: u128,
}

/// honest_farm: an honest third party (creator) runs a real farm on the LP denom.
/// attack: Alice creates a dust farm right before emergency-unlocking, then closes it.
fn run(honest_farm: bool, attack: bool) -> Outcome {
    let lp = format!("factory/{MOCK_CONTRACT_ADDR_1}/1.{LP_SYMBOL}");
    let mut suite = TestingSuite::default_with_balances(vec![
        coin(START, "uom"),
        coin(START, "uusdy"),
        coin(START, lp.clone()),
    ]);
    let creator = suite.creator();
    let alice = suite.senders[1].clone();
    suite.instantiate_default();
    let fc = suite.fee_collector_addr.clone();
    suite.add_one_epoch(); // epoch 1

    if honest_farm {
        suite.manage_farm(&creator, fill(&lp, 2, 12, 100_000, "honest"),
            vec![coin(100_000, "uusdy"), coin(1_000, "uom")], |r| { r.unwrap(); });
    }
    // Alice locks 1e8 LP for 1 year (max 16x weight)
    suite.manage_position(&alice, PositionAction::Create {
        identifier: Some("a".into()), unlocking_duration: ONE_YEAR, receiver: None,
    }, vec![coin(STAKE, lp.clone())], |r| { r.unwrap(); });
    suite.add_one_epoch().add_one_epoch(); // epoch 3

    let a_lp0 = bal(&mut suite, &lp, &alice);
    let a_usdy0 = bal(&mut suite, "uusdy", &alice);
    let a_uom0 = bal(&mut suite, "uom", &alice);
    let c_lp0 = bal(&mut suite, &lp, &creator);
    let fc_lp0 = bal(&mut suite, &lp, &fc);

    if attack {
        // throw-away farm: 1,000 uusdy dust reward + 1,000 uom creation fee, starting in the future
        suite.manage_farm(&alice, fill(&lp, 5, 6, 1_000, "self"),
            vec![coin(1_000, "uusdy"), coin(1_000, "uom")], |r| { r.unwrap(); });
    }
    suite.manage_position(&alice, PositionAction::Withdraw {
        identifier: "u-a".into(), emergency_unlock: Some(true),
    }, vec![], |r| { r.unwrap(); });
    if attack {
        suite.manage_farm(&alice, FarmAction::Close { farm_identifier: "m-self".into() },
            vec![], |r| { r.unwrap(); });
    }

    let a_lp1 = bal(&mut suite, &lp, &alice);
    Outcome {
        // Alice's LP before the position was opened = a_lp0 + STAKE
        alice_lp_loss: (a_lp0 + STAKE) - a_lp1,
        alice_uusdy_delta: bal(&mut suite, "uusdy", &alice) as i128 - a_usdy0 as i128,
        alice_uom_spent: a_uom0 - bal(&mut suite, "uom", &alice),
        honest_owner_lp_gain: bal(&mut suite, &lp, &creator) - c_lp0,
        fee_collector_lp_gain: bal(&mut suite, &lp, &fc) - fc_lp0,
    }
}

fn show(tag: &str, o: &Outcome) {
    println!("[{tag}] alice LP loss={} uusdy delta={} uom spent={} | honest owner LP gain={} | fee collector LP gain={}",
        o.alice_lp_loss, o.alice_uusdy_delta, o.alice_uom_spent, o.honest_owner_lp_gain, o.fee_collector_lp_gain);
}

#[test]
fn scsi_rwd_h4_penalty_self_refund() {
    // penalty = 10% of 1e8 = 1e7; 50% (5e6) to farm owners, 50% to fee collector
    let control = run(true, false);
    show("control: honest farm, no attack", &control);
    assert_eq!(control.alice_lp_loss, 10_000_000);
    assert_eq!(control.honest_owner_lp_gain, 5_000_000);
    assert_eq!(control.fee_collector_lp_gain, 5_000_000);

    let attack = run(true, true);
    show("attack: honest farm + alice dust farm", &attack);
    // Alice recovers half of the owner share; honest farm owner loses it
    assert_eq!(attack.alice_lp_loss, 7_500_000);
    assert_eq!(attack.honest_owner_lp_gain, 2_500_000);
    assert_eq!(attack.fee_collector_lp_gain, 5_000_000);
    // farm deposit fully recovered; only cost is the 1,000 uom create fee
    assert_eq!(attack.alice_uusdy_delta, 0);
    assert_eq!(attack.alice_uom_spent, 1_000);

    let control_nofarm = run(false, false);
    show("control: no farms", &control_nofarm);
    assert_eq!(control_nofarm.alice_lp_loss, 10_000_000);
    assert_eq!(control_nofarm.fee_collector_lp_gain, 10_000_000);

    let solo = run(false, true);
    show("attack: alice only farm owner", &solo);
    // penalty halved: 5e6 instead of 1e7; fee collector loses 5e6
    assert_eq!(solo.alice_lp_loss, 5_000_000);
    assert_eq!(solo.fee_collector_lp_gain, 5_000_000);
    assert_eq!(solo.alice_uusdy_delta, 0);
    assert_eq!(solo.alice_uom_spent, 1_000);
}
