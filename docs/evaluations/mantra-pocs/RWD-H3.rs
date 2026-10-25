// SCSI PoC RWD-H3: farm owner closes a live farm and is refunded rewards that stakers already
// accrued for past epochs but had not yet claimed.
extern crate core;

use std::cell::{Cell, RefCell};

use amm::constants::LP_SYMBOL;
use amm::farm_manager::{FarmAction, FarmParams, PositionAction, RewardsResponse};
use cosmwasm_std::{coin, Addr, Coin, Uint128};

use crate::common::suite::TestingSuite;
use crate::common::MOCK_CONTRACT_ADDR_1;

mod common;

const START: u128 = 1_000_000_000;
const REWARD: u128 = 10_000;

fn bal(suite: &mut TestingSuite, denom: &str, who: &Addr) -> u128 {
    let c = Cell::new(0u128);
    suite.query_balance(denom.to_string(), who, |b| c.set(b.u128()));
    c.get()
}

fn pending(suite: &mut TestingSuite, who: &Addr) -> u128 {
    let c = RefCell::new(0u128);
    suite.query_rewards(who, |r| {
        if let RewardsResponse::RewardsResponse { total_rewards, .. } = r.unwrap() {
            *c.borrow_mut() = total_rewards
                .iter()
                .filter(|x| x.denom == "uusdy")
                .map(|x| x.amount.u128())
                .sum();
        }
    });
    let v = *c.borrow();
    v
}

struct Outcome {
    accrued_before_close: u128,
    alice_claimed_before: u128,
    alice_total_received: u128,
    owner_refund: u128,
    pending_after: u128,
}

/// mid_claim: Alice claims once at epoch 5. close: owner closes at epoch 10 (farm runs epochs 2..12).
fn run(mid_claim: bool, close: bool) -> Outcome {
    let lp = format!("factory/{MOCK_CONTRACT_ADDR_1}/1.{LP_SYMBOL}");
    let mut suite = TestingSuite::default_with_balances(vec![
        coin(START, "uom"),
        coin(START, "uusdy"),
        coin(START, lp.clone()),
    ]);
    let owner = suite.senders[2].clone(); // permissionless farm creator (not the contract owner)
    let alice = suite.senders[1].clone();
    suite.instantiate_default();
    suite.add_one_epoch(); // epoch 1

    suite.manage_farm(
        &owner,
        FarmAction::Fill {
            params: FarmParams {
                lp_denom: lp.clone(),
                start_epoch: Some(2),
                preliminary_end_epoch: Some(12),
                curve: None,
                farm_asset: Coin { denom: "uusdy".into(), amount: Uint128::new(REWARD) },
                farm_identifier: Some("f".into()),
            },
        },
        vec![coin(REWARD, "uusdy"), coin(1_000, "uom")],
        |r| {
            r.unwrap();
        },
    );
    suite.manage_position(
        &alice,
        PositionAction::Create { identifier: Some("a".into()), unlocking_duration: 86_400, receiver: None },
        vec![coin(1_000_000, lp.clone())],
        |r| {
            r.unwrap();
        },
    );

    let a0 = bal(&mut suite, "uusdy", &alice);
    let o0 = bal(&mut suite, "uusdy", &owner);

    for _ in 0..4 {
        suite.add_one_epoch();
    } // epoch 5
    let mut claimed_before = 0;
    if mid_claim {
        claimed_before = pending(&mut suite, &alice);
        suite.claim(&alice, vec![], |r| {
            r.unwrap();
        });
    }
    for _ in 0..5 {
        suite.add_one_epoch();
    } // epoch 10

    let accrued = pending(&mut suite, &alice);
    println!("epoch 10: alice pending (accrued, unclaimed) = {accrued}");

    if close {
        suite.manage_farm(&owner, FarmAction::Close { farm_identifier: "m-f".into() }, vec![], |r| {
            r.unwrap();
        });
    }
    let owner_refund = bal(&mut suite, "uusdy", &owner) - o0;
    let pending_after = pending(&mut suite, &alice);
    // Alice tries to claim whatever is left; with no rewards the claim may error, ignore.
    suite.claim(&alice, vec![], |_r| {});
    Outcome {
        accrued_before_close: accrued,
        alice_claimed_before: claimed_before,
        alice_total_received: bal(&mut suite, "uusdy", &alice) - a0,
        owner_refund,
        pending_after,
    }
}

fn show(tag: &str, o: &Outcome) {
    println!(
        "[{tag}] accrued_unclaimed@close={} claimed_before={} alice_total_received={} owner_refund={} alice_pending_after={}",
        o.accrued_before_close, o.alice_claimed_before, o.alice_total_received, o.owner_refund, o.pending_after
    );
}

#[test]
fn scsi_rwd_h3_close_takes_accrued_rewards() {
    // Control: no close. Alice claims what accrued for past epochs (epochs 2..10 = 9 x 1,000 at current epoch 10).
    let control = run(false, false);
    show("control: no close", &control);
    assert_eq!(control.accrued_before_close, 9_000);
    assert_eq!(control.alice_total_received, 9_000);
    assert_eq!(control.owner_refund, 0);

    // Attack: owner closes at epoch 10 with Alice never having claimed.
    let attack = run(false, true);
    show("attack: close, alice never claimed", &attack);
    assert_eq!(attack.accrued_before_close, 9_000);
    // owner gets the full 10,000 back: 1,000 un-emitted future epoch (11) + 9,000 already accrued to Alice
    assert_eq!(attack.owner_refund, REWARD);
    assert_eq!(attack.pending_after, 0);
    assert_eq!(attack.alice_total_received, 0);

    // Attack with a mid-farm claim: only the claimed part is safe.
    let partial = run(true, true);
    show("attack: close, alice claimed at epoch 5", &partial);
    assert_eq!(partial.alice_claimed_before, 4_000);
    assert_eq!(partial.accrued_before_close, 5_000);
    assert_eq!(partial.alice_total_received, 4_000);
    assert_eq!(partial.owner_refund, REWARD - 4_000); // 5,000 accrued-unclaimed + 1,000 future
    assert_eq!(partial.pending_after, 0);
}
