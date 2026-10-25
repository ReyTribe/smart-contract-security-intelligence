//! SCSI PoC ACL-H1: single-sided provide_liquidity with unlocking_duration always reverts with
//! Unauthorized because reply() re-enters ProvideLiquidity with info.sender == pool manager, and the
//! lock branch requires receiver == info.sender.
use std::cell::RefCell;

use cosmwasm_std::{coin, Addr, Decimal, Uint128};

use amm::farm_manager::PositionsBy;
use amm::fee::{Fee, PoolFee};
use amm::pool_manager::PoolType;
use common_testing::multi_test::stargate_mock::StargateMock;

use crate::tests::suite::TestingSuite;
use crate::ContractError;

const POOL: &str = "o.whale.uluna";

fn setup() -> (TestingSuite, Addr, Addr) {
    let mut suite = TestingSuite::default_with_balances(
        vec![
            coin(10_000_000u128, "uwhale".to_string()),
            coin(10_000_000u128, "uluna".to_string()),
            coin(10_000u128, "uusd".to_string()),
            coin(10_000u128, "uom".to_string()),
        ],
        StargateMock::new("uom".to_string(), "8888".to_string()),
    );
    let creator = suite.creator();
    let user = suite.senders[1].clone();
    let zero = Fee { share: Decimal::zero() };
    let pool_fees = PoolFee {
        protocol_fee: zero.clone(),
        swap_fee: Fee { share: Decimal::permille(3) },
        burn_fee: zero,
        extra_fees: vec![],
    };
    suite.instantiate_default().add_one_epoch().create_pool(
        &creator,
        vec!["uwhale".to_string(), "uluna".to_string()],
        vec![6u8, 6u8],
        pool_fees,
        PoolType::ConstantProduct,
        Some("whale.uluna".to_string()),
        vec![coin(1000, "uusd"), coin(8888, "uom")],
        |r| {
            r.unwrap();
        },
    );
    // seed pool with two-sided liquidity (no lock)
    suite.provide_liquidity(
        &creator,
        POOL.to_string(),
        None,
        None,
        None,
        None,
        vec![coin(5_000_000, "uwhale"), coin(5_000_000, "uluna")],
        |r| {
            r.unwrap();
        },
    );
    (suite, creator, user)
}

fn positions_of(suite: &mut TestingSuite, who: &Addr) -> usize {
    let n = RefCell::new(0usize);
    suite.query_farm_positions(
        Some(PositionsBy::Receiver(who.to_string())),
        None,
        None,
        None,
        |r| *n.borrow_mut() = r.unwrap().positions.len(),
    );
    n.into_inner()
}

fn bal(suite: &mut TestingSuite, who: &Addr, denom: &str) -> Uint128 {
    let b = RefCell::new(Uint128::zero());
    suite.query_balance(&who.to_string(), denom.to_string(), |r| {
        *b.borrow_mut() = r.unwrap().amount
    });
    b.into_inner()
}

/// The nested (reply) error is stringified by cw-multi-test: the root cause must be
/// ContractError::Unauthorized, raised in the self-call whose sender is the pool manager itself.
fn assert_inner_unauthorized(err: &anyhow::Error) {
    assert_eq!(
        err.root_cause().to_string(),
        ContractError::Unauthorized.to_string(),
        "expected Unauthorized root cause, got {err:?}"
    );
    let full = format!("{err:?}");
    assert!(
        full.contains("sender: mantra1zwv6feuzhy6a9wekh96cd57lsarmqlwxdypdsplw6zhfncqw6ftqlydlr9"),
        "Unauthorized should come from the pool manager's self-call"
    );
}

#[test]
fn scsi_acl_h1_single_sided_lock_always_reverts() {
    let (mut suite, _creator, user) = setup();
    let lp_denom = suite.get_lp_denom(POOL.to_string());
    let pm = suite.pool_manager_addr.clone();

    // --- CONTROL 1: two-asset provide + lock works and creates a farm position
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        Some(86_400),
        None,
        None,
        None,
        vec![coin(100_000, "uwhale"), coin(100_000, "uluna")],
        |r| {
            r.unwrap();
        },
    );
    let pos_after_two_sided = positions_of(&mut suite, &user);
    assert_eq!(pos_after_two_sided, 1, "two-sided + lock should create a position");

    // --- CONTROL 2: single-sided provide WITHOUT lock works and mints LP to user
    let lp_before = bal(&mut suite, &user, &lp_denom);
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        None,
        None,
        Some(Decimal::percent(5)),
        None,
        vec![coin(100_000, "uwhale")],
        |r| {
            r.unwrap();
        },
    );
    let lp_after = bal(&mut suite, &user, &lp_denom);
    println!("control single-sided no-lock: user LP {} -> {}", lp_before, lp_after);
    assert!(lp_after > lp_before, "single-sided without lock should mint LP");

    // --- ATTACK PATH / BUG: single-sided provide WITH lock, receiver defaulted to user
    let whale_before = bal(&mut suite, &user, "uwhale");
    let pm_whale_before = bal(&mut suite, &pm, "uwhale");
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        Some(86_400),
        None,
        Some(Decimal::percent(5)),
        None,
        vec![coin(100_000, "uwhale")],
        |r| {
            let err = r.unwrap_err();
            println!("single-sided + lock error chain: {:?}", err);
            assert_inner_unauthorized(&err);
        },
    );
    // also with explicit receiver = user
    let user_s = user.to_string();
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        Some(86_400),
        None,
        Some(Decimal::percent(5)),
        Some(user_s.clone()),
        vec![coin(100_000, "uwhale")],
        |r| {
            let err = r.unwrap_err();
            assert_inner_unauthorized(&err);
        },
    );
    // and with a lock_position_identifier pointing at the user's existing position
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        Some(86_400),
        Some("p-1".to_string()),
        Some(Decimal::percent(5)),
        None,
        vec![coin(100_000, "uwhale")],
        |r| {
            let err = r.unwrap_err();
            assert_inner_unauthorized(&err);
        },
    );

    // Impact: feature denied, tx fully reverted (no funds moved, no new position)
    assert_eq!(bal(&mut suite, &user, "uwhale"), whale_before);
    assert_eq!(bal(&mut suite, &pm, "uwhale"), pm_whale_before);
    assert_eq!(positions_of(&mut suite, &user), pos_after_two_sided);

    // Only receiver that passes the check is the pool manager itself (LP locked under PM, useless to user)
    suite.provide_liquidity(
        &user,
        POOL.to_string(),
        Some(86_400),
        None,
        Some(Decimal::percent(5)),
        Some(pm.to_string()),
        vec![coin(100_000, "uwhale")],
        |r| {
            println!("single-sided + lock with receiver = pool manager: ok = {}", r.is_ok());
        },
    );
    println!(
        "positions: user = {}, pool manager = {}",
        positions_of(&mut suite, &user),
        positions_of(&mut suite, &pm)
    );
}
