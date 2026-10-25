//! SWP-H1: assert_slippage_tolerance compares denom-sorted deposits with creation-ordered pool
//! reserves by index. On a CP pool whose asset_denoms were not given in lexicographic order the
//! check tests the deposit ratio r against the inverted pool ratio 1/r:
//!  * a perfectly balanced, slippage-protected deposit reverts with MaxSlippageAssertion, and
//!  * a deposit at the inverted (badly wrong) ratio PASSES the 1% check and loses value.
//! Control: the same calls on the same pool created with denoms in sorted order behave correctly.
//!
//! The crate's TestingSuite hard-codes `slippage_tolerance: None` and keeps its `app` private, so
//! this file deploys the same stack (epoch manager, fee collector, farm manager, pool manager) on
//! the same cw-multi-test app type itself. No protocol code is modified.
use cosmwasm_std::testing::MockStorage;
use cosmwasm_std::{coin, Addr, Coin, Decimal, Empty, Timestamp, Uint128, Uint64};
use cw_multi_test::{
    App, AppBuilder, AppResponse, BankKeeper, ContractWrapper, DistributionKeeper, Executor,
    FailingModule, GovFailingModule, IbcFailingModule, MockApiBech32, StakeKeeper, WasmKeeper,
};

use amm::constants::MONTH_IN_SECONDS;
use amm::epoch_manager::EpochConfig;
use amm::fee::{Fee, PoolFee};
use amm::pool_manager::{ExecuteMsg, PoolType};
use common_testing::multi_test::stargate_mock::StargateMock;

use crate::tests::suite::{epoch_manager_contract, farm_manager_contract, fee_collector_contract};
use crate::ContractError;

type TApp = App<
    BankKeeper,
    MockApiBech32,
    MockStorage,
    FailingModule<Empty, Empty, Empty>,
    WasmKeeper<Empty, Empty>,
    StakeKeeper,
    DistributionKeeper,
    IbcFailingModule,
    GovFailingModule,
    StargateMock,
>;

struct Env {
    app: TApp,
    alice: Addr,
    bob: Addr,
    pm: Addr,
}

fn setup() -> Env {
    let alice = Addr::unchecked("mantra15n2dapfyf7mzz70y0srycnduw5skp0s9u9g74e");
    let bob = Addr::unchecked("mantra13cxr0w5tvczvte29r5n0mauejmrg83m4zxj4l2");
    let funds = vec![
        coin(1_000_000_000_000u128, "uwhale"),
        coin(1_000_000_000_000u128, "uluna"),
        coin(100_000u128, "uusd"),
        coin(1_000_000u128, "uom"),
    ];
    let (a2, b2, f2) = (alice.clone(), bob.clone(), funds.clone());
    let mut app: TApp = AppBuilder::new()
        .with_api(MockApiBech32::new("mantra"))
        .with_wasm(WasmKeeper::default())
        .with_bank(BankKeeper::new())
        .with_stargate(StargateMock::new("uom".to_string(), "8888".to_string()))
        .build(|router, _api, storage| {
            router.bank.init_balance(storage, &a2, f2.clone()).unwrap();
            router.bank.init_balance(storage, &b2, f2).unwrap();
        });

    let mut block = app.block_info();
    block.time = Timestamp::from_seconds(1_714_057_200);
    app.set_block(block);

    let em_id = app.store_code(epoch_manager_contract());
    let em = app
        .instantiate_contract(
            em_id,
            alice.clone(),
            &amm::epoch_manager::InstantiateMsg {
                owner: alice.to_string(),
                epoch_config: EpochConfig {
                    duration: Uint64::new(86_400),
                    genesis_epoch: Uint64::new(1_714_057_200),
                },
            },
            &[],
            "em",
            Some(alice.to_string()),
        )
        .unwrap();
    let fc_id = app.store_code(fee_collector_contract());
    let fc = app
        .instantiate_contract(
            fc_id,
            alice.clone(),
            &amm::fee_collector::InstantiateMsg {},
            &[],
            "fc",
            Some(alice.to_string()),
        )
        .unwrap();
    let fm_id = app.store_code(farm_manager_contract());
    let fm = app
        .instantiate_contract(
            fm_id,
            alice.clone(),
            &amm::farm_manager::InstantiateMsg {
                owner: alice.to_string(),
                epoch_manager_addr: em.to_string(),
                fee_collector_addr: fc.to_string(),
                pool_manager_addr: "".to_string(),
                create_farm_fee: Coin { denom: "uwhale".to_string(), amount: Uint128::zero() },
                max_concurrent_farms: 5,
                max_farm_epoch_buffer: 14,
                min_unlocking_duration: 86_400,
                max_unlocking_duration: 31_536_000,
                farm_expiration_time: MONTH_IN_SECONDS,
                emergency_unlock_penalty: Decimal::percent(10),
            },
            &[],
            "fm",
            Some(alice.to_string()),
        )
        .unwrap();
    let pm_id = app.store_code(Box::new(
        ContractWrapper::new_with_empty(
            crate::contract::execute,
            crate::contract::instantiate,
            crate::contract::query,
        )
        .with_reply(crate::contract::reply),
    ));
    let pm = app
        .instantiate_contract(
            pm_id,
            alice.clone(),
            &amm::pool_manager::InstantiateMsg {
                fee_collector_addr: fc.to_string(),
                farm_manager_addr: fm.to_string(),
                pool_creation_fee: coin(1_000, "uusd"),
            },
            &[],
            "pm",
            Some(alice.to_string()),
        )
        .unwrap();
    app.execute_contract(
        alice.clone(),
        fm,
        &amm::farm_manager::ExecuteMsg::UpdateConfig {
            fee_collector_addr: None,
            epoch_manager_addr: None,
            pool_manager_addr: Some(pm.to_string()),
            create_farm_fee: None,
            max_concurrent_farms: None,
            max_farm_epoch_buffer: None,
            min_unlocking_duration: None,
            max_unlocking_duration: None,
            farm_expiration_time: None,
            emergency_unlock_penalty: None,
        },
        &[],
    )
    .unwrap();

    // advance one epoch, as the suite does
    let mut block = app.block_info();
    block.time = block.time.plus_days(1);
    app.set_block(block);

    Env { app, alice, bob, pm }
}

fn create_cp_pool(env: &mut Env, id: &str, denoms: [&str; 2]) {
    let fees = PoolFee {
        protocol_fee: Fee { share: Decimal::zero() },
        swap_fee: Fee { share: Decimal::permille(3) },
        burn_fee: Fee { share: Decimal::zero() },
        extra_fees: vec![],
    };
    env.app
        .execute_contract(
            env.alice.clone(),
            env.pm.clone(),
            &ExecuteMsg::CreatePool {
                asset_denoms: denoms.iter().map(|d| d.to_string()).collect(),
                asset_decimals: vec![6, 6],
                pool_fees: fees,
                pool_type: PoolType::ConstantProduct,
                pool_identifier: Some(id.trim_start_matches("o.").to_string()),
            },
            &[coin(1_000, "uusd"), coin(8888, "uom")],
        )
        .unwrap();
}

fn provide(
    env: &mut Env,
    who: &Addr,
    pool: &str,
    slippage: Option<Decimal>,
    funds: Vec<Coin>,
) -> Result<AppResponse, anyhow::Error> {
    env.app.execute_contract(
        who.clone(),
        env.pm.clone(),
        &ExecuteMsg::ProvideLiquidity {
            pool_identifier: pool.to_string(),
            slippage_tolerance: slippage,
            max_spread: None,
            receiver: None,
            unlocking_duration: None,
            lock_position_identifier: None,
        },
        &funds,
    )
}

fn bal(env: &Env, who: &Addr, denom: &str) -> u128 {
    env.app.wrap().query_balance(who, denom).unwrap().amount.u128()
}

fn lp_denom(env: &Env, pool: &str) -> String {
    format!("factory/{}/{}.{}", env.pm, pool, amm::constants::LP_SYMBOL)
}

fn is_slippage_err(r: Result<AppResponse, anyhow::Error>) -> bool {
    match r {
        Ok(_) => false,
        Err(e) => matches!(
            e.downcast::<ContractError>(),
            Ok(ContractError::MaxSlippageAssertion)
        ),
    }
}

/// Bob deposits `funds` with a slippage tolerance and immediately withdraws. Returns the value
/// change in uluna at the pool price (1 uwhale = 4 uluna), or None if the deposit reverted.
fn deposit_withdraw_value(env: &mut Env, pool: &str, slip: Decimal, funds: Vec<Coin>) -> Option<i128> {
    let bob = env.bob.clone();
    let (w0, l0) = (bal(env, &bob, "uwhale"), bal(env, &bob, "uluna"));
    if provide(env, &bob, pool, Some(slip), funds).is_err() {
        return None;
    }
    let lpd = lp_denom(env, pool);
    let lp = bal(env, &bob, &lpd);
    env.app
        .execute_contract(
            bob.clone(),
            env.pm.clone(),
            &ExecuteMsg::WithdrawLiquidity { pool_identifier: pool.to_string() },
            &[coin(lp, lpd)],
        )
        .unwrap();
    let (w1, l1) = (bal(env, &bob, "uwhale"), bal(env, &bob, "uluna"));
    Some((w1 as i128 - w0 as i128) * 4 + (l1 as i128 - l0 as i128))
}

/// Two pools with identical reserves (1 uwhale = 4 uluna). "rev" lists denoms as
/// [uwhale, uluna] (not lexicographic; aggregate_coins sorts deposits to [uluna, uwhale]);
/// "fwd" lists them as [uluna, uwhale].
fn two_pools() -> Env {
    let mut env = setup();
    create_cp_pool(&mut env, "o.rev", ["uwhale", "uluna"]);
    create_cp_pool(&mut env, "o.fwd", ["uluna", "uwhale"]);
    let alice = env.alice.clone();
    for p in ["o.rev", "o.fwd"] {
        provide(&mut env, &alice, p, None, vec![coin(1_000_000_000, "uwhale"), coin(4_000_000_000, "uluna")])
            .unwrap();
    }
    env
}

#[test]
fn scsi_swp_h1_balanced_protected_deposit_reverts_on_reverse_ordered_pool() {
    let mut env = two_pools();
    let bob = env.bob.clone();
    let balanced = || vec![coin(1_000_000, "uwhale"), coin(4_000_000, "uluna")];

    // Control: the exact-ratio deposit with 5% tolerance works on the sorted-order pool.
    let r = provide(&mut env, &bob, "o.fwd", Some(Decimal::percent(5)), balanced());
    assert!(r.is_ok(), "fwd pool balanced deposit should succeed: {:?}", r.err());

    // Attack surface: the identical deposit on the reverse-ordered pool reverts, for every
    // tolerance up to 90% (it only passes once (1-s) <= 1/16, i.e. s >= 93.75%).
    for pct in [1u64, 5, 20, 50, 90] {
        let r = provide(&mut env, &bob, "o.rev", Some(Decimal::percent(pct)), balanced());
        assert!(is_slippage_err(r), "rev pool balanced deposit with {pct}% tolerance should revert");
        println!("rev pool: exact-ratio deposit 1_000_000 uwhale + 4_000_000 uluna, tolerance {pct}% -> MaxSlippageAssertion");
    }
    // Only an unprotected deposit goes through.
    provide(&mut env, &bob, "o.rev", None, balanced()).unwrap();
    println!("rev pool: same deposit with slippage_tolerance=None -> accepted (no protection)");

    // Single-sided path forwards the same tolerance into the same check.
    let r = provide(&mut env, &bob, "o.fwd", Some(Decimal::percent(5)), vec![coin(1_000_000, "uwhale")]);
    assert!(r.is_ok(), "fwd single-sided with 5% should succeed: {:?}", r.err());
    let r = provide(&mut env, &bob, "o.rev", Some(Decimal::percent(5)), vec![coin(1_000_000, "uwhale")]);
    assert!(is_slippage_err(r), "rev single-sided with 5% should revert");
    println!("single-sided 1_000_000 uwhale @5%: fwd ok, rev -> MaxSlippageAssertion");
}

#[test]
fn scsi_swp_h1_inverted_ratio_deposit_passes_1pct_check_and_loses_value() {
    let mut env = two_pools();
    // Deposit at the INVERTED ratio (4 uwhale : 1 uluna) while the pool is 1 : 4.
    let wrong = || vec![coin(4_000_000, "uwhale"), coin(1_000_000, "uluna")];

    // Control: the sorted-order pool's 1% check rejects it.
    assert_eq!(deposit_withdraw_value(&mut env, "o.fwd", Decimal::percent(1), wrong()), None);
    // Reverse-ordered pool accepts it under a 1% "protection" and the user loses value.
    let loss = deposit_withdraw_value(&mut env, "o.rev", Decimal::percent(1), wrong())
        .expect("rev pool accepts the inverted-ratio deposit under 1% tolerance");
    // value deposited = 4_000_000*4 + 1_000_000 = 17_000_000 uluna-equivalent;
    // LP = min shares -> worth ~ 250_000 uwhale + 1_000_000 uluna = 2_000_000 => loss ~15_000_000.
    println!("rev pool: inverted-ratio deposit (17_000_000 uluna-eq.) with 1% tolerance accepted; deposit+withdraw value change = {loss} uluna-eq.");
    assert!(loss < -14_900_000, "expected ~-15_000_000, got {loss}");
}
