//! MTH-H3: ConstantProduct spread computation underflows when the 18-digit exchange_rate
//! truncates, so sells of low-priced 18-decimal tokens revert.
use cosmwasm_std::{coin, Decimal, Uint128};

use amm::fee::{Fee, PoolFee};
use amm::pool_manager::PoolType;
use common_testing::multi_test::stargate_mock::StargateMock;

use crate::tests::suite::TestingSuite;
use crate::ContractError;

const E18: u128 = 1_000_000_000_000_000_000;
const E6: u128 = 1_000_000;

fn fees() -> PoolFee {
    PoolFee {
        protocol_fee: Fee { share: Decimal::zero() },
        swap_fee: Fee { share: Decimal::permille(3) },
        burn_fee: Fee { share: Decimal::zero() },
        extra_fees: vec![],
    }
}

fn assert_overflow(r: Result<cw_multi_test::AppResponse, anyhow::Error>, label: &str) {
    let err = r.unwrap_err();
    println!("{label}: {err:?}");
    match err.downcast::<ContractError>() {
        Ok(ContractError::OverflowError(e)) => {
            assert!(format!("{e}").to_lowercase().contains("sub"), "expected Sub overflow: {e}")
        }
        other => panic!("{label}: unexpected error {other:?}"),
    }
}

fn bal(suite: &mut TestingSuite, who: &cosmwasm_std::Addr) -> u128 {
    let out = std::cell::Cell::new(0u128);
    suite.query_balance(&who.to_string(), "uusdc", |r| out.set(r.unwrap().amount.u128()));
    out.get()
}

#[test]
fn scsi_mth_h3_cp_sell_of_low_priced_token_reverts() {
    let mut suite = TestingSuite::default_with_balances(
        vec![
            coin(10_000_000_000u128 * E18, "umeme"),
            coin(10_000_000u128 * E6, "uusdc"),
            coin(10_000u128, "uusd"),
            coin(100_000u128, "uom"),
        ],
        StargateMock::new("uom".to_string(), "8888".to_string()),
    );
    let creator = suite.creator();
    let user = suite.senders[1].clone();
    suite.instantiate_default().add_one_epoch();

    // Pool A: meme (18 dec) worth ~$7.3e-5 vs USDC (6 dec): 1.37e27 raw vs 1e11 raw
    // raw rate = 7.299e-17 -> truncated to 72e-18 in Decimal256.
    // Pool B (control): same tokens, rate 1e-12 (exactly representable), i.e. meme worth $1.
    // Pool C: meme worth ~$3.3e-7: 3e27 raw vs 1e9 raw -> rate 3.33e-19 truncates to 0.
    for id in ["a", "b", "c"] {
        suite.create_pool(
            &creator,
            vec!["umeme".to_string(), "uusdc".to_string()],
            vec![18u8, 6u8],
            fees(),
            PoolType::ConstantProduct,
            Some(id.to_string()),
            vec![coin(1000, "uusd"), coin(8888, "uom")],
            |r| {
                r.unwrap();
            },
        );
    }
    suite.provide_liquidity(
        &creator, "o.a".to_string(), None, None, None, None,
        vec![coin(1_370_000_000u128 * E18, "umeme"), coin(100_000u128 * E6, "uusdc")],
        |r| { r.unwrap(); },
    );
    suite.provide_liquidity(
        &creator, "o.b".to_string(), None, None, None, None,
        vec![coin(100_000u128 * E18, "umeme"), coin(100_000u128 * E6, "uusdc")],
        |r| { r.unwrap(); },
    );
    // Pool C: 3e27 meme vs 1e9 uusdc ($1000) -> rate 3.33e-19 < 1e-18 -> truncates to 0
    suite.provide_liquidity(
        &creator, "o.c".to_string(), None, None, None, None,
        vec![coin(3_000_000_000u128 * E18, "umeme"), coin(1_000u128 * E6, "uusdc")],
        |r| { r.unwrap(); },
    );

    let half = Some(Decimal::percent(50));

    // ---------- Control: pool B (rate exactly representable) - small sell works ----------
    suite.swap(&user, "uusdc".to_string(), None, half, None, "o.b".to_string(),
        vec![coin(100u128 * E18, "umeme")], // 0.1% of reserve
        |r| { r.unwrap(); });

    // ---------- Pool A: sell 0.1% of the meme reserve -> Sub overflow ----------
    let offer_small = 1_370_000u128 * E18;
    // expected numbers
    let ret = Uint128::new(100_000u128 * E6)
        .multiply_ratio(offer_small, 1_370_000_000u128 * E18 + offer_small);
    let first = offer_small / E18 * 72; // floor(offer * 72e-18) = offer/1e18*72
    println!("pool A 0.1% sell: return_amount={ret} floor(offer*trunc_rate)={first}");
    assert!(ret.u128() > first);
    suite.swap(&user, "uusdc".to_string(), None, half, None, "o.a".to_string(),
        vec![coin(offer_small, "umeme")],
        |r| assert_overflow(r, "pool A 0.1% sell"));
    // tiny sell (1 meme token = 1e18 raw) also reverts
    suite.swap(&user, "uusdc".to_string(), None, half, None, "o.a".to_string(),
        vec![coin(1_000u128 * E18, "umeme")],
        |r| assert_overflow(r, "pool A 1000-token sell"));
    // simulation query also errors
    suite.query_simulation("o.a".to_string(), coin(offer_small, "umeme"), "uusdc".to_string(),
        |r| { let e = r.unwrap_err(); println!("pool A simulation: {e}"); assert!(e.to_string().contains("Cannot Sub")); });

    // Pool A: large sell (10% of reserve, price impact > truncation error) succeeds
    let usdc_before = bal(&mut suite, &user);
    suite.swap(&user, "uusdc".to_string(), None, half, None, "o.a".to_string(),
        vec![coin(137_000_000u128 * E18, "umeme")],
        |r| { r.unwrap(); });
    let usdc_after = bal(&mut suite, &user);
    println!("pool A 10% sell succeeded, received {} uusdc", usdc_after - usdc_before);
    assert!(usdc_after > usdc_before);

    // Pool A: buy direction (uusdc -> meme) works for a small trade
    suite.swap(&user, "umeme".to_string(), None, half, None, "o.a".to_string(),
        vec![coin(100u128 * E6, "uusdc")],
        |r| { r.unwrap(); });

    // ---------- Pool C: rate < 1e-18 truncates to 0 -> every sell reverts ----------
    for pct in [1u128, 10, 50] {
        let offer = 3_000_000_000u128 * E18 * pct / 100;
        suite.swap(&user, "uusdc".to_string(), None, half, None, "o.c".to_string(),
            vec![coin(offer, "umeme")],
            |r| assert_overflow(r, &format!("pool C {pct}% sell")));
    }
    // buying from pool C still works (one-way pool)
    suite.swap(&user, "umeme".to_string(), None, half, None, "o.c".to_string(),
        vec![coin(1u128 * E6, "uusdc")],
        |r| { r.unwrap(); });
    // multi-hop sell route via pool C also fails
    suite.execute_swap_operations(
        &user,
        vec![amm::pool_manager::SwapOperation::MantraSwap {
            token_in_denom: "umeme".to_string(),
            token_out_denom: "uusdc".to_string(),
            pool_identifier: "o.c".to_string(),
        }],
        None, None, half,
        vec![coin(1_000_000u128 * E18, "umeme")],
        |r| { let e = r.unwrap_err(); println!("pool C route: {e:?}"); assert!(format!("{e:?}").contains("Cannot Sub")); },
    );
}
