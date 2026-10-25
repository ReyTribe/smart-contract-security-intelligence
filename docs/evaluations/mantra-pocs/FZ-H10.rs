//! FZ-H10: weights are computed per chunk (floor(amount * m(d)) per create/expand/partial close),
//! so the weight removed on close differs from the weight added; the contract-wide total drifts
//! away from the sum of users' weights (dust per operation, bounded by #operations).
//! cargo test -p farm-manager --test scsi_fz_h10 -- --nocapture
mod scsi_common;
use cosmwasm_std::coin;
use scsi_common::*;

#[test]
fn fz_h10_weight_rounding_drift() {
    let mut f = F::new(1);
    let lp = f.lps[0].clone();
    let honest = f.users[0].clone();
    let att = f.attacker.clone();
    let dur = 15_778_463; // ~5.x multiplier
    f.create_position(&honest, coin(1_000_000, &lp), DAY, None, None).unwrap();
    f.create_position(&att, coin(1, &lp), dur, Some("a".into()), None).unwrap();
    for _ in 0..50 {
        f.expand_position(&att, "u-a", coin(1, &lp)).unwrap();
    }
    f.close_position(&att, "u-a", None).unwrap();
    let contract = f.latest_weight(&f.fm, &lp).unwrap().1;
    let honest_w = f.latest_weight(&honest, &lp).unwrap().1;
    println!("contract total weight {contract} vs only remaining user's weight {honest_w}");
    assert!(contract < honest_w, "close removed more weight than was added");
}

// ---------------------------------------------------------------------------------------------
// Worst-case follow-up (skeptic batch-8): does the drift make the farm over-pay so that the last
// claimer's claim (and close_position) reverts with FarmExhausted?
// ---------------------------------------------------------------------------------------------

/// Drift injected before the farm starts.
#[derive(Clone, Copy, Debug)]
enum Drift {
    None,
    /// an ordinary user: create + `expands` realistic top-ups, then full close (one address)
    Ordinary { expands: usize },
    /// attacker: create 1 LP-unit + `expands` 1-unit top-ups at the duration maximising frac(m),
    /// then full close; repeated over `addrs` fresh positions
    Attacker { expands: usize, cycles: usize },
}

struct Outcome {
    drift: u128,
    txs: usize,
    farm_asset: u128,
    emitted: u128,
    queried_sum: u128,
    claims: Vec<Result<u128, String>>,
    last_close: Result<(), String>,
    after_close_farm: Option<(u128, Result<u128, String>, Result<(), String>)>,
}

/// best 1-unit-chunk duration: maximises floor(K*m) - K*floor(m)
fn best_duration() -> u64 {
    let mut best = (0u128, DAY);
    let mut d = DAY;
    while d <= MAX_UNLOCK {
        let k = 1000u128;
        let gain = weight_of(k, d) - k * weight_of(1, d);
        if gain > best.0 {
            best = (gain, d);
        }
        d += 3600;
    }
    best.1
}

fn run(drift: Drift, reward_denom: &str, reward_amt: u128, epochs: u64) -> Outcome {
    let mut f = F::new(1);
    let lp = f.lps[0].clone();
    let users = f.users.clone();
    let att = f.attacker.clone();
    // realistic honest LPs (6-decimal LP shares, e.g. an OM/USDC pool): 250k, 120k, 30k LP
    let honest = [
        (250_000_000_000u128, 30 * DAY),
        (120_000_000_000u128, 90 * DAY),
        (30_000_000_000u128, 180 * DAY),
    ];
    for (u, (amt, dur)) in users.iter().zip(honest.iter()) {
        f.create_position(u, coin(*amt, &lp), *dur, None, None).unwrap();
    }
    let w_before = f.latest_weight(&f.fm.clone(), &lp).unwrap().1;
    let mut txs = 0usize;
    match drift {
        Drift::None => {}
        Drift::Ordinary { expands } => {
            // e.g. a user who adds liquidity a few times (auto-locked/expanded) then exits
            let dur = 60 * DAY;
            f.create_position(&att, coin(10_123_456_789, &lp), dur, Some("o".into()), None).unwrap();
            txs += 1;
            for i in 0..expands {
                let amt = 1_000_000_000 + (i as u128) * 77_777_777;
                f.expand_position(&att, "u-o", coin(amt, &lp)).unwrap();
                txs += 1;
            }
            f.close_position(&att, "u-o", None).unwrap();
            txs += 1;
        }
        Drift::Attacker { expands, cycles } => {
            let dur = best_duration();
            for c in 0..cycles {
                let id = format!("a{c}");
                f.create_position(&att, coin(1, &lp), dur, Some(id.clone()), None).unwrap();
                txs += 1;
                for _ in 0..expands {
                    f.expand_position(&att, &format!("u-{id}"), coin(1, &lp)).unwrap();
                    txs += 1;
                }
                f.close_position(&att, &format!("u-{id}"), None).unwrap();
                txs += 1;
            }
        }
    }
    let fm = f.fm.clone();
    let contract_w = f.latest_weight(&fm, &lp).unwrap().1;
    let users_w: u128 = users.iter().map(|u| f.latest_weight(u, &lp).unwrap().1).sum();
    assert_eq!(w_before, users_w, "honest weights consistent before drift");
    let drift_units = users_w - contract_w;

    // farm on the LP: starts next epoch, runs `epochs` epochs
    let e = f.epoch();
    let owner = f.owner.clone();
    f.create_farm_simple(&owner, &lp, coin(reward_amt, reward_denom), Some(e + 1), Some(e + 1 + epochs), Some("f".into()))
        .unwrap();
    let farm = f.farms().into_iter().next().unwrap();
    let emitted = farm.emission_rate.u128() * epochs as u128;

    // let the whole farm emit
    f.add_seconds((epochs + 2) * DAY);
    let queried_sum: u128 = users
        .iter()
        .map(|u| amount_of(&f.rewards(u).unwrap(), reward_denom))
        .sum();
    let mut claims = vec![];
    for u in users.iter() {
        let before = f.bal(u, reward_denom);
        let r = f.claim(u).map(|_| f.bal(u, reward_denom) - before);
        claims.push(r);
    }
    let last = users[2].clone();
    let last_close = f.close_position(&last, "p-3", None).map(|_| ());
    // recovery: the only way out for the victim is the farm owner closing the farm (refund of the
    // unclaimed balance goes to the OWNER), or a penalised emergency withdraw
    let mut after_close_farm = None;
    if claims[2].is_err() {
        let owner_before = f.bal(&owner, reward_denom);
        f.close_farm(&owner, "m-f").unwrap();
        let refund = f.bal(&owner, reward_denom) - owner_before;
        let before = f.bal(&last, reward_denom);
        let c = f.claim(&last).map(|_| f.bal(&last, reward_denom) - before);
        let cl = f.close_position(&last, "p-3", None).map(|_| ());
        after_close_farm = Some((refund, c, cl));
    }
    Outcome {
        after_close_farm,
        drift: drift_units,
        txs,
        farm_asset: reward_amt,
        emitted,
        queried_sum,
        claims,
        last_close,
    }
}

fn report(tag: &str, o: &Outcome) {
    println!(
        "[{tag}] drift={} weight units, txs={}, farm_asset={}, emitted={}, sum of owed rewards={}, over-payment={} ({} wei beyond farm_asset)",
        o.drift,
        o.txs,
        o.farm_asset,
        o.emitted,
        o.queried_sum,
        o.queried_sum as i128 - o.emitted as i128,
        o.queried_sum as i128 - o.farm_asset as i128
    );
    for (i, c) in o.claims.iter().enumerate() {
        println!("    claim user{i}: {:?}", c.as_ref().map_err(|e| short(e)));
    }
    println!("    last user's close_position: {:?}", o.last_close.as_ref().map_err(|e| short(e)));
    if let Some((refund, c, cl)) = &o.after_close_farm {
        println!("    after owner closes farm: owner refund={refund}, victim claim={:?}, victim close={:?}", c.as_ref().map_err(|e| short(e)), cl.as_ref().map_err(|e| short(e)));
    }
}

fn short(e: &str) -> String {
    if e.contains("FarmExhausted") || e.contains("enough funds to pay out the reward") {
        "FarmExhausted".into()
    } else if e.contains("PendingRewards") || e.contains("pending rewards to be claimed") {
        "PendingRewards".into()
    } else {
        e.chars().take(160).collect()
    }
}

fn exhausted(r: &Result<u128, String>) -> bool {
    matches!(r, Err(e) if short(e) == "FarmExhausted")
}

const ONE_18: u128 = 1_000_000_000_000_000_000;

#[test]
fn fz_h10_last_claimer_farm_exhausted() {
    println!("best 1-unit duration: {}s (m = {})", best_duration(), weight_of(1_000_000, best_duration()) as f64 / 1e6);

    // 18-decimal reward token: 1,000,000 tokens over 14 epochs
    let ctl = run(Drift::None, "areward", 1_000_000 * ONE_18, 14);
    report("control 18-dec", &ctl);
    assert!(ctl.claims.iter().all(|c| c.is_ok()), "control: everyone claims");
    assert!(ctl.queried_sum <= ctl.farm_asset);

    let ord = run(Drift::Ordinary { expands: 3 }, "areward", 1_000_000 * ONE_18, 14);
    report("ordinary user, 3 top-ups then exit, 18-dec", &ord);

    let att = run(Drift::Attacker { expands: 1, cycles: 1 }, "areward", 1_000_000 * ONE_18, 14);
    report("attacker 3 txs, 18-dec", &att);
    assert!(att.drift >= 1);
    assert!(att.claims[0].is_ok() && att.claims[1].is_ok());
    assert!(exhausted(&att.claims[2]), "last claimer reverts with FarmExhausted");
    assert!(att.last_close.is_err(), "last claimer cannot close its position");
    // victim's whole share (~21% of the farm) is never paid; it is refunded to the farm owner
    let (refund, c, _) = att.after_close_farm.as_ref().unwrap();
    assert_eq!(c.as_ref().unwrap(), &0u128, "victim gets nothing once the farm is closed");
    assert!(*refund > 200_000 * ONE_18, "victim's ~212k-token share went back to the owner");

    // 6-decimal reward token (e.g. 10,000 OM): how much drift is needed?
    let ctl6 = run(Drift::None, "ureward", 10_000_000_000, 14);
    report("control 6-dec", &ctl6);
    assert!(ctl6.claims.iter().all(|c| c.is_ok()));
    for n in [1usize, 10, 50, 200, 1000] {
        let o = run(Drift::Attacker { expands: n, cycles: 1 }, "ureward", 10_000_000_000, 14);
        report(&format!("attacker {n} expands, 6-dec"), &o);
    }
    // max over-payment with a larger attack on the 18-dec farm
    let big = run(Drift::Attacker { expands: 1000, cycles: 1 }, "areward", 1_000_000 * ONE_18, 14);
    report("attacker 1000 expands, 18-dec", &big);
    assert!(exhausted(&big.claims[2]));
}
