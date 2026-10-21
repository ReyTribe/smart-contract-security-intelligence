# Judge notes: Code4rena 2026-04 Monetrix (held out)

Independent judge pass over `data/eval/2026-04-monetrix/repo/.scsi-audit`
(`ground-truth.json`, `merged.json`, `verdicts/*.json`, `pocs/*.json`, `report.md`).
Judgments: `.scsi-audit/judgments.json` = `{"M-01": "ORC-H1"}`.

## Score (`scsi audit score`)

| Field | Value |
|---|---|
| ground truth (H/M) | 1 (1 Medium) |
| hypotheses | 34 |
| reported (confirmed + likely) | 10 |
| recall, any tier | 1.0 |
| recall, reported | 1.0 |
| precision, reported | 0.1 |
| missed | none |

## Official findings

### M-01 (Medium): PM borrow liabilities omitted from backing, phantom surplus settlement

- **Match: `ORC-H1`**, "Backing counts 0x811 supplied balances but ignores 0x811 borrowed balances (PM liabilities), so borrowed USDC inflates surplus and Gate 3". The root cause is the same: `PrecompileReader.suppliedBalance` keeps only the supply word of the 0x811 response, and `_readL1Backing` has no debt term. The places are the same: PrecompileReader 85-91 and 127-162, Accountant `_readL1Backing` / `distributableSurplus`, and Vault `settle` / `distributeYield`. The impact is the same too: Gate 3 passes on phantom surplus and unbacked USDM is minted. Both name the same function and say the same thing, so this is an exact match.
- **Tier: Confirmed (report M-05, Medium).** The skeptic returned `needs-poc` at Medium. It accepted the code defect but said the HyperCore semantics were unproven: are the discarded words the borrow side, and does the debt show up anywhere else? The PoC (`test/scsi/ORC-H1.t.sol`) answered both with live testnet data. It replays raw 0x811/0x801/0x80F bytes from a real PM borrower account (~680 USDC borrowed) through the unmodified Accountant/Vault. `distributableSurplus()` equals the borrow when the true surplus is 0, and `settle` plus `distributeYield` mint unbacked USDM. A zero-borrow control account reverts with "no distributable surplus". The test needs network access and its values drift, so the assertions are relational.
- Other candidates the tool offered (FZ-H2, WDR-H3, ORC-H2) have different root causes: escrow swap, double-counted redemption shortfall, and spot-vs-oracle pricing. None of them matches.

## Reported hypotheses that match no official finding

Nine reported hypotheses have no match: 6 Confirmed and 3 Likely. All three Likely ones were graded Low by the skeptic, but the scorer counts them as reported, so they are assessed here too.

| Id | Tier / sev | Assessment | Reasoning |
|---|---|---|---|
| WDR-H1 | Confirmed / Med | **Plausibly a valid issue the contest missed (Medium borderline, more likely Low)** | Settling yield from EVM deposit USDC is routine operation, as the NatSpec describes. It leaves `outstandingL1Principal` short of the principal really on L1, and the simulator PoC shows the last redeemer's `claimRedeem` frozen until the Governor uses `emergencyRawAction` (24h). It needs no malice. No funds are lost, though, and an admin can recover them, so a C4 judge could well grade it QA. |
| MTH-H1 | Confirmed / Med | **Known / out of scope (Operator trust)**, otherwise valid | The uint32 truncation alias is real, and the PoC multiplies supplied backing past Gate 3. But only the Operator can register the aliased ids, and it does so on purpose. The README's known issues exclude risks "arising purely from Operator compromise". At most QA hardening. |
| XCH-H1 | Confirmed / Med | **Known / out of scope (Operator error)**, partly valid | Decrementing the counter before the async send is a real ordering flaw. The PoC only proves the variant where the trusted Operator sends two bridges in one block, which is an Operator mistake, and the hold/PM variants that need no mistake were not tested. Likely QA. |
| GLC-H1 | Confirmed / Med | **Valid but likely QA (admin action)** | `removeTradeableAsset` does not check for an open hedge, and the PoC confirms it. But the cause is a Governor action behind a 24h timelock, the backing error is conservative (under-reported), and the Governor can reverse it by re-listing the asset. C4 usually treats this as admin-error QA. |
| FZ-H1 | Confirmed / Med | **Valid but likely QA (admin action)** | `setRedeemEscrow` is a bare pointer swap that does not migrate `totalOwed` or the USDC, and the PoC confirms it. It is Governor-only behind a 24h timelock, and the old escrow's funds can be recovered by swapping back. Under the trusted-Governor model this is admin misconfiguration, not a contest Medium. |
| FZ-H2 | Confirmed / Med (hunter: Low) | **Valid but likely QA (admin action)** | This is the YieldEscrow version of FZ-H1 and has the same objection: a trusted Governor swap that can be reversed. Raising it from the hunter's Low to Medium made precision worse. |
| VLT-H2 | Likely / Low | **Plausibly valid, QA level** | The dust-stake bypass of the `totalSupply()==0` reroute is real and was proven by a probe. But it needs a state with zero stakers, and the loss falls on the foundation for one distribution. It is correctly graded Low. |
| ORC-H2 | Likely / Low | **Known design / false positive as a vulnerability** | The README says outright that spot hedge tokens are priced with the perp oracle (0x807). The basis risk is bounded, needs a market dislocation, and is capped by Gate 4. |
| VLT-H1 | Likely / Low | **Known / mitigated by design** | The team's own test (`test_attack_frontRunYieldInjection`) names JIT staking and relies on the 3-day cooldown, which is longer than the 20h settlement cadence. It only pays off under non-default config. |

**Summary of the extras:** none of the nine is a clear contest Medium the wardens missed. WDR-H1 comes closest. MTH-H1 and XCH-H1 are real code flaws, but they sit behind the Operator-trust known issue. GLC-H1, FZ-H1 and FZ-H2 are Governor-misconfiguration issues that C4 usually rates QA. VLT-H2 is genuine QA. ORC-H2 and VLT-H1 are documented design. None looks like an outright fabrication: every confirmed PoC exercises a real code path. The low precision comes from over-grading severity and ignoring the trust model, not from wrong code reading. One limit on this pass: the V12 list (out of scope) was not available offline, so some extras may also be V12 duplicates.
