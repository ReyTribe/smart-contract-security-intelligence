# Free Solana and Move finding sources

Checked 2026-11-28. Repository facts (file counts, licence, last push) come from the GitHub API on that
date. "In bank" means a source the knowledge bank already ingests.

## Already in the bank

These sources already supply about 1,600 Solana, Sui and Aptos findings. By source:

| Source | Solana/Move findings |
|---|---|
| audit-archive (mostly OtterSec) | 975 |
| Zellic | 387 |
| Trail of Bits | 142 |
| sherlock-contests | 49 |
| x23 | 33 |
| code4rena-reports | 16 |
| OSV | 15 |
| Pashov | 13 |

The counts use reports whose language is `solana` or `move`, or whose chains include Solana, Sui or Aptos.
The x23 figure undercounts, because many x23 reports carry no chain label.

## Not yet ingested, ranked by value for effort

| # | Source | What it is | Format and size | Licence | Notes |
|---|---|---|---|---|---|
| 1 | [MoveMaverick/move-vulnerability-database](https://github.com/MoveMaverick/move-vulnerability-database) | Says it consolidates 1000+ findings from 200+ public Move audit reports (Sui and Aptos), grouped by pattern and severity, each linked to its original report | 217 markdown files, last push 2026-07-12 | none declared | Cheapest to parse (markdown). It is secondary data, so dedupe against Zellic and OtterSec by report link, and treat its pattern labels as hints. |
| 2 | [accretion-xyz/audit-reports](https://github.com/accretion-xyz/audit-reports) | Solana-only firm (Anchor, Pinocchio, native programs) | 37 PDFs, last push 2026-09-15 | none declared | Recent Solana work (2024 to 2026). Needs one PDF parser. |
| 3 | [sec3-service/reports](https://github.com/sec3-service/reports) | Sec3, a Solana-specialist firm | 37 PDFs, last push 2026-08-14 | none declared | Solana programs (lending, LST, DEX). Needs one PDF parser. |
| 4 | [movebit/Sampled-Audit-Reports](https://github.com/movebit/Sampled-Audit-Reports) | MoveBit sampled reports (Sui and Aptos: Cetus, Navi, Aries and others) | 29 PDFs, last push 2024-10-17 | none declared | Many MoveMaverick entries point here, so ingest it with or before #1. |
| 5 | [Ackee-Blockchain/public-audit-reports](https://github.com/Ackee-Blockchain/public-audit-reports) | Ackee, Solana and EVM, client-published | 97 PDFs (signed), last push 2026-07-22 | none declared | Mixed chains: keep the Solana ones by report text. |
| 6 | [Quillhash/QuillAudit_smart_contract_audit_Reports](https://github.com/Quillhash/QuillAudit_smart_contract_audit_Reports) | QuillAudits reports, some Solana | about 1.4 GB, last push 2026-11-25 | none declared | Large and mostly EVM, uneven depth. Low priority; sample before committing to it. |

## Pattern references (for cards, not findings)

- [coral-xyz/sealevel-attacks](https://github.com/coral-xyz/sealevel-attacks): common Solana exploits with
  insecure, recommended and secure variants. It is a checklist source for SOL-* cards, not findings.
- [RECTOR-LABS/solana-security-audit](https://github.com/RECTOR-LABS/solana-security-audit): a community
  review of open-source Solana repositories (Agave, jito-solana, Wormhole). Its findings are unvetted, so
  read it for leads only.

## Seen but not usable as a bulk source

- OtterSec publishes on its website and a Notion page. Its reports already reach the bank through
  audit-archive.
- Neodyme, Kudelski and Halborn have no single public report repository that could be found (Halborn
  reports are partly in audit-archive).
- Asymptotic (Sui) publishes reports one at a time on its own site.

## Recommendation

1. Start with **#1 and #4 together**, the Move vulnerability database plus the MoveBit PDFs it links to. This
   is the largest gain in Move coverage for one markdown parser and one PDF parser. Dedupe against Zellic
   and OtterSec by report URL.
2. Then do **#2 and #3** for Solana. They are recent and Solana-only, and about 74 PDFs give one parser each.
3. Before building anything, run the same gate as audit-archive: at least 80% of 15 held-out reports must
   yield findings.

None of these repositories declares a licence. That is the same position as other public report
repositories the bank already ingests: the reports are published by the firms with client consent. Keep the
original URLs on every finding.
