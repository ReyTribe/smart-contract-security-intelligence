# Project Roadmap — Smart Contract Security Intelligence

## Mission
Build a continuously updated security-intelligence system that learns from public smart-contract audit evidence and eventually assists with auditing unseen protocols.

```text
PUBLIC SECURITY EVIDENCE
        ↓
INGESTION → RAW EVIDENCE → NORMALIZED FINDINGS
        ↓
SECURITY TAXONOMY → PATTERNS → HEURISTICS
        ↓
STATIC / GRAPH ANALYSIS → ML PRIORITIZATION
        ↓
LLM REASONING → ATTACK HYPOTHESES
        ↓
FOUNDRY / FUZZING / SYMBOLIC VERIFICATION
        ↓
EVALUATED AUDIT SYSTEM
```

## Phase 0 — Foundation
Python package, tests, configuration, logging, DB abstraction, source adapters, CLI.

## Phase 1 — Ingestion
Start with one source, prove incremental ingestion, then add Solodit, Pashov, Hashlock, Code4rena, Sherlock, DeFiHackLabs and other permitted public sources.

For each item preserve source ID, URL, timestamps, content hash, raw content path and parser version. Unchanged items must be skipped.

## Phase 2 — Normalization
Separate reports from findings. Preserve report → finding relationships and original evidence.

## Phase 3 — Provenance & quality
Every extracted field should be traceable to its source. Track parser version, extraction method, source location, confidence and review status. Do not assume historical findings are perfect labels.

## Phase 4 — Taxonomy
Create a stable vocabulary for access control, reentrancy, oracle manipulation, accounting, precision, liquidation, signatures/replay, governance, upgradeability, economic/logic and other recurring classes.

## Phase 5 — Patterns
Group related findings into generalized root-cause/security patterns. Patterns are not individual findings.

## Phase 6 — Heuristics
Turn patterns into investigation procedures: trigger, investigation steps, attack hypothesis, negative conditions and verification method.

## Phase 7 — Baseline auditor
Run heuristics against new protocols and output evidence-backed hypotheses rather than automatically declaring vulnerabilities.

## Phase 8 — Executable verification
Integrate Foundry, fuzzing, invariants, fork testing and later symbolic execution. A candidate becomes stronger when an executable test demonstrates the suspected behavior.

## Phase 9 — Program representation
Extract AST, CFG, DFG, call graphs, storage/dependencies, external calls and state transitions.

## Phase 10 — ML baseline
Use protocol-level held-out splits. Start with simple classifiers/retrieval/ranking baselines before graph neural networks.

## Phase 11 — Graph ML
Learn structural patterns over contract/function/call/state graphs and compare against simpler baselines.

## Phase 12 — Security RAG
Retrieve relevant historical findings, patterns, heuristics, PoCs and security properties as evidence for reasoning.

## Phase 13 — LLM reasoning
Use the LLM to form hypotheses, explain evidence and propose verification plans; do not make it the sole detector.

## Phase 14 — Multi-agent workflow
Only after the single-agent pipeline works: recon → mapping → hunter → economic logic → attacker → skeptic → verifier → reporter.

## Phase 15 — Evaluation
Hide known findings from historical protocols, run the system on source code, and measure recall, precision, location accuracy, false positives, PoC success, cost and duplicate rate.

## Phase 16 — Continuous learning
New public reports can enter the evidence store continuously. Heuristics/models should update through versioned, reviewed datasets rather than uncontrolled automatic retraining.

## Target data hierarchy

```text
Source
  ↓
Report
  ↓
Finding
  ↓
Security Pattern
  ↓
Heuristic
  ↓
Hypothesis
  ↓
Verification Result
```

Do not collapse these into one table or overwrite raw evidence with extracted knowledge.
