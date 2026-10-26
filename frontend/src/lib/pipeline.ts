export type Stage = {
  number: string;
  name: string;
  summary: string;
  bullets: string[];
  inputs: string;
  outputs: string;
};

export const PIPELINE: Stage[] = [
  {
    number: "01",
    name: "Ingest",
    summary: "Bring the exact code into a reproducible workspace and make it build.",
    bullets: [
      "Clone a GitHub repository at a branch, tag or commit.",
      "Fetch verified source for an on-chain address from Sourcify or Etherscan, following EIP-1967 proxies to the implementation.",
      "Or upload a zip of a private project.",
      "Detect Foundry or Hardhat, install dependencies and compile.",
    ],
    inputs: "Repository URL, contract address + chain, or zip",
    outputs: "Buildable target with recorded origin and commit",
  },
  {
    number: "02",
    name: "Recon & system map",
    summary: "Understand what the system is before looking for what is wrong with it.",
    bullets: [
      "Build the AST: contracts, inheritance, entry points, modifiers and external calls.",
      "Collect structural signals (oracles, signatures, upgradeability, token flows) to pick specialists.",
      "Comprehension agents explain every function: purpose, state read and written, callers, value moved and assumptions.",
    ],
    inputs: "Compiled target",
    outputs: "System map and specialist plan",
  },
  {
    number: "03",
    name: "Context & invariant ledger",
    summary: "Write down who can do what and which properties must always hold.",
    bullets: [
      "Actors and trust levels, privileged roles and external dependencies.",
      "Value and control flows across contracts.",
      "Invariants, each mapped to the functions that could break it.",
    ],
    inputs: "System map",
    outputs: "Invariant ledger",
  },
  {
    number: "04",
    name: "Investigate",
    summary: "Specialists hunt one vulnerability family at a time, guided by what has gone wrong before.",
    bullets: [
      "One specialist agent per vulnerability family, driven by heuristic cards distilled from past audits and real exploits.",
      "Gap hunters cover business logic, economic attacks, consistency pairs, lifecycle issues and spec conformance (interfaces, standards, reference implementations) that no family owns.",
      "A coverage ledger makes sure every entry point is examined.",
    ],
    inputs: "System map, invariant ledger, heuristic cards",
    outputs: "Candidate findings with file:line evidence",
  },
  {
    number: "05",
    name: "Fuzz invariants",
    summary: "Turn the ledger into executable properties.",
    bullets: [
      "An agent writes Foundry invariant tests from the ledger.",
      "The tests run against the target; violations become findings.",
    ],
    inputs: "Invariant ledger",
    outputs: "Invariant tests and violations",
  },
  {
    number: "06",
    name: "Converge",
    summary: "Turn many overlapping observations into a small set of distinct issues.",
    bullets: [
      "Merge duplicates reported by different specialists.",
      "Chain related findings into stronger attack paths.",
    ],
    inputs: "Candidate findings",
    outputs: "Deduplicated, chained findings",
  },
  {
    number: "07",
    name: "Falsify",
    summary: "Discovery and judgment are done by different agents.",
    bullets: [
      "Independent skeptic agents try to disprove each finding.",
      "Severity is graded on the worst realistic case, not the worst imaginable one.",
    ],
    inputs: "Converged findings",
    outputs: "Verdicts with reasons",
  },
  {
    number: "08",
    name: "Prove",
    summary: "Execution settles disputes.",
    bullets: [
      "A Foundry proof of concept is attempted for surviving medium-or-higher and contested findings, when the target builds.",
      "A passing PoC confirms that specific impact; a failing one sends the finding back to the evidence.",
    ],
    inputs: "Surviving findings",
    outputs: "PoC tests and results",
  },
  {
    number: "09",
    name: "Report",
    summary: "Every finding lands in exactly one tier, with its evidence.",
    bullets: [
      "Confirmed by PoC: a passing test demonstrates the asserted impact.",
      "Likely: survived the skeptics but has no passing PoC yet.",
      "Informational: low-impact or hygiene issues.",
      "Rejected: kept in an appendix with the reason, never silently dropped.",
    ],
    inputs: "Findings, verdicts, PoCs",
    outputs: "Tiered markdown report",
  },
];

export const PRINCIPLES = [
  {
    title: "Discovery and validation are separate",
    body: "The agents that look for bugs are not the agents that judge them. Skeptics start from the code, not from the finder's argument.",
  },
  {
    title: "Nothing is confirmed without a passing PoC",
    body: "Confirmed means a Foundry test demonstrates the impact. Everything else is labelled for what it is.",
  },
  {
    title: "Nothing is dropped silently",
    body: "Rejected findings stay in the report appendix with the reason they were rejected, so you can disagree.",
  },
  {
    title: "Every claim is tied to file:line",
    body: "Findings point at the exact code they are about, so each one can be checked in minutes.",
  },
];
