import Image from "next/image";
import Link from "next/link";
import { ArrowRight, ButtonLink } from "@/components/button";
import { Faq } from "@/components/faq";
import { LatestEvaluations } from "@/components/latest-evaluations";
import { LiveStats } from "@/components/live-stats";
import { Container, Eyebrow, Section } from "@/components/section";
import { StepGrid } from "@/components/steps";
import { PIPELINE } from "@/lib/pipeline";

const KB_PILLARS = [
  {
    title: "Past audit findings",
    body: "Tens of thousands of findings from public audit reports and contests, deduplicated and tagged by vulnerability family.",
  },
  {
    title: "Real exploits",
    body: "Roughly 900 on-chain incidents with root causes, most with a Foundry reproduction, so specialists know what has actually been exploited.",
  },
  {
    title: "Heuristic cards",
    body: "Each family is distilled into variants: questions to ask, code signals, false-positive guards, invariants and a PoC recipe.",
  },
];

const FAQ = [
  {
    question: "Which languages and frameworks are supported?",
    answer:
      "Solidity projects built with Foundry or Hardhat, verified on-chain contracts fetched as source, and zip uploads; Foundry proofs of concept and invariant fuzzing need the project to build, and the workbench says so when it does not. Rust (Solana, CosmWasm), Move, Cairo and Go projects are mapped and hunted with their own heuristic families, and proofs of concept are written in the project's native test framework (one held-out CosmWasm contest has been run end to end so far).",
  },
  {
    question: "Does my private code leave my machine?",
    answer:
      "Partly. The knowledge bank, builds, fuzzing and proofs of concept run on your machine, but audits run through Claude Code, so the source files the agents read are sent to Anthropic's API under your Claude account. Nothing is published unless you share a report.",
  },
  {
    question: "How are findings verified?",
    answer:
      "Independent skeptic agents first try to disprove each finding. Surviving medium-or-higher and contested findings then get a Foundry proof-of-concept attempt when the target builds. A finding is marked Confirmed only when its PoC test passes; that demonstrates the specific impact the test asserts, not that the rest of the code is safe.",
  },
  {
    question: "What does “Likely” mean?",
    answer:
      "A Likely finding survived the skeptic review and is tied to specific code, but does not yet have a passing proof of concept. Treat it as a strong lead that needs a human to confirm, not as a proven bug.",
  },
  {
    question: "What happens to findings that get rejected?",
    answer:
      "They are kept in an appendix of the report together with the reason they were rejected. Nothing is dropped silently, so you can review and overrule the skeptics.",
  },
];

const CASE_STUDY = [
  { title: "Fetch and build", body: "49 files and 2,899 lines; the zip had no libraries, so the exact versions the contest repo pinned were fetched and the project compiled." },
  { title: "Map and plan", body: "179 functions explained by four mappers, 18 invariants written into a ledger, 14 specialists chosen from the code." },
  { title: "Hunt, fuzz and challenge", body: "23 hypotheses from the specialists and the invariant fuzzer, merged to 14, then 15 skeptic verdicts and one chained attack." },
  { title: "Prove", body: "Six proofs of concept written and run on the unmodified code; all six pass, so six findings are Confirmed rather than Likely." },
  { title: "Report", body: "Confirmed, likely, informational and rejected findings with cited code, provenance and limitations; the rejected ones keep the skeptic's reason." },
];

const CAPABILITIES = [
  {
    title: "Three verification engines",
    body: "Protocol invariants are fuzzed with Foundry and Echidna and checked symbolically with Halmos; findings are only Confirmed when a proof of concept passes on unmodified code.",
  },
  {
    title: "Re-audits of a new commit",
    body: "For a fix review or a release, only the functions that changed and their callers are re-mapped and re-hunted, and every earlier finding is checked against the fix.",
  },
  {
    title: "Live monitoring",
    body: "Watch deployed contracts for upgrades, owner and role changes, pauses, large outflows and oracle jumps, with alerts on a webhook.",
  },
  {
    title: "Funds at risk",
    body: "For on-chain targets the report shows what the audited contracts hold, priced with Chainlink. Solidity and Vyper are first-class; Rust, Go, Move and Cairo projects are mapped and analysed.",
  },
];

export default function Home() {
  return (
    <>
      <section className="pt-16 pb-14 sm:pt-24 sm:pb-20">
        <Container>
          <div className="grid items-center gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
          <div className="max-w-3xl">
            <Eyebrow>Smart Contract Security Intelligence</Eyebrow>
            <h1 className="mt-4 text-4xl leading-[1.1] font-semibold tracking-tight text-balance sm:text-5xl">
              Automated smart-contract audits that reason like an auditor
            </h1>
            <p className="mt-6 max-w-2xl text-lg leading-relaxed text-muted">
              Onchain Guard AI maps your system, hunts each vulnerability family with specialists briefed from a knowledge bank of
              past audit findings and real exploits, and tests what it finds with Foundry proofs of concept, invariant fuzzing and
              symbolic checks.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <ButtonLink href="/audit/new">
                Start an audit <ArrowRight />
              </ButtonLink>
              <ButtonLink href="/evaluations" variant="secondary">
                See evaluations
              </ButtonLink>
            </div>
          </div>
          <Screenshot
            src="/product/finding.png"
            alt="A confirmed High finding in the workbench: summary, cited code, triage and the audit trail of how it was raised, merged and proven"
            caption="A real finding from the Sequence wallet audit, confirmed by a passing proof of concept."
            priority
          />
          </div>
          <div className="mt-14">
            <LiveStats />
          </div>
        </Container>
      </section>

      <Section
        eyebrow="How it works"
        title="Nine stages, from clone to tested finding"
        description="Recon builds a map of the system, specialists investigate it family by family, skeptics try to knock findings down, and Foundry settles what is left."
        actions={
          <Link href="/how-it-works" className="inline-flex items-center gap-1.5 rounded text-sm font-medium text-accent-text hover:underline">
            Full pipeline <ArrowRight />
          </Link>
        }
      >
        <StepGrid steps={PIPELINE.map((s) => ({ number: s.number, title: s.name, body: s.summary }))} />
      </Section>

      <Section
        eyebrow="A real audit, end to end"
        title="Sequence wallet: one zip in, six proven findings out"
        description="The Code4rena 2025-10 Sequence contest, uploaded as a zip from the New audit page and run without help. Every number below comes from that run."
        actions={
          <Link href="/evaluations/2025-10-sequence" className="inline-flex items-center gap-1.5 rounded text-sm font-medium text-accent-text hover:underline">
            Full evaluation <ArrowRight />
          </Link>
        }
      >
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-4">
            <ol className="space-y-4 text-sm leading-relaxed">
              {CASE_STUDY.map((step, i) => (
                <li key={step.title} className="flex gap-3">
                  <span className="num mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-line-strong text-xs text-muted">{i + 1}</span>
                  <span>
                    <span className="font-medium text-fg">{step.title}</span>
                    <span className="block text-muted">{step.body}</span>
                  </span>
                </li>
              ))}
            </ol>
            <p className="text-xs leading-relaxed text-faint">
              Against the contest&apos;s official results the run found both Highs and 4 of 6 issues; two Mediums were missed and led to a new
              spec-conformance specialist. The contest predates the model&apos;s training data, so familiarity cannot be ruled out.
            </p>
          </div>
          <Screenshot src="/product/run.png" alt="The run page: nine pipeline stages with their outputs, the job log and the findings by tier" caption="The run page: every stage, its output and the findings by tier." />
        </div>
      </Section>

      <Section
        eyebrow="Knowledge bank"
        title="Specialists that have read the audits before yours"
        description="Every specialist is briefed with heuristic cards distilled from what auditors have found and attackers have exploited. The bank is searchable on its own."
        actions={
          <Link href="/knowledge" className="inline-flex items-center gap-1.5 rounded text-sm font-medium text-accent-text hover:underline">
            Browse the knowledge bank <ArrowRight />
          </Link>
        }
      >
        <div className="grid gap-4 md:grid-cols-3">
          {KB_PILLARS.map((p) => (
            <div key={p.title} className="rounded-lg border border-line bg-surface p-5">
              <h3 className="font-medium">{p.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted">{p.body}</p>
            </div>
          ))}
        </div>
      </Section>

      <Section
        eyebrow="After the audit"
        title="Proof, re-audits and monitoring"
        description="An audit is a snapshot. Onchain Guard AI also checks properties with more than one engine, re-audits only what changed, and watches the deployed contracts."
      >
        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
          {CAPABILITIES.map((c) => (
            <div key={c.title} className="rounded-lg border border-line bg-surface p-5">
              <h3 className="font-medium">{c.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted">{c.body}</p>
            </div>
          ))}
        </div>
      </Section>

      <Section
        eyebrow="Evaluations"
        title="Measured against real contests"
        description="Onchain Guard AI is run blind on past audit contests and its report is compared with the official findings."
        actions={
          <Link href="/evaluations" className="inline-flex items-center gap-1.5 rounded text-sm font-medium text-accent-text hover:underline">
            All evaluations <ArrowRight />
          </Link>
        }
      >
        <LatestEvaluations />
      </Section>

      <Section id="faq" eyebrow="FAQ" title="Questions">
        <Faq items={FAQ} />
      </Section>

      <section className="border-t border-line py-16 sm:py-20">
        <Container className="flex flex-col items-start gap-6 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-2xl font-semibold tracking-tight">Audit a repository or a deployed contract</h2>
            <p className="mt-2 text-muted">Point Onchain Guard AI at GitHub, an on-chain address or a zip.</p>
          </div>
          <ButtonLink href="/audit/new">
            Start an audit <ArrowRight />
          </ButtonLink>
        </Container>
      </section>
    </>
  );
}

function Screenshot({ src, alt, caption, priority = false }: { src: string; alt: string; caption: string; priority?: boolean }) {
  return (
    <figure className="min-w-0">
      <div className="overflow-hidden rounded-xl border border-line-strong bg-surface shadow-2xl shadow-black/30">
        <Image src={src} alt={alt} width={2160} height={1350} priority={priority} sizes="(min-width: 1024px) 55vw, 100vw" className="h-auto w-full" />
      </div>
      <figcaption className="mt-2 text-xs text-faint">{caption}</figcaption>
    </figure>
  );
}

