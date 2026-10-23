import type { Metadata } from "next";
import { ArrowRight, ButtonLink } from "@/components/button";
import { PageHeader, Section } from "@/components/section";
import { StepList, StepRow } from "@/components/steps";
import { PIPELINE, PRINCIPLES } from "@/lib/pipeline";

export const metadata: Metadata = {
  title: "How it works",
  description: "The Onchain Guard AI audit pipeline: ingest, recon, context, investigation, fuzzing, convergence, falsification, proof and report.",
};

export default function HowItWorks() {
  return (
    <>
      <PageHeader
        eyebrow="How it works"
        title="An audit pipeline built like an audit team"
        description="Each stage has one job, clear inputs and a written output that the next stage builds on. Finding bugs and judging them are done by different agents, and execution has the last word."
        actions={
          <ButtonLink href="/audit/new">
            Start an audit <ArrowRight />
          </ButtonLink>
        }
      />
      <Section bordered={false} className="pt-6! sm:pt-8!">
        <StepList>
          {PIPELINE.map((stage) => (
            <StepRow key={stage.number} number={stage.number} title={stage.name} summary={stage.summary}>
              <ul className="space-y-2 text-sm leading-relaxed">
                {stage.bullets.map((b) => (
                  <li key={b} className="flex gap-3">
                    <span aria-hidden="true" className="mt-2 h-1 w-1 shrink-0 rounded-full bg-faint" />
                    <span>{b}</span>
                  </li>
                ))}
              </ul>
              <dl className="mt-5 grid gap-3 sm:grid-cols-2">
                <div className="rounded-md border border-line bg-surface px-3 py-2.5">
                  <dt className="font-mono text-xs text-faint uppercase">Input</dt>
                  <dd className="mt-1 text-sm">{stage.inputs}</dd>
                </div>
                <div className="rounded-md border border-line bg-surface px-3 py-2.5">
                  <dt className="font-mono text-xs text-faint uppercase">Output</dt>
                  <dd className="mt-1 text-sm">{stage.outputs}</dd>
                </div>
              </dl>
            </StepRow>
          ))}
        </StepList>
      </Section>
      <Section eyebrow="Design principles" title="What the pipeline will not compromise on">
        <div className="grid gap-4 sm:grid-cols-2">
          {PRINCIPLES.map((p) => (
            <div key={p.title} className="rounded-lg border border-line bg-surface p-5">
              <h3 className="font-medium">{p.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted">{p.body}</p>
            </div>
          ))}
        </div>
      </Section>
    </>
  );
}
