"use client";

import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { Badge, Card } from "@/components/ui";
import { api } from "@/lib/api";

type Variant = { id: string; name: string; severity: string; root_cause: string; preconditions: string[]; code_signals: string[];
  questions: string[]; invariant: string; false_positive_guards: string[]; exploit_scenario: string; poc_recipe: string[];
  fix: string; protocol_types: string[]; examples: string[] };
type Family = { family: string; summary: string; specialist_brief: string; triggers: string[]; variants: Variant[] };

function List({ title, items }: { title: string; items: string[] }) {
  return <div><div className="font-medium">{title}</div><ul className="list-disc pl-5">{items.map((i) => <li key={i}>{i}</li>)}</ul></div>;
}

export default function FamilyPage() {
  const { family } = useParams<{ family: string }>();
  const [data, setData] = useState<Family | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api<Family>(`/api/kb/heuristics/${family}`).then(setData).catch((e: Error) => setError(e.message)); }, [family]);

  if (!data) return <p className="text-sm text-slate-500">{error ? "No heuristic cards for this family yet." : "Loading…"}</p>;
  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">{data.family}</h1>
        <p className="mt-2 text-sm">{data.summary}</p>
        <p className="mt-2 text-sm text-slate-500"><span className="font-medium">Specialist brief:</span> {data.specialist_brief}</p>
      </div>
      {data.variants.map((v) => (
        <Card key={v.id} title={`${v.id} · ${v.name}`} actions={<Badge tone={v.severity}>{v.severity}</Badge>}>
          <div className="space-y-3 text-sm">
            <p>{v.root_cause}</p>
            <List title="Questions to ask while reading code" items={v.questions} />
            <List title="Code signals" items={v.code_signals} />
            <List title="When it is NOT a bug" items={v.false_positive_guards} />
            <p><span className="font-medium">Invariant:</span> {v.invariant}</p>
            <List title="Proof of concept recipe" items={v.poc_recipe} />
            <p className="text-xs text-slate-500">Examples: {v.examples.join(", ")}</p>
          </div>
        </Card>
      ))}
    </div>
  );
}
