"use client";

import Link from "next/link";
import { useState, type ReactNode } from "react";
import { AppBody, AppHeader, SectionTitle, TABLE } from "@/components/app-page";
import { Badge } from "@/components/badge";
import { Button } from "@/components/button";
import { IconCheck } from "@/components/icons";
import { ErrorState, Loadable, SkeletonRows } from "@/components/states";
import { ThemeToggle } from "@/components/theme-toggle";
import { api } from "@/lib/api";
import { useApi } from "@/lib/use-api";
import { radioGroupKeys, radioTabIndex } from "@/lib/radio-group";
import { apiErrorMessage } from "@/lib/use-job";

type Settings = { default_chain: string; follow_proxy: boolean; max_concurrent_audits: number; auto_price_funds: boolean; sandbox_network: boolean; web_research: boolean };
type SettingsView = {
  settings: Settings;
  defaults: Settings;
  limits: Record<string, [number, number]>;
  storage: Record<string, string>;
  integrations: Record<string, { set: boolean; use: string }>;
  chains: { name: string; rpc_override: boolean; funds_at_risk: boolean }[];
  ecosystems: { name: string; test_command: string }[];
  tools: Record<string, string | null>;
  sandbox: { enabled: boolean; mechanism: string | null; reason: string | null; protected_reads: string[]; writable_caches: string[] };
  execution: { tools: string[]; permission_mode: string; waits_for_background_agents: boolean; max_upload_mb: number };
};

const TOOL_USE: Record<string, string> = {
  forge: "Builds, proofs of concept and invariant fuzzing (required for EVM)",
  claude: "Runs the audit agents (required)",
  halmos: "Symbolic checks of arithmetic properties",
  echidna: "Second property fuzzer",
  slither: "Static analysis leads for the hunters",
  aderyn: "Static analysis leads for the hunters",
  cargo: "Rust / Solana / CosmWasm builds and clippy lints",
  go: "Cosmos SDK / Go builds, go vet",
};
const STORAGE_LABEL: Record<string, string> = {
  settings: "Settings file",
  targets: "Fetched targets and their audits",
  legacy_targets: "Targets fetched before the move (read-only)",
  jobs: "Job records and logs",
  knowledge_bank: "Knowledge bank database",
  monitor: "Monitor watchlist and alerts",
};

export default function SettingsPage() {
  const view = useApi<SettingsView>("/api/settings");
  return (
    <>
      <AppHeader
        title="Settings"
        description="Audit defaults are stored on this machine and enforced by the backend. Everything else is read from the environment; keys are only reported as set or not set, never shown."
      />
      <AppBody>
        <Loadable state={view} skeleton={<SkeletonRows rows={10} />} errorTitle="Could not load settings">
          {(data) => (
            <div className="grid gap-8 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
              <div className="min-w-0 space-y-8">
                <Defaults data={data} onSaved={view.reload} />
                <section>
                  <SectionTitle title="Appearance" hint="Stored in this browser" />
                  <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-surface p-4 text-sm">
                    <span>Theme</span>
                    <ThemeToggle />
                  </div>
                </section>
                <Integrations data={data} />
                <Chains data={data} />
              </div>
              <div className="min-w-0 space-y-8">
                <Tools data={data} />
                <section>
                  <SectionTitle title="Ecosystems" hint="Detected from the project; each uses its own test runner for PoCs" />
                  <ul className="grid gap-2 sm:grid-cols-2">
                    {data.ecosystems.map((e) => (
                      <li key={e.name} className="flex items-baseline justify-between gap-3 rounded-md border border-line bg-surface px-3 py-2 text-sm">
                        <span>{e.name}</span>
                        <code className="truncate font-mono text-xs text-faint">{e.test_command}</code>
                      </li>
                    ))}
                  </ul>
                </section>
                <Sandbox data={data} />
                <Execution data={data} />
                <Storage data={data} />
              </div>
            </div>
          )}
        </Loadable>
      </AppBody>
    </>
  );
}

function Defaults({ data, onSaved }: { data: SettingsView; onSaved: () => void }) {
  const [draft, setDraft] = useState<Settings>(data.settings);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const dirty = (Object.keys(draft) as (keyof Settings)[]).some((k) => draft[k] !== data.settings[k]);
  const atDefaults = (Object.keys(draft) as (keyof Settings)[]).every((k) => draft[k] === data.defaults[k]);
  const [low, high] = data.limits.max_concurrent_audits ?? [1, 4];
  const counts = Array.from({ length: high - low + 1 }, (_, i) => low + i);
  const set = <K extends keyof Settings>(key: K, value: Settings[K]) => {
    setDraft((d) => ({ ...d, [key]: value }));
    setSaved(false);
  };

  async function save() {
    setSaving(true);
    setError(null);
    try {
      await api("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draft) });
      setSaved(true);
      onSaved();
    } catch (e) {
      setError(apiErrorMessage(e as Error));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section>
      <SectionTitle title="Audit defaults" hint="Used by New audit and enforced when an audit starts" />
      <div className="divide-y divide-line rounded-lg border border-line bg-surface">
        <Row label="Default chain" hint="Preselected when you audit a contract address">
          <select
            aria-label="Default chain"
            value={draft.default_chain}
            onChange={(e) => set("default_chain", e.target.value)}
            className="h-8 rounded-md border border-line-strong bg-bg px-2 text-sm"
          >
            {data.chains.map((c) => <option key={c.name}>{c.name}</option>)}
          </select>
        </Row>
        <Row label="Follow proxies" hint="Fetch the EIP-1967 implementation behind a proxy address">
          <Switch checked={draft.follow_proxy} onChange={(v) => set("follow_proxy", v)} label="Follow proxies" />
        </Row>
        <Row label="Price funds at risk" hint="Read the contract's ETH and stablecoin holdings when an address audit starts">
          <Switch checked={draft.auto_price_funds} onChange={(v) => set("auto_price_funds", v)} label="Price funds at risk" />
        </Row>
        <Row label="Sandbox network" hint="Let sandboxed project code reach the internet. Fork-based PoCs need RPC access; localhost always works">
          <Switch checked={draft.sandbox_network} onChange={(v) => set("sandbox_network", v)} label="Sandbox network" />
        </Row>
        <Row label="Web research" hint="One agent per audit searches the web for earlier audits, forked code's known bugs, dependency advisories and similar exploits. Always off for held-out evaluation contests">
          <Switch checked={draft.web_research} onChange={(v) => set("web_research", v)} label="Web research" />
        </Row>
        <Row label="Concurrent audits" hint="Further audits are refused while this many run; each audit uses many agents against your Claude usage limit">
          <div
            role="radiogroup"
            aria-label="Concurrent audits"
            className="inline-flex rounded-md border border-line-strong"
            {...radioGroupKeys(counts, draft.max_concurrent_audits, (n) => set("max_concurrent_audits", n))}
          >
            {counts.map((n) => (
              <button
                key={n}
                type="button"
                role="radio"
                aria-checked={draft.max_concurrent_audits === n}
                tabIndex={radioTabIndex(counts, draft.max_concurrent_audits, n)}
                onClick={() => set("max_concurrent_audits", n)}
                className={`num h-8 w-9 text-sm first:rounded-l-md last:rounded-r-md ${
                  draft.max_concurrent_audits === n ? "bg-accent text-accent-fg" : "text-muted hover:bg-raised hover:text-fg"
                }`}
              >
                {n}
              </button>
            ))}
          </div>
        </Row>
        <div className="flex flex-wrap items-center gap-3 px-4 py-3">
          <Button size="sm" onClick={save} disabled={!dirty || saving}>{saving ? "Saving…" : "Save"}</Button>
          <Button size="sm" variant="ghost" onClick={() => setDraft(data.defaults)} disabled={atDefaults || saving}>Reset to defaults</Button>
          {saved && !dirty && (
            <span className="inline-flex items-center gap-1 text-xs text-ok-fg" role="status"><IconCheck size={12} /> Saved</span>
          )}
          {dirty && <span className="text-xs text-faint">Unsaved changes</span>}
        </div>
        {error && <div className="p-4"><ErrorState title="Not saved" error={error} /></div>}
      </div>
    </section>
  );
}

function Row({ label, hint, children }: { label: string; hint: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <p className="text-sm font-medium">{label}</p>
        <p className="mt-0.5 text-xs text-faint">{hint}</p>
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-9 items-center rounded-full border transition-colors ${checked ? "border-accent bg-accent" : "border-line-strong bg-raised"}`}
    >
      <span className={`inline-block h-3.5 w-3.5 rounded-full transition-transform ${checked ? "translate-x-[18px] bg-accent-fg" : "translate-x-0.5 bg-faint"}`} />
    </button>
  );
}

function Integrations({ data }: { data: SettingsView }) {
  return (
    <section>
      <SectionTitle title="Integrations" hint="Environment variables of the API process; restart it after changing one" />
      <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
        {Object.entries(data.integrations).map(([name, info]) => (
          <li key={name} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5">
            <code className="font-mono text-xs">{name}</code>
            <Badge tone={info.set ? "ok" : "muted"}>{info.set ? "set" : "not set"}</Badge>
            <span className="w-full text-xs text-muted sm:ml-auto sm:w-auto sm:text-right">{info.use}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Chains({ data }: { data: SettingsView }) {
  return (
    <section>
      <SectionTitle title="Supported chains" hint="Address audits fetch verified source; RPC from SCSI_RPC_<CHAIN> or a public node" />
      <div className={TABLE.wrap}>
        <table className="w-full border-collapse text-sm">
          <thead className={TABLE.thead}>
            <tr>
              <th className={TABLE.th}>Chain</th>
              <th className={TABLE.th}>RPC</th>
              <th className={TABLE.th}>Funds at risk</th>
            </tr>
          </thead>
          <tbody>
            {data.chains.map((c) => (
              <tr key={c.name} className={TABLE.tr}>
                <td className={TABLE.td}>{c.name}</td>
                <td className={`${TABLE.td} text-xs`}>{c.rpc_override ? <Badge tone="ok">custom</Badge> : <span className="text-muted">public node</span>}</td>
                <td className={`${TABLE.td} text-xs`}>{c.funds_at_risk ? <Badge tone="ok">priced</Badge> : <span className="text-faint">not priced</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Tools({ data }: { data: SettingsView }) {
  return (
    <section>
      <SectionTitle title="Analysis tools" hint="Versions found on this machine" actions={<Link href="/system" className="text-xs text-accent-text hover:underline">System health</Link>} />
      <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
        {Object.entries(data.tools).map(([name, version]) => (
          <li key={name} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 px-4 py-2.5">
            <span className="w-16 text-sm font-medium">{name}</span>
            {version ? <code className="font-mono text-xs text-muted">{version}</code> : <Badge tone="warn">not installed</Badge>}
            <span className="w-full text-xs text-faint sm:ml-auto sm:w-auto sm:text-right">{TOOL_USE[name] ?? ""}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Sandbox({ data }: { data: SettingsView }) {
  const sb = data.sandbox;
  return (
    <section>
      <SectionTitle title="Sandbox" hint="Builds, tests, PoCs, fuzzers and analyzers run the project's own code" />
      <div className="space-y-3 rounded-lg border border-line bg-surface p-4 text-sm">
        <p className="flex flex-wrap items-center gap-2">
          {sb.enabled ? <Badge tone="ok">enabled</Badge> : <Badge tone="critical">off</Badge>}
          <span className="text-muted">{sb.enabled ? sb.mechanism : sb.reason}</span>
        </p>
        <ul className="list-disc space-y-1 pl-5 text-xs leading-relaxed text-muted">
          <li>Writes only inside the target&apos;s folder, temp space and toolchain caches.</li>
          <li>API keys, tokens and webhooks are removed from the environment; RPC URLs are kept for fork tests.</li>
          <li>Network: {data.settings.sandbox_network ? "allowed (switch it off above to keep project code offline)" : "denied except localhost"}.</li>
          <li>Unreadable: credentials and private data, and sealed evaluation answers.</li>
        </ul>
        <details className="text-xs">
          <summary className="cursor-pointer text-faint hover:text-fg">Protected paths ({sb.protected_reads.length})</summary>
          <ul className="mt-2 space-y-0.5 font-mono text-[0.6875rem] text-muted">
            {sb.protected_reads.map((p) => <li key={p} className="break-all">{p}</li>)}
          </ul>
        </details>
      </div>
    </section>
  );
}

function Execution({ data }: { data: SettingsView }) {
  const e = data.execution;
  return (
    <section>
      <SectionTitle title="Audit execution" hint="How the headless auditor runs (claude -p)" />
      <div className="space-y-3 rounded-lg border border-line bg-surface p-4 text-sm">
        <p className="text-xs leading-relaxed text-muted">
          Permission mode <code className="font-mono">{e.permission_mode}</code>; waits for background agents: {e.waits_for_background_agents ? "yes" : "no"}; zip
          uploads up to <span className="num">{e.max_upload_mb} MB</span> extracted. Agents may only use these tools; any other shell command is denied.
        </p>
        <ul className="flex flex-wrap gap-1.5">
          {e.tools.map((t) => <li key={t}><code className="rounded border border-line bg-bg px-1.5 py-0.5 font-mono text-[0.6875rem]">{t}</code></li>)}
        </ul>
      </div>
    </section>
  );
}

function Storage({ data }: { data: SettingsView }) {
  const [copied, setCopied] = useState<string | null>(null);
  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(value);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      setCopied(null);
    }
  }
  return (
    <section>
      <SectionTitle title="Storage" hint="Everything stays on this machine" />
      <ul className="divide-y divide-line rounded-lg border border-line bg-surface">
        {Object.entries(data.storage).map(([key, value]) => (
          <li key={key} className="flex items-center gap-3 px-4 py-2.5">
            <div className="min-w-0 flex-1">
              <p className="text-xs text-faint">{STORAGE_LABEL[key] ?? key}</p>
              <p className="truncate font-mono text-xs" title={value}>{value}</p>
            </div>
            <button type="button" onClick={() => copy(value)} className="shrink-0 rounded px-2 py-1 text-xs text-muted hover:bg-raised hover:text-fg" aria-label={`Copy ${STORAGE_LABEL[key] ?? key} path`}>
              {copied === value ? "Copied" : "Copy"}
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
