"use client";

import { useMemo, useState, type ReactNode } from "react";
import { ErrorState, SkeletonRows } from "@/components/states";
import { useApi } from "@/lib/use-api";

type SourceFile = { path: string; text: string; lines: number };
type Location = { raw: string; path: string; start: number; end: number };

const CONTEXT = 6;

/** "src/Vault.sol:120-134" -> path and line span; locations without lines show the file head. */
export function parseLocation(raw: string): Location {
  const match = raw.match(/^(.*?):(\d+)(?:-(\d+))?$/);
  if (!match) return { raw, path: raw, start: 1, end: 1 };
  const start = Number(match[2]);
  return { raw, path: match[1], start, end: Math.max(start, Number(match[3] ?? start)) };
}

/** Cited code next to the claim: one tab per location, the cited lines highlighted. */
export function CodeEvidence({ runId, locations }: { runId: string; locations: string[] }) {
  const parsed = useMemo(() => locations.map(parseLocation), [locations]);
  const [index, setIndex] = useState(0);
  const [whole, setWhole] = useState(false);
  const loc = parsed[Math.min(index, parsed.length - 1)];
  const file = useApi<SourceFile>(loc ? `/api/runs/${encodeURIComponent(runId)}/source?path=${encodeURIComponent(loc.path)}` : null);
  if (!loc) return null;

  return (
    <section className="overflow-hidden rounded-lg border border-line bg-surface" aria-label="Cited code">
      <div className="flex items-center gap-2 border-b border-line px-3 py-2">
        <h2 className="text-xs font-medium tracking-wide text-faint uppercase">Evidence</h2>
        <span className="text-xs text-faint">{parsed.length} location{parsed.length === 1 ? "" : "s"}</span>
        <label className="ml-auto inline-flex items-center gap-1.5 text-xs text-muted">
          <input type="checkbox" checked={whole} onChange={(e) => setWhole(e.target.checked)} className="accent-[var(--accent)]" />
          Whole file
        </label>
      </div>
      <div role="tablist" aria-label="Cited locations" className="flex gap-1 overflow-x-auto border-b border-line bg-bg/40 px-2 py-1.5">
        {parsed.map((l, i) => (
          <button
            key={l.raw + i}
            role="tab"
            type="button"
            aria-selected={i === index}
            onClick={() => setIndex(i)}
            className={`shrink-0 rounded px-2 py-1 font-mono text-[0.6875rem] whitespace-nowrap transition-colors ${
              i === index ? "bg-raised text-fg ring-1 ring-line-strong" : "text-muted hover:bg-raised hover:text-fg"
            }`}
          >
            {l.path.split("/").pop()}:{l.start}
            {l.end > l.start ? `-${l.end}` : ""}
          </button>
        ))}
      </div>
      <div role="tabpanel" className="text-[0.75rem]">
        <p className="truncate border-b border-line px-3 py-1.5 font-mono text-[0.6875rem] text-faint" title={loc.path}>{loc.path}</p>
        {file.error ? (
          <div className="p-3">
            <ErrorState
              title={file.error.startsWith("404") ? "Source file not available" : "Could not load the source"}
              error={file.error.startsWith("404") ? "The run's source tree does not contain this path (it may have been cited relative to another root)." : file.error}
              onRetry={file.reload}
            />
          </div>
        ) : !file.data ? (
          <div className="p-3"><SkeletonRows rows={6} /></div>
        ) : (
          <CodeLines text={file.data.text} start={loc.start} end={loc.end} whole={whole} language={loc.path.split(".").pop() ?? ""} />
        )}
      </div>
    </section>
  );
}

function CodeLines({ text, start, end, whole, language }: { text: string; start: number; end: number; whole: boolean; language: string }) {
  const lines = useMemo(() => text.split("\n"), [text]);
  const from = whole ? 1 : Math.max(1, start - CONTEXT);
  const to = whole ? lines.length : Math.min(lines.length, end + CONTEXT);
  const outOfRange = start > lines.length;
  return (
    <div className="max-h-[28rem] overflow-auto bg-[var(--code-bg)]">
      {outOfRange && <p className="px-3 py-2 text-xs text-medium-fg">Line {start} is past the end of this file ({lines.length} lines); the file may have changed since the audit.</p>}
      <table className="w-full border-collapse font-mono leading-[1.6]">
        <tbody>
          {lines.slice(from - 1, to).map((line, i) => {
            const n = from + i;
            const hit = n >= start && n <= end;
            return (
              <tr key={n} className={hit ? "bg-accent-soft" : undefined}>
                <td
                  className={`sticky left-0 w-px border-r px-2 text-right align-top whitespace-nowrap select-none ${
                    hit ? "border-accent bg-accent-soft text-accent-text" : "border-line bg-[var(--code-bg)] text-faint"
                  }`}
                >
                  {n}
                </td>
                <td className="px-3 align-top whitespace-pre">{highlight(line, language)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

const KEYWORDS: Record<string, string[]> = {
  sol: ["pragma", "contract", "library", "interface", "abstract", "function", "modifier", "event", "error", "struct", "enum", "mapping",
    "returns", "return", "if", "else", "for", "while", "do", "break", "continue", "require", "revert", "emit", "new", "delete",
    "public", "external", "internal", "private", "view", "pure", "payable", "virtual", "override", "constant", "immutable",
    "memory", "storage", "calldata", "using", "is", "import", "unchecked", "assembly", "try", "catch", "constructor", "receive", "fallback"],
  rs: ["fn", "pub", "let", "mut", "impl", "struct", "enum", "trait", "use", "mod", "match", "if", "else", "for", "while", "loop", "return", "self", "Self", "crate", "as", "where", "const", "static", "unsafe"],
  go: ["func", "package", "import", "type", "struct", "interface", "return", "if", "else", "for", "range", "var", "const", "defer", "go", "map", "chan", "switch", "case"],
};
const TYPES = /^(u?int\d*|address|bool|bytes\d*|string|uint|int|u8|u16|u32|u64|u128|i64|i128|String|Vec|Result|Option)$/;

/** Minimal tokenizer: comments, strings, numbers, keywords and types. Display only. */
function highlight(line: string, language: string): ReactNode {
  // Continuation lines of block comments and NatSpec ("/**", " * ...", " */") are comments as a whole.
  if (/^\s*(\/\*|\*)/.test(line)) return <span className="text-faint italic">{line}</span>;
  const keywords = new Set(KEYWORDS[language === "vy" ? "sol" : language] ?? KEYWORDS.sol);
  const out: ReactNode[] = [];
  const re = /(\/\/.*$|\/\*.*?\*\/|#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(\b0x[0-9a-fA-F]+\b|\b\d[\d_]*(?:e\d+)?\b)|([A-Za-z_]\w*)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) {
    if (m.index > last) out.push(line.slice(last, m.index));
    const [token, comment, str, num, word] = m;
    if (comment && (language !== "sol" || !comment.startsWith("#"))) out.push(<span key={m.index} className="text-faint italic">{token}</span>);
    else if (str) out.push(<span key={m.index} className="text-ok-fg">{token}</span>);
    else if (num) out.push(<span key={m.index} className="text-medium-fg">{token}</span>);
    else if (word && keywords.has(word)) out.push(<span key={m.index} className="text-accent-text">{token}</span>);
    else if (word && TYPES.test(word)) out.push(<span key={m.index} className="text-low-fg">{token}</span>);
    else out.push(token);
    last = m.index + token.length;
  }
  if (last < line.length) out.push(line.slice(last));
  return out;
}
