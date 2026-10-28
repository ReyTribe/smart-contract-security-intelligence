import type { ReactNode } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/** Markdown headings one level down: the page around it already has the h1. Styled by level class. */
function heading(level: 1 | 2 | 3 | 4 | 5 | 6) {
  const Tag = `h${Math.min(level + 1, 6)}` as "h2";
  return function Heading({ children }: { children?: ReactNode }) {
    return <Tag className={`md-h${level}`}>{children}</Tag>;
  };
}

/** Render untrusted markdown (raw HTML is not rendered by react-markdown). */
export function Markdown({ children }: { children: string }) {
  return (
    <div className="md">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: heading(1),
          h2: heading(2),
          h3: heading(3),
          h4: heading(4),
          h5: heading(5),
          h6: heading(6),
          table: ({ children: inner }) => (
            <div className="md-table">
              <table>{inner}</table>
            </div>
          ),
          a: ({ href, children: inner }) => (
            <a href={href} target={href?.startsWith("http") ? "_blank" : undefined} rel="noreferrer">
              {inner}
            </a>
          ),
          // Reports quote untrusted code and agent output: a remote image would load (and tell its
          // host the audit ran) just by opening the page, so images are shown as a link instead.
          img: ({ src, alt }) =>
            typeof src === "string" && src.startsWith("data:image/") ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img src={src} alt={alt ?? ""} />
            ) : (
              <a href={typeof src === "string" ? src : undefined} target="_blank" rel="noreferrer">
                [image: {alt || "untitled"}]
              </a>
            ),
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}
