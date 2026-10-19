import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/** Render untrusted markdown (raw HTML is not rendered by react-markdown). */
export function Markdown({ children }: { children: string }) {
  return (
    <div className="md">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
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
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}
