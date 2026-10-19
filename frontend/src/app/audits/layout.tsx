import type { Metadata } from "next";

export const metadata: Metadata = { title: "Audits" };

export default function Layout({ children }: LayoutProps<"/audits">) {
  return children;
}
