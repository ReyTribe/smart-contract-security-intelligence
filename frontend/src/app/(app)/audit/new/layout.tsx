import type { Metadata } from "next";

export const metadata: Metadata = { title: "Start an audit" };

export default function Layout({ children }: LayoutProps<"/audit/new">) {
  return children;
}
