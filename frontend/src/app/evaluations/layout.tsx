import type { Metadata } from "next";

export const metadata: Metadata = { title: "Evaluations" };

export default function Layout({ children }: LayoutProps<"/evaluations">) {
  return children;
}
