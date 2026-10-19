import type { Metadata } from "next";

export const metadata: Metadata = { title: "Knowledge bank" };

export default function Layout({ children }: LayoutProps<"/knowledge">) {
  return children;
}
