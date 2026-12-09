import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "NeuroLock · Judge Red-Team Console",
  description: "Fire a payload at the live NeuroLock hypervisor from your phone and get a hash-chained containment receipt.",
  robots: { index: false, follow: false },
};

export const viewport: Viewport = { themeColor: "#050507", width: "device-width", initialScale: 1, maximumScale: 1 };

export default function JudgeLayout({ children }: { children: ReactNode }) {
  return children;
}
