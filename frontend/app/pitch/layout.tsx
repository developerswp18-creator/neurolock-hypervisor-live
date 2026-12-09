import type { Metadata, Viewport } from "next";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "NeuroLock · Pitch",
  description: "Autonomous Neural Immune System & Universal Zero-Trust AI Hypervisor: the 7-slide pitch.",
};

export const viewport: Viewport = { themeColor: "#050507", width: "device-width", initialScale: 1 };

export default function PitchLayout({ children }: { children: ReactNode }) {
  return children;
}
