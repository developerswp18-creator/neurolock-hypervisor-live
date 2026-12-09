import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./app/**/*.{ts,tsx}", "./components/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: "#050507",
        platinum: "#E2E8F0",
        amber: { DEFAULT: "#F59E0B" },
        crimson: "#EF4444",
        cyanx: "#67E8F9",
      },
      fontFamily: {
        swiss: ['"Helvetica Neue"', "Helvetica", "Arial", "system-ui", "sans-serif"],
        mono: ['"JetBrains Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"],
      },
    },
  },
  plugins: [],
};
export default config;
