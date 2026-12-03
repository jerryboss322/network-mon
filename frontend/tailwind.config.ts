/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "rgb(var(--np-bg) / <alpha-value>)",
        surface: "rgb(var(--np-surface) / <alpha-value>)",
        raised: "rgb(var(--np-raised) / <alpha-value>)",
        line: "rgb(var(--np-line) / <alpha-value>)",
        text: "rgb(var(--np-text) / <alpha-value>)",
        muted: "rgb(var(--np-muted) / <alpha-value>)",
        accent: "rgb(var(--np-accent) / <alpha-value>)",
        "on-accent": "rgb(var(--np-on-accent) / <alpha-value>)",
        ok: "rgb(var(--np-ok) / <alpha-value>)",
        warn: "rgb(var(--np-warn) / <alpha-value>)",
        crit: "rgb(var(--np-crit) / <alpha-value>)",
        info: "rgb(var(--np-info) / <alpha-value>)",
      },
      fontFamily: {
        sans: ["var(--np-font-sans)"],
        mono: ["var(--np-font-mono)"],
      },
      borderRadius: {
        panel: "var(--np-radius-panel)",
        control: "var(--np-radius-control)",
      },
      boxShadow: {
        panel: "var(--np-shadow-panel)",
        glow: "var(--np-shadow-glow)",
      },
      keyframes: {
        "pulse-dot": {
          "0%, 100%": { opacity: "1" },
          "50%": { opacity: "0.35" },
        },
        "trace-in": {
          from: { strokeDashoffset: "var(--np-trace-len, 1000)" },
          to: { strokeDashoffset: "0" },
        },
      },
      animation: {
        "pulse-dot": "pulse-dot 2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};