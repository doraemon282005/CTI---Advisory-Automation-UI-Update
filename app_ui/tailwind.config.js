/** @type {import('tailwindcss').Config} */
export default {
  darkMode: "class",
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        obsidian: {
          950: "#070B12",
          900: "#0B111B",
          850: "#0F1726",
          800: "#111927",
          750: "#162032",
          700: "#1D293D"
        },
        navy: {
          900: "#0f2342",
          800: "#1B365D",
          700: "#24477a"
        }
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Mono", "Consolas", "ui-monospace", "SFMono-Regular", "monospace"]
      },
      keyframes: {
        "slide-in-right": {
          "0%": { transform: "translateX(100%)", opacity: "0" },
          "100%": { transform: "translateX(0)", opacity: "1" }
        },
        "fade-in": {
          "0%": { opacity: "0", transform: "translateY(4px)" },
          "100%": { opacity: "1", transform: "translateY(0)" }
        }
      },
      animation: {
        "slide-in-right": "slide-in-right 180ms cubic-bezier(0.16, 1, 0.3, 1)",
        "fade-in": "fade-in 160ms ease-out"
      }
    }
  },
  plugins: []
};
