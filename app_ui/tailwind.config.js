/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        navy: {
          900: "#0f2342",
          800: "#1B365D",
          700: "#24477a"
        }
      }
    }
  },
  plugins: []
};
