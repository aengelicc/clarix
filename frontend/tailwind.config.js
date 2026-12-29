import palette from 'tailwindcss/colors'
import plugin from 'tailwindcss/plugin'

// Every color is a CSS variable with a light and a dark value, so components use the normal
// classes (bg-white, text-slate-700, bg-red-50) and need no dark: variants.
const TINTED = [
  'red', 'orange', 'amber', 'yellow', 'green', 'emerald', 'teal', 'cyan', 'blue', 'indigo', 'violet', 'purple', 'rose',
]
const SHADES = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950]

const channels = (hex) => hex.match(/[0-9a-f]{2}/gi).map((c) => parseInt(c, 16)).join(' ')
const name = (family, shade) => `--${family}-${shade}`
const variable = (v) => `rgb(var(${v}) / <alpha-value>)`

const mix = (a, b) => channels(a).split(' ').map((v, i) => Math.round((Number(v) + Number(channels(b).split(' ')[i])) / 2)).join(' ')

const light = { '--surface': channels('#ffffff') }
const dark = { '--surface': channels(palette.slate[800]) }
const colors = {}
for (const family of ['slate', ...TINTED]) {
  colors[family] = {}
  SHADES.forEach((shade, i) => {
    light[name(family, shade)] = channels(palette[family][shade])
    dark[name(family, shade)] = channels(palette[family][SHADES[SHADES.length - 1 - i]])
    colors[family][shade] = variable(name(family, shade))
  })
}
// Shade 50 fills whole cards, where the mirrored color is too strong.
for (const family of TINTED) dark[name(family, 50)] = mix(palette[family][950], palette.slate[800])
// Slate is the page, the borders and the text. A plain mirror is too dark for borders and too faint for small text.
const DARK_SLATE = {
  50: palette.slate[900], 100: '#293548', 200: palette.slate[700], 300: palette.slate[600], 400: '#8b9bb1', 500: '#a3b1c4',
  600: palette.slate[300], 700: '#d7dfe9', 800: palette.slate[200], 900: palette.slate[100], 950: palette.slate[50],
}
for (const [shade, hex] of Object.entries(DARK_SLATE)) dark[name('slate', shade)] = channels(hex)

/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'selector',
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        ...colors,
        // Code blocks are dark in both themes.
        code: { DEFAULT: '#0f172a', text: '#e2e8f0' },
      },
      backgroundColor: {
        white: variable('--surface'),
        // Filled buttons carry white text, so they keep their color.
        blue: { 600: palette.blue[600], 700: palette.blue[700] },
      },
    },
  },
  plugins: [
    // Only on screen: paper is white, so a printed page uses the light colors.
    plugin(({ addBase }) => addBase({ ':root': light, '@media screen': { '.dark': dark } })),
  ],
}
