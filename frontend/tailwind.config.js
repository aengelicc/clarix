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

const DARK_SURFACE = '#2d2d2d' // cards and panels, on the darker grey of the page
const light = { '--surface': channels('#ffffff'), '--code': channels('#0f172a') }
const dark = { '--surface': channels(DARK_SURFACE), '--code': channels('#141414') }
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
for (const family of TINTED) dark[name(family, 50)] = mix(palette[family][950], DARK_SURFACE)
// Slate is the page, the borders and the text. In the dark theme it is a plain grey without blue.
const DARK_SLATE = {
  50: '#1c1c1c', 100: '#383838', 200: '#454545', 300: '#5c5c5c', 400: '#a0a0a0', 500: '#b4b4b4',
  600: '#cfcfcf', 700: '#dcdcdc', 800: '#e6e6e6', 900: '#f3f3f3', 950: '#fafafa',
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
        code: { DEFAULT: variable('--code'), text: '#e2e8f0' },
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
