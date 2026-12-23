# fonts/ — self-hosted OIML SMART web fonts

The OIML SMART type stack (source of truth: `site-shell/src/styles/tokens.css`
in the workspace; guide: `oimlsmart/branding/BRANDING.txt` section 4b):

- **IBM Plex Sans** — body UI (400, 500, 600, 700, italic 400)
- **IBM Plex Mono** — code and engineering contexts (400, 500)
- **Fraunces** — display headings (400, 600)

The public pages must not load any external CDN, so the WOFF2 files ship in
this repository and are served same-origin from `/vocab/fonts/`:
`scripts/sync-public-assets.mjs` copies this directory into the build's
`public/fonts/` before the vite build, and `scripts/inject-brand.mjs` links
`fonts/fonts.css` from every built page (replacing the package's Google
Fonts tags).

`fonts.css` and the WOFF2 files were generated from the Google Fonts css2
API on 2026-12-07 (latin + latin-ext subsets, `font-display: swap`,
`unicode-range` preserved). Both families are licensed under the SIL Open
Font License 1.1 — see `OFL-IBM-Plex.txt` and `OFL-Fraunces.txt`; the
license texts and copyright notices must stay next to the files.
