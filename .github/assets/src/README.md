# README images

Sources of `../overview-light.png`, `../overview-dark.png` (the feature panel in the README) and `../social-preview.png` (the repository's social preview, uploaded by hand under Settings > General).

- `overview.html` lays out the feature tiles; each tile names a feature and, for the main ones, shows a crop of the real UI from `shots/`. Edit the `tiles` list to change a title, caption or crop.
- `social.html` is the 1280x640 social preview, built on `overview-dark.png`.
- `capture.cjs` takes the crops in `shots/` from a running dev stack, logged in as the dev account, in light and dark. Point it at the results page of an analysis with real findings (the current crops come from an analysis of [OWASP Juice Shop](https://github.com/juice-shop/juice-shop)'s `package.json` and `package-lock.json`).
- `render.cjs` renders the three PNGs from the HTML.

From the repository root, with the dev stack up:

```bash
P=frontend/node_modules/@playwright/test
node .github/assets/src/capture.cjs 'https://localhost/results?analysis_id=<id>&project_id=<id>' $P /usr/bin/chromium
node .github/assets/src/render.cjs $P /usr/bin/chromium
```

Leave the Chromium path off to use Playwright's own browser. Keep each caption true to the code: a feature goes on the panel only once it ships.

Lato (`fonts/`) is under the SIL Open Font License; the icons in `icons.json` are from [Lucide](https://lucide.dev) (ISC).
