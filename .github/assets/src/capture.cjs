// Captures the product crops in shots/ from a running dev stack, in light and dark.
// Usage: node capture.cjs <results page URL> <playwright module path> [chromium path]
const path = require("path");
const [resultsUrl, playwright, executablePath] = process.argv.slice(2);
const { chromium } = require(playwright || "@playwright/test");
const base = new URL(resultsUrl).origin;
const shots = path.join(__dirname, "shots");

// Box of the nearest bordered ancestor of a visible text, at least minW wide.
async function cardBox(page, text, minW = 300) {
  const box = await page
    .getByText(text, { exact: true })
    .filter({ visible: true })
    .first()
    .evaluate((el, minW) => {
      for (let n = el; n && n !== document.body; n = n.parentElement) {
        const r = n.getBoundingClientRect();
        if (
          parseFloat(getComputedStyle(n).borderTopWidth) > 0 &&
          r.width >= minW
        )
          return { x: r.x, y: r.y + scrollY, width: r.width, height: r.height };
      }
      return null;
    }, minW);
  if (!box) throw new Error(`no card around "${text}"`);
  return box;
}

async function shot(page, name, theme, box, maxH = Infinity) {
  const pad = 12;
  const clip = {
    x: box.x - pad,
    y: box.y - pad,
    width: box.width + 2 * pad,
    height: Math.min(box.height + 2 * pad, maxH),
  };
  await page.screenshot({
    path: path.join(shots, `${name}-${theme}.png`),
    clip,
    fullPage: true,
  });
}

async function open(browser, theme, width) {
  const ctx = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width, height: 1000 },
    deviceScaleFactor: 2,
    colorScheme: theme,
  });
  const page = await ctx.newPage();
  await page.goto(base + "/login");
  await page.fill(
    "input[type=email], input[name=email]",
    "john.doe@codeclarity.io",
  );
  await page.fill("input[type=password]", "ThisIs4Str0ngP4ssW0rd?");
  await page.keyboard.press("Enter");
  await page.waitForURL((u) => !u.pathname.startsWith("/login"));
  return page;
}

// Waits for the page, then hides the dev-only Vue devtools button.
async function settle(page) {
  await page.waitForTimeout(4000);
  await page.addStyleTag({
    content:
      '#vue-devtools-anchor, [id^="__vue-devtools"] { display: none !important; }',
  });
}

(async () => {
  const browser = await chromium.launch({ executablePath });
  for (const theme of ["light", "dark"]) {
    // Wide window: vulnerability findings, licenses (zoomed in overview.html) and tickets.
    let page = await open(browser, theme, 1440);
    await page.goto(resultsUrl);
    await settle(page);
    await page.getByRole("tab", { name: "Vulnerabilities" }).click();
    await settle(page);
    const cards = page
      .locator("text=/^CVE-\\d+-\\d+$/")
      .filter({ visible: true });
    const first = await cardBox(page, await cards.nth(0).innerText(), 600);
    const third = await cardBox(page, await cards.nth(2).innerText(), 600);
    await shot(page, "findings", theme, {
      ...first,
      height: third.y + third.height - first.y,
    });
    await page.getByRole("tab", { name: "Licenses" }).click();
    await settle(page);
    const pv = await cardBox(page, "Policy violations", 150);
    await shot(page, "licenses", theme, {
      x: 288,
      y: pv.y,
      width: pv.x + pv.width - 288,
      height: 560,
    });
    await page.goto(base + "/");
    await settle(page);
    await shot(
      page,
      "tickets",
      theme,
      await cardBox(page, "Track vulnerability remediation progress"),
      300,
    );
    await page.context().close();

    // Narrow window, so the SBOM and Fix next text reads at tile size.
    page = await open(browser, theme, 1000);
    await page.goto(resultsUrl);
    await settle(page);
    const deps = await cardBox(page, "Dependencies", 150);
    const health = await cardBox(page, "Health factors");
    await shot(page, "sbom", theme, {
      x: deps.x,
      y: deps.y,
      width: health.x + health.width - deps.x,
      height: health.y + health.height - deps.y,
    });
    await page.goto(base + "/");
    await settle(page);
    await shot(page, "fixnext", theme, await cardBox(page, "Fix next"), 620);
    await page.context().close();
  }
  await browser.close();
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
