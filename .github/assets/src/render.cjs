// Renders overview.html to overview-<theme>.png, then social.html to social-preview.png. Usage: node render.cjs <playwright module path> [chromium path]
const path = require("path");
const { chromium } = require(process.argv[2] || "@playwright/test");
(async () => {
  const b = await chromium.launch({
    executablePath: process.argv[3],
    args: ["--allow-file-access-from-files"],
  });
  for (const theme of ["light", "dark"]) {
    const p = await b.newPage({
      viewport: { width: 1600, height: 900 },
      deviceScaleFactor: 1.25,
    });
    await p.goto(
      "file://" + path.join(__dirname, "overview.html") + "?theme=" + theme,
    );
    await p.waitForSelector('body[data-ready="1"]');
    await p
      .locator(".canvas")
      .screenshot({
        path: path.join(__dirname, "..", `overview-${theme}.png`),
      });
    await p.close();
  }
  const p = await b.newPage({ viewport: { width: 1280, height: 640 } });
  await p.goto("file://" + path.join(__dirname, "social.html"));
  await p.evaluate(() =>
    Promise.all([
      document.fonts.ready,
      ...[...document.images].map((i) => i.decode()),
    ]),
  );
  await p.screenshot({
    path: path.join(__dirname, "..", "social-preview.png"),
  });
  await b.close();
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
