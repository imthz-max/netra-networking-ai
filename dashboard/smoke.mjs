import { chromium } from "playwright-core";
import assert from "node:assert/strict";

// Requires a running loopback test server. Only the synthetic endpoint is exercised.
const token = process.env.NETRA_API_TOKEN;
assert.ok(token);
const origin = "http://127.0.0.1:8765";
const browser = await chromium.launch({
  channel: "chrome",
  headless: true,
  args: ["--disable-background-networking"],
});
try {
  const page = await browser.newPage({
    viewport: { width: 1280, height: 900 },
  });
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on("pageerror", () => errors.push("Page error"));
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== origin || url.pathname.endsWith("/investigations")) {
      errors.push("Unexpected network request");
      return route.abort();
    }
    return route.continue();
  });
  await page.goto(origin);
  const click = (name) =>
    page.getByRole("button", { name, exact: true }).click();
  await page.getByLabel("Local API token").fill(token);
  await click("Connect");
  await click("Run simulation");
  await click("Slow lookup");
  await page.getByRole("dialog", { name: "Investigation report" }).waitFor();
  await page
    .getByRole("dialog")
    .getByText("Simulation", { exact: true })
    .waitFor();
  await click("Close");
  await page.getByText("$0.00", { exact: true }).waitFor();
  await page.evaluate(() => document.fonts.ready);
  if (process.env.NETRA_SCREENSHOT) {
    await page.screenshot({ path: process.env.NETRA_SCREENSHOT });
  }
  for (const size of [
    { width: 1280, height: 900 },
    { width: 375, height: 800 },
  ]) {
    await page.setViewportSize(size);
    for (const tab of ["Investigations", "Settings", "Overview"]) {
      await click(tab);
      assert.equal(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= window.innerWidth,
        ),
        true,
        "Page overflows: " + tab + " at " + size.width,
      );
    }
  }
  await click("Disconnect");
  await page.getByLabel("Local API token").waitFor();
  assert.deepEqual(errors, []);
  console.log(
    "Passed dashboard login, offline simulation, report, policy, responsive views and logout",
  );
} finally {
  await browser.close();
}
