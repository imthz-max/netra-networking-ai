import { chromium } from "playwright-core";
import assert from "node:assert/strict";

// Requires a running loopback test server. Only the synthetic endpoint is exercised.
const token = process.env.NETRA_API_TOKEN;
assert.ok(token);
const origin = "http://127.0.0.1:" + (process.env.NETRA_TEST_PORT ?? "8765");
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
  let submitted = 0;
  page.on("console", (msg) => {
    if (msg.type() === "error") errors.push("Console error");
  });
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const req = route.request();
    if (
      url.origin === origin &&
      url.pathname === "/api/v1/investigations/autonomous" &&
      req.method() === "POST"
    ) {
      submitted++;
      assert.deepEqual(req.postDataJSON(), { objective: "Check DNS" });
      // Exercise the UI against a persisted, explicitly simulated result only.
      const response = await route.fetch({
        url: origin + "/api/v1/simulations/autonomous",
        postData: { scenario: "dns_failure" },
        maxRedirects: 0,
      });
      return route.fulfill({ response });
    }
    if (
      url.origin !== origin ||
      (req.method() !== "GET" && url.pathname !== "/api/v1/simulations")
    ) {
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
  await page.getByLabel("Network question").fill("  Check DNS  ");
  await click("Investigate");
  const report = page.getByRole("dialog", {
    name: "Autonomous investigation report",
  });
  await report.getByText("Simulation", { exact: true }).waitFor();
  await report.getByText("Checks", { exact: true }).waitFor();
  await page.setViewportSize({ width: 375, height: 800 });
  assert.ok(
    await report.evaluate((node) => node.scrollWidth <= node.clientWidth),
    "Mobile report overflows",
  );
  await click("Close");
  await page
    .getByRole("button", { name: /Autonomous · Completed/ })
    .first()
    .click();
  await report.getByText("Simulation", { exact: true }).waitFor();
  await click("Close");
  assert.equal(submitted, 1);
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
