import test from "node:test";
import assert from "node:assert/strict";
import { request, takeToken, RequestError } from "./src/api.ts";
import { snapshotRows } from "./src/snapshot.ts";

test("the one-time fragment is removed before requests", () => {
  globalThis.location = {
    hash: "#token=sample%2Bvalue",
    pathname: "/",
    search: "",
  };
  globalThis.history = {
    replaceState: (_, __, url) => {
      assert.equal(url, "/");
      globalThis.location.hash = "";
    },
  };
  assert.equal(takeToken(), "sample+value");
  assert.equal(takeToken(), "");
});

test("the query string never authorizes a session or retains a token", () => {
  globalThis.location = {
    hash: "",
    pathname: "/",
    search: "?token=private&mode=overview",
  };
  let target = "";
  globalThis.history = {
    replaceState: (_, __, url) => {
      target = url;
    },
  };
  assert.equal(takeToken(), "");
  assert.equal(target, "/?mode=overview");
});

test("each snapshot value comes from the correct successful tool", () => {
  const empty = {
    interfaces_up: null,
    interfaces_total: null,
    default_route: null,
    dns_ms: null,
    resolved: null,
    latency_ms: null,
    connected: null,
  };
  const items = Object.entries({
    interfaces: { interfaces_up: 0, interfaces_total: 3 },
    route: { default_route: false },
    dns: { dns_ms: 820, resolved: true },
    tcp: { latency_ms: 0, connected: true },
  }).map(([tool, reading]) => ({
    tool,
    status: "ok",
    metrics: { ...empty, ...reading },
  }));
  for (const evidence of [items, [...items].reverse()]) {
    assert.deepEqual(
      snapshotRows(evidence).map(([, v]) => v),
      ["0 / 3", "Absent", "820.0 ms", "0.0 ms"],
    );
  }
});

test("missing and denied evidence stays distinct from false readings", () => {
  assert.deepEqual(
    snapshotRows([]).map(([, v]) => v),
    ["—", "—", "—", "—"],
  );
  const evidence = [
    { tool: "interfaces", status: "unavailable", metrics: null },
    { tool: "route", status: "denied", metrics: { default_route: true } },
    { tool: "dns", status: "ok", metrics: { resolved: false, dns_ms: 2 } },
    { tool: "tcp", status: "ok", metrics: { connected: false, latency_ms: 7 } },
  ];
  assert.deepEqual(
    snapshotRows(evidence).map(([, v]) => v),
    ["—", "—", "No answer", "Refused"],
  );
});

test("only the authorization header carries the credential", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/v1/simulations");
    assert.equal(init.headers.Authorization, "Bearer test-value");
    assert.equal(init.body, '{"scenario":"healthy"}');
    assert.equal(init.method, "POST");
    assert.equal(init.mode, "same-origin");
    assert.equal(init.credentials, "omit");
    assert.equal(init.redirect, "error");
    assert.equal(init.cache, "no-store");
    return Response.json({ ok: true });
  });
  const report = await request("test-value", "simulations", {
    scenario: "healthy",
  });
  assert.deepEqual(report, { ok: true });
});

test("a rejected request never exposes server error text", async (t) => {
  t.mock.method(
    globalThis,
    "fetch",
    async () => new Response("secret payload", { status: 401 }),
  );
  await assert.rejects(
    request("test-value", "history"),
    (e) =>
      e instanceof RequestError &&
      e.code === 401 &&
      !e.message.includes("secret"),
  );
});

test("expanded phase 8 routes use same-origin bearer auth cleanly", async (t) => {
  t.mock.method(globalThis, "fetch", async (url, init) => {
    assert.equal(url, "/api/v1/topology");
    assert.equal(init.method, "GET");
    assert.equal(init.headers.Authorization, "Bearer test-value");
    assert.equal(init.credentials, "omit");
    return Response.json({
      devices: [],
      topology: { devices: [], links: [], subnets: [] },
    });
  });
  const res = await request("test-value", "topology");
  assert.deepEqual(res.devices, []);
});
