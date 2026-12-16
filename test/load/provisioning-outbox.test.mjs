import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const source = readFileSync(new URL("./provisioning-outbox.js", import.meta.url), "utf8");

function extract(pattern, description) {
  const match = source.match(pattern);
  assert.ok(match, `missing ${description}`);
  return match[1];
}

const createCheckName = extract(/'(create: [^']+)': \(r\) =>/, "tenant create check");
const createPredicateSource = extract(
  /'create: [^']+': \(r\) => ([^\n]+),\n/,
  "tenant create check predicate",
);
const createdPredicateSource = extract(/const created = ([^\n]+);\n/, "created predicate");
const createPredicate = new Function("r", `return (${createPredicateSource});`);
const createdPredicate = new Function("create", `return (${createdPredicateSource});`);

test("create check names the documented duplicate-slug 409 contract", () => {
  assert.equal(createCheckName, "create: 2xx or duplicate-slug 409");
  assert.doesNotMatch(source, /create: 2xx or duplicate-slug 500/);
  assert.doesNotMatch(source, /\|\| r\.status === 500/);
});

test("create check accepts fresh 2xx responses and a same-slug 409", () => {
  for (const status of [200, 201, 204, 299, 409]) {
    assert.equal(createPredicate({ status }), true, `expected HTTP ${status} to be accepted`);
  }
});

test("create check rejects other statuses and arbitrary server errors", () => {
  for (const status of [199, 300, 302, 399, 400, 401, 403, 404, 422, 500, 501, 502, 503, 599]) {
    assert.equal(createPredicate({ status }), false, `expected HTTP ${status} to be rejected`);
  }
});

test("created remains 2xx-only so duplicate replays do not enter the visibility trend", () => {
  for (const status of [200, 201, 204, 299]) {
    assert.equal(createdPredicate({ status }), true, `expected HTTP ${status} to be a fresh create`);
  }
  for (const status of [409, 500, 501, 502, 503, 599]) {
    assert.equal(createdPredicate({ status }), false, `expected HTTP ${status} not to be a fresh create`);
  }
});

test("tenant-create and visibility metric wiring remains unchanged", () => {
  const createCall = extract(/(const create = http\.post\([\s\S]*?\n  \);)/, "tenant create request");
  assert.match(createCall, /tags: \{ endpoint: 'tenant-create' \}/);
  assert.doesNotMatch(createCall, /responseCallback|expectedStatuses/);
  assert.match(
    source,
    /if \(created\) \{\n    visibleSeconds\.add\(visible \? \(Date\.now\(\) - start\) \/ 1000 : 30\);\n  \}/,
  );
  for (const threshold of [
    "'http_req_failed{endpoint:tenant-create}': ['rate<0.05']",
    "'http_req_failed{endpoint:kc-token}': ['rate<0.10']",
    "'http_req_duration{endpoint:tenant-create}': ['p(95)<5000']",
    "tenant_visible_seconds: ['p(95)<10']",
    "checks: ['rate>0.95']",
  ]) {
    assert.ok(source.includes(threshold), `missing unchanged threshold: ${threshold}`);
  }
});

test("duplicate and fresh creates still require the existing read-back proof", () => {
  assert.ok(source.includes("let visible = false;"));
  assert.ok(source.includes("const deadline = start + 30000;"));
  assert.ok(source.includes("if (res.status === 200) {"));
  assert.ok(source.includes("headers: { Authorization: `Bearer ${freshToken()}` }"));
  assert.ok(source.includes("responseCallback: http.expectedStatuses({ min: 200, max: 399 }, 404)"));
  assert.ok(source.includes("check(visible, { 'tenant visible within 30s': (v) => v });"));
});
