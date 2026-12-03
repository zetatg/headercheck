import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseRaw, analyze, snippets } from "../docs/headercheck.js";

const PAR = JSON.parse(readFileSync(new URL("./parity.json", import.meta.url), "utf8"));

test("raw header parsing matches Python", () => {
  for (const [name, s] of Object.entries(PAR)) assert.deepEqual(parseRaw(s.raw), s.pairs, name);
});

test("full report matches Python for every sample", () => {
  for (const [name, s] of Object.entries(PAR)) assert.deepEqual(analyze(s.pairs, s.https), s.report, name);
});

test("snippets cover every suggested header and quote safely", () => {
  const rep = analyze(PAR.old_php.pairs, true);
  const sn = snippets(rep);
  assert.match(sn.nginx, /add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;/);
  assert.match(sn.apache, /Header always set X-Content-Type-Options "nosniff"/);
  assert.match(sn.express, /res\.setHeader\("Content-Security-Policy"/);
  assert.doesNotMatch(sn.raw, /Set-Cookie/);
  assert.equal(snippets(analyze(PAR.hardened.pairs, true)).nginx, "");
});
