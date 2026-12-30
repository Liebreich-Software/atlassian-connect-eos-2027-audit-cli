"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const { scanRepository, toSarif, renderSummary, computeDaysUntilEos } = require("../src/scanner");
const { runAction, shouldFail } = require("../src/action");

const ROOT = path.resolve(__dirname, "..");

test("1. Zero-egress Forge manifest scans GREEN with 0 findings", () => {
  const report = scanRepository(path.join(ROOT, "fixtures", "forge-zero-egress"), {
    nowMs: Date.parse("2026-12-30T00:00:00Z"),
  });
  assert.equal(report.status, "green");
  assert.equal(report.daysUntilEos, 33);
  assert.equal(report.summary.connectDescriptors, 0);
  assert.equal(report.summary.forgeManifests, 1);
  assert.equal(report.summary.zeroEgressForgeManifests, 1);
  assert.equal(report.summary.externalEgressFindings, 0);
  assert.equal(shouldFail("any", report), false);
});

test("2. Legacy Connect descriptor triggers CONNECT-EOS-2027, external egress, high scopes & Forge mapping", () => {
  const report = scanRepository(path.join(ROOT, "fixtures", "legacy-connect"), {
    nowMs: Date.parse("2026-12-30T00:00:00Z"),
  });
  assert.equal(report.status, "action_required");
  assert.equal(report.summary.connectDescriptors, 1);
  assert.equal(report.summary.externalEgressFindings, 1);
  assert.equal(report.summary.highPrivilegeScopes, 3); // WRITE, ACT_AS_USER, ADMIN
  assert.ok(report.findings.some((f) => f.ruleId === "CONNECT-EOS-2027"));
  assert.ok(report.findings.some((f) => f.ruleId === "CONNECT-EXTERNAL-EGRESS"));
  assert.ok(report.findings.some((f) => f.ruleId === "CONNECT-HIGH-PRIVILEGE-SCOPE"));
  assert.equal(report.connectDescriptors[0].modules.length, 3);
  assert.equal(shouldFail("none", report), false);
  assert.equal(shouldFail("connect-eos", report), true);
  assert.equal(shouldFail("external-egress", report), true);
  assert.equal(shouldFail("high-scope", report), true);
});

test("3. Forge manifest with external fetch & nodejs20.x triggers advisory findings", () => {
  const report = scanRepository(path.join(ROOT, "fixtures", "forge-egress"));
  assert.equal(report.status, "advisory");
  assert.equal(report.summary.forgeManifests, 1);
  assert.equal(report.summary.zeroEgressForgeManifests, 0);
  assert.equal(report.summary.externalEgressFindings, 1);
  assert.ok(report.findings.some((f) => f.ruleId === "FORGE-EXTERNAL-EGRESS"));
  assert.ok(report.findings.some((f) => f.ruleId === "FORGE-LEGACY-RUNTIME"));
});

test("4. SARIF 2.1.0, Markdown Job Summary, Action Runner & CLI work end-to-end", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "connect-eos-test-"));
  const prevEnv = { ...process.env };
  try {
    const outFile = path.join(tmp, "gh_out.txt");
    const sumFile = path.join(tmp, "gh_sum.md");
    const sarifFile = path.join(tmp, "out.sarif");
    const repFile = path.join(tmp, "out.json");
    fs.writeFileSync(outFile, "");
    fs.writeFileSync(sumFile, "");

    process.env.GITHUB_OUTPUT = outFile;
    process.env.GITHUB_STEP_SUMMARY = sumFile;
    process.env["INPUT_PATH"] = path.join(ROOT, "fixtures", "legacy-connect");
    process.env["INPUT_FAIL-ON"] = "none";
    process.env["INPUT_SARIF-PATH"] = sarifFile;
    process.env["INPUT_REPORT-PATH"] = repFile;

    assert.equal(runAction(), 0);
    assert.equal(JSON.parse(fs.readFileSync(sarifFile, "utf8")).version, "2.1.0");
    assert.match(fs.readFileSync(outFile, "utf8"), /connect_descriptors<<EOF_[0-9a-f]+\n1\nEOF_/);
    const md = fs.readFileSync(sumFile, "utf8");
    assert.ok(md.includes("https://liebreichsoftware.com/tools/atlassian/connect-eos-scanner/"));
    assert.ok(md.includes("https://liebreichsoftware.com/partners/"));

    const cliOut = execFileSync(
      process.execPath,
      [path.join(ROOT, "bin", "connect-eos-audit.js"), path.join(ROOT, "fixtures", "forge-zero-egress"), "--fail-on", "any", "--json"],
      { encoding: "utf8" }
    );
    assert.equal(JSON.parse(cliOut).status, "green");
    assert.equal(computeDaysUntilEos(Date.parse("2027-02-05T00:00:00Z")), 0);
  } finally {
    for (const k of Object.keys(process.env)) {
      if (!(k in prevEnv)) delete process.env[k];
    }
    Object.assign(process.env, prevEnv);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("5. Static security invariants: zero runtime deps, zero network/child_process/eval in src/ & bin/", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
  assert.deepEqual(pkg.devDependencies, {});
  for (const rel of ["src/scanner.js", "src/action.js", "bin/connect-eos-audit.js"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.ok(!/require\(["'](?:node:)?(?:http|https|net|tls|dns|child_process)["']\)/.test(src), `Forbidden import in ${rel}`);
    assert.ok(!/\bfetch\s*\(|\beval\s*\(|\bnew\s+Function\s*\(/.test(src), `Forbidden call in ${rel}`);
  }
});
