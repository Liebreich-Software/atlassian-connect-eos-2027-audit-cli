#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { scanRepository, toSarif } = require("../src/scanner");
const { shouldFail } = require("../src/action");

function main() {
  const argv = process.argv.slice(2);
  let targetDir = ".";
  let sarifPath = "";
  let reportPath = "";
  let failOn = "none";
  let asJson = false;

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === "-h" || tok === "--help") {
      process.stdout.write(
        "Usage: connect-eos-audit [dir] [--sarif <file>] [--report <file>] [--fail-on none|connect-eos|external-egress|high-scope|any] [--json]\n"
      );
      process.exit(0);
    } else if (tok === "--sarif") sarifPath = argv[++i] || "";
    else if (tok === "--report") reportPath = argv[++i] || "";
    else if (tok === "--fail-on") failOn = argv[++i] || "none";
    else if (tok === "--json") asJson = true;
    else if (tok.startsWith("-")) {
      process.stderr.write(`Unknown option: ${tok}\n`);
      process.exit(2);
    } else {
      targetDir = tok;
    }
  }

  const report = scanRepository(path.resolve(targetDir));
  if (sarifPath) {
    fs.mkdirSync(path.dirname(path.resolve(sarifPath)), { recursive: true });
    fs.writeFileSync(path.resolve(sarifPath), JSON.stringify(toSarif(report), null, 2) + "\n", "utf8");
  }
  if (reportPath) {
    fs.mkdirSync(path.dirname(path.resolve(reportPath)), { recursive: true });
    fs.writeFileSync(path.resolve(reportPath), JSON.stringify(report, null, 2) + "\n", "utf8");
  }

  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    const s = report.summary;
    process.stdout.write(
      `[Connect-EOS-Audit] status=${report.status} days_until_eos=${report.daysUntilEos} ` +
        `connect=${s.connectDescriptors} forge=${s.forgeManifests} egress=${s.externalEgressFindings} high_scopes=${s.highPrivilegeScopes}\n`
    );
  }
  process.exit(shouldFail(failOn, report) ? 1 : 0);
}

main();
