"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { scanRepository, toSarif, renderSummary } = require("./scanner");

function getInput(name, fallback = "") {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const val = process.env[key];
  return val === undefined ? fallback : String(val).trim();
}

function setOutput(name, value) {
  const outFile = process.env.GITHUB_OUTPUT;
  if (!outFile) return;
  const delim = `EOF_${crypto.randomBytes(8).toString("hex")}`;
  fs.appendFileSync(outFile, `${name}<<${delim}\n${String(value ?? "")}\n${delim}\n`, "utf8");
}

function shouldFail(failOn, report) {
  const mode = String(failOn || "none").toLowerCase();
  if (!mode || mode === "none") return false;
  if (mode === "connect-eos") return report.summary.connectDescriptors > 0;
  if (mode === "external-egress") return report.summary.externalEgressFindings > 0;
  if (mode === "high-scope") return report.summary.highPrivilegeScopes > 0;
  if (mode === "any") return report.summary.totalFindings > 0 || report.summary.parseErrors > 0;
  throw new Error(`unsupported_fail_on: ${mode}`);
}

function runAction() {
  const scanPath = path.resolve(getInput("path", "."));
  const failOn = getInput("fail-on", "none");
  const sarifPath = getInput("sarif-path", "connect-eos-report.sarif");
  const reportPath = getInput("report-path", "connect-eos-report.json");

  const report = scanRepository(scanPath);
  if (sarifPath) {
    fs.mkdirSync(path.dirname(path.resolve(sarifPath)), { recursive: true });
    fs.writeFileSync(path.resolve(sarifPath), JSON.stringify(toSarif(report), null, 2) + "\n", "utf8");
  }
  if (reportPath) {
    fs.mkdirSync(path.dirname(path.resolve(reportPath)), { recursive: true });
    fs.writeFileSync(path.resolve(reportPath), JSON.stringify(report, null, 2) + "\n", "utf8");
  }

  setOutput("status", report.status);
  setOutput("connect_descriptors", String(report.summary.connectDescriptors));
  setOutput("forge_manifests", String(report.summary.forgeManifests));
  setOutput("external_egress_findings", String(report.summary.externalEgressFindings));
  setOutput("high_privilege_scopes", String(report.summary.highPrivilegeScopes));
  setOutput("days_until_eos", String(report.daysUntilEos));
  setOutput("sarif_path", sarifPath);
  setOutput("report_path", reportPath);

  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummary(report) + "\n", "utf8");
  }

  process.stdout.write(
    `[Connect-EOS-Audit] status=${report.status} connect=${report.summary.connectDescriptors} ` +
      `forge=${report.summary.forgeManifests} egress=${report.summary.externalEgressFindings} ` +
      `high_scopes=${report.summary.highPrivilegeScopes} days_until_eos=${report.daysUntilEos}\n`
  );
  return shouldFail(failOn, report) ? 1 : 0;
}

if (require.main === module) {
  try {
    process.exit(runAction());
  } catch (err) {
    process.stderr.write(`::error::Connect EOS Audit failed: ${err.message}\n`);
    process.exit(1);
  }
}

module.exports = { runAction, shouldFail };
