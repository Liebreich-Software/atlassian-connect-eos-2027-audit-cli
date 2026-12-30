"use strict";

/**
 * Zero-egress, zero-dependency Atlassian Connect EOS (2027-01-31) & Forge Manifest Auditor.
 * Zero network imports, <= 5 MiB per-file ceiling, symlink-safe bounded walk.
 */

const fs = require("node:fs");
const path = require("node:path");

const CONNECT_EOS_ISO = "2027-01-31T23:59:59.000Z";
const CONNECT_EOS_MS = Date.parse(CONNECT_EOS_ISO);
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_WALK_FILES = 4000;

const SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "target",
  "vendor",
  ".venv",
  "__pycache__",
]);

const HIGH_PRIVILEGE_SCOPES = new Set(["ADMIN", "ACT_AS_USER", "DELETE", "WRITE"]);

const MODULE_FORGE_MAP = {
  generalPages: "jira:globalPage / confluence:globalPage",
  adminPages: "jira:adminPage / confluence:globalSettings",
  jiraIssueContents: "jira:issuePanel / jira:issueContext",
  webPanels: "jira:issuePanel / confluence:contentBylineItem",
  dynamicContentMacros: "macro (Forge UI Kit / Custom UI)",
  staticContentMacros: "macro (Forge UI Kit)",
  webhooks: "trigger (Forge product event trigger)",
  jiraProjectPages: "jira:projectPage",
  configurePage: "jira:adminPage / confluence:spaceSettings",
};

function computeDaysUntilEos(nowMs = Date.now()) {
  return Math.max(0, Math.ceil((CONNECT_EOS_MS - nowMs) / (24 * 3600 * 1000)));
}

function isConnectDescriptorObj(obj) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  return (
    typeof obj.key === "string" &&
    typeof obj.baseUrl === "string" &&
    (typeof obj.authentication === "object" || typeof obj.modules === "object" || typeof obj.lifecycle === "object")
  );
}

function analyzeConnectDescriptor(relPath, raw) {
  const obj = JSON.parse(raw);
  if (!isConnectDescriptorObj(obj)) return null;

  const scopes = Array.isArray(obj.scopes) ? obj.scopes.map((s) => String(s).toUpperCase()) : [];
  const highScopes = scopes.filter((s) => HIGH_PRIVILEGE_SCOPES.has(s));
  const modules = obj.modules && typeof obj.modules === "object" ? Object.keys(obj.modules) : [];
  const mappedModules = modules.map((m) => ({
    connectModule: m,
    forgeEquivalent: MODULE_FORGE_MAP[m] || "Evaluate Forge module parity",
  }));

  let baseHost = "";
  try {
    baseHost = new URL(obj.baseUrl).hostname.toLowerCase();
  } catch {
    baseHost = String(obj.baseUrl || "").slice(0, 120);
  }
  const hasRegionBaseUrls = Boolean(obj.regionBaseUrls && Object.keys(obj.regionBaseUrls).length > 0);
  const authType = String(obj.authentication?.type || "unknown");

  const findings = [
    {
      ruleId: "CONNECT-EOS-2027",
      severity: "error",
      file: relPath,
      line: 1,
      message: `Legacy Atlassian Connect descriptor '${obj.key}' (auth=${authType}) reaches End-of-Support on 2027-01-31. Migrate to Atlassian Forge.`,
    },
    {
      ruleId: "CONNECT-EXTERNAL-EGRESS",
      severity: "warning",
      file: relPath,
      line: 1,
      message: `Connect app '${obj.key}' routes Jira/Confluence requests to external host '${baseHost}'${hasRegionBaseUrls ? " (regionBaseUrls configured)" : " with NO regionBaseUrls data-residency pinning"}.`,
    },
  ];

  if (highScopes.length > 0) {
    findings.push({
      ruleId: "CONNECT-HIGH-PRIVILEGE-SCOPE",
      severity: "warning",
      file: relPath,
      line: 1,
      message: `Connect app '${obj.key}' requests high-privilege scopes: ${highScopes.join(", ")}. Prefer granular Forge OAuth2 scopes on migration.`,
    });
  }

  return {
    file: relPath,
    key: obj.key,
    name: String(obj.name || obj.key),
    baseHost,
    authType,
    hasRegionBaseUrls,
    scopes,
    highScopes,
    modules: mappedModules,
    findings,
  };
}

function analyzeForgeManifest(relPath, raw) {
  const lines = raw.split(/\r?\n/);
  const hasAppSection = lines.some((l) => /^app\s*:/.test(l));
  const hasModulesOrPerms = lines.some((l) => /^(?:modules|permissions)\s*:/.test(l));
  if (!hasAppSection || !hasModulesOrPerms) return null;

  let runtimeName = "";
  const externalDomains = [];
  const findings = [];
  let inExternalFetch = false;
  let extIndent = -1;

  for (let i = 0; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = rawLine.search(/\S/);

    const rtMatch = /^name\s*:\s*['"]?(nodejs\d+\.x)['"]?/i.exec(trimmed);
    if (rtMatch) {
      runtimeName = rtMatch[1].toLowerCase();
      if (runtimeName === "nodejs18.x" || runtimeName === "nodejs20.x") {
        findings.push({
          ruleId: "FORGE-LEGACY-RUNTIME",
          severity: "warning",
          file: relPath,
          line: i + 1,
          message: `Forge runtime '${runtimeName}' should be upgraded to nodejs22.x.`,
        });
      }
    }

    if (/^(?:backend|client)\s*:\s*$/.test(trimmed)) {
      // Check if under permissions -> external -> fetch by looking back within 15 lines
      const windowBack = lines.slice(Math.max(0, i - 15), i).join("\n");
      if (/\bexternal\s*:/.test(windowBack) && /\bfetch\s*:/.test(windowBack)) {
        inExternalFetch = true;
        extIndent = indent;
        continue;
      }
    }
    if (inExternalFetch && indent <= extIndent) {
      inExternalFetch = false;
    }
    if (inExternalFetch) {
      const m = /^-\s*(?:address\s*:\s*)?['"]?([^'"#\s]+)['"]?/.exec(trimmed);
      if (m && m[1] && !m[1].startsWith("permissions")) {
        const domain = m[1];
        externalDomains.push(domain);
        findings.push({
          ruleId: "FORGE-EXTERNAL-EGRESS",
          severity: "warning",
          file: relPath,
          line: i + 1,
          message: `Forge manifest declares external fetch egress ('${domain}') — incompatible with strict zero-egress Runs-on-Atlassian posture unless removed.`,
        });
      }
    }
  }

  return {
    file: relPath,
    runtime: runtimeName || "unspecified",
    externalDomains,
    zeroEgressEligible: externalDomains.length === 0,
    findings,
  };
}

function walkDir(rootDir) {
  const realRoot = fs.realpathSync(rootDir);
  const candidates = { json: [], yaml: [] };
  let visited = 0;

  function recurse(curDir, relPrefix) {
    if (visited >= MAX_WALK_FILES) return;
    let entries;
    try {
      entries = fs.readdirSync(curDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const ent of entries) {
      if (visited >= MAX_WALK_FILES) break;
      if (ent.isSymbolicLink()) continue;
      const full = path.join(curDir, ent.name);
      const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        recurse(full, rel);
        continue;
      }
      if (!ent.isFile()) continue;
      visited += 1;

      const lower = ent.name.toLowerCase();
      const isConnectJson =
        lower === "atlassian-connect.json" ||
        lower === "connect.json" ||
        lower === "descriptor.json" ||
        lower.endsWith(".connect.json");
      const isForgeManifest = lower === "manifest.yml" || lower === "manifest.yaml";
      if (!isConnectJson && !isForgeManifest) continue;

      let st;
      try {
        st = fs.statSync(full);
      } catch {
        continue;
      }
      if (st.size > MAX_FILE_BYTES) continue;
      if (isConnectJson) candidates.json.push({ full, rel });
      else candidates.yaml.push({ full, rel });
    }
  }

  recurse(realRoot, "");
  return candidates;
}

function scanRepository(rootDir, opts = {}) {
  const nowMs = typeof opts.nowMs === "number" ? opts.nowMs : Date.now();
  const daysUntilEos = computeDaysUntilEos(nowMs);
  const candidates = walkDir(rootDir);

  const connectDescriptors = [];
  const forgeManifests = [];
  const findings = [];
  const parseErrors = [];

  for (const f of candidates.json) {
    try {
      const raw = fs.readFileSync(f.full, "utf8");
      const res = analyzeConnectDescriptor(f.rel, raw);
      if (res) {
        connectDescriptors.push(res);
        findings.push(...res.findings);
      }
    } catch (err) {
      parseErrors.push({ file: f.rel, error: String(err.message || err) });
    }
  }

  for (const f of candidates.yaml) {
    try {
      const raw = fs.readFileSync(f.full, "utf8");
      const res = analyzeForgeManifest(f.rel, raw);
      if (res) {
        forgeManifests.push(res);
        findings.push(...res.findings);
      }
    } catch (err) {
      parseErrors.push({ file: f.rel, error: String(err.message || err) });
    }
  }

  const externalEgressFindings = findings.filter(
    (x) => x.ruleId === "CONNECT-EXTERNAL-EGRESS" || x.ruleId === "FORGE-EXTERNAL-EGRESS"
  ).length;
  const highPrivilegeScopes = connectDescriptors.reduce((acc, d) => acc + d.highScopes.length, 0);

  let status = "green";
  if (connectDescriptors.length > 0 || parseErrors.length > 0) status = "action_required";
  else if (externalEgressFindings > 0 || findings.length > 0) status = "advisory";

  return {
    schema: "connect-eos-2027-audit-v1",
    eosDeadlineUtc: CONNECT_EOS_ISO,
    daysUntilEos,
    status,
    summary: {
      connectDescriptors: connectDescriptors.length,
      forgeManifests: forgeManifests.length,
      zeroEgressForgeManifests: forgeManifests.filter((m) => m.zeroEgressEligible).length,
      externalEgressFindings,
      highPrivilegeScopes,
      totalFindings: findings.length,
      parseErrors: parseErrors.length,
    },
    connectDescriptors,
    forgeManifests,
    findings,
    parseErrors,
  };
}

function toSarif(report) {
  const rules = [
    {
      id: "CONNECT-EOS-2027",
      shortDescription: { text: "Legacy Atlassian Connect descriptor reaches End-of-Support on 2027-01-31" },
      defaultConfiguration: { level: "error" },
    },
    {
      id: "CONNECT-EXTERNAL-EGRESS",
      shortDescription: { text: "Atlassian Connect external host egress and data-residency exposure" },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "CONNECT-HIGH-PRIVILEGE-SCOPE",
      shortDescription: { text: "Atlassian Connect broad scope (ADMIN / ACT_AS_USER / WRITE / DELETE)" },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "FORGE-EXTERNAL-EGRESS",
      shortDescription: { text: "Forge manifest declares external fetch egress (non-zero-egress)" },
      defaultConfiguration: { level: "warning" },
    },
    {
      id: "FORGE-LEGACY-RUNTIME",
      shortDescription: { text: "Forge manifest targets legacy Node.js runtime (< nodejs22.x)" },
      defaultConfiguration: { level: "note" },
    },
  ];

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Atlassian Connect EOS 2027 Audit CLI (Liebreich Software)",
            version: "1.0.0",
            informationUri: "https://github.com/Liebreich-Software/atlassian-connect-eos-2027-audit-cli",
            rules,
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: f.severity === "error" ? "error" : f.severity === "warning" ? "warning" : "note",
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(1, f.line || 1) },
              },
            },
          ],
        })),
      },
    ],
  };
}

function escapeMd(val) {
  return String(val ?? "")
    .replaceAll("\\", "\\\\")
    .replaceAll("|", "\\|")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replace(/[\r\n]+/g, " ");
}

function renderSummary(report) {
  const s = report.summary;
  const lines = [
    `## Atlassian Connect EOS (\`2027-01-31\`) Audit — \`${escapeMd(report.status.toUpperCase())}\``,
    "",
    `> **${report.daysUntilEos} days** until Atlassian Connect End-of-Support (\`${report.eosDeadlineUtc}\`) · **0 bytes egress**`,
    "",
    "| Metric | Count |",
    "|---|---:|",
    `| Legacy \`atlassian-connect.json\` descriptors | **${s.connectDescriptors}** |`,
    `| Forge \`manifest.yml\` files (${s.zeroEgressForgeManifests} zero-egress eligible) | **${s.forgeManifests}** |`,
    `| External egress / residency findings | **${s.externalEgressFindings}** |`,
    `| High-privilege Connect scopes (\`ADMIN/ACT_AS_USER/WRITE/DELETE\`) | **${s.highPrivilegeScopes}** |`,
    "",
  ];
  if (report.findings.length > 0) {
    lines.push("### Findings", "", "| Rule | Severity | File | Detail |", "|---|---|---|---|");
    for (const f of report.findings.slice(0, 30)) {
      lines.push(`| \`${escapeMd(f.ruleId)}\` | \`${escapeMd(f.severity)}\` | \`${escapeMd(f.file)}:${f.line || 1}\` | ${escapeMd(f.message)} |`);
    }
    lines.push("");
  }
  lines.push(
    "---",
    "**Replacing Connect Apps Before `2027-01-31`?**",
    "- **Interactive Connect-EOS Portfolio Risk Grader (Browser RAM, 0 Upload):** https://liebreichsoftware.com/tools/atlassian/connect-eos-scanner/",
    "- **Atlassian Solution Partner Program (20% SPD on 19 Live `Runs on Atlassian` Forge Apps):** https://liebreichsoftware.com/partners/",
    "- **CSA CAIQ-Lite v4.0.3 & Zero-Egress Trust Center:** https://liebreichsoftware.com/trust/caiq-lite.html",
    ""
  );
  return lines.join("\n");
}

module.exports = {
  CONNECT_EOS_ISO,
  computeDaysUntilEos,
  analyzeConnectDescriptor,
  analyzeForgeManifest,
  scanRepository,
  toSarif,
  renderSummary,
};
