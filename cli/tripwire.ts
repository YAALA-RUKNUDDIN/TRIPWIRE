#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { analyzeWorkflow } from '../src/engine/analyzer';
import { generateAutoFix } from '../src/engine/autofix';
import { buildSarifReport } from '../src/engine/sarif';

function collectYamlFiles(targetPath: string): string[] {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Path not found: ${targetPath}`);
  }
  const stat = fs.statSync(abs);
  if (stat.isFile()) return [abs];
  const entries = fs.readdirSync(abs, { withFileTypes: true });
  const files: string[] = [];
  for (const e of entries) {
    const full = path.join(abs, e.name);
    if (e.isDirectory()) {
      files.push(...collectYamlFiles(full));
    } else if (/\.ya?ml$/i.test(e.name)) {
      files.push(full);
    }
  }
  return files;
}

function main() {
  const args = process.argv.slice(2);
  if (args.length < 2 || args[0] !== 'scan') {
    console.error('Usage: tripwire scan <workflow.yml|dir> [--sarif out.json] [--fix]');
    process.exit(2);
  }

  const target = args[1];
  const sarifIdx = args.indexOf('--sarif');
  const sarifOut = sarifIdx >= 0 ? args[sarifIdx + 1] : null;
  const applyFix = args.includes('--fix');

  const files = collectYamlFiles(target);
  if (files.length === 0) {
    console.error(`No .yml/.yaml files found under ${target}`);
    process.exit(2);
  }

  let hasHighOrCritical = false;
  const allSarifResults: unknown[] = [];
  let lastRules: unknown[] = [];

  for (const file of files) {
    const rel = path.relative(process.cwd(), file).replace(/\\/g, '/');
    const raw = fs.readFileSync(file, 'utf-8');
    const report = analyzeWorkflow(raw);

    console.log(`\n[TRIPWIRE] ${rel} | Grade ${report.grade} | Risk ${report.riskScore}/100 | Findings: ${report.findings.length}`);
    for (const f of report.findings) {
      console.log(`  - [${f.severity}] ${f.ruleId} (L${f.line}) ${f.title} [${f.cwe}]`);
    }

    if (report.countsBySeverity.CRITICAL > 0 || report.countsBySeverity.HIGH > 0) {
      hasHighOrCritical = true;
    }

    const sarif = buildSarifReport(report, rel);
    lastRules = sarif.runs[0].tool.driver.rules;
    allSarifResults.push(...sarif.runs[0].results);

    if (applyFix) {
      const patch = generateAutoFix(raw);
      if (patch.appliedFixes.length > 0) {
        fs.writeFileSync(file, patch.patchedYaml, 'utf-8');
        console.log(`  [AUTO-FIX] Applied ${patch.appliedFixes.length} fix(es): Risk ${patch.beforeReport.riskScore} -> ${patch.afterReport.riskScore}`);
      }
    }
  }

  if (sarifOut) {
    const combined = {
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'TRIPWIRE',
              version: '1.0.0',
              informationUri: 'https://github.com/YAALA-RUKNUDDIN/Tripwire',
              rules: lastRules,
            },
          },
          results: allSarifResults,
        },
      ],
    };
    fs.writeFileSync(path.resolve(sarifOut), JSON.stringify(combined, null, 2), 'utf-8');
    console.log(`\n[TRIPWIRE] Wrote SARIF 2.1.0 report to ${sarifOut}`);
  }

  process.exit(hasHighOrCritical && !applyFix ? 1 : 0);
}

main();
