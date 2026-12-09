import { RULE_CATALOG } from './rules';
import type { AnalysisReport, Severity } from './types';

function toSarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
  if (sev === 'MEDIUM') return 'warning';
  return 'note';
}

export function buildSarifReport(report: AnalysisReport, artifactUri = '.github/workflows/ci.yml') {
  const rules = Object.values(RULE_CATALOG).map((r) => ({
    id: r.id,
    name: r.title.replace(/\s+/g, ''),
    shortDescription: { text: r.title },
    fullDescription: { text: r.summary },
    help: { text: r.remediationHint },
    properties: {
      cwe: r.cwe,
      owaspCicd: r.owaspCicd,
      severity: r.severity,
    },
  }));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: {
      text: `${f.description} Exploit vector: ${f.exploitVector}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri },
          region: {
            startLine: f.line,
            endLine: f.endLine,
            snippet: { text: f.snippet },
          },
        },
      },
    ],
    properties: {
      cwe: f.cwe,
      owaspCicd: f.owaspCicd,
      severity: f.severity,
      jobId: f.jobId,
    },
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'TRIPWIRE',
            version: '1.0.0',
            informationUri: 'https://github.com/YAALA-RUKNUDDIN/Tripwire',
            rules,
          },
        },
        results,
      },
    ],
  };
}
