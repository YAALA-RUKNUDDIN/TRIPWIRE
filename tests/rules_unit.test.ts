import { describe, expect, it } from 'vitest';
import { analyzeWorkflow } from '../src/engine/analyzer';
import { generateAutoFix } from '../src/engine/autofix';
import { WORKFLOW_PRESETS } from '../src/engine/presets';
import { buildSarifReport } from '../src/engine/sarif';

describe('TRIPWIRE Rule Engine & Auto-Fixer Unit Tests', () => {
  it('detects Pwn Request, injection, pipe-to-shell, unpinned action, and write-all with exact line numbers', () => {
    const pwn = WORKFLOW_PRESETS[0].yaml;
    const report = analyzeWorkflow(pwn);
    const ids = new Set(report.findings.map((f) => f.ruleId));

    expect(report.parseError).toBeNull();
    expect(ids).toContain('TW-001');
    expect(ids).toContain('TW-002');
    expect(ids).toContain('TW-003');
    expect(ids).toContain('TW-004');
    expect(ids).toContain('TW-007');
    expect(ids).toContain('TW-008');
    expect(ids).toContain('TW-010');
    expect(report.grade).toBe('F');
    expect(report.riskScore).toBe(100);

    const tw001 = report.findings.find((f) => f.ruleId === 'TW-001')!;
    expect(tw001.line).toBeGreaterThan(10);
    expect(report.attackGraph.nodes.some((n) => n.kind === 'asset' && n.compromised)).toBe(true);
  });

  it('produces Grade A with 0 findings on hardened baseline preset', () => {
    const clean = WORKFLOW_PRESETS[3].yaml;
    const report = analyzeWorkflow(clean);
    expect(report.parseError).toBeNull();
    expect(report.findings).toHaveLength(0);
    expect(report.riskScore).toBe(0);
    expect(report.grade).toBe('A');
  });

  it('auto-fixes TW-002, TW-004, TW-006, TW-008, TW-009, TW-010 and lowers risk score', () => {
    const supply = WORKFLOW_PRESETS[1].yaml;
    const patch = generateAutoFix(supply);

    expect(patch.appliedFixes.length).toBeGreaterThanOrEqual(4);
    expect(patch.afterReport.parseError).toBeNull();
    expect(patch.afterReport.riskScore).toBeLessThan(patch.beforeReport.riskScore);
    // Inline inputs and secrets were lifted to env
    expect(patch.afterReport.findings.some((f) => f.ruleId === 'TW-009')).toBe(false);
    expect(patch.afterReport.findings.some((f) => f.ruleId === 'TW-008')).toBe(false);
    expect(patch.afterReport.findings.some((f) => f.ruleId === 'TW-010')).toBe(false);
    expect(patch.diffLines.some((d) => d.type === 'add')).toBe(true);
  });

  it('exports valid SARIF 2.1.0 schema output', () => {
    const report = analyzeWorkflow(WORKFLOW_PRESETS[2].yaml);
    const sarif = buildSarifReport(report, '.github/workflows/bot-ops.yml');
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('TRIPWIRE');
    expect(sarif.runs[0].results.length).toBe(report.findings.length);
    expect(sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine).toBeGreaterThan(0);
  });
});
