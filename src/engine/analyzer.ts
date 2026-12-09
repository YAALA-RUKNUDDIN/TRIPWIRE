import { evaluateWorkflowRules } from './rules';
import type { AnalysisReport, AttackGraphEdge, AttackGraphNode, Severity } from './types';

const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 28,
  HIGH: 16,
  MEDIUM: 8,
  LOW: 3,
};

export function analyzeWorkflow(yamlText: string): AnalysisReport {
  const { workflowName, triggers, findings, jobsInfo, parseError } = evaluateWorkflowRules(yamlText);

  const counts: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  for (const f of findings) {
    counts[f.severity] += 1;
  }

  // Compute deterministic risk score (0..100) and letter grade
  const rawScore = findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0);
  const riskScore = Math.min(100, rawScore);
  const grade: AnalysisReport['grade'] =
    riskScore === 0
      ? 'A'
      : riskScore <= 15
        ? 'B'
        : riskScore <= 35
          ? 'C'
          : riskScore <= 65
            ? 'D'
            : 'F';

  // Build exploit-path graph: Trigger -> Job -> Risk Vector -> Target Asset
  const nodes: AttackGraphNode[] = [];
  const edges: AttackGraphEdge[] = [];
  const seenNodes = new Set<string>();

  const addNode = (n: AttackGraphNode) => {
    if (!seenNodes.has(n.id)) {
      seenNodes.add(n.id);
      nodes.push(n);
    }
  };

  const triggerList = triggers.length > 0 ? triggers : ['manual'];
  const hasAnyCriticalOrHigh = counts.CRITICAL > 0 || counts.HIGH > 0;
  for (const trig of triggerList) {
    const isUntrusted = ['pull_request_target', 'pull_request', 'issue_comment', 'issues', 'workflow_run'].includes(trig);
    addNode({
      id: `trig:${trig}`,
      kind: 'trigger',
      label: trig,
      compromised: isUntrusted && hasAnyCriticalOrHigh,
    });
  }

  const jobList = jobsInfo.length > 0 ? jobsInfo : [{ id: 'workflow', runsOn: 'ubuntu-latest', stepCount: 0 }];
  for (const j of jobList) {
    const jobFindings = findings.filter((f) => f.jobId === j.id || f.jobId === null);
    const jobCompromised = jobFindings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
    addNode({
      id: `job:${j.id}`,
      kind: 'job',
      label: `${j.id} (${j.runsOn})`,
      compromised: jobCompromised,
    });
    for (const trig of triggerList) {
      edges.push({
        source: `trig:${trig}`,
        target: `job:${j.id}`,
        label: jobCompromised ? 'untrusted input' : 'triggers',
        exploitable: jobCompromised,
      });
    }
  }

  // Add finding nodes and target assets
  const hasSecretExposure = findings.some((f) => ['TW-001', 'TW-004', 'TW-006', 'TW-008'].includes(f.ruleId));
  const hasRunnerCompromise = findings.some((f) => ['TW-002', 'TW-005', 'TW-007', 'TW-009'].includes(f.ruleId));

  addNode({
    id: 'asset:secrets',
    kind: 'asset',
    label: 'Secrets & GITHUB_TOKEN',
    compromised: hasSecretExposure,
  });
  addNode({
    id: 'asset:runner',
    kind: 'asset',
    label: 'Runner & Repo Supply Chain',
    compromised: hasRunnerCompromise || counts.CRITICAL > 0 || counts.HIGH > 0,
  });

  const topFindings = findings.slice(0, 5);
  for (const f of topFindings) {
    const stepId = `step:${f.id}`;
    addNode({
      id: stepId,
      kind: 'step',
      label: `${f.ruleId} L${f.line}`,
      compromised: f.severity === 'CRITICAL' || f.severity === 'HIGH',
      severity: f.severity,
    });
    const srcJob = f.jobId ? `job:${f.jobId}` : `job:${jobList[0].id}`;
    edges.push({
      source: srcJob,
      target: stepId,
      label: f.cwe,
      exploitable: f.severity === 'CRITICAL' || f.severity === 'HIGH',
    });

    const targetAsset = ['TW-001', 'TW-004', 'TW-006', 'TW-008'].includes(f.ruleId)
      ? 'asset:secrets'
      : 'asset:runner';
    edges.push({
      source: stepId,
      target: targetAsset,
      label: f.severity,
      exploitable: f.severity === 'CRITICAL' || f.severity === 'HIGH',
    });
  }

  return {
    workflowName,
    triggers,
    findings,
    countsBySeverity: counts,
    riskScore,
    grade,
    attackGraph: { nodes, edges },
    parseError,
  };
}
