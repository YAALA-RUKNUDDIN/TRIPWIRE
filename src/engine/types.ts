export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface RuleMetadata {
  id: string;
  title: string;
  severity: Severity;
  cwe: string;
  owaspCicd: string;
  summary: string;
  remediationHint: string;
  autoFixable: boolean;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  cwe: string;
  owaspCicd: string;
  jobId: string | null;
  stepName: string | null;
  line: number;
  endLine: number;
  snippet: string;
  description: string;
  exploitVector: string;
  remediationHint: string;
  autoFixable: boolean;
}

export interface AttackGraphNode {
  id: string;
  kind: 'trigger' | 'job' | 'step' | 'asset';
  label: string;
  compromised: boolean;
  severity?: Severity;
}

export interface AttackGraphEdge {
  source: string;
  target: string;
  label: string;
  exploitable: boolean;
}

export interface AttackGraph {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
}

export interface AnalysisReport {
  workflowName: string;
  triggers: string[];
  findings: Finding[];
  countsBySeverity: Record<Severity, number>;
  riskScore: number; // 0..100
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  attackGraph: AttackGraph;
  parseError: string | null;
}

export interface DiffLine {
  type: 'add' | 'del' | 'ctx';
  text: string;
  oldLine?: number;
  newLine?: number;
}

export interface PatchResult {
  originalYaml: string;
  patchedYaml: string;
  appliedFixes: string[];
  diffLines: DiffLine[];
  beforeReport: AnalysisReport;
  afterReport: AnalysisReport;
}

export interface WorkflowPreset {
  id: string;
  label: string;
  badge: string;
  summary: string;
  filename: string;
  yaml: string;
}
