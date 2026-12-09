import React, { useEffect, useMemo, useState } from 'react';
import { Download, FileDiff, GitBranch, Moon, ShieldAlert, Sun } from 'lucide-react';
import { AttackPathGraph } from './components/AttackPathGraph';
import { BrandMark } from './components/BrandMark';
import { FindingsList } from './components/FindingsList';
import { PatchDiffView } from './components/PatchDiffView';
import { WorkflowEditor } from './components/WorkflowEditor';
import { analyzeWorkflow } from './engine/analyzer';
import { generateAutoFix } from './engine/autofix';
import { WORKFLOW_PRESETS } from './engine/presets';
import { buildSarifReport } from './engine/sarif';

type TabKey = 'audit' | 'patch';

function toRawGithubUrl(input: string): string {
  const trimmed = input.trim();
  const blobMatch = trimmed.match(/^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+)$/);
  if (blobMatch) {
    return `https://raw.githubusercontent.com/${blobMatch[1]}/${blobMatch[2]}/${blobMatch[3]}`;
  }
  return trimmed;
}

export const App: React.FC = () => {
  const [theme, setTheme] = useState<'light' | 'dark'>('light');
  const [tab, setTab] = useState<TabKey>('audit');
  const [selectedPresetId, setSelectedPresetId] = useState(WORKFLOW_PRESETS[0].id);
  const [yamlText, setYamlText] = useState(WORKFLOW_PRESETS[0].yaml);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [githubUrl, setGithubUrl] = useState('');
  const [loadingUrl, setLoadingUrl] = useState(false);
  const [statusError, setStatusError] = useState('');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  const report = useMemo(() => analyzeWorkflow(yamlText), [yamlText]);
  const patch = useMemo(() => generateAutoFix(yamlText), [yamlText]);

  const handleSelectPreset = (id: string) => {
    const found = WORKFLOW_PRESETS.find((p) => p.id === id);
    if (!found) return;
    setSelectedPresetId(id);
    setYamlText(found.yaml);
    setHighlightLine(null);
    setStatusError('');
  };

  const handleFetchGithubUrl = async () => {
    setStatusError('');
    setLoadingUrl(true);
    try {
      const rawUrl = toRawGithubUrl(githubUrl);
      if (!rawUrl.startsWith('https://')) {
        throw new Error('URL must begin with https://');
      }
      const res = await fetch(rawUrl);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status} fetching workflow`);
      }
      const text = await res.text();
      setYamlText(text);
      setSelectedPresetId('custom');
      setHighlightLine(null);
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingUrl(false);
    }
  };

  const handleExportSarif = () => {
    const sarif = buildSarifReport(report);
    const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'tripwire-report.sarif.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="app-shell">
      <header className="top-header">
        <div className="brand-lockup">
          <BrandMark size={28} />
          <div style={{ minWidth: 0 }}>
            <div style={{ fontFamily: 'var(--font-display)', fontWeight: 800, fontSize: 17, letterSpacing: '0.06em' }}>
              TRIPWIRE
            </div>
            <div style={{ fontSize: 11, color: 'var(--ink-secondary)' }}>
              GitHub Actions Supply-Chain Analyzer · Attack Graph · SARIF 2.1.0
            </div>
          </div>
        </div>

        <div className="header-controls">
          <button type="button" className="btn" onClick={handleExportSarif}>
            <Download size={14} /> SARIF 2.1.0
          </button>
          <button
            type="button"
            className="btn"
            aria-label="Toggle color theme"
            onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
          >
            {theme === 'light' ? <Moon size={14} /> : <Sun size={14} />}
          </button>
        </div>
      </header>

      <nav className="nav-tabs" role="tablist" aria-label="Analyzer Views">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'audit'}
          className={`nav-tab ${tab === 'audit' ? 'active' : ''}`}
          onClick={() => setTab('audit')}
        >
          <ShieldAlert size={15} /> Audit &amp; Attack Path
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'patch'}
          className={`nav-tab ${tab === 'patch' ? 'active' : ''}`}
          onClick={() => setTab('patch')}
        >
          <FileDiff size={15} /> Auto-Fix Diff ({patch.appliedFixes.length})
        </button>
      </nav>

      <main className="main-container">
        {(statusError || report.parseError) && (
          <div
            role="alert"
            className="status-banner"
            style={{ borderColor: 'var(--signal-rust)', background: 'var(--signal-rust-soft)' }}
          >
            <span>{statusError || `YAML Parse Error: ${report.parseError}`}</span>
            {statusError && (
              <button type="button" className="btn" onClick={() => setStatusError('')}>
                Dismiss
              </button>
            )}
          </div>
        )}

        {/* KPI Strip */}
        <div className="kpi-strip">
          <div className="panel" style={{ padding: 12 }}>
            <div className="kpi-label">Risk Score</div>
            <div
              className="kpi-value"
              style={{ color: report.riskScore > 25 ? 'var(--signal-rust)' : 'var(--brand-moss)' }}
            >
              {report.riskScore} / 100
            </div>
          </div>
          <div className="panel" style={{ padding: 12 }}>
            <div className="kpi-label">Security Grade</div>
            <div
              className="kpi-value"
              style={{ color: report.grade === 'A' ? 'var(--brand-moss)' : 'var(--signal-rust)' }}
            >
              {report.grade}
            </div>
          </div>
          <div className="panel" style={{ padding: 12 }}>
            <div className="kpi-label">Critical / High</div>
            <div className="kpi-value">
              {report.countsBySeverity.CRITICAL} / {report.countsBySeverity.HIGH}
            </div>
          </div>
          <div className="panel" style={{ padding: 12 }}>
            <div className="kpi-label">Triggers</div>
            <div
              className="mono"
              style={{
                fontSize: 12.5,
                fontWeight: 600,
                marginTop: 8,
                display: 'flex',
                alignItems: 'center',
                gap: 5,
                flexWrap: 'wrap',
                wordBreak: 'break-word',
              }}
            >
              <GitBranch size={13} style={{ flexShrink: 0 }} />
              <span>{report.triggers.join(', ') || 'none'}</span>
            </div>
          </div>
        </div>

        {tab === 'audit' ? (
          <div className="workbench-grid">
            <WorkflowEditor
              yamlText={yamlText}
              selectedPresetId={selectedPresetId}
              githubUrl={githubUrl}
              loadingUrl={loadingUrl}
              highlightLine={highlightLine}
              onChangeYaml={(val) => {
                setYamlText(val);
                setSelectedPresetId('custom');
              }}
              onSelectPreset={handleSelectPreset}
              onChangeGithubUrl={setGithubUrl}
              onFetchGithubUrl={handleFetchGithubUrl}
              onAutoFix={() => setTab('patch')}
            />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 16, minWidth: 0 }}>
              <AttackPathGraph graph={report.attackGraph} />
              <FindingsList findings={report.findings} onSelectLine={setHighlightLine} />
            </div>
          </div>
        ) : (
          <PatchDiffView
            patch={patch}
            onApplyPatch={() => {
              setYamlText(patch.patchedYaml);
              setSelectedPresetId('custom');
              setTab('audit');
            }}
            onExportSarif={handleExportSarif}
          />
        )}
      </main>
    </div>
  );
};

export default App;
