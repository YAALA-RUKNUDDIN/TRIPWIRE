import React from 'react';
import { Check, Download } from 'lucide-react';
import type { PatchResult } from '../engine/types';

interface Props {
  patch: PatchResult;
  onApplyPatch: () => void;
  onExportSarif: () => void;
}

export const PatchDiffView: React.FC<Props> = ({ patch, onApplyPatch, onExportSarif }) => {
  const scoreDrop = patch.beforeReport.riskScore - patch.afterReport.riskScore;

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Deterministic Hardening Diff &amp; SARIF 2.1.0 Export</h2>
          <div style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
            Risk Score drops {patch.beforeReport.riskScore} -&gt; {patch.afterReport.riskScore} (
            {scoreDrop >= 0 ? `-${scoreDrop}` : `+${Math.abs(scoreDrop)}`} pts) · Grade{' '}
            {patch.beforeReport.grade} -&gt; {patch.afterReport.grade}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" className="btn" onClick={onExportSarif}>
            <Download size={14} /> Export SARIF 2.1.0
          </button>
          <button
            type="button"
            className="btn btn-moss"
            disabled={patch.appliedFixes.length === 0}
            onClick={onApplyPatch}
          >
            <Check size={14} /> Apply Patch to Editor
          </button>
        </div>
      </div>

      {patch.appliedFixes.length === 0 ? (
        <div className="status-banner">
          No automated YAML mutations applicable (workflow already hardened or requires manual architectural separation like TW-001/TW-005).
        </div>
      ) : (
        <>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
            {patch.appliedFixes.map((fix) => (
              <span key={fix} className="badge badge-safe">
                {fix}
              </span>
            ))}
          </div>
          <pre className="code-block" style={{ maxHeight: 360 }}>
            {patch.diffLines.map((d, idx) => {
              const cls = d.type === 'add' ? 'diff-add' : d.type === 'del' ? 'diff-del' : 'diff-ctx';
              const prefix = d.type === 'add' ? '+' : d.type === 'del' ? '-' : ' ';
              return (
                <span key={idx} className={cls}>
                  {prefix} {d.text}
                </span>
              );
            })}
          </pre>
        </>
      )}
    </div>
  );
};
