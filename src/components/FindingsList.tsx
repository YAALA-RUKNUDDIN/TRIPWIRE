import React, { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type { Finding, Severity } from '../engine/types';

interface Props {
  findings: Finding[];
  onSelectLine: (line: number) => void;
}

const SEV_CLASS: Record<Severity, string> = {
  CRITICAL: 'badge-critical',
  HIGH: 'badge-high',
  MEDIUM: 'badge-medium',
  LOW: 'badge-low',
};

export const FindingsList: React.FC<Props> = ({ findings, onSelectLine }) => {
  const [filter, setFilter] = useState<'ALL' | Severity>('ALL');
  const filtered = filter === 'ALL' ? findings : findings.filter((f) => f.severity === filter);

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Security Findings ({filtered.length})</h2>
          <div style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
            Tap any finding to highlight its exact YAML line in the editor
          </div>
        </div>
        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              className={`btn ${filter === sev ? 'btn-moss' : ''}`}
              style={{ minHeight: 34, padding: '4px 9px', fontSize: 11.5 }}
              onClick={() => setFilter(sev)}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="status-banner" style={{ borderColor: 'var(--brand-moss)', background: 'var(--brand-moss-soft)' }}>
          <span style={{ color: 'var(--brand-moss)', fontWeight: 600 }}>
            <ShieldCheck size={15} style={{ verticalAlign: 'middle', marginRight: 6 }} />
            Zero security findings in this view. Workflow enforces least privilege.
          </span>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {filtered.map((f) => (
            <div
              key={f.id}
              role="button"
              tabIndex={0}
              onClick={() => onSelectLine(f.line)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectLine(f.line);
                }
              }}
              style={{
                border: '1px solid var(--border-hairline)',
                borderLeft: `3px solid ${
                  f.severity === 'CRITICAL'
                    ? 'var(--signal-rust)'
                    : f.severity === 'HIGH'
                      ? 'var(--warn-brass)'
                      : 'var(--info-slate)'
                }`,
                borderRadius: 4,
                padding: '10px 12px',
                background: 'var(--bg-canvas)',
                cursor: 'pointer',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                <strong style={{ fontSize: 13.5 }}>
                  <span className="mono">{f.ruleId}</span> · {f.title}
                </strong>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                  <span className={`badge ${SEV_CLASS[f.severity]}`}>{f.severity}</span>
                  <span className="badge badge-low">{f.cwe}</span>
                  <span className="badge badge-low">L{f.line}</span>
                  {f.autoFixable && <span className="badge badge-safe">AUTO-FIXABLE</span>}
                </div>
              </div>
              <div style={{ fontSize: 12.5, marginTop: 6 }}>{f.description}</div>
              <div style={{ fontSize: 12, color: 'var(--ink-secondary)', marginTop: 4 }}>
                <strong>Exploit path:</strong> {f.exploitVector}
              </div>
              <div style={{ fontSize: 12, color: 'var(--brand-moss)', marginTop: 4 }}>
                <strong>Fix:</strong> {f.remediationHint}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
