import React, { useRef } from 'react';
import { FileUp, Globe, Sparkles } from 'lucide-react';
import { WORKFLOW_PRESETS } from '../engine/presets';

interface Props {
  yamlText: string;
  selectedPresetId: string;
  githubUrl: string;
  loadingUrl: boolean;
  highlightLine: number | null;
  onChangeYaml: (val: string) => void;
  onSelectPreset: (id: string) => void;
  onChangeGithubUrl: (url: string) => void;
  onFetchGithubUrl: () => void;
  onAutoFix: () => void;
}

export const WorkflowEditor: React.FC<Props> = ({
  yamlText,
  selectedPresetId,
  githubUrl,
  loadingUrl,
  highlightLine,
  onChangeYaml,
  onSelectPreset,
  onChangeGithubUrl,
  onFetchGithubUrl,
  onAutoFix,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const lineCount = yamlText.split(/\r?\n/).length;

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    onChangeYaml(text);
    e.target.value = '';
  };

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Workflow YAML Inspector</h2>
          <div style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
            Paste any <code>.github/workflows/*.yml</code>, load a sample preset, or fetch a public GitHub workflow
          </div>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
          <input
            ref={fileInputRef}
            type="file"
            accept=".yml,.yaml"
            style={{ display: 'none' }}
            onChange={handleFileChange}
          />
          <button type="button" className="btn" onClick={() => fileInputRef.current?.click()}>
            <FileUp size={14} /> Upload YAML
          </button>
          <button type="button" className="btn btn-moss" onClick={onAutoFix}>
            <Sparkles size={14} /> Auto-Harden YAML
          </button>
        </div>
      </div>

      {/* Preset chips */}
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
        {WORKFLOW_PRESETS.map((p) => (
          <button
            key={p.id}
            type="button"
            className={`btn ${selectedPresetId === p.id ? 'btn-rust' : ''}`}
            style={{ fontSize: 12, padding: '6px 10px' }}
            onClick={() => onSelectPreset(p.id)}
          >
            {p.label}
          </button>
        ))}
      </div>

      {/* Public GitHub URL importer */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 10, flexWrap: 'wrap' }}>
        <input
          type="url"
          aria-label="Public GitHub workflow URL"
          className="input-field mono"
          style={{ flex: '1 1 220px', fontSize: 12 }}
          placeholder="https://github.com/owner/repo/blob/main/.github/workflows/ci.yml"
          value={githubUrl}
          onChange={(e) => onChangeGithubUrl(e.target.value)}
        />
        <button type="button" className="btn" disabled={loadingUrl || !githubUrl.trim()} onClick={onFetchGithubUrl}>
          <Globe size={14} /> {loadingUrl ? 'Fetching...' : 'Load GitHub URL'}
        </button>
      </div>

      {/* Line-numbered editor */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: '42px minmax(0, 1fr)',
          border: '1px solid var(--border-hairline)',
          borderRadius: 4,
          background: 'var(--bg-code)',
          overflow: 'hidden',
        }}
      >
        <div
          aria-hidden="true"
          className="mono"
          style={{
            padding: '10px 6px',
            textAlign: 'right',
            fontSize: 12,
            lineHeight: '1.5',
            borderRight: '1px solid var(--border-hairline)',
            color: 'var(--ink-muted)',
            userSelect: 'none',
            background: 'var(--bg-subtle)',
          }}
        >
          {Array.from({ length: lineCount }, (_, idx) => {
            const ln = idx + 1;
            const active = highlightLine === ln;
            return (
              <div
                key={ln}
                style={{
                  background: active ? 'var(--signal-rust)' : 'transparent',
                  color: active ? '#ffffff' : undefined,
                  paddingRight: 3,
                  borderRadius: 2,
                }}
              >
                {ln}
              </div>
            );
          })}
        </div>
        <textarea
          aria-label="GitHub Actions YAML workflow source"
          className="mono"
          spellCheck={false}
          value={yamlText}
          onChange={(e) => onChangeYaml(e.target.value)}
          rows={Math.max(16, Math.min(28, lineCount + 1))}
          style={{
            width: '100%',
            border: 'none',
            background: 'transparent',
            padding: '10px 12px',
            fontSize: 12,
            lineHeight: '1.5',
            resize: 'vertical',
            outline: 'none',
            whiteSpace: 'pre',
            overflowX: 'auto',
          }}
        />
      </div>
    </div>
  );
};
