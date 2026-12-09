import React from 'react';
import type { AttackGraph } from '../engine/types';

interface Props {
  graph: AttackGraph;
}

export const AttackPathGraph: React.FC<Props> = ({ graph }) => {
  const columns: Record<'trigger' | 'job' | 'step' | 'asset', typeof graph.nodes> = {
    trigger: graph.nodes.filter((n) => n.kind === 'trigger'),
    job: graph.nodes.filter((n) => n.kind === 'job'),
    step: graph.nodes.filter((n) => n.kind === 'step'),
    asset: graph.nodes.filter((n) => n.kind === 'asset'),
  };

  const colX = { trigger: 95, job: 315, step: 545, asset: 775 };
  const height = 270;
  const pos: Record<string, { x: number; y: number }> = {};

  (['trigger', 'job', 'step', 'asset'] as const).forEach((kind) => {
    const list = columns[kind];
    const stepY = height / (list.length + 1);
    list.forEach((n, idx) => {
      pos[n.id] = { x: colX[kind], y: Math.round(stepY * (idx + 1)) };
    });
  });

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">CI/CD Attack-Path Graph</h2>
          <div style={{ fontSize: 12, color: 'var(--ink-secondary)' }}>
            Maps Trigger -&gt; Runner Job -&gt; Exploitable Rule -&gt; Impacted Secrets / Supply-Chain Asset
          </div>
        </div>
      </div>

      <div
        style={{
          border: '1px solid var(--border-hairline)',
          borderRadius: 4,
          background: 'var(--bg-canvas)',
          overflowX: 'auto',
          maxWidth: '100%',
        }}
      >
        <svg viewBox="0 0 880 270" width="100%" style={{ minWidth: 560, display: 'block' }}>
          <defs>
            <marker id="tw-arrow-safe" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,1 L6,3.5 L0,6 Z" fill="#234B3A" />
            </marker>
            <marker id="tw-arrow-risk" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,1 L6,3.5 L0,6 Z" fill="#C84B1F" />
            </marker>
          </defs>

          {(['trigger', 'job', 'step', 'asset'] as const).map((kind, i) => (
            <text
              key={kind}
              x={28 + i * 226}
              y={20}
              fontSize={10}
              fontWeight={700}
              fontFamily="IBM Plex Mono, monospace"
              fill="var(--ink-muted)"
            >
              {kind.toUpperCase()}
            </text>
          ))}

          {graph.edges.map((e, i) => {
            const p1 = pos[e.source];
            const p2 = pos[e.target];
            if (!p1 || !p2) return null;
            const x1 = p1.x + 76;
            const x2 = p2.x - 76;
            return (
              <path
                key={`${e.source}-${e.target}-${i}`}
                d={`M ${x1} ${p1.y} C ${(x1 + x2) / 2} ${p1.y}, ${(x1 + x2) / 2} ${p2.y}, ${x2} ${p2.y}`}
                fill="none"
                stroke={e.exploitable ? 'var(--signal-rust)' : 'var(--brand-moss)'}
                strokeWidth={e.exploitable ? 2.2 : 1.5}
                strokeDasharray={e.exploitable ? '5 3' : undefined}
                markerEnd={e.exploitable ? 'url(#tw-arrow-risk)' : 'url(#tw-arrow-safe)'}
              />
            );
          })}

          {graph.nodes.map((node) => {
            const p = pos[node.id];
            if (!p) return null;
            return (
              <g key={node.id} transform={`translate(${p.x - 76}, ${p.y - 21})`}>
                <rect
                  width={152}
                  height={42}
                  rx={4}
                  fill="var(--bg-surface)"
                  stroke={node.compromised ? 'var(--signal-rust)' : 'var(--brand-moss)'}
                  strokeWidth={node.compromised ? 2.2 : 1.4}
                />
                <text
                  x={8}
                  y={17}
                  fontSize={10.5}
                  fontWeight={700}
                  fontFamily="IBM Plex Mono, monospace"
                  fill={node.compromised ? 'var(--signal-rust)' : 'var(--brand-moss)'}
                >
                  {node.kind.toUpperCase()}
                </text>
                <text
                  x={8}
                  y={32}
                  fontSize={11}
                  fontWeight={600}
                  fontFamily="IBM Plex Sans, sans-serif"
                  fill="var(--ink-primary)"
                >
                  {node.label.length > 20 ? `${node.label.slice(0, 19)}…` : node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
