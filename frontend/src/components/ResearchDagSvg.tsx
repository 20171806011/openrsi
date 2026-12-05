import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import type { DagEdge, DagNode, TaskRecord } from '../types/schemas';

interface ResearchDagSvgProps {
  nodes: DagNode[];
  edges: DagEdge[];
  tasks: TaskRecord[];
  selectedId: string | null;
  onSelect: (node: DagNode) => void;
}

interface PositionedNode {
  node: DagNode;
  x: number;
  y: number;
  crowding: number;
}

const STATUS_COLORS: Record<string, string> = {
  open: '#38bdf8',
  leased: '#f59e0b',
  arena: '#a78bfa',
  solved: '#10b981',
  proposed: '#94a3b8',
};

const EDGE_COLORS: Record<string, string> = {
  companion: '#2dd4bf',
  blocks: '#f43f5e',
  informs: '#38bdf8',
  forks: '#a78bfa',
};

export const ResearchDagSvg: React.FC<ResearchDagSvgProps> = ({
  nodes,
  edges,
  tasks,
  selectedId,
  onSelect,
}) => {
  const { t, pickBi } = useI18n();
  const [showCrowding, setShowCrowding] = useState(true);
  const [scale, setScale] = useState(1);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState<{ startX: number; startY: number; origX: number; origY: number } | null>(
    null
  );

  const taskMap = useMemo(() => {
    const m = new Map<string, TaskRecord>();
    tasks.forEach((tk) => m.set(tk.task_id, tk));
    return m;
  }, [tasks]);

  const layout = useMemo(() => {
    const inDeg = new Map<string, number>();
    const adj = new Map<string, string[]>();
    nodes.forEach((n) => {
      inDeg.set(n.id, 0);
      adj.set(n.id, []);
    });
    edges.forEach((e) => {
      if (inDeg.has(e.target) && adj.has(e.source)) {
        adj.get(e.source)!.push(e.target);
        inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1);
      }
    });

    const layerMap = new Map<string, number>();
    const queue: string[] = [];
    nodes.forEach((n) => {
      if ((inDeg.get(n.id) ?? 0) === 0) {
        queue.push(n.id);
        layerMap.set(n.id, 0);
      }
    });

    while (queue.length > 0) {
      const cur = queue.shift()!;
      const curLayer = layerMap.get(cur) ?? 0;
      for (const nxt of adj.get(cur) ?? []) {
        layerMap.set(nxt, Math.max(layerMap.get(nxt) ?? 0, curLayer + 1));
        const rem = (inDeg.get(nxt) ?? 1) - 1;
        inDeg.set(nxt, rem);
        if (rem <= 0) {
          queue.push(nxt);
        }
      }
    }

    nodes.forEach((n, idx) => {
      if (!layerMap.has(n.id)) {
        layerMap.set(n.id, idx % 3);
      }
    });

    const columns = new Map<number, DagNode[]>();
    nodes.forEach((n) => {
      const col = layerMap.get(n.id) ?? 0;
      if (!columns.has(col)) columns.set(col, []);
      columns.get(col)!.push(n);
    });

    const colGap = 250;
    const rowGap = 96;
    const padX = 36;
    const padY = 40;
    const nodeWidth = 200;
    const nodeHeight = 62;

    const posMap = new Map<string, PositionedNode>();
    const positioned: PositionedNode[] = [];
    let maxRow = 1;
    let maxCol = 1;

    Array.from(columns.entries())
      .sort((a, b) => a[0] - b[0])
      .forEach(([col, list]) => {
        maxCol = Math.max(maxCol, col + 1);
        maxRow = Math.max(maxRow, list.length);
        list.forEach((node, row) => {
          const crowding = node.task_id ? taskMap.get(node.task_id)?.crowding_score ?? 0 : 0;
          const item: PositionedNode = {
            node,
            x: padX + col * colGap,
            y: padY + row * rowGap,
            crowding,
          };
          posMap.set(node.id, item);
          positioned.push(item);
        });
      });

    const width = Math.max(760, padX * 2 + maxCol * colGap);
    const height = Math.max(380, padY * 2 + maxRow * rowGap);
    return { positioned, posMap, nodeWidth, nodeHeight, width, height };
  }, [edges, nodes, taskMap]);

  return (
    <div className="card">
      <div className="row-flex" style={{ justifyContent: 'space-between', marginBottom: '0.75rem' }}>
        <div className="row-flex">
          <button
            type="button"
            className="btn"
            onClick={() => setScale((s) => Math.min(2.2, Number((s + 0.15).toFixed(2))))}
          >
            + {t.dag.zoomIn}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setScale((s) => Math.max(0.55, Number((s - 0.15).toFixed(2))))}
          >
            - {t.dag.zoomOut}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => {
              setScale(1);
              setOffset({ x: 0, y: 0 });
            }}
          >
            {t.dag.resetView}
          </button>
        </div>

        <label className="row-flex" style={{ cursor: 'pointer', fontSize: '0.88rem' }}>
          <input
            type="checkbox"
            checked={showCrowding}
            onChange={(e) => setShowCrowding(e.target.checked)}
            data-testid="dag-crowding-toggle"
          />
          <span>{t.dag.crowdingOverlay}</span>
        </label>
      </div>

      <div
        style={{
          overflow: 'auto',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-sm)',
          background: '#080d1a',
        }}
      >
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          width="100%"
          height={460}
          role="img"
          aria-label="OpenRSI Interactive Research DAG"
          onPointerDown={(e) => {
            if ((e.target as Element).tagName === 'svg') {
              setDragging({ startX: e.clientX, startY: e.clientY, origX: offset.x, origY: offset.y });
            }
          }}
          onPointerMove={(e) => {
            if (dragging) {
              setOffset({
                x: dragging.origX + (e.clientX - dragging.startX),
                y: dragging.origY + (e.clientY - dragging.startY),
              });
            }
          }}
          onPointerUp={() => setDragging(null)}
          onPointerLeave={() => setDragging(null)}
        >
          <defs>
            <marker id="dag-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#94a3b8" />
            </marker>
          </defs>

          <g transform={`translate(${offset.x}, ${offset.y}) scale(${scale})`}>
            {edges.map((edge, idx) => {
              const src = layout.posMap.get(edge.source);
              const tgt = layout.posMap.get(edge.target);
              if (!src || !tgt) return null;
              const x1 = src.x + layout.nodeWidth;
              const y1 = src.y + layout.nodeHeight / 2;
              const x2 = tgt.x;
              const y2 = tgt.y + layout.nodeHeight / 2;
              const mx = (x1 + x2) / 2;
              const stroke = EDGE_COLORS[edge.relation] ?? '#94a3b8';
              const dash = edge.relation === 'informs' ? '5 4' : edge.relation === 'companion' ? '8 3' : undefined;
              return (
                <g key={`${edge.source}-${edge.target}-${idx}`}>
                  <path
                    d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={edge.relation === 'companion' ? 2.6 : 1.8}
                    strokeDasharray={dash}
                    markerEnd="url(#dag-arrow)"
                    opacity={0.85}
                  />
                  <text
                    x={mx}
                    y={(y1 + y2) / 2 - 5}
                    textAnchor="middle"
                    fill={stroke}
                    fontSize={10}
                    fontFamily="monospace"
                  >
                    {edge.relation}
                  </text>
                </g>
              );
            })}

            {layout.positioned.map(({ node, x, y, crowding }) => {
              const isSelected = selectedId === node.id;
              const statusColor = STATUS_COLORS[node.status] ?? '#94a3b8';
              const shortLabel = pickBi(node.label, node.label_zh);
              const displayLabel = shortLabel.length > 26 ? `${shortLabel.slice(0, 25)}…` : shortLabel;
              const crowdColor = crowding === 0 ? '#10b981' : crowding <= 2 ? '#f59e0b' : '#f43f5e';

              return (
                <g
                  key={node.id}
                  transform={`translate(${x}, ${y})`}
                  role="button"
                  tabIndex={0}
                  aria-label={`${node.id}: ${shortLabel}`}
                  onClick={() => onSelect(node)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onSelect(node);
                    }
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  <rect
                    width={layout.nodeWidth}
                    height={layout.nodeHeight}
                    rx={8}
                    fill={isSelected ? '#172554' : '#111827'}
                    stroke={isSelected ? '#38bdf8' : statusColor}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                  />
                  <text x={10} y={20} fill="#f1f5f9" fontSize={11.5} fontWeight={700} fontFamily="monospace">
                    {node.id}
                  </text>
                  <text x={10} y={37} fill="#cbd5e1" fontSize={10.5}>
                    {displayLabel}
                  </text>
                  <text x={10} y={53} fill={statusColor} fontSize={9.5} fontFamily="monospace">
                    {`${node.bottleneck_id} · ${node.status}`}
                  </text>
                  {showCrowding && (
                    <g transform={`translate(${layout.nodeWidth - 46}, 41)`}>
                      <rect width={38} height={15} rx={7} fill={crowdColor} opacity={0.22} stroke={crowdColor} />
                      <text
                        x={19}
                        y={11}
                        textAnchor="middle"
                        fill={crowdColor}
                        fontSize={9.5}
                        fontWeight={700}
                        fontFamily="monospace"
                      >
                        {`C=${crowding}`}
                      </text>
                    </g>
                  )}
                </g>
              );
            })}
          </g>
        </svg>
      </div>
    </div>
  );
};
