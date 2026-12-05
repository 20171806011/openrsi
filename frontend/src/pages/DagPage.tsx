import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ResearchDagSvg } from '../components/ResearchDagSvg';
import { StatusBadge } from '../components/StatusBadge';
import { useI18n } from '../i18n/I18nContext';
import { useDataProvider } from '../services/dataProvider';
import type { DagNode } from '../types/schemas';

export const DagPage: React.FC = () => {
  const { t, pickBi } = useI18n();
  const { snapshot, sliceStatuses } = useDataProvider();
  const nodes = snapshot.dag?.nodes ?? [];
  const edges = snapshot.dag?.edges ?? [];
  const tasks = snapshot.tasks?.tasks ?? [];

  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);

  const selectedNode: DagNode | null = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? nodes[0] ?? null,
    [nodes, selectedNodeId]
  );

  const linkedTask = useMemo(
    () => (selectedNode?.task_id ? tasks.find((tk) => tk.task_id === selectedNode.task_id) ?? null : null),
    [selectedNode, tasks]
  );

  return (
    <div>
      <div className="page-header">
        <h1>{t.dag.title}</h1>
        <p className="page-subtitle">{t.dag.subtitle}</p>
      </div>

      {!sliceStatuses.dag.ok && sliceStatuses.dag.error && (
        <div className="alert alert-warn" role="alert">
          {sliceStatuses.dag.error}
        </div>
      )}

      <div className="split-2col">
        <ResearchDagSvg
          nodes={nodes}
          edges={edges}
          tasks={tasks}
          selectedId={selectedNode?.id ?? null}
          onSelect={(n) => setSelectedNodeId(n.id)}
        />

        <aside className="card" aria-label={t.dag.inspectorTitle}>
          <h2 style={{ marginTop: 0, fontSize: '1.1rem' }}>{t.dag.inspectorTitle}</h2>
          {selectedNode ? (
            <div>
              <div className="row-flex" style={{ marginBottom: '0.5rem' }}>
                <span className="badge badge-static mono">{selectedNode.bottleneck_id}</span>
                <StatusBadge status={selectedNode.status} />
                <span className="badge mono">{selectedNode.track}</span>
              </div>
              <div className="mono" style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: '0.35rem' }}>
                {selectedNode.id}
              </div>
              <p style={{ margin: '0 0 0.75rem', color: 'var(--text-secondary)' }}>
                {pickBi(selectedNode.label, selectedNode.label_zh)}
              </p>
              {selectedNode.artifact_addr && (
                <p className="mono" style={{ fontSize: '0.85rem' }}>
                  SOTA: {selectedNode.artifact_addr} ({selectedNode.sota_score})
                </p>
              )}
              {linkedTask && (
                <p style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                  Crowding: <strong className="mono">{linkedTask.crowding_score}</strong> · Metric:{' '}
                  <span className="mono">{linkedTask.metrics.primary_metric}</span>
                </p>
              )}
              {selectedNode.task_id && (
                <Link to={`/tasks/${selectedNode.task_id}`} className="btn btn-primary">
                  {t.dag.openTask}
                </Link>
              )}
            </div>
          ) : (
            <p className="page-subtitle">{t.dag.selectPrompt}</p>
          )}
        </aside>
      </div>
    </div>
  );
};
