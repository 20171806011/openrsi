import React from 'react';

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const s = status.toLowerCase();
  let cls = 'badge';
  if (s === 'open' || s === 'solved' || s === 'passed' || s === 'none' || s === 'live') {
    cls = 'badge badge-live';
  } else if (s === 'leased' || s === 'active' || s === 'proposed') {
    cls = 'badge badge-warn';
  } else if (s === 'arena') {
    cls = 'badge badge-violet';
  } else if (s === 'failed' || s === 'expired' || s === 'falsified' || s.includes('exceeded') || s.includes('fail')) {
    cls = 'badge badge-danger';
  }
  return <span className={cls}>{status}</span>;
};
