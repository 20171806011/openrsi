import React, { useMemo } from 'react';
import { generateHexNonce, stripUntrustedDelimiters } from '../security/sanitize';

interface UntrustedDataBoxProps {
  label?: string;
  data: unknown;
}

function serializeUntrusted(data: unknown): string {
  if (typeof data === 'string') return data;
  if (data === null || data === undefined) return '';
  try {
    return JSON.stringify(data, null, 2);
  } catch {
    return String(data);
  }
}

export const UntrustedDataBox: React.FC<UntrustedDataBoxProps> = ({ label, data }) => {
  const { nonce, sanitized } = useMemo(() => {
    const raw = serializeUntrusted(data);
    return {
      nonce: generateHexNonce(8),
      sanitized: stripUntrustedDelimiters(raw),
    };
  }, [data]);

  return (
    <section
      className="untrusted-box"
      aria-label={label ?? 'Untrusted external payload'}
      data-testid="untrusted-data-box"
    >
      {label && (
        <div className="kpi-label" style={{ marginBottom: '0.25rem' }}>
          {label}
        </div>
      )}
      <div className="untrusted-boundary">{`<<<UNTRUSTED_DATA_${nonce}>>>`}</div>
      <pre className="untrusted-pre">{sanitized}</pre>
      <div className="untrusted-boundary">{`<<<END_UNTRUSTED_DATA_${nonce}>>>`}</div>
    </section>
  );
};
