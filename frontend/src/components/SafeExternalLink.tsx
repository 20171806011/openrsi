import React from 'react';
import { sanitizeUrl } from '../security/sanitize';

interface SafeExternalLinkProps {
  href: string | null | undefined;
  children: React.ReactNode;
  className?: string;
  title?: string;
}

export const SafeExternalLink: React.FC<SafeExternalLinkProps> = ({ href, children, className, title }) => {
  const safeHref = sanitizeUrl(href);
  if (!safeHref) {
    return (
      <span className={`blocked-url ${className ?? ''}`.trim()} title="Blocked unsafe URL protocol">
        {children}
      </span>
    );
  }
  return (
    <a href={safeHref} target="_blank" rel="noopener noreferrer" className={className} title={title}>
      {children}
    </a>
  );
};
