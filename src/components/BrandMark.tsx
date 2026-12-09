import React from 'react';

export const BrandMark: React.FC<{ size?: number }> = ({ size = 28 }) => (
  <svg
    viewBox="0 0 48 48"
    width={size}
    height={size}
    role="img"
    aria-label="TRIPWIRE mark"
    style={{ flexShrink: 0 }}
  >
    <rect x="6" y="8" width="8" height="32" fill="var(--brand-moss)" />
    <rect x="34" y="8" width="8" height="32" fill="var(--brand-moss)" />
    <polygon points="4,30 44,14 44,20 4,36" fill="var(--signal-rust)" />
  </svg>
);
