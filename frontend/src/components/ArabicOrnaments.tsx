import React from 'react';

/**
 * Purely ornamental Arabic-inspired architectural curves, pointed arches,
 * and octagonal geometric filigree rendered in translucent Moonlight Silver.
 */
export const ArabicCornerFiligree: React.FC<{ className?: string }> = ({ className = '' }) => (
  <svg
    viewBox="0 0 180 180"
    fill="none"
    aria-hidden="true"
    className={`pointer-events-none select-none ${className}`}
  >
    <path
      d="M180 8 C120 8, 88 42, 88 92 C88 134, 48 168, 8 172"
      stroke="url(#silverCurveGrad)"
      strokeWidth="1"
      strokeOpacity="0.28"
    />
    <path
      d="M180 28 C134 28, 108 56, 108 98 C108 134, 72 158, 28 164"
      stroke="url(#silverCurveGrad)"
      strokeWidth="0.75"
      strokeOpacity="0.18"
    />
    <path
      d="M148 0 C148 36, 126 56, 98 56 C126 56, 148 76, 148 112 C148 76, 170 56, 180 56"
      stroke="#C8CDD4"
      strokeWidth="0.65"
      strokeOpacity="0.2"
    />
    <circle cx="148" cy="56" r="2.2" fill="#C8CDD4" fillOpacity="0.35" />
    <defs>
      <linearGradient id="silverCurveGrad" x1="180" y1="0" x2="0" y2="180" gradientUnits="userSpaceOnUse">
        <stop stopColor="#E5E7EB" stopOpacity="0.7" />
        <stop offset="0.6" stopColor="#C8CDD4" stopOpacity="0.3" />
        <stop offset="1" stopColor="#9299A3" stopOpacity="0" />
      </linearGradient>
    </defs>
  </svg>
);

export const ArabicArchDivider: React.FC<{ className?: string }> = ({ className = '' }) => (
  <svg
    viewBox="0 0 600 24"
    fill="none"
    preserveAspectRatio="none"
    aria-hidden="true"
    className={`w-full h-5 pointer-events-none select-none ${className}`}
  >
    <path
      d="M0 12 H240 C268 12, 282 2, 300 2 C318 2, 332 12, 360 12 H600"
      stroke="url(#archDividerGrad)"
      strokeWidth="1"
    />
    <path
      d="M272 12 C284 12, 292 20, 300 20 C308 20, 316 12, 328 12"
      stroke="#C8CDD4"
      strokeOpacity="0.25"
      strokeWidth="0.9"
    />
    <circle cx="300" cy="11" r="2.4" fill="#C8CDD4" fillOpacity="0.45" />
    <defs>
      <linearGradient id="archDividerGrad" x1="0" y1="12" x2="600" y2="12" gradientUnits="userSpaceOnUse">
        <stop stopColor="#C8CDD4" stopOpacity="0" />
        <stop offset="0.35" stopColor="#C8CDD4" stopOpacity="0.24" />
        <stop offset="0.5" stopColor="#E5E7EB" stopOpacity="0.48" />
        <stop offset="0.65" stopColor="#C8CDD4" stopOpacity="0.24" />
        <stop offset="1" stopColor="#C8CDD4" stopOpacity="0" />
      </linearGradient>
    </defs>
  </svg>
);

export const ArabicOctagonCrest: React.FC<{ className?: string }> = ({ className = 'w-9 h-9' }) => (
  <svg viewBox="0 0 48 48" fill="none" aria-hidden="true" className={className}>
    <rect
      x="11"
      y="11"
      width="26"
      height="26"
      rx="3"
      stroke="#C8CDD4"
      strokeOpacity="0.55"
      strokeWidth="1.2"
    />
    <rect
      x="11"
      y="11"
      width="26"
      height="26"
      rx="3"
      transform="rotate(45 24 24)"
      stroke="#E5E7EB"
      strokeOpacity="0.4"
      strokeWidth="1.2"
    />
    <path
      d="M24 14 C27 19, 31 21, 34 24 C31 27, 27 29, 24 34 C21 29, 17 27, 14 24 C17 21, 21 19, 24 14 Z"
      stroke="#91B9A0"
      strokeOpacity="0.85"
      strokeWidth="1.2"
      fill="rgba(145, 185, 160, 0.12)"
    />
  </svg>
);
