import React, { useId } from 'react';

interface CipherSiftMarkProps {
  className?: string;
}

export function CipherSiftMark({ className = 'h-9 w-9' }: CipherSiftMarkProps) {
  const uid = useId().replace(/:/g, '');
  const bgId = `cs-bg-${uid}`;
  const mintId = `cs-mint-${uid}`;
  const innerId = `cs-inner-${uid}`;

  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="0 0 64 64"
      fill="none"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={bgId} x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0d141c" />
          <stop offset="100%" stopColor="#06090e" />
        </linearGradient>
        <linearGradient id={mintId} x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" />
          <stop offset="100%" stopColor="#14b8a6" />
        </linearGradient>
        <linearGradient id={innerId} x1="32" y1="12" x2="32" y2="52" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#2dd4bf" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#14b8a6" stopOpacity="0.04" />
        </linearGradient>
      </defs>

      {/* Outer Geometric Hexagon-Shield */}
      <path
        d="M32 3.5L56.5 15.2V34.8C56.5 47.4 45.8 55.9 32 60.5C18.2 55.9 7.5 47.4 7.5 34.8V15.2L32 3.5Z"
        fill={`url(#${bgId})`}
        stroke={`url(#${mintId})`}
        strokeWidth="2.6"
        strokeLinejoin="round"
      />

      {/* Inner Faceted Hexagon Frame */}
      <path
        d="M32 10.5L50 19.6V35.2C50 44.3 42.1 50.6 32 54.2C21.9 50.6 14 44.3 14 35.2V19.6L32 10.5Z"
        fill={`url(#${innerId})`}
        stroke="#14b8a6"
        strokeOpacity="0.45"
        strokeWidth="1.4"
        strokeLinejoin="round"
      />

      {/* Geometric Sift Funnel / Cipher Prism */}
      <path
        d="M21 23H43L35.5 33V43.5L28.5 40V33L21 23Z"
        fill="#14b8a6"
        fillOpacity="0.16"
        stroke={`url(#${mintId})`}
        strokeWidth="2.4"
        strokeLinejoin="round"
      />

      {/* Top Signal Bar & Core Nodes */}
      <line
        x1="25.5"
        y1="27.5"
        x2="38.5"
        y2="27.5"
        stroke="#2dd4bf"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <circle cx="32" cy="18.2" r="2.1" fill="#2dd4bf" />
      <circle cx="32" cy="48.2" r="1.8" fill="#14b8a6" />
    </svg>
  );
}
