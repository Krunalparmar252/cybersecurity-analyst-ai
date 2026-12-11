'use client';

import React from 'react';

/**
 * Fixed, pointer-events-none emerald/teal aurora backdrop shared by both
 * marketing and app route groups. Uses three soft radial-gradient blobs
 * sweeping from upper-left through center and fading right, animated via
 * transform-only keyframes (disabled under prefers-reduced-motion).
 */
export default function AuroraBackground() {
  return (
    <div
      aria-hidden="true"
      className="fixed inset-0 z-0 pointer-events-none overflow-hidden bg-canvas"
    >
      {/* Blob 1: Upper-left primary emerald sweep */}
      <div
        className="aurora-blob-1 absolute -top-[18%] -left-[12%] w-[62vw] h-[62vw] max-w-[920px] max-h-[920px] rounded-full opacity-55"
        style={{
          background:
            'radial-gradient(circle at 40% 40%, var(--aurora-1) 0%, var(--aurora-2) 38%, transparent 72%)',
          filter: 'blur(96px)',
        }}
      />

      {/* Blob 2: Center diagonal teal flow */}
      <div
        className="aurora-blob-2 absolute top-[14%] left-[18%] w-[54vw] h-[54vw] max-w-[820px] max-h-[820px] rounded-full opacity-45"
        style={{
          background:
            'radial-gradient(circle at 48% 48%, var(--aurora-2) 0%, var(--aurora-3) 44%, transparent 74%)',
          filter: 'blur(110px)',
        }}
      />

      {/* Blob 3: Lower-center fading to the right */}
      <div
        className="aurora-blob-3 absolute top-[38%] left-[44%] w-[48vw] h-[48vw] max-w-[740px] max-h-[740px] rounded-full opacity-35"
        style={{
          background:
            'radial-gradient(circle at 50% 50%, var(--aurora-3) 0%, var(--aurora-4) 48%, transparent 76%)',
          filter: 'blur(120px)',
        }}
      />
    </div>
  );
}
