'use client';

import React from 'react';

interface MorphExpandProps {
  open: boolean;
  children: React.ReactNode;
  className?: string;
}

/**
 * Smooth in-place card expansion using CSS grid-template-rows (0fr -> 1fr),
 * avoiding layout-thrashing width/height animations.
 */
export default function MorphExpand({ open, children, className = '' }: MorphExpandProps) {
  return (
    <div
      aria-hidden={!open}
      className={`grid transition-[grid-template-rows,opacity] duration-200 ease-out motion-reduce:transition-opacity ${
        open ? 'grid-rows-[1fr] opacity-100' : 'grid-rows-[0fr] opacity-0 pointer-events-none'
      } ${className}`}
    >
      <div className="overflow-hidden">{children}</div>
    </div>
  );
}
