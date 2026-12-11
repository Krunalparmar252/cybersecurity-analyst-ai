'use client';

import React, { useEffect, useState } from 'react';

interface MorphPresenceProps {
  open: boolean;
  children: React.ReactNode;
  duration?: number;
  className?: string;
}

/**
 * Lightweight AnimatePresence-style mount/unmount helper.
 * Animates scale(0.96 -> 1) + opacity(0 -> 1) on enter and reverses on exit,
 * swapping to a simple opacity fade under prefers-reduced-motion.
 */
export default function MorphPresence({
  open,
  children,
  duration = 160,
  className = '',
}: MorphPresenceProps) {
  const [rendered, setRendered] = useState(open);
  const [visible, setVisible] = useState(false);
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    setReduced(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }, []);

  useEffect(() => {
    if (open) {
      setRendered(true);
      const raf = requestAnimationFrame(() => setVisible(true));
      return () => cancelAnimationFrame(raf);
    } else {
      setVisible(false);
      const timer = setTimeout(() => setRendered(false), duration);
      return () => clearTimeout(timer);
    }
  }, [open, duration]);

  if (!rendered) return null;

  return (
    <div
      className={className}
      style={{
        opacity: visible ? 1 : 0,
        transform: reduced ? 'none' : visible ? 'scale(1)' : 'scale(0.96)',
        transition: `opacity ${duration}ms cubic-bezier(0.22, 1, 0.36, 1), transform ${duration}ms cubic-bezier(0.22, 1, 0.36, 1)`,
      }}
    >
      {children}
    </div>
  );
}
