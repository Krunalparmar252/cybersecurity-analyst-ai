'use client';

import React, { useEffect, useRef, useState } from 'react';

interface RevealProps {
  children: React.ReactNode;
  className?: string;
  delay?: number;
  staggerIndex?: number;
  direction?: 'up' | 'down' | 'fade';
}

/**
 * IntersectionObserver-based once-only scroll reveal.
 * Uses transform + opacity only with 40ms stagger steps and respects prefers-reduced-motion.
 */
export default function Reveal({
  children,
  className = '',
  delay = 0,
  staggerIndex = 0,
  direction = 'up',
}: RevealProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [revealed, setRevealed] = useState(false);
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const isReduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    setReduced(isReduced);
    if (isReduced) {
      setRevealed(true);
      return;
    }

    const el = containerRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      setRevealed(true);
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            setRevealed(true);
            observer.disconnect();
            break;
          }
        }
      },
      { threshold: 0.08, rootMargin: '0px 0px -24px 0px' }
    );

    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const initialY = direction === 'up' ? 16 : direction === 'down' ? -16 : 0;
  const delayMs = Math.round(delay * 1000) + staggerIndex * 40;

  return (
    <div
      ref={containerRef}
      className={className}
      style={{
        opacity: revealed ? 1 : 0,
        transform:
          reduced || revealed ? 'translate3d(0, 0, 0)' : `translate3d(0, ${initialY}px, 0)`,
        transition: `opacity 280ms cubic-bezier(0.22, 1, 0.36, 1) ${delayMs}ms, transform 280ms cubic-bezier(0.22, 1, 0.36, 1) ${delayMs}ms`,
      }}
    >
      {children}
    </div>
  );
}
