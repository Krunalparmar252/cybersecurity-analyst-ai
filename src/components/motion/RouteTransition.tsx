'use client';

import React, { useEffect, useRef, useState } from 'react';
import { usePathname } from 'next/navigation';

/**
 * Lightweight, non-blocking route transition (zero GSAP bundle cost on app routes):
 * - Outgoing phase: opacity 1 -> 0, translateY 0 -> -8px (180ms)
 * - Incoming phase: opacity 0 -> 1, translateY 12px -> 0 (260ms, cubic-bezier(0.22,1,0.36,1))
 */
export default function RouteTransition({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const prevPathRef = useRef(pathname);
  const [phase, setPhase] = useState<'idle' | 'out' | 'in'>('idle');
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    setReduced(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }, []);

  useEffect(() => {
    if (prevPathRef.current === pathname) return;
    prevPathRef.current = pathname;

    setPhase('out');
    let inTimer: ReturnType<typeof setTimeout> | null = null;
    const outTimer = setTimeout(() => {
      setPhase('in');
      inTimer = setTimeout(() => {
        setPhase('idle');
      }, 260);
    }, 90);

    return () => {
      clearTimeout(outTimer);
      if (inTimer) clearTimeout(inTimer);
    };
  }, [pathname]);

  const style: React.CSSProperties =
    phase === 'out'
      ? {
          opacity: 0,
          transform: reduced ? 'none' : 'translate3d(0, -8px, 0)',
          transition: 'opacity 180ms ease-out, transform 180ms ease-out',
        }
      : phase === 'in'
      ? {
          opacity: 1,
          transform: 'translate3d(0, 0, 0)',
          transition:
            'opacity 260ms cubic-bezier(0.22, 1, 0.36, 1), transform 260ms cubic-bezier(0.22, 1, 0.36, 1)',
        }
      : {
          opacity: 1,
          transform: 'none',
        };

  return (
    <div style={style} className="w-full">
      {children}
    </div>
  );
}
