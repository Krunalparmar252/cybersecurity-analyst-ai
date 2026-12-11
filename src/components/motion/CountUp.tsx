'use client';

import React, { useEffect, useRef, useState } from 'react';

interface CountUpProps {
  end: number;
  start?: number;
  duration?: number;
  decimals?: number;
  suffix?: string;
  prefix?: string;
  className?: string;
}

export default function CountUp({
  end,
  start = 0,
  duration = 0.9,
  decimals = 0,
  suffix = '',
  prefix = '',
  className = '',
}: CountUpProps) {
  const [val, setVal] = useState(start);
  const containerRef = useRef<HTMLSpanElement>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof window === 'undefined') {
      setVal(end);
      return;
    }

    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setVal(end);
      return;
    }

    let rafId = 0;
    let started = false;

    const runAnimation = () => {
      if (started) return;
      started = true;
      const startTime = performance.now();
      const durationMs = Math.max(150, duration * 1000);

      const tick = (now: number) => {
        const t = Math.min(1, (now - startTime) / durationMs);
        // easeOutCubic
        const eased = 1 - Math.pow(1 - t, 3);
        const current = start + (end - start) * eased;
        setVal(
          decimals > 0
            ? parseFloat(current.toFixed(decimals))
            : Math.round(current)
        );
        if (t < 1) {
          rafId = requestAnimationFrame(tick);
        } else {
          setVal(end);
        }
      };

      rafId = requestAnimationFrame(tick);
    };

    if (typeof IntersectionObserver === 'undefined') {
      runAnimation();
      return () => cancelAnimationFrame(rafId);
    }

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          observer.disconnect();
          runAnimation();
        }
      },
      { threshold: 0.1 }
    );
    observer.observe(el);

    return () => {
      observer.disconnect();
      cancelAnimationFrame(rafId);
    };
  }, [end, start, duration, decimals]);

  return (
    <span ref={containerRef} className={`tabular-nums font-mono ${className}`}>
      {prefix}
      {decimals > 0 ? val.toFixed(decimals) : val}
      {suffix}
    </span>
  );
}
