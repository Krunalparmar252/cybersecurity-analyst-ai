'use client';

import React, { useEffect, useState } from 'react';

interface ScrambleIdProps {
  value: string;
  className?: string;
  chars?: string;
  speed?: number;
  triggerOnMount?: boolean;
}

export default function ScrambleId({
  value,
  className = '',
  chars = '0123456789ABCDEFabcdef!@#$%^&*',
  speed = 35,
  triggerOnMount = true,
}: ScrambleIdProps) {
  const [display, setDisplay] = useState(value);

  useEffect(() => {
    const isReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!triggerOnMount || isReduced) {
      setDisplay(value);
      return;
    }

    let iteration = 0;
    const maxIterations = value.length * 2;
    const interval = setInterval(() => {
      setDisplay(
        value
          .split('')
          .map((char, index) => {
            if (index < iteration / 2) {
              return value[index];
            }
            if (char === ' ' || char === '-' || char === ':' || char === '/') return char;
            return chars[Math.floor(Math.random() * chars.length)];
          })
          .join('')
      );

      if (iteration >= maxIterations) {
        clearInterval(interval);
        setDisplay(value);
      }
      iteration += 1;
    }, speed);

    return () => clearInterval(interval);
  }, [value, triggerOnMount, chars, speed]);

  return <span className={`font-mono tabular-nums ${className}`}>{display}</span>;
}
