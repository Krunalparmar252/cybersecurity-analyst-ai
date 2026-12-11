'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import MorphPresence from '@/components/ui/MorphPresence';

interface HoverCardProps {
  trigger: React.ReactNode;
  content: React.ReactNode;
  className?: string;
  openDelay?: number;
}

export default function HoverCard({
  trigger,
  content,
  className = '',
  openDelay = 120,
}: HoverCardProps) {
  const triggerRef = useRef<HTMLDivElement>(null);
  const popoverRef = useRef<HTMLDivElement>(null);
  const openTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const closeTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [mounted, setMounted] = useState(false);
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number }>({ top: 0, left: 0 });

  useEffect(() => {
    setMounted(true);
    return () => {
      if (openTimerRef.current) clearTimeout(openTimerRef.current);
      if (closeTimerRef.current) clearTimeout(closeTimerRef.current);
    };
  }, []);

  const updatePosition = useCallback(() => {
    const tr = triggerRef.current;
    if (!tr) return;
    const rect = tr.getBoundingClientRect();
    const popW = Math.min(340, window.innerWidth - 24);
    const popH = popoverRef.current?.offsetHeight ?? 180;

    let top = rect.bottom + 8;
    if (top + popH > window.innerHeight - 12 && rect.top - popH - 8 > 12) {
      top = rect.top - popH - 8;
    }

    let left = rect.left;
    if (left + popW > window.innerWidth - 12) {
      left = window.innerWidth - popW - 12;
    }
    if (left < 12) left = 12;

    setCoords({ top, left });
  }, []);

  useEffect(() => {
    if (!open) return;
    updatePosition();
    const raf = requestAnimationFrame(updatePosition);
    window.addEventListener('scroll', updatePosition, { passive: true, capture: true });
    window.addEventListener('resize', updatePosition, { passive: true });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        popoverRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };

    window.addEventListener('keydown', onKeyDown);
    document.addEventListener('pointerdown', onPointerDown);
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('scroll', updatePosition, { capture: true });
      window.removeEventListener('resize', updatePosition);
      window.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('pointerdown', onPointerDown);
    };
  }, [open, updatePosition]);

  const scheduleOpen = () => {
    if (closeTimerRef.current) clearTimeout(closeTimerRef.current);
    if (openTimerRef.current) clearTimeout(openTimerRef.current);
    openTimerRef.current = setTimeout(() => setOpen(true), openDelay);
  };

  const scheduleClose = () => {
    if (openTimerRef.current) clearTimeout(openTimerRef.current);
    if (closeTimerRef.current) clearTimeout(closeTimerRef.current);
    closeTimerRef.current = setTimeout(() => setOpen(false), 100);
  };

  return (
    <>
      <div
        ref={triggerRef}
        className={className}
        onMouseEnter={scheduleOpen}
        onMouseLeave={scheduleClose}
        onFocus={() => setOpen(true)}
        onBlur={scheduleClose}
        onPointerDown={(e) => {
          if (e.pointerType === 'touch') {
            setOpen((prev) => !prev);
          }
        }}
      >
        {trigger}
      </div>

      {mounted &&
        createPortal(
          <MorphPresence
            open={open}
            duration={160}
            className="fixed"
          >
            <div
              ref={popoverRef}
              role="tooltip"
              onMouseEnter={() => {
                if (closeTimerRef.current) clearTimeout(closeTimerRef.current);
              }}
              onMouseLeave={scheduleClose}
              style={{
                position: 'fixed',
                top: `${coords.top}px`,
                left: `${coords.left}px`,
                width: 'min(340px, calc(100vw - 24px))',
                zIndex: 'var(--z-modal, 60)' as unknown as number,
              }}
              className="rounded-lg bg-surface/95 backdrop-blur-[16px] border border-line-strong shadow-[0_16px_44px_rgba(0,0,0,0.6)] p-3.5 text-xs font-mono text-text-secondary"
            >
              {content}
            </div>
          </MorphPresence>,
          document.body
        )}
    </>
  );
}
