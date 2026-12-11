'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  Home,
  LayoutDashboard,
  PlusCircle,
  Terminal,
  ShieldAlert,
  Activity,
  FileCheck2,
  Workflow,
  Settings,
  Search,
  MoreHorizontal,
  X,
} from 'lucide-react';
import { useAppStore } from '@/lib/store';
import MorphPresence from '@/components/ui/MorphPresence';

interface DockItem {
  id: string;
  label: string;
  href: string;
  icon: React.ComponentType<{ className?: string }>;
  match: (pathname: string) => boolean;
}

const API_BASE = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:8000';

export default function Dock() {
  const pathname = usePathname();
  const router = useRouter();
  const { activeScanId, offlineMode, commandPaletteOpen, setCommandPaletteOpen } = useAppStore();

  // Global Cmd/Ctrl+K shortcut so CommandPalette can be lazy-loaded on first open
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandPaletteOpen(!commandPaletteOpen);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [commandPaletteOpen, setCommandPaletteOpen]);

  const items: DockItem[] = useMemo(
    () => [
      {
        id: 'home',
        label: 'Home',
        href: '/',
        icon: Home,
        match: (p) => p === '/',
      },
      {
        id: 'dashboard',
        label: 'Dashboard',
        href: '/dashboard',
        icon: LayoutDashboard,
        match: (p) => p === '/dashboard',
      },
      {
        id: 'new-scan',
        label: 'New Scan',
        href: '/scan/new',
        icon: PlusCircle,
        match: (p) => p === '/scan/new',
      },
      {
        id: 'live',
        label: 'Live',
        href: `/scan/${activeScanId || 'SCN-2026-0941'}`,
        icon: Terminal,
        match: (p) => p.startsWith('/scan/') && p !== '/scan/new',
      },
      {
        id: 'findings',
        label: 'Findings',
        href: '/findings',
        icon: ShieldAlert,
        match: (p) => p.startsWith('/findings'),
      },
      {
        id: 'traffic',
        label: 'Traffic',
        href: '/traffic',
        icon: Activity,
        match: (p) => p.startsWith('/traffic'),
      },
      {
        id: 'reports',
        label: 'Reports',
        href: '/reports',
        icon: FileCheck2,
        match: (p) => p.startsWith('/reports'),
      },
      {
        id: 'architecture',
        label: 'Architecture',
        href: '/architecture',
        icon: Workflow,
        match: (p) => p.startsWith('/architecture'),
      },
      {
        id: 'settings',
        label: 'Settings',
        href: '/settings',
        icon: Settings,
        match: (p) => p.startsWith('/settings'),
      },
    ],
    [activeScanId]
  );

  const navRef = useRef<HTMLElement>(null);
  const itemRefs = useRef<(HTMLElement | null)[]>([]);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [mouseX, setMouseX] = useState<number | null>(null);
  const [scales, setScales] = useState<number[]>(() => items.map(() => 1));
  const [indicator, setIndicator] = useState<{ x: number; w: number; visible: boolean }>({
    x: 0,
    w: 0,
    visible: false,
  });
  const [hiddenOnScroll, setHiddenOnScroll] = useState(false);
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [reducedMotion, setReducedMotion] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);

  const primaryMobileIds = useMemo(
    () => new Set(['home', 'dashboard', 'new-scan', 'findings', 'live']),
    []
  );
  const mobilePrimaryItems = useMemo(
    () => items.filter((it) => primaryMobileIds.has(it.id)),
    [items, primaryMobileIds]
  );
  const mobileMoreItems = useMemo(
    () => items.filter((it) => !primaryMobileIds.has(it.id)),
    [items, primaryMobileIds]
  );

  // Close mobile More sheet on route change
  useEffect(() => {
    setMoreOpen(false);
  }, [pathname]);

  const activeIdx = useMemo(
    () => items.findIndex((it) => it.match(pathname)),
    [items, pathname]
  );

  // Respect prefers-reduced-motion
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    setReducedMotion(mq.matches);
    const onChange = (e: MediaQueryListEvent) => setReducedMotion(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  // Backend health probe for status dot
  useEffect(() => {
    let cancelled = false;
    async function probe() {
      if (offlineMode) {
        setBackendOnline(false);
        return;
      }
      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 2000);
        const res = await fetch(`${API_BASE}/api/health`, { signal: controller.signal });
        clearTimeout(timer);
        if (!cancelled) setBackendOnline(res.ok);
      } catch {
        if (!cancelled) setBackendOnline(false);
      }
    }
    probe();
    const id = setInterval(probe, 30000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [offlineMode]);

  // Auto-hide on scroll down, reveal on scroll up, always visible at top
  useEffect(() => {
    let lastY = window.scrollY;
    let ticking = false;

    const onScroll = () => {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(() => {
        const y = window.scrollY;
        const delta = y - lastY;
        if (y <= 40) {
          setHiddenOnScroll(false);
        } else if (delta > 8) {
          setHiddenOnScroll(true);
        } else if (delta < -6) {
          setHiddenOnScroll(false);
        }
        lastY = y;
        ticking = false;
      });
    };

    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  // Measure shared-layout active indicator position
  const updateIndicator = useCallback(() => {
    const navEl = navRef.current;
    const activeEl = activeIdx >= 0 ? itemRefs.current[activeIdx] : null;
    if (!navEl || !activeEl) {
      setIndicator((prev) => (prev.visible ? { ...prev, visible: false } : prev));
      return;
    }
    setIndicator({
      x: activeEl.offsetLeft,
      w: activeEl.offsetWidth,
      visible: true,
    });
  }, [activeIdx]);

  useEffect(() => {
    updateIndicator();
    const timer = setTimeout(updateIndicator, 160);
    window.addEventListener('resize', updateIndicator);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('resize', updateIndicator);
    };
  }, [updateIndicator, hoveredIdx]);

  // macOS-style neighbour magnification based on pointer distance
  useEffect(() => {
    if (reducedMotion || mouseX === null) {
      setScales(items.map(() => 1));
      return;
    }
    const next = items.map((_, i) => {
      const el = itemRefs.current[i];
      if (!el) return 1;
      const rect = el.getBoundingClientRect();
      const center = rect.left + rect.width / 2;
      const dist = Math.abs(mouseX - center);
      const radius = 110;
      if (dist >= radius) return 1;
      const t = 1 - dist / radius;
      return Number((1 + 0.12 * t * t).toFixed(3));
    });
    setScales(next);
  }, [mouseX, items, reducedMotion]);

  // Keyboard arrow navigation across dock items + search button
  const handleKeyDown = (e: React.KeyboardEvent<HTMLElement>) => {
    const focusables = itemRefs.current.filter((el): el is HTMLElement => el !== null);
    if (!focusables.length) return;
    const currentIndex = focusables.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      const next = focusables[(currentIndex + 1 + focusables.length) % focusables.length];
      next?.focus();
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      const prev = focusables[(currentIndex - 1 + focusables.length) % focusables.length];
      prev?.focus();
    }
  };

  const isOnline = !offlineMode && backendOnline === true;

  return (
    <div
      className={`fixed left-1/2 -translate-x-1/2 z-50 max-w-[calc(100vw-20px)] transition-all duration-300 ease-out
        bottom-[calc(16px+env(safe-area-inset-bottom))] md:bottom-auto md:top-[calc(16px+env(safe-area-inset-top))]
        ${
          hiddenOnScroll
            ? 'translate-y-[140%] md:-translate-y-[140%] opacity-0 pointer-events-none focus-within:translate-y-0 focus-within:opacity-100 focus-within:pointer-events-auto'
            : 'translate-y-0 opacity-100'
        }`}
    >
      <nav
        ref={navRef}
        aria-label="Primary navigation"
        onKeyDown={handleKeyDown}
        onMouseMove={(e) => setMouseX(e.clientX)}
        onMouseLeave={() => {
          setMouseX(null);
          setHoveredIdx(null);
        }}
        className="relative hidden md:flex items-center gap-1 px-2 py-1.5 rounded-full bg-surface/75 backdrop-blur-[16px] border border-line shadow-[0_14px_40px_rgba(0,0,0,0.5)]"
      >
        {/* Shared-layout morphing active pill */}
        <span
          aria-hidden="true"
          className={`pointer-events-none absolute top-1.5 bottom-1.5 left-0 rounded-full bg-signal/15 border border-signal/35 transition-all duration-200 ease-out ${
            indicator.visible ? 'opacity-100' : 'opacity-0'
          }`}
          style={{
            width: `${indicator.w}px`,
            transform: `translate3d(${indicator.x}px, 0, 0)`,
          }}
        />

        {items.map((item, idx) => {
          const Icon = item.icon;
          const isActive = idx === activeIdx;
          const isExpanded = hoveredIdx === idx;
          const scale = scales[idx] ?? 1;

          return (
            <Link
              key={item.id}
              ref={(el) => {
                itemRefs.current[idx] = el;
              }}
              href={item.href}
              aria-current={isActive ? 'page' : undefined}
              aria-label={item.label}
              title={item.label}
              onMouseEnter={() => {
                setHoveredIdx(idx);
                router.prefetch(item.href);
              }}
              onFocus={() => {
                setHoveredIdx(idx);
                router.prefetch(item.href);
              }}
              onBlur={() => setHoveredIdx((prev) => (prev === idx ? null : prev))}
              style={{ transform: `scale(${scale})` }}
              className={`relative z-10 flex items-center justify-center rounded-full min-w-[44px] min-h-[44px] md:min-w-[36px] md:min-h-[36px] px-2.5 transition-[padding,color,transform] duration-200 ease-out origin-center shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal ${
                isActive
                  ? 'text-signal'
                  : 'text-text-secondary hover:text-text-primary'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span
                className={`overflow-hidden whitespace-nowrap font-mono text-xs transition-all duration-200 ease-out ${
                  isExpanded
                    ? 'max-w-[96px] opacity-100 ml-1.5'
                    : 'max-w-0 opacity-0 ml-0'
                }`}
              >
                {item.label}
              </span>
            </Link>
          );
        })}

        <span aria-hidden="true" className="w-px h-5 bg-line mx-1 shrink-0" />

        {/* Search / Command Palette Trigger */}
        <button
          ref={(el) => {
            itemRefs.current[items.length] = el;
          }}
          type="button"
          onClick={() => setCommandPaletteOpen(true)}
          onMouseEnter={() => setHoveredIdx(items.length)}
          onFocus={() => setHoveredIdx(items.length)}
          onBlur={() => setHoveredIdx((prev) => (prev === items.length ? null : prev))}
          aria-label="Search commands (Cmd+K)"
          title="Search commands (⌘K)"
          className="relative z-10 flex items-center justify-center rounded-full min-w-[44px] min-h-[44px] md:min-w-[36px] md:min-h-[36px] px-2.5 text-text-secondary hover:text-text-primary transition-all duration-200 shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal"
        >
          <Search className="w-4 h-4 shrink-0" />
          <span
            className={`overflow-hidden whitespace-nowrap font-mono text-xs transition-all duration-200 ease-out ${
              hoveredIdx === items.length
                ? 'max-w-[72px] opacity-100 ml-1.5'
                : 'max-w-0 opacity-0 ml-0'
            }`}
          >
            ⌘K
          </span>
        </button>

        {/* Backend Status Dot */}
        <div
          className="relative z-10 flex items-center justify-center min-w-[32px] min-h-[36px] px-1.5 shrink-0"
          title={
            offlineMode
              ? 'Offline Deterministic Mode'
              : isOnline
              ? 'Backend Online'
              : 'Backend Offline / Demo Mode'
          }
          aria-label={isOnline ? 'Backend online' : 'Backend offline'}
        >
          <span
            className={`w-2 h-2 rounded-full ${
              isOnline
                ? 'bg-signal shadow-[0_0_8px_var(--signal)]'
                : 'bg-severity-high'
            }`}
          />
        </div>
      </nav>

      {/* Mobile Bottom Dock (< 768px): 5 primary items + Search + More sheet */}
      <div className="md:hidden relative flex flex-col items-center">
        <MorphPresence open={moreOpen} duration={160} className="mb-2 w-[min(320px,calc(100vw-24px))]">
          <div className="rounded-2xl bg-surface/95 backdrop-blur-[16px] border border-line-strong shadow-2xl p-2 space-y-1 font-mono text-xs">
            <div className="flex items-center justify-between px-3 py-1.5 text-[11px] text-text-muted border-b border-hairline">
              <span>More Views</span>
              <span className="flex items-center gap-1.5">
                <span
                  className={`w-2 h-2 rounded-full ${
                    isOnline ? 'bg-signal' : 'bg-severity-high'
                  }`}
                />
                <span>{isOnline ? 'Online' : 'Offline'}</span>
              </span>
            </div>
            {mobileMoreItems.map((item) => {
              const Icon = item.icon;
              const isActive = item.match(pathname);
              return (
                <Link
                  key={item.id}
                  href={item.href}
                  aria-current={isActive ? 'page' : undefined}
                  onClick={() => setMoreOpen(false)}
                  className={`flex items-center gap-3 px-3 min-h-[44px] rounded-xl transition-colors ${
                    isActive
                      ? 'bg-signal/15 text-signal font-semibold'
                      : 'text-text-secondary hover:text-text-primary hover:bg-canvas/50'
                  }`}
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
          </div>
        </MorphPresence>

        <nav
          aria-label="Mobile navigation"
          className="flex items-center gap-1 px-2 py-1.5 rounded-full bg-surface/85 backdrop-blur-[16px] border border-line shadow-[0_14px_40px_rgba(0,0,0,0.55)]"
        >
          {mobilePrimaryItems.map((item) => {
            const Icon = item.icon;
            const isActive = item.match(pathname);
            return (
              <Link
                key={item.id}
                href={item.href}
                aria-current={isActive ? 'page' : undefined}
                aria-label={item.label}
                className={`flex items-center justify-center rounded-full min-w-[44px] min-h-[44px] transition-colors ${
                  isActive
                    ? 'bg-signal/15 text-signal border border-signal/35'
                    : 'text-text-secondary hover:text-text-primary'
                }`}
              >
                <Icon className="w-4 h-4" />
              </Link>
            );
          })}

          <button
            type="button"
            onClick={() => setCommandPaletteOpen(true)}
            aria-label="Search commands"
            className="flex items-center justify-center rounded-full min-w-[44px] min-h-[44px] text-text-secondary hover:text-text-primary"
          >
            <Search className="w-4 h-4" />
          </button>

          <button
            type="button"
            onClick={() => setMoreOpen((prev) => !prev)}
            aria-label={moreOpen ? 'Close more navigation' : 'More navigation'}
            aria-expanded={moreOpen}
            className={`flex items-center justify-center rounded-full min-w-[44px] min-h-[44px] transition-colors ${
              moreOpen ? 'bg-signal/15 text-signal' : 'text-text-secondary hover:text-text-primary'
            }`}
          >
            {moreOpen ? <X className="w-4 h-4" /> : <MoreHorizontal className="w-4 h-4" />}
          </button>
        </nav>
      </div>
    </div>
  );
}
