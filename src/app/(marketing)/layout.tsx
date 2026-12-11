'use client';

import React from 'react';
import dynamic from 'next/dynamic';
import Link from 'next/link';
import SmoothScroll from '@/components/motion/SmoothScroll';
import CustomCursor from '@/components/motion/CustomCursor';
import RouteTransition from '@/components/motion/RouteTransition';
import AuroraBackground from '@/components/ui/AuroraBackground';
import Dock from '@/components/layout/Dock';
import { useAppStore } from '@/lib/store';

const CommandPalette = dynamic(() => import('@/components/ui/CommandPalette'), { ssr: false });

export default function MarketingLayout({ children }: { children: React.ReactNode }) {
  const commandPaletteOpen = useAppStore((s) => s.commandPaletteOpen);

  return (
    <SmoothScroll>
      <CustomCursor />
      <AuroraBackground />
      {commandPaletteOpen && <CommandPalette />}
      <Dock />
      <RouteTransition>
        <div className="relative z-10 min-h-screen flex flex-col text-text-primary selection:bg-signal selection:text-canvas">
          {/* Main Body with top padding equal to dock height on desktop */}
          <main className="flex-1 w-full pt-4 md:pt-20">{children}</main>

          {/* Minimal Editorial Footer */}
          <footer className="border-t border-hairline bg-surface/40 backdrop-blur-md py-12 pb-28 md:pb-12 px-4 sm:px-6">
            <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-start md:items-center justify-between gap-6 font-mono text-xs text-text-muted">
              <div>
                <div className="text-text-primary font-medium tracking-tight mb-1">
                  Autonomous Cybersecurity Analyst AI
                </div>
                <p className="max-w-md text-[11px] leading-relaxed">
                  Deterministic AST taint &amp; entropy detection with LLM confirmation, scoring, and empirical sandbox validation.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-6 text-[11px]">
                <Link href="/architecture" className="hover:text-text-primary transition-colors">
                  System Specification
                </Link>
                <Link href="/findings" className="hover:text-text-primary transition-colors">
                  CWE Taxonomy
                </Link>
                <Link href="/reports" className="hover:text-text-primary transition-colors">
                  Audit Chains
                </Link>
                <span>Team: Zeno · Sumit Trapasiya · Rushi Divecha</span>
              </div>
            </div>
          </footer>
        </div>
      </RouteTransition>
    </SmoothScroll>
  );
}
