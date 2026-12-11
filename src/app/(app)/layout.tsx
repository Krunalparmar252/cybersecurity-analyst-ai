'use client';

import React from 'react';
import dynamic from 'next/dynamic';
import AuroraBackground from '@/components/ui/AuroraBackground';
import Dock from '@/components/layout/Dock';
import RouteTransition from '@/components/motion/RouteTransition';
import { useAppStore } from '@/lib/store';

const CommandPalette = dynamic(() => import('@/components/ui/CommandPalette'), { ssr: false });

export default function AppLayout({ children }: { children: React.ReactNode }) {
  const commandPaletteOpen = useAppStore((s) => s.commandPaletteOpen);

  return (
    <div className="relative min-h-screen text-text-primary flex flex-col">
      <AuroraBackground />
      {commandPaletteOpen && <CommandPalette />}
      <Dock />

      {/* Page Content Viewport with top padding equal to dock height and max-w 1200px */}
      <main className="relative z-10 flex-1 w-full max-w-[1200px] mx-auto px-5 sm:px-6 lg:px-8 pt-6 md:pt-24 pb-28 md:pb-12">
        <RouteTransition>{children}</RouteTransition>
      </main>
    </div>
  );
}
