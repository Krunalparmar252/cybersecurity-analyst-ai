'use client';

import React, { memo, Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ShieldAlert,
  Terminal,
  Activity,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  Play,
  FileCheck2,
  Layers,
  Clock,
  Key,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import { api } from '@/lib/api';
import { Scan, Finding, SystemModule } from '@/lib/types';
import CountUp from '@/components/motion/CountUp';
import Pagination from '@/components/ui/Pagination';
import HoverCard from '@/components/ui/HoverCard';
import MorphExpand from '@/components/ui/MorphExpand';
import { usePagination } from '@/hooks/usePagination';

const ScanListItem = memo(function ScanListItem({ scan }: { scan: Scan }) {
  return (
    <Link
      href={`/scan/${scan.id}`}
      className="block p-3.5 bg-canvas/60 border border-line hover:border-line-strong rounded transition-colors duration-150 group"
    >
      <div className="flex items-center justify-between mb-2">
        <span className="font-semibold text-text-primary group-hover:text-signal transition-colors text-sm">
          {scan.id} · <span className="font-normal text-text-secondary">{scan.targetRepo}</span>
        </span>
        <span className="text-xs px-2 py-0.5 rounded bg-signal/15 text-signal border border-signal/20 font-medium">
          {scan.status.toUpperCase()}
        </span>
      </div>

      <div className="flex items-center justify-between text-xs text-text-secondary">
        <div>Branch: <span className="text-text-primary font-medium">{scan.branch}</span> · Duration: {scan.durationSeconds}s</div>
        <div className="flex items-center gap-3">
          <span className="text-severity-critical font-medium">{scan.findingsCount.critical} Crit</span>
          <span className="text-severity-high font-medium">{scan.findingsCount.high} High</span>
          <span className="text-severity-medium font-medium">{scan.findingsCount.medium} Med</span>
        </div>
      </div>
    </Link>
  );
});

export default function DashboardPage() {
  return (
    <Suspense fallback={<div className="w-full h-96 animate-pulse bg-surface/40 rounded-lg" />}>
      <DashboardContent />
    </Suspense>
  );
}

function DashboardContent() {
  const [stats, setStats] = useState<any>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [modules, setModules] = useState<SystemModule[]>([]);
  const [selectedRepo, setSelectedRepo] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  const [modulesOpen, setModulesOpen] = useState(false);

  const scanPagination = usePagination({
    totalItems: scans.length,
    defaultPageSize: 6,
    pageSizeOptions: [6, 12, 24],
  });
  const pagedScans = scanPagination.paginate(scans);

  useEffect(() => {
    async function load() {
      const [s, sc, m] = await Promise.all([
        api.getDashboardStats(),
        api.getScans(),
        api.getSystemModules(),
      ]);
      setStats(s);
      setScans(sc);
      setModules(m);
      setLoading(false);
    }
    load();
  }, []);

  const availableRepos = Array.from(new Set(scans.map((s) => s.targetRepo)));

  const handleRepoChange = async (repo: string) => {
    setSelectedRepo(repo);
    const updatedStats = await api.getDashboardStats(repo === 'all' ? undefined : repo);
    setStats(updatedStats);
  };

  if (loading || !stats) {
    return (
      <div className="w-full h-96 flex items-center justify-center font-mono text-sm text-text-muted">
        <div className="flex items-center gap-3">
          <div className="w-3 h-3 rounded-full bg-signal animate-ping" />
          <span>Initializing telemetry bus...</span>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-8 md:space-y-12 pb-14">
      {/* Top Banner / Breadcrumb */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-hairline">
        <div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-text-primary">
            Security Dashboard
          </h1>
          <div className="flex flex-wrap items-center gap-3 mt-1.5 font-mono text-xs text-text-secondary">
            <span>Target Scope:</span>
            <select
              value={selectedRepo}
              onChange={(e) => handleRepoChange(e.target.value)}
              aria-label="Filter dashboard scope by target repository"
              className="px-2.5 py-1 bg-surface border border-line focus:border-signal text-signal font-semibold rounded outline-none text-xs"
            >
              <option value="all">Active Target: {stats.activeRepo}</option>
              {availableRepos.map((repo) => (
                <option key={repo} value={repo}>
                  {repo}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="flex items-center gap-3 text-sm">
          <Link
            href="/scan/new"
            className="px-4 py-2 bg-signal text-canvas font-medium rounded hover:bg-signal-hover transition-colors flex items-center gap-2"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            <span>New Scan</span>
          </Link>
          <Link
            href="/reports"
            className="px-4 py-2 bg-surface border border-line text-text-primary rounded hover:border-line-strong transition-colors flex items-center gap-2"
          >
            <FileCheck2 className="w-4 h-4 text-signal" />
            <span>Audit Reports</span>
          </Link>
        </div>
      </div>

      {/* Primary 4-Tile KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        <HoverCard
          trigger={
            <div className="p-5 sm:p-6 bg-surface border border-line rounded-lg flex flex-col justify-between cursor-default">
              <div className="flex items-center justify-between text-text-secondary text-xs uppercase font-medium">
                <span>Posture Score</span>
                <span className="w-2.5 h-2.5 rounded-full bg-signal" />
              </div>
              <div className="mt-3">
                <div className="text-3xl font-semibold text-text-primary font-mono tabular-nums">
                  <CountUp end={stats.postureScore} suffix="/100" />
                </div>
                <p className="text-xs text-signal font-medium mt-1">
                  {stats.riskLevel}
                </p>
              </div>
            </div>
          }
          content={
            <div className="space-y-1.5">
              <div className="text-text-primary font-semibold">Posture Breakdown</div>
              <div>Weighted CVSS + AST Coverage across {stats.totalFindings} findings.</div>
              <div className="text-signal">Medium: {stats.medium} · Low: {stats.low ?? 0}</div>
            </div>
          }
        />

        <HoverCard
          trigger={
            <div className="p-5 sm:p-6 bg-surface border border-line rounded-lg flex flex-col justify-between cursor-default">
              <div className="flex items-center justify-between text-text-secondary text-xs uppercase font-medium">
                <span>Critical</span>
                <span className="w-2.5 h-2.5 rounded-full bg-severity-critical" />
              </div>
              <div className="mt-3">
                <div className="text-3xl font-semibold text-severity-critical font-mono tabular-nums">
                  <CountUp end={stats.critical} />
                </div>
                <p className="text-xs text-text-secondary mt-1">
                  {stats.critical > 0 ? `${stats.critical} Exploit Blockers` : 'Zero Critical Flaws'}
                </p>
              </div>
            </div>
          }
          content={
            <div className="space-y-1.5">
              <div className="text-text-primary font-semibold">Critical Severity</div>
              <div>Immediate exploitation risk verified in isolated sandbox.</div>
            </div>
          }
        />

        <HoverCard
          trigger={
            <div className="p-5 sm:p-6 bg-surface border border-line rounded-lg flex flex-col justify-between cursor-default">
              <div className="flex items-center justify-between text-text-secondary text-xs uppercase font-medium">
                <span>High</span>
                <span className="w-2.5 h-2.5 rounded-full bg-severity-high" />
              </div>
              <div className="mt-3">
                <div className="text-3xl font-semibold text-severity-high font-mono tabular-nums">
                  <CountUp end={stats.high} />
                </div>
                <p className="text-xs text-text-secondary mt-1">
                  {stats.high > 0 ? `${stats.high} Exposure Hazards` : 'Zero High Hazards'}
                </p>
              </div>
            </div>
          }
          content={
            <div className="space-y-1.5">
              <div className="text-text-primary font-semibold">High Severity</div>
              <div>High-impact taint flows confirmed by deterministic rules.</div>
            </div>
          }
        />

        <HoverCard
          trigger={
            <div className="p-5 sm:p-6 bg-surface border border-line rounded-lg flex flex-col justify-between cursor-default">
              <div className="flex items-center justify-between text-text-secondary text-xs uppercase font-medium">
                <span>Verified Patches</span>
                <span className="w-2.5 h-2.5 rounded-full bg-signal" />
              </div>
              <div className="mt-3">
                <div className="text-3xl font-semibold text-signal font-mono tabular-nums">
                  <CountUp end={stats.patchedCount} suffix={`/${stats.totalFindings}`} />
                </div>
                <p className="text-xs text-text-secondary mt-1">
                  100% Sandbox Validated
                </p>
              </div>
            </div>
          }
          content={
            <div className="space-y-1.5">
              <div className="text-text-primary font-semibold">Patch Verification</div>
              <div>Zero regressions detected. HMAC-SHA256 audit sidecar sealed.</div>
            </div>
          }
        />
      </div>

      {/* Main 2-Column Analytics Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Column: Recent Scans & Rule Distribution */}
        <div className="lg:col-span-7 space-y-6">
          {/* Recent Scans Table */}
          <div className="bg-surface border border-line rounded-lg p-5">
            <div className="flex items-center justify-between pb-3 border-b border-hairline mb-4 text-sm">
              <div className="flex items-center gap-2 text-text-primary font-semibold">
                <Terminal className="w-4 h-4 text-signal" />
                <span>Recent Orchestrator Scans</span>
              </div>
              <Link href="/scan/new" className="text-signal hover:underline text-xs font-mono">
                Launch Scan →
              </Link>
            </div>

            <div className="space-y-3 font-mono text-xs min-h-[380px] transition-opacity duration-150">
              {pagedScans.map((scan) => (
                <ScanListItem key={scan.id} scan={scan} />
              ))}
            </div>

            <Pagination
              currentPage={scanPagination.currentPage}
              totalPages={scanPagination.totalPages}
              totalItems={scanPagination.totalItems}
              pageSize={scanPagination.pageSize}
              pageSizeOptions={scanPagination.pageSizeOptions}
              onPageChange={scanPagination.setPage}
              onPageSizeChange={scanPagination.setPageSize}
              itemLabel="scans"
            />
          </div>
        </div>

        {/* Right Column: AST Rule Distribution Chart + Collapsible System Modules */}
        <div className="lg:col-span-5 space-y-6">
          <div className="bg-surface border border-line rounded-lg p-5 sm:p-6">
            <div className="flex items-center justify-between pb-3 border-b border-hairline mb-4 text-sm text-text-primary font-semibold">
              <div className="flex items-center gap-2">
                <Layers className="w-4 h-4 text-signal" />
                <span>AST Rule Coverage</span>
              </div>
              <span className="text-text-secondary text-xs font-mono">32 Rules</span>
            </div>

            <div className="space-y-3 text-xs font-mono">
              {stats.ruleDistribution.slice(0, 6).map((item: any) => {
                const maxCount = Math.max(
                  1,
                  ...stats.ruleDistribution.map((r: any) => Number(r.count) || 0)
                );
                const pct = Math.min(100, Math.round(((Number(item.count) || 0) / maxCount) * 100));
                return (
                  <HoverCard
                    key={item.rule}
                    trigger={
                      <div className="space-y-1.5 cursor-default">
                        <div className="flex items-center justify-between">
                          <span className="text-text-primary truncate pr-2">{item.rule}</span>
                          <span className="text-signal font-semibold shrink-0">{item.count}</span>
                        </div>
                        <div className="w-full h-1.5 rounded-full bg-canvas overflow-hidden">
                          <div className="h-full bg-signal rounded-full" style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    }
                    content={
                      <div className="space-y-1">
                        <div className="text-text-primary font-semibold">{item.rule}</div>
                        <div>Taxonomy: {item.cwe}</div>
                        <div className="text-signal">{item.count} finding(s) flagged</div>
                      </div>
                    }
                  />
                );
              })}
            </div>
          </div>

          {/* Collapsible System Modules Panel */}
          <div className="bg-surface border border-line rounded-lg p-5 sm:p-6">
            <button
              type="button"
              onClick={() => setModulesOpen((prev) => !prev)}
              aria-expanded={modulesOpen}
              className="w-full flex items-center justify-between text-sm text-text-primary font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal rounded"
            >
              <span className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-signal" />
                <span>System Modules ({modules.length})</span>
              </span>
              <span className="flex items-center gap-2 text-xs font-mono text-signal">
                <span>A2A Active</span>
                {modulesOpen ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </span>
            </button>

            <MorphExpand open={modulesOpen}>
              <div className="mt-4 pt-4 border-t border-hairline space-y-2.5 font-mono text-xs">
                {modules.map((m) => (
                  <HoverCard
                    key={m.id}
                    trigger={
                      <div className="p-3 bg-canvas/50 border border-line rounded flex items-center justify-between cursor-default hover:border-line-strong transition-colors">
                        <span className="font-semibold text-text-primary font-sans">{m.name}</span>
                        <span className="text-signal">{m.latencyAvgMs}ms</span>
                      </div>
                    }
                    content={
                      <div className="space-y-1">
                        <div className="text-text-primary font-semibold">{m.name} ({m.code})</div>
                        <div>Capability: {m.capability}</div>
                        <div>Owner: {m.owner}</div>
                      </div>
                    }
                  />
                ))}
              </div>
            </MorphExpand>
          </div>
        </div>
      </div>
    </div>
  );
}
