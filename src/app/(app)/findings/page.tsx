'use client';

import React, { memo, Suspense, useState, useEffect, useMemo } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  ShieldAlert,
  Search,
  Filter,
  CheckCircle2,
  ArrowRight,
  ExternalLink,
  Code2,
  ChevronRight,
  ArrowUpDown,
  ArrowUp,
  ArrowDown,
  RotateCcw,
  FolderGit2,
  SlidersHorizontal,
} from 'lucide-react';
import { api } from '@/lib/api';
import { Finding, Severity } from '@/lib/types';
import Pagination from '@/components/ui/Pagination';
import HoverCard from '@/components/ui/HoverCard';
import { usePagination } from '@/hooks/usePagination';

interface FindingRowProps {
  finding: Finding;
  repo: string;
  formatRepoLabel: (repo: string) => string;
  onSelect: (id: string) => void;
  onFilterRepo: (repo: string) => void;
}

const FindingRow = memo(function FindingRow({
  finding,
  repo,
  formatRepoLabel,
  onSelect,
  onFilterRepo,
}: FindingRowProps) {
  return (
    <tr
      id={`finding-row-${finding.id}`}
      onClick={() => onSelect(finding.id)}
      className="hover:bg-canvas/60 transition-colors duration-150 cursor-pointer group"
    >
      <td className="py-3.5 px-4 max-w-sm">
        <HoverCard
          trigger={
            <div className="space-y-0.5">
              <div
                style={{ viewTransitionName: `finding-title-${finding.id}` } as React.CSSProperties}
                className="text-text-primary font-semibold group-hover:text-signal transition-colors truncate"
              >
                {finding.ruleTitle}
              </div>
              <div className="text-[11px] text-text-muted truncate font-sans">
                {finding.explanation}
              </div>
            </div>
          }
          content={
            <div className="space-y-2">
              <div className="flex items-center justify-between text-text-primary font-semibold">
                <span>{finding.id}</span>
                <span className="text-signal">{finding.ruleId}</span>
              </div>
              <div>{finding.cwe}</div>
              <div>
                Location: <span className="text-text-primary">{finding.file}:{finding.lineStart}</span>
              </div>
              <div>
                Confidence: <span className="text-signal">{(finding.confidence * 100).toFixed(0)}%</span>
              </div>
              <pre className="p-2 bg-canvas rounded border border-line text-[10px] text-text-secondary overflow-x-auto max-h-28">
                {finding.snippet}
              </pre>
            </div>
          }
        />
      </td>
      <td className="py-3.5 px-4">
        <span
          style={{ viewTransitionName: `finding-severity-${finding.id}` } as React.CSSProperties}
          className={`text-[10px] px-2 py-0.5 rounded uppercase font-semibold ${
            finding.severity === 'critical'
              ? 'bg-severity-critical/20 text-severity-critical border border-severity-critical/30'
              : finding.severity === 'high'
              ? 'bg-severity-high/20 text-severity-high border border-severity-high/30'
              : 'bg-severity-medium/20 text-severity-medium border border-severity-medium/30'
          }`}
        >
          {finding.severity}
        </span>
      </td>
      <td className="py-3.5 px-4 max-w-[170px]">
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            onFilterRepo(repo);
          }}
          title={`Filter by repository: ${repo}`}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-canvas border border-line hover:border-signal text-text-secondary hover:text-signal text-[11px] truncate max-w-full transition-colors"
        >
          <FolderGit2 className="w-3 h-3 shrink-0 opacity-70" />
          <span className="truncate">{formatRepoLabel(repo)}</span>
        </button>
      </td>
      <td className="py-3.5 px-4 tabular-nums text-text-primary font-semibold">
        {(finding.confidence * 100).toFixed(0)}%
      </td>
      <td className="py-3.5 px-4 text-right">
        <span className="inline-flex items-center gap-1 text-signal text-xs group-hover:translate-x-1 transition-transform">
          <span>Inspect</span>
          <ChevronRight className="w-3.5 h-3.5" />
        </span>
      </td>
    </tr>
  );
});

type SortField = 'severity' | 'rule' | 'repo' | 'confidence' | 'file' | 'id';
type SortDirection = 'asc' | 'desc';

const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export default function FindingsPage() {
  return (
    <Suspense fallback={<div className="w-full h-96 animate-pulse bg-surface/40 rounded-lg" />}>
      <FindingsContent />
    </Suspense>
  );
}

function FindingsContent() {
  const router = useRouter();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<{ id: string; targetRepo: string }[]>([]);
  const [selectedRepo, setSelectedRepo] = useState<string>('all');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedRule, setSelectedRule] = useState<string>('all');
  const [searchInput, setSearchInput] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<SortField>('severity');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [loading, setLoading] = useState(true);

  // Debounce search input (200ms)
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearchQuery(searchInput);
    }, 200);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    async function load() {
      const [fData, sData] = await Promise.all([
        api.getFindings(),
        api.getScans(),
      ]);
      setFindings(fData);
      setScans(sData);
      setLoading(false);
    }
    load();
  }, []);

  // Helper to determine the repository of a finding
  const getRepoForFinding = useMemo(() => {
    return (f: Finding): string => {
      if (f.targetRepo) return f.targetRepo;
      const match = scans.find((s) => s.id === f.scanId);
      if (match) return match.targetRepo;
      if (f.file.toLowerCase().includes('flask')) return 'guilatrova/flask-sqlinjection-vulnerable';
      return 'https://github.com/Krunalparmar252/seeded-vuln-repo';
    };
  }, [scans]);

  const formatRepoLabel = (repo: string): string => {
    return repo.replace(/^https?:\/\/github\.com\//, '');
  };

  // Distinct repositories from scans and findings
  const availableRepos = useMemo(() => {
    const repoSet = new Set<string>();
    scans.forEach((s) => repoSet.add(s.targetRepo));
    findings.forEach((f) => repoSet.add(getRepoForFinding(f)));
    return Array.from(repoSet);
  }, [scans, findings, getRepoForFinding]);

  // Finding counts per repository
  const repoFindingCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    findings.forEach((f) => {
      const r = getRepoForFinding(f);
      counts[r] = (counts[r] || 0) + 1;
    });
    return counts;
  }, [findings, getRepoForFinding]);

  // Unique rules with counts, filtered by selected repository if active
  const uniqueRules = useMemo(() => {
    const relevant =
      selectedRepo === 'all'
        ? findings
        : findings.filter((f) => getRepoForFinding(f) === selectedRepo);
    const ruleCounts: Record<string, number> = {};
    relevant.forEach((f) => {
      ruleCounts[f.ruleId] = (ruleCounts[f.ruleId] || 0) + 1;
    });
    return Object.entries(ruleCounts).sort((a, b) => b[1] - a[1]);
  }, [findings, selectedRepo, getRepoForFinding]);

  // Filtered findings based on repository, rule, severity, and search
  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const repo = getRepoForFinding(f);
      if (selectedRepo !== 'all' && repo !== selectedRepo) {
        return false;
      }
      if (selectedSeverity !== 'all' && f.severity !== selectedSeverity) {
        return false;
      }
      if (selectedRule !== 'all' && f.ruleId !== selectedRule) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const match =
          f.file.toLowerCase().includes(q) ||
          f.ruleTitle.toLowerCase().includes(q) ||
          f.cwe.toLowerCase().includes(q) ||
          f.id.toLowerCase().includes(q) ||
          repo.toLowerCase().includes(q);
        if (!match) return false;
      }
      return true;
    });
  }, [findings, selectedRepo, selectedSeverity, selectedRule, searchQuery, getRepoForFinding]);

  // Sorted findings list
  const sortedFindings = useMemo(() => {
    const list = [...filteredFindings];
    return list.sort((a, b) => {
      let diff = 0;
      if (sortField === 'severity') {
        diff = (SEVERITY_WEIGHT[a.severity] || 0) - (SEVERITY_WEIGHT[b.severity] || 0);
      } else if (sortField === 'rule') {
        diff = a.ruleId.localeCompare(b.ruleId);
      } else if (sortField === 'repo') {
        diff = getRepoForFinding(a).localeCompare(getRepoForFinding(b));
      } else if (sortField === 'confidence') {
        diff = a.confidence - b.confidence;
      } else if (sortField === 'file') {
        diff = a.file.localeCompare(b.file);
      } else if (sortField === 'id') {
        diff = a.id.localeCompare(b.id);
      }
      return sortDirection === 'asc' ? diff : -diff;
    });
  }, [filteredFindings, sortField, sortDirection, getRepoForFinding]);

  const findingsPagination = usePagination({
    totalItems: sortedFindings.length,
    defaultPageSize: 10,
    pageSizeOptions: [6, 10, 12, 24],
  });
  const pagedFindings = findingsPagination.paginate(sortedFindings);

  // Column header click toggles sort
  const handleSortHeader = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'severity' || field === 'confidence' ? 'desc' : 'asc');
    }
  };

  const hasActiveFilters =
    selectedRepo !== 'all' ||
    selectedRule !== 'all' ||
    selectedSeverity !== 'all' ||
    searchQuery.trim().length > 0;

  const resetAllFilters = () => {
    setSelectedRepo('all');
    setSelectedRule('all');
    setSelectedSeverity('all');
    setSearchInput('');
    setSearchQuery('');
  };

  // Severity counts for current repository context
  const currentSeverityCounts = useMemo(() => {
    const relevant =
      selectedRepo === 'all'
        ? findings
        : findings.filter((f) => getRepoForFinding(f) === selectedRepo);
    return {
      all: relevant.length,
      critical: relevant.filter((f) => f.severity === 'critical').length,
      high: relevant.filter((f) => f.severity === 'high').length,
      medium: relevant.filter((f) => f.severity === 'medium').length,
      low: relevant.filter((f) => f.severity === 'low').length,
    };
  }, [findings, selectedRepo, getRepoForFinding]);

  return (
    <div className="space-y-6 pb-12">
      {/* Title */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-hairline">
        <div>
          <div className="font-mono text-xs text-signal tracking-widest uppercase mb-1">
            VULNERABILITY INVENTORY // CONFIRMED FINDINGS
          </div>
          <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-text-primary">
            Security Findings Workbench
          </h1>
        </div>

        <div className="font-mono text-xs text-text-muted flex items-center gap-3">
          {hasActiveFilters && (
            <button
              onClick={resetAllFilters}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-canvas border border-line hover:border-signal text-text-secondary hover:text-signal transition-colors text-xs"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset Filters</span>
            </button>
          )}
          <span>
            Showing <span className="text-signal font-semibold">{sortedFindings.length}</span> of {findings.length} findings
          </span>
        </div>
      </div>

      {/* Sticky Filters & Sort Toolbar */}
      <div className="sticky top-14 z-30 bg-surface/95 border border-line rounded-lg p-4 font-mono text-xs space-y-3 shadow-lg backdrop-blur-sm">
        <div className="flex flex-col lg:flex-row items-stretch lg:items-center justify-between gap-3">
          {/* Search Box */}
          <div className="relative flex-1 max-w-md">
            <Search className="w-3.5 h-3.5 text-text-muted absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Filter by file path, CWE, rule title, or repository..."
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              className="w-full pl-9 pr-3 py-1.5 bg-canvas border border-line focus:border-signal text-text-primary rounded outline-none placeholder:text-text-muted"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* Target Repository Selector */}
            <div className="flex items-center gap-2">
              <span className="text-text-muted text-[11px] shrink-0">Repository:</span>
              <select
                value={selectedRepo}
                onChange={(e) => {
                  setSelectedRepo(e.target.value);
                  // Reset rule selection if it's no longer present in the selected repo
                  setSelectedRule('all');
                }}
                aria-label="Filter findings by target repository"
                className="px-2.5 py-1.5 bg-canvas border border-line focus:border-signal text-text-primary rounded outline-none text-xs max-w-[210px] truncate"
              >
                <option value="all">All Repositories ({findings.length})</option>
                {availableRepos.map((repo) => {
                  const count = repoFindingCounts[repo] || 0;
                  return (
                    <option key={repo} value={repo}>
                      {formatRepoLabel(repo)} ({count})
                    </option>
                  );
                })}
              </select>
            </div>

            {/* Rule Selector */}
            <div className="flex items-center gap-2">
              <span className="text-text-muted text-[11px] shrink-0">Rule:</span>
              <select
                value={selectedRule}
                onChange={(e) => setSelectedRule(e.target.value)}
                aria-label="Filter findings by AST security rule"
                className="px-2.5 py-1.5 bg-canvas border border-line focus:border-signal text-text-primary rounded outline-none text-xs max-w-[210px] truncate"
              >
                <option value="all">
                  All AST Rules ({uniqueRules.length})
                </option>
                {uniqueRules.map(([rule, count]) => (
                  <option key={rule} value={rule}>
                    {rule} ({count})
                  </option>
                ))}
              </select>
            </div>

            {/* Sort Dropdown */}
            <div className="flex items-center gap-2">
              <span className="text-text-muted text-[11px] shrink-0 flex items-center gap-1">
                <SlidersHorizontal className="w-3 h-3" />
                <span>Sort:</span>
              </span>
              <select
                value={`${sortField}-${sortDirection}`}
                onChange={(e) => {
                  const [field, dir] = e.target.value.split('-') as [SortField, SortDirection];
                  setSortField(field);
                  setSortDirection(dir);
                }}
                aria-label="Sort findings list"
                className="px-2.5 py-1.5 bg-canvas border border-line focus:border-signal text-text-primary rounded outline-none text-xs"
              >
                <option value="severity-desc">Severity (High → Low)</option>
                <option value="severity-asc">Severity (Low → High)</option>
                <option value="rule-asc">Rule ID (A → Z)</option>
                <option value="rule-desc">Rule ID (Z → A)</option>
                <option value="repo-asc">Repository (A → Z)</option>
                <option value="repo-desc">Repository (Z → A)</option>
                <option value="confidence-desc">Confidence (High → Low)</option>
                <option value="confidence-asc">Confidence (Low → High)</option>
                <option value="file-asc">File Path (A → Z)</option>
                <option value="id-asc">Finding ID (A → Z)</option>
              </select>
            </div>
          </div>
        </div>

        {/* Severity Chips & Active Filter Indicator */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-hairline">
          <div className="flex items-center gap-2 overflow-x-auto">
            <span className="text-text-muted text-[11px] shrink-0 mr-1">Severity:</span>
            {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => {
              const count = currentSeverityCounts[sev];
              const isSelected = selectedSeverity === sev;

              return (
                <button
                  key={sev}
                  onClick={() => setSelectedSeverity(sev)}
                  className={`px-2.5 py-1 rounded text-xs transition-colors shrink-0 flex items-center gap-1.5 ${
                    isSelected
                      ? 'bg-signal text-canvas font-semibold shadow-sm'
                      : 'bg-canvas text-text-secondary hover:text-text-primary border border-line'
                  }`}
                >
                  <span className="capitalize">{sev}</span>
                  <span className="text-[10px] opacity-75">({count})</span>
                </button>
              );
            })}
          </div>

          {hasActiveFilters && (
            <div className="text-[11px] text-text-muted flex items-center gap-2">
              <span>Filter active:</span>
              {selectedRepo !== 'all' && (
                <span className="px-1.5 py-0.5 rounded bg-canvas border border-line text-signal">
                  Repo: {formatRepoLabel(selectedRepo)}
                </span>
              )}
              {selectedRule !== 'all' && (
                <span className="px-1.5 py-0.5 rounded bg-canvas border border-line text-signal">
                  Rule: {selectedRule}
                </span>
              )}
              {selectedSeverity !== 'all' && (
                <span className="px-1.5 py-0.5 rounded bg-canvas border border-line text-signal capitalize">
                  {selectedSeverity}
                </span>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Findings Table (Desktop >= 768px) & Stacked Cards (< 768px) */}
      <div className="bg-surface border border-line rounded-lg overflow-hidden shadow-xl">
        {/* Mobile Stacked Cards */}
        <div className="md:hidden divide-y divide-hairline font-mono text-xs">
          {loading ? (
            Array.from({ length: 4 }).map((_, idx) => (
              <div key={`mskel-${idx}`} className="p-4 space-y-2 animate-pulse">
                <div className="h-4 w-44 bg-line rounded" />
                <div className="h-3 w-28 bg-line rounded" />
              </div>
            ))
          ) : sortedFindings.length === 0 ? (
            <div className="p-8 text-center text-text-muted space-y-3">
              <div className="text-sm text-text-secondary font-medium">
                No findings match the selected filter criteria
              </div>
              <button
                onClick={resetAllFilters}
                className="inline-flex items-center gap-1.5 px-3 min-h-[44px] bg-signal text-canvas font-semibold rounded text-xs"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Reset All Filters</span>
              </button>
            </div>
          ) : (
            pagedFindings.map((finding) => {
              const repo = getRepoForFinding(finding);
              return (
                <div
                  key={`m-${finding.id}`}
                  onClick={() => router.push(`/findings/${finding.id}`)}
                  className="p-4 space-y-2.5 cursor-pointer hover:bg-canvas/50 transition-colors"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-text-primary font-semibold text-sm leading-snug">
                      {finding.ruleTitle}
                    </div>
                    <span
                      className={`text-[10px] px-2 py-0.5 rounded uppercase font-semibold shrink-0 ${
                        finding.severity === 'critical'
                          ? 'bg-severity-critical/20 text-severity-critical border border-severity-critical/30'
                          : finding.severity === 'high'
                          ? 'bg-severity-high/20 text-severity-high border border-severity-high/30'
                          : 'bg-severity-medium/20 text-severity-medium border border-severity-medium/30'
                      }`}
                    >
                      {finding.severity}
                    </span>
                  </div>
                  <div className="text-[11px] text-text-muted font-sans line-clamp-2">
                    {finding.explanation}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-text-secondary pt-1">
                    <span className="truncate max-w-[180px]">{formatRepoLabel(repo)}</span>
                    <span className="text-signal font-semibold">
                      {(finding.confidence * 100).toFixed(0)}% · Inspect →
                    </span>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="hidden md:block overflow-x-auto">
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead>
              <tr className="border-b border-hairline bg-canvas/40 text-text-muted text-[11px]">
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('rule')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>FINDING &amp; SUMMARY</span>
                    {sortField === 'rule' ? (
                      sortDirection === 'asc' ? <ArrowUp className="w-3 h-3 text-signal" /> : <ArrowDown className="w-3 h-3 text-signal" />
                    ) : (
                      <ArrowUpDown className="w-3 h-3 opacity-30 hover:opacity-100" />
                    )}
                  </div>
                </th>
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('severity')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>SEVERITY</span>
                    {sortField === 'severity' ? (
                      sortDirection === 'asc' ? <ArrowUp className="w-3 h-3 text-signal" /> : <ArrowDown className="w-3 h-3 text-signal" />
                    ) : (
                      <ArrowUpDown className="w-3 h-3 opacity-30 hover:opacity-100" />
                    )}
                  </div>
                </th>
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('repo')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>REPOSITORY</span>
                    {sortField === 'repo' ? (
                      sortDirection === 'asc' ? <ArrowUp className="w-3 h-3 text-signal" /> : <ArrowDown className="w-3 h-3 text-signal" />
                    ) : (
                      <ArrowUpDown className="w-3 h-3 opacity-30 hover:opacity-100" />
                    )}
                  </div>
                </th>
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('confidence')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>CONFIDENCE</span>
                    {sortField === 'confidence' ? (
                      sortDirection === 'asc' ? <ArrowUp className="w-3 h-3 text-signal" /> : <ArrowDown className="w-3 h-3 text-signal" />
                    ) : (
                      <ArrowUpDown className="w-3 h-3 opacity-30 hover:opacity-100" />
                    )}
                  </div>
                </th>
                <th className="py-3 px-4 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {loading ? (
                Array.from({ length: 6 }).map((_, idx) => (
                  <tr key={`skel-${idx}`} className="h-12 animate-pulse">
                    <td className="py-3.5 px-4"><div className="h-4 w-48 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-16 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-28 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-12 bg-line rounded" /></td>
                    <td className="py-3.5 px-4 text-right"><div className="h-4 w-12 bg-line rounded ml-auto" /></td>
                  </tr>
                ))
              ) : sortedFindings.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-12 text-center text-text-muted">
                    <div className="max-w-md mx-auto space-y-3">
                      <Filter className="w-8 h-8 mx-auto opacity-40 text-text-muted" />
                      <div className="text-sm text-text-secondary font-medium">
                        No findings match the selected filter criteria
                      </div>
                      <p className="text-[11px] text-text-muted">
                        Try resetting repository or rule filters to view all detected findings.
                      </p>
                      <button
                        onClick={resetAllFilters}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-signal text-canvas font-semibold rounded text-xs hover:bg-signal/90 transition-colors"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>Reset All Filters</span>
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                pagedFindings.map((finding) => (
                  <FindingRow
                    key={finding.id}
                    finding={finding}
                    repo={getRepoForFinding(finding)}
                    formatRepoLabel={formatRepoLabel}
                    onSelect={(id) => {
                      const nav = () => router.push(`/findings/${id}`);
                      const doc = document as Document & { startViewTransition?: (cb: () => void) => void };
                      if (typeof doc.startViewTransition === 'function' && !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
                        doc.startViewTransition(nav);
                      } else {
                        nav();
                      }
                    }}
                    onFilterRepo={(repo) => {
                      setSelectedRepo(repo);
                      setSelectedRule('all');
                    }}
                  />
                ))
              )}
            </tbody>
          </table>
        </div>
        <div className="px-4 pb-4">
          <Pagination
            currentPage={findingsPagination.currentPage}
            totalPages={findingsPagination.totalPages}
            totalItems={findingsPagination.totalItems}
            pageSize={findingsPagination.pageSize}
            pageSizeOptions={findingsPagination.pageSizeOptions}
            onPageChange={findingsPagination.setPage}
            onPageSizeChange={findingsPagination.setPageSize}
            itemLabel="findings"
          />
        </div>
      </div>
    </div>
  );
}
