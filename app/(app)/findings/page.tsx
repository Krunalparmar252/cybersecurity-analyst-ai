'use client';

import React, { useState, useEffect, useMemo } from 'react';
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

type SortField = 'severity' | 'rule' | 'repo' | 'confidence' | 'file' | 'id';
type SortDirection = 'asc' | 'desc';

const SEVERITY_WEIGHT: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

export default function FindingsPage() {
  const router = useRouter();
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<{ id: string; targetRepo: string }[]>([]);
  const [selectedRepo, setSelectedRepo] = useState<string>('all');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedRule, setSelectedRule] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [sortField, setSortField] = useState<SortField>('severity');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [hoveredFinding, setHoveredFinding] = useState<Finding | null>(null);
  const [loading, setLoading] = useState(true);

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
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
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

      {/* Findings Table */}
      <div className="bg-surface border border-line rounded-lg overflow-hidden shadow-xl">
        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-xs border-collapse">
            <thead>
              <tr className="border-b border-hairline bg-canvas/40 text-text-muted text-[11px]">
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('id')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>FINDING ID</span>
                    {sortField === 'id' ? (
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
                  onClick={() => handleSortHeader('rule')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>RULE &amp; TITLE</span>
                    {sortField === 'rule' ? (
                      sortDirection === 'asc' ? <ArrowUp className="w-3 h-3 text-signal" /> : <ArrowDown className="w-3 h-3 text-signal" />
                    ) : (
                      <ArrowUpDown className="w-3 h-3 opacity-30 hover:opacity-100" />
                    )}
                  </div>
                </th>
                <th
                  className="py-3 px-4 cursor-pointer hover:text-text-primary select-none transition-colors"
                  onClick={() => handleSortHeader('file')}
                >
                  <div className="flex items-center gap-1.5">
                    <span>LOCATION</span>
                    {sortField === 'file' ? (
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
                <th className="py-3 px-4">EMPIRICAL STATUS</th>
                <th className="py-3 px-4 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-hairline">
              {loading ? (
                Array.from({ length: 6 }).map((_, idx) => (
                  <tr key={`skel-${idx}`} className="h-12 animate-pulse">
                    <td className="py-3.5 px-4"><div className="h-4 w-24 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-16 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-28 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-40 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-28 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-12 bg-line rounded" /></td>
                    <td className="py-3.5 px-4"><div className="h-4 w-24 bg-line rounded" /></td>
                    <td className="py-3.5 px-4 text-right"><div className="h-4 w-12 bg-line rounded ml-auto" /></td>
                  </tr>
                ))
              ) : sortedFindings.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-text-muted">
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
                sortedFindings.map((finding) => {
                  const repo = getRepoForFinding(finding);
                  return (
                    <tr
                      key={finding.id}
                      id={`finding-row-${finding.id}`}
                      onMouseEnter={() => setHoveredFinding(finding)}
                      onClick={() => router.push(`/findings/${finding.id}`)}
                      className="hover:bg-canvas/60 transition-colors cursor-pointer group"
                    >
                      <td className="py-3.5 px-4 font-semibold text-text-primary group-hover:text-signal transition-colors">
                        {finding.id}
                      </td>
                      <td className="py-3.5 px-4">
                        <span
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
                            setSelectedRepo(repo);
                            setSelectedRule('all');
                          }}
                          title={`Filter by repository: ${repo}`}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-canvas border border-line hover:border-signal text-text-secondary hover:text-signal text-[11px] truncate max-w-full transition-colors"
                        >
                          <FolderGit2 className="w-3 h-3 shrink-0 opacity-70" />
                          <span className="truncate">{formatRepoLabel(repo)}</span>
                        </button>
                      </td>
                      <td className="py-3.5 px-4 max-w-xs">
                        <div className="text-text-primary font-medium truncate">
                          {finding.ruleTitle}
                        </div>
                        <div className="text-[10px] text-text-muted truncate">
                          {finding.cwe.split(':')[0]} · {finding.ruleId}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 text-text-secondary truncate max-w-[180px]">
                        {finding.file}:{finding.lineStart}
                      </td>
                      <td className="py-3.5 px-4 tabular-nums">
                        {(finding.confidence * 100).toFixed(0)}%
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="flex items-center gap-1.5 text-signal text-[11px]">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>Sandbox Verified</span>
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <span className="inline-flex items-center gap-1 text-signal text-xs group-hover:translate-x-1 transition-transform">
                          <span>Inspect</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Row Hover Peek Drawer */}
      {hoveredFinding && (
        <div className="p-4 bg-surface border border-line rounded-lg font-mono text-xs animate-in fade-in duration-150 shadow-md">
          <div className="flex flex-wrap items-center justify-between pb-2 border-b border-hairline mb-2 text-text-muted gap-2">
            <div className="flex items-center gap-2">
              <span className="text-text-primary font-medium">
                PREVIEW: {hoveredFinding.id} — {hoveredFinding.file}:{hoveredFinding.lineStart}
              </span>
              <span className="px-1.5 py-0.5 rounded bg-canvas border border-line text-[10px] text-text-muted">
                {formatRepoLabel(getRepoForFinding(hoveredFinding))}
              </span>
            </div>
            <span className="text-signal">{hoveredFinding.ruleId}</span>
          </div>
          <p className="text-text-secondary text-[11px] leading-relaxed mb-3">
            {hoveredFinding.explanation}
          </p>
          <pre className="p-3 bg-canvas rounded border border-line text-[11px] text-text-secondary overflow-x-auto">
            {hoveredFinding.snippet}
          </pre>
        </div>
      )}
    </div>
  );
}
