'use client';

import React, { useMemo } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';

interface PaginationProps {
  currentPage: number;
  totalPages: number;
  totalItems: number;
  pageSize: number;
  pageSizeOptions?: number[];
  onPageChange: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  itemLabel?: string;
}

function buildPageTokens(current: number, total: number): (number | 'ellipsis')[] {
  if (total <= 7) {
    return Array.from({ length: total }, (_, i) => i + 1);
  }
  const tokens: (number | 'ellipsis')[] = [1];
  if (current > 3) tokens.push('ellipsis');

  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  for (let p = start; p <= end; p++) {
    tokens.push(p);
  }

  if (current < total - 2) tokens.push('ellipsis');
  tokens.push(total);
  return tokens;
}

export default function Pagination({
  currentPage,
  totalPages,
  totalItems,
  pageSize,
  pageSizeOptions = [6, 12, 24],
  onPageChange,
  onPageSizeChange,
  itemLabel = 'items',
}: PaginationProps) {
  const tokens = useMemo(
    () => buildPageTokens(currentPage, totalPages),
    [currentPage, totalPages]
  );

  if (totalItems === 0) return null;

  const startItem = (currentPage - 1) * pageSize + 1;
  const endItem = Math.min(currentPage * pageSize, totalItems);

  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-4 border-t border-hairline font-mono text-xs text-text-secondary">
      <div className="flex items-center gap-3">
        <span>
          Showing <span className="text-text-primary font-semibold">{startItem}</span>–
          <span className="text-text-primary font-semibold">{endItem}</span> of{' '}
          <span className="text-text-primary font-semibold">{totalItems}</span> {itemLabel}
        </span>

        {onPageSizeChange && (
          <label className="flex items-center gap-1.5 text-text-muted">
            <span>Show</span>
            <select
              aria-label="Items per page"
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              className="bg-canvas/70 border border-line rounded px-2 py-1 text-text-primary text-xs focus:outline-none focus:border-signal"
            >
              {pageSizeOptions.map((opt) => (
                <option key={opt} value={opt}>
                  {opt}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>

      <nav aria-label="Pagination" className="flex items-center gap-1">
        <button
          type="button"
          onClick={() => onPageChange(currentPage - 1)}
          disabled={currentPage <= 1}
          aria-label="Previous page"
          className="inline-flex items-center justify-center w-8 h-8 rounded border border-line bg-surface/60 text-text-secondary hover:text-text-primary hover:border-line-strong disabled:opacity-35 disabled:pointer-events-none transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>

        {tokens.map((tok, idx) =>
          tok === 'ellipsis' ? (
            <span key={`el-${idx}`} className="px-2 text-text-muted select-none">
              …
            </span>
          ) : (
            <button
              key={tok}
              type="button"
              onClick={() => onPageChange(tok)}
              aria-current={tok === currentPage ? 'page' : undefined}
              aria-label={`Page ${tok}`}
              className={`inline-flex items-center justify-center min-w-[32px] h-8 px-2 rounded border transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal ${
                tok === currentPage
                  ? 'bg-signal/15 border-signal/40 text-signal font-semibold'
                  : 'bg-surface/60 border-line text-text-secondary hover:text-text-primary hover:border-line-strong'
              }`}
            >
              {tok}
            </button>
          )
        )}

        <button
          type="button"
          onClick={() => onPageChange(currentPage + 1)}
          disabled={currentPage >= totalPages}
          aria-label="Next page"
          className="inline-flex items-center justify-center w-8 h-8 rounded border border-line bg-surface/60 text-text-secondary hover:text-text-primary hover:border-line-strong disabled:opacity-35 disabled:pointer-events-none transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-signal"
        >
          <ChevronRight className="w-4 h-4" />
        </button>
      </nav>
    </div>
  );
}
