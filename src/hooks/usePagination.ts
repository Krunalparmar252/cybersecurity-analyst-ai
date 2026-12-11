'use client';

import { useCallback, useMemo } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';

export interface UsePaginationOptions {
  totalItems: number;
  defaultPageSize: number;
  pageSizeOptions?: number[];
  paramName?: string;
}

export interface UsePaginationResult {
  currentPage: number;
  pageSize: number;
  totalPages: number;
  totalItems: number;
  startIndex: number;
  endIndex: number;
  pageSizeOptions: number[];
  setPage: (page: number) => void;
  setPageSize: (size: number) => void;
  paginate: <T>(items: T[]) => T[];
}

export function usePagination({
  totalItems,
  defaultPageSize,
  pageSizeOptions = [6, 12, 24],
  paramName = 'page',
}: UsePaginationOptions): UsePaginationResult {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();

  const normalizedOptions = useMemo(() => {
    const merged = Array.from(new Set([defaultPageSize, ...pageSizeOptions]));
    return merged.sort((a, b) => a - b);
  }, [defaultPageSize, pageSizeOptions]);

  const rawSize = Number(searchParams.get('size'));
  const pageSize =
    Number.isFinite(rawSize) && rawSize > 0 && normalizedOptions.includes(rawSize)
      ? rawSize
      : defaultPageSize;

  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));

  const rawPage = Number(searchParams.get(paramName));
  const currentPage =
    Number.isFinite(rawPage) && rawPage >= 1
      ? Math.min(Math.floor(rawPage), totalPages)
      : 1;

  const updateParams = useCallback(
    (updates: Record<string, string | null>) => {
      const params = new URLSearchParams(searchParams.toString());
      for (const [k, v] of Object.entries(updates)) {
        if (v === null) {
          params.delete(k);
        } else {
          params.set(k, v);
        }
      }
      const qs = params.toString();
      router.push(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
    },
    [pathname, router, searchParams]
  );

  const setPage = useCallback(
    (page: number) => {
      const clamped = Math.max(1, Math.min(Math.floor(page), totalPages));
      updateParams({ [paramName]: clamped === 1 ? null : String(clamped) });
    },
    [paramName, totalPages, updateParams]
  );

  const setPageSize = useCallback(
    (size: number) => {
      updateParams({
        size: size === defaultPageSize ? null : String(size),
        [paramName]: null,
      });
    },
    [defaultPageSize, paramName, updateParams]
  );

  const startIndex = (currentPage - 1) * pageSize;
  const endIndex = Math.min(startIndex + pageSize, totalItems);

  const paginate = useCallback(
    <T,>(items: T[]): T[] => items.slice(startIndex, startIndex + pageSize),
    [startIndex, pageSize]
  );

  return {
    currentPage,
    pageSize,
    totalPages,
    totalItems,
    startIndex,
    endIndex,
    pageSizeOptions: normalizedOptions,
    setPage,
    setPageSize,
    paginate,
  };
}
