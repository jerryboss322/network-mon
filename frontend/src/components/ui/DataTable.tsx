import type { HTMLAttributes, ReactNode } from "react";
import { useCallback, useMemo, useState } from "react";
import { cn } from "@/lib/cn";

export interface Column<T> {
  key: string;
  label: string;
  sortable?: boolean;
  render?: (value: unknown, row: Record<string, unknown>) => ReactNode;
}

export interface DataTableProps<T extends Record<string, unknown>> {
  columns: Column<T>[];
  data: T[];
  pageSize?: number;
  className?: string;
}

/** Sortable, paginated table with striped rows and a fixed header row. */
export function DataTable<T extends Record<string, unknown>>({
  columns,
  data,
  pageSize = 25,
  className,
}: DataTableProps<T>) {
  const [sortKey, setSortKey] = useState<string | null>(null);
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  const sorted = useMemo(() => {
    if (!sortKey) return data;
    const dir = sortDir === "asc" ? 1 : -1;
    return [...data].sort((a, b) => {
      const av = a[sortKey];
      const bv = b[sortKey];
      if (av == null) return 1;
      if (bv == null) return -1;
      if (av < bv) return -1 * dir;
      if (av > bv) return 1 * dir;
      return 0;
    });
  }, [data, sortKey, sortDir]);

  const pageCount = Math.max(1, Math.ceil(sorted.length / pageSize));
  const [page, setPage] = useState(1);
  const start = (page - 1) * pageSize;
  const pageData = sorted.slice(start, start + pageSize);

  return (
    <div className={cn("np-panel overflow-auto", className)}>
      <table className="w-full text-sm divide-y divide-line/70">
        <thead>
          <tr className="bg-raised text-xs text-muted">
            {columns.map((col) => (
              <th
                key={col.key}
                onClick={col.sortable ? () => handleSort(col.key) : undefined}
                className={cn(
                  "px-4 py-3 text-left cursor-pointer select-none",
                  col.sortable && "hover:bg-raised/60 transition",
                  sortKey === col.key && "text-accent",
                )}
              >
                <div className="flex items-center gap-1">
                  {col.label}
                  {col.sortable &&
                    (sortKey === col.key ? (sortDir === "asc" ? " ▲" : " ▼") : "")}
                </div>
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-line/60">
          {pageData.map((row) => (
            <tr key={String(row.id ?? row[columns[0]?.key ?? "id"])} className="hover:bg-raised/50 transition">
              {columns.map((col) => (
                <td key={col.key} className="px-4 py-3 text-text/90 truncate max-w-[300px]">
                  {col.render ? col.render(row[col.key], row) : String(row[col.key] ?? "-")}
                </td>
              ))}
            </tr>
          ))}
          {pageData.length === 0 && (
            <tr>
              <td colSpan={columns.length} className="px-4 py-8 text-center text-xs text-muted">
                No data in this window
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {pageCount > 1 && (
        <div className="flex items-center justify-between border-t border-line px-4 py-3 text-xs text-muted">
          <span>Showing {start + 1}-{Math.min(start + pageSize, sorted.length)} of {sorted.length}</span>
          <div className="flex gap-1">
            <button
              disabled={page === 1}
              className="h-8 px-2 rounded-control disabled:opacity-50 hover:bg-raised/60"
              onClick={() => setPage(page - 1)}
            >
              Prev
            </button>
            <button
              disabled={page >= pageCount}
              className="h-8 px-2 rounded-control disabled:opacity-50 hover:bg-raised/60"
              onClick={() => setPage(page + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );

  function handleSort(key: string) {
    if (sortKey === key) {
      setSortDir(sortDir === "asc" ? "desc" : "asc");
    } else {
      setSortKey(key);
      setSortDir("asc");
    }
  }
}
