export default function AppLoading() {
  return (
    <div className="space-y-8 md:space-y-12 pb-14 animate-pulse">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-hairline">
        <div className="space-y-2">
          <div className="h-7 w-56 bg-surface-subtle rounded" />
          <div className="h-4 w-40 bg-surface-subtle rounded" />
        </div>
        <div className="flex gap-3">
          <div className="h-9 w-28 bg-surface-subtle rounded" />
          <div className="h-9 w-32 bg-surface-subtle rounded" />
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="p-5 sm:p-6 bg-surface border border-line rounded-lg h-32 space-y-3">
            <div className="h-3 w-24 bg-surface-subtle rounded" />
            <div className="h-8 w-20 bg-surface-subtle rounded" />
            <div className="h-3 w-32 bg-surface-subtle rounded" />
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-surface border border-line rounded-lg p-5 h-80" />
        <div className="lg:col-span-5 bg-surface border border-line rounded-lg p-5 h-80" />
      </div>
    </div>
  );
}
