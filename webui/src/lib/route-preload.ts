// Page code is split per route. Fetching it when the pointer or the focus
// reaches a link means the page is there by the time of the click.

const importers = new Map<string, () => Promise<unknown>>();

export function registerRoutePreload(path: string, importer: () => Promise<unknown>) {
  importers.set(path, importer);
}

export function preloadRoute(path: string) {
  const importer = importers.get(path);
  if (!importer) return;
  importers.delete(path);
  // A failure here is not shown: the click tries again and handles it.
  importer().catch(() => importers.set(path, importer));
}
