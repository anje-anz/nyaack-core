export function isSitemapDocumentUrl(raw: string): boolean {
  try {
    const path = new URL(raw).pathname.toLowerCase()
    if (path.endsWith(".gz")) return false
    return path.includes("sitemap") && (path.endsWith(".xml") || path.endsWith(".txt") || /sitemap/i.test(path))
  } catch {
    return false
  }
}
