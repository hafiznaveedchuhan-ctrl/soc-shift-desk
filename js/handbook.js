// Searches the bundled copy of the public ai-soc-handbook (data/handbook.json) in the browser.
// The page and the action bridge both use this module, so both answer the same way.
const STOP = new Set("a an and are as at be by can do does for from has have how i in is it its me of on or that the this to was what when where which who why will with you your".split(" "));

/**
 * Keyword search over the handbook's sections, scored like BM25.
 */
export class Handbook {
  static URL = new URL("../data/handbook.json", import.meta.url).href;
  static loaded = null;

  /**
   * Load the handbook once.
   *
   * :return: A promise of {source, pages, sections}.
   */
  static async load() {
    if (!Handbook.loaded) {
      Handbook.loaded = (async () => {
        const response = await fetch(Handbook.URL);
        if (!response.ok) {
          throw new Error(`The handbook file answered ${response.status}.`);
        }
        return Handbook.index(await response.json());
      })();
      Handbook.loaded.catch(() => { Handbook.loaded = null; });
    }
    return Handbook.loaded;
  }

  /**
   * Build the search index from the handbook data.
   *
   * :param data: The parsed handbook.json.
   * :return: The data with a flat list of indexed sections.
   */
  static index(data) {
    const sections = [];
    for (const page of data.pages) {
      for (const section of page.sections) {
        const terms = Handbook.terms(`${section.heading} ${page.stable_id.replace(/[/_-]/g, " ")} ${section.text}`);
        const tf = new Map();
        for (const t of terms) tf.set(t, (tf.get(t) || 0) + 1);
        sections.push({ page, section, tf, length: terms.length });
      }
    }
    const df = new Map();
    for (const s of sections) for (const t of s.tf.keys()) df.set(t, (df.get(t) || 0) + 1);
    const avg = sections.reduce((a, s) => a + s.length, 0) / Math.max(1, sections.length);
    return { source: data.source, pages: data.pages, sections, df, avg };
  }

  /**
   * Split text into lower-case search terms.
   *
   * :param text: Any text.
   * :return: The terms, without stop words.
   */
  static terms(text) {
    return String(text).toLowerCase().match(/[a-z0-9][a-z0-9.]*[a-z0-9]|[a-z0-9]/g)?.filter((t) => !STOP.has(t)) || [];
  }

  /**
   * Search the handbook.
   *
   * :param query: The question or keywords, such as "event 4625 logon type 3".
   * :param k: How many hits to return, 1 to 8.
   * :return: A promise of {query, hits, page_count, source}. Each hit has stable_id,
   *   title, heading, snippet and source_url.
   */
  static async search(query, k = 5) {
    const index = await Handbook.load();
    const q = [...new Set(Handbook.terms(query))];
    const n = index.sections.length;
    const scored = [];
    for (const s of index.sections) {
      let score = 0;
      for (const t of q) {
        const f = s.tf.get(t);
        if (!f) continue;
        const idf = Math.log(1 + (n - index.df.get(t) + 0.5) / (index.df.get(t) + 0.5));
        score += idf * (f * 2.2) / (f + 1.2 * (0.25 + 0.75 * s.length / index.avg));
      }
      if (score > 0) scored.push({ s, score });
    }
    scored.sort((a, b) => b.score - a.score);
    const hits = [];
    const seen = new Set();
    for (const { s, score } of scored) {
      const key = `${s.page.stable_id}|${s.section.heading}`;
      if (seen.has(key)) continue;
      seen.add(key);
      hits.push({
        stable_id: s.page.stable_id,
        title: s.page.title,
        heading: s.section.heading,
        snippet: s.section.text.slice(0, 600),
        source_url: s.page.sources[0]?.url || "",
        score: Math.round(score * 100) / 100,
      });
      if (hits.length >= Math.min(8, Math.max(1, k))) break;
    }
    return { query, hits, page_count: index.pages.length, source: index.source };
  }
}
