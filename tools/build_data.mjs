// Builds data/handbook.json and data/alerts.json for the SOC Shift Desk from the public
// ai-soc-handbook and the made-up eval alerts of ai-soc-worker.
import fs from "node:fs";
import path from "node:path";
const HB = "/home/user/omega/ai-soc-handbook/knowledge";
const AL = "/home/user/omega/ai-soc-worker/backend/evals/data/alerts";
const OUT = process.argv[2] || new URL("../data", import.meta.url).pathname;
function walk(d) { return fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]); }
const pages = [];
for (const f of walk(HB).filter((f) => f.endsWith(".md")).sort()) {
  const rel = path.relative(HB, f).replace(/\.md$/, "");
  if (rel.endsWith("index") ) continue;
  const raw = fs.readFileSync(f, "utf8");
  const m = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(raw);
  if (!m) continue;
  const fm = m[1], body = m[2];
  const title = (/^title:\s*"?(.*?)"?\s*$/m.exec(fm) || [])[1] || rel;
  const description = (/^description:\s*(.*)$/m.exec(fm) || [])[1] || "";
  const status = (/^status:\s*(\S+)/m.exec(fm) || [])[1] || "";
  if (status && status !== "stable") continue;
  const sources = [...fm.matchAll(/title:\s*"?(.*?)"?\n\s*resource:\s*(\S+)/g)].map((s) => ({ title: s[1], url: s[2] }));
  // Split the body into sections by ## heading.
  const sections = [];
  let heading = title, buf = [];
  const flush = () => { const text = buf.join("\n").replace(/<!--[\s\S]*?-->/g, "").replace(/\n{3,}/g, "\n\n").trim(); if (text.length > 40) sections.push({ heading, text: text.slice(0, 1800) }); buf = []; };
  for (const line of body.split("\n")) {
    const h = /^##+\s+(.*)/.exec(line);
    if (h) { flush(); heading = `${title} > ${h[1].trim()}`; } else buf.push(line);
  }
  flush();
  pages.push({ stable_id: `knowledge/${rel}`, title, description, sources: sources.slice(0, 4), sections });
}
fs.writeFileSync(path.join(OUT, "handbook.json"), JSON.stringify({ source: "https://github.com/hafiznaveedchuhan-ctrl/ai-soc-handbook", pages }));
const pick = ["EV-A001","EV-A002","EV-A003","EV-A005","EV-A007","EV-A010","EV-A013","EV-A017","EV-A021","EV-A025","EV-A030","EV-A033"];
const alerts = pick.filter((id) => fs.existsSync(path.join(AL, `${id}.json`))).map((id) => JSON.parse(fs.readFileSync(path.join(AL, `${id}.json`), "utf8")));
fs.writeFileSync(path.join(OUT, "alerts.json"), JSON.stringify({ note: "Made-up lab alerts. No real people, hosts or addresses.", alerts }, null, 1));
console.log(pages.length, "pages", pages.reduce((a, p) => a + p.sections.length, 0), "sections", alerts.length, "alerts");
