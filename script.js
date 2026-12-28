// The SOC Shift Desk page: the alert queue, the alert view, the handbook search, the
// triage note form and the case log. The page's own buttons and forms, and the assistant
// (site-actions.js and site.js), call the same methods on App.page.
import { Desk, VERDICTS, SEVERITIES, VERDICT_WORDS } from "./js/desk.js";
import { Handbook } from "./js/handbook.js";

/**
 * Runs the page. One instance, App.page, exists per page. Operations refuse by returning
 * {ok: false, reason, field} and change nothing then. Focus moves and form resets stay in
 * the page's own handlers.
 */
export class App {
  static page = null;
  static ALERTS_URL = new URL("./data/alerts.json", import.meta.url).href;

  /**
   * :param alerts: The lab sample alerts to start the shift with.
   */
  constructor(alerts) {
    this.desk = new Desk(alerts);
    this.selected = this.desk.ids()[0] || null;
    this.showRaw = false;
    this.lastSearch = null;
  }

  /**
   * Load the sample alerts and create App.page.
   *
   * :return: A promise of the page object.
   */
  static async start() {
    let alerts = [];
    try {
      const response = await fetch(App.ALERTS_URL);
      alerts = (await response.json()).alerts;
    } catch (error) {
      console.error("Could not load the sample alerts", error);
    }
    App.page = new App(alerts);
    App.page.bind();
    App.page.render();
    return App.page;
  }

  // ---- operations shared by the page and the assistant ------------------------------------

  /** The desk, masked. */
  getState() {
    return this.desk.getState();
  }

  /** The alert ids in the queue. */
  alertIds() {
    return this.desk.ids();
  }

  /**
   * One alert, masked, and select it on the page.
   *
   * :param id: The alert id.
   * :return: The masked alert or a refusal.
   */
  openAlert(id) {
    const result = this.desk.getAlert(id);
    if (result.ok) {
      this.selected = id;
      this.render();
    }
    return result;
  }

  /**
   * Search the handbook and show the hits on the page.
   *
   * :param query: The search words.
   * :param k: How many hits.
   * :return: A promise of the hits.
   */
  async searchHandbook(query, k = 5) {
    const q = String(query ?? "").trim();
    if (q.length < 2) return { ok: false, reason: "Give at least two characters to search for.", field: "query" };
    const result = this.desk.rememberHits(await Handbook.search(q, k));
    this.lastSearch = result;
    this.render();
    return { ok: true, ...result };
  }

  /**
   * Add what the analyst pasted in the paste box to the queue, masked.
   *
   * :return: The masked alert or a refusal.
   */
  addPastedAlert() {
    const text = document.querySelector("#paste-box")?.value || "";
    const result = this.desk.addPasted(text);
    if (result.ok) {
      this.selected = result.alert_id;
      this.render();
    }
    return result;
  }

  /**
   * Save a triage note through the guard and show it.
   *
   * :param args: The note fields.
   * :return: The guard's result or a refusal.
   */
  saveNote(args) {
    const result = this.desk.saveNote(args);
    if (result.ok) {
      this.selected = args.alert_id;
      this.render();
    }
    return result;
  }

  /** Read-only check for the decision dialog. */
  checkDecision(args) {
    return this.desk.checkDecision(args);
  }

  /**
   * Record the analyst's final decision.
   *
   * :param args: alert_id, decision, expectedVersion.
   * :return: A promise of the log entry or a refusal.
   */
  async recordDecision(args) {
    const result = await this.desk.recordDecision(args);
    if (result.ok) {
      this.selected = args.alert_id;
      this.render();
    }
    return result;
  }

  /**
   * Recompute the case log's hash chain and show the result.
   *
   * :return: A promise of the check result.
   */
  async verifyLog() {
    const result = await this.desk.verifyLog();
    this.render();
    return result;
  }

  // ---- page wiring ---------------------------------------------------------------------------

  /** Connect the page's own buttons and forms. */
  bind() {
    const on = (sel, ev, fn) => document.querySelector(sel)?.addEventListener(ev, fn);
    on("#queue-body", "click", (e) => {
      const row = e.target.closest("[data-alert]");
      if (row) this.openAlert(row.dataset.alert);
    });
    on("#raw-toggle", "change", (e) => {
      this.showRaw = e.target.checked;
      this.render();
    });
    on("#search-form", "submit", async (e) => {
      e.preventDefault();
      const input = document.querySelector("#search-query");
      const result = await this.searchHandbook(input.value, 5);
      document.querySelector("#search-error").textContent = result.ok ? "" : result.reason;
    });
    on("#paste-form", "submit", (e) => {
      e.preventDefault();
      const result = this.addPastedAlert();
      const err = document.querySelector("#paste-error");
      err.textContent = result.ok ? `Added ${result.alert_id}, masked.` : result.reason;
      if (result.ok) document.querySelector("#paste-box").value = "";
    });
    on("#note-form", "submit", (e) => {
      e.preventDefault();
      const f = e.target;
      const evidence = f.evidence.value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
        const i = l.lastIndexOf("|");
        return i > 0 ? { fact: l.slice(0, i).trim(), source: l.slice(i + 1).trim() } : { fact: l, source: "" };
      });
      const list = (v) => v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
      const result = this.saveNote({
        alert_id: this.selected,
        verdict_suggestion: f.verdict.value,
        severity: f.severity.value,
        confidence: Number(f.confidence.value),
        summary: f.summary.value,
        evidence,
        mitre_ids: list(f.mitre.value),
        citations: list(f.citations.value),
        escalate: f.escalate.checked,
        next_steps: f.next.value.split("\n"),
      });
      document.querySelector("#note-error").textContent = result.ok ? "" : result.reason;
    });
    on("#decide-form", "submit", async (e) => {
      e.preventDefault();
      const decision = e.target.decision.value;
      const args = { alert_id: this.selected, decision, expectedVersion: this.desk.version };
      const check = this.checkDecision(args);
      const err = document.querySelector("#decide-error");
      if (!check.ok) {
        err.textContent = check.reason;
        return;
      }
      const ok = window.confirm(`Record ${decision} for ${this.selected}? Entries in the case log cannot be changed.`);
      if (!ok) return;
      const result = await this.recordDecision(args);
      err.textContent = result.ok ? `Recorded as entry ${result.entry.seq}.` : result.reason;
    });
    on("#verify-log", "click", () => this.verifyLog());
    on("#tamper-demo", "click", async () => {
      const r = await this.desk.tamperDemo();
      const el = document.querySelector("#log-check");
      el.textContent = r.message;
      el.dataset.state = r.ok ? "broken" : "";
    });
    on("#search-hits", "click", (e) => {
      const b = e.target.closest("[data-cite]");
      if (!b) return;
      const field = document.querySelector("#note-form [name=citations]");
      const have = field.value.split(/[\s,]+/).filter(Boolean);
      if (!have.includes(b.dataset.cite)) field.value = [...have, b.dataset.cite].join(", ");
      b.textContent = "Added";
    });
  }

  /**
   * The severity band of a Wazuh rule level.
   *
   * :param level: The rule level, 0 to 15.
   * :return: critical, high, medium or low.
   */
  static band(level) {
    if (level >= 12) return "critical";
    if (level >= 10) return "high";
    if (level >= 7) return "medium";
    return "low";
  }

  /**
   * Put text into an element, with each mask token as a highlighted span.
   *
   * :param el: The element.
   * :param text: Masked text, or the raw view.
   * :param raw: Whether the text is the analyst's raw view.
   */
  static paintTokens(el, text, raw) {
    if (!el) return;
    const parts = [];
    const re = /<(IP|USER|HOST|EMAIL)-\d+>/g;
    let last = 0;
    for (const m of text.matchAll(re)) {
      parts.push(document.createTextNode(text.slice(last, m.index)));
      const span = document.createElement("span");
      span.className = `tok tok-${m[1].toLowerCase()}`;
      span.textContent = m[0];
      parts.push(span);
      last = m.index + m[0].length;
    }
    parts.push(document.createTextNode(text.slice(last)));
    el.replaceChildren(...parts);
    el.dataset.raw = raw ? "yes" : "no";
  }

  /** The guard's rules, each with words that appear in its problem messages. */
  static GUARD_RULES = [
    ["Alert and rule ids match", /alert_id|rule_id/],
    ["Summary is there", /summary/],
    ["Every fact has a source", /evidence/],
    ["MITRE ids are in the alert or a hit", /MITRE/],
    ["Citations were returned by a search", /citation .* (was not returned|is not a KSOR)/],
    ["A verdict stands on a citation", /without a handbook citation/],
    ["Verdict, severity, confidence are valid", /verdict .* is not allowed|severity|confidence|escalate/],
    ["A person makes the final decision", /final_decision_by/],
    ["No raw IP or email left", /unmasked/],
    ["Never claims the AI took an action", /claims the AI/],
  ];

  /** Show the whole desk. Safe to call when the page lacks a panel. */
  render() {
    if (typeof document === "undefined") return;
    const state = this.desk.getState();
    const set = (sel, text) => {
      const el = document.querySelector(sel);
      if (el) el.textContent = text;
    };
    const view = (text) => (this.showRaw ? this.desk.unmaskForAnalyst(text) : text);
    set("#count-queue", state.counts.in_queue);
    set("#count-new", state.counts.new);
    set("#count-accepted", state.counts.note_accepted);
    set("#count-decided", state.counts.decided);

    const body = document.querySelector("#queue-body");
    if (body) {
      body.replaceChildren(...state.queue.map((q) => {
        const tr = document.createElement("tr");
        tr.dataset.alert = q.alert_id;
        if (q.alert_id === this.selected) tr.className = "selected";
        for (const [cls, text] of [["id", q.alert_id], ["lvl", q.level ?? ""], ["desc", q.description], ["mitre", q.mitre_ids.join(" ")], ["status", q.status]]) {
          const td = document.createElement("td");
          td.className = cls;
          if (cls === "lvl") {
            const pill = document.createElement("span");
            pill.className = `sev sev-${App.band(Number(q.level) || 0)}`;
            pill.textContent = `${text} ${App.band(Number(q.level) || 0)}`;
            td.append(pill);
          } else {
            td.textContent = text;
          }
          if (cls === "status") td.dataset.status = q.status;
          tr.append(td);
        }
        tr.tabIndex = 0;
        tr.addEventListener("keydown", (e) => {
          if (e.key === "Enter") this.openAlert(q.alert_id);
        });
        return tr;
      }));
    }

    const alert = this.selected ? this.desk.getAlert(this.selected) : null;
    set("#alert-title", alert?.ok ? `${alert.alert_id} · ${alert.masked_alert.rule?.description || ""}` : "No alert selected");
    App.paintTokens(document.querySelector("#alert-json"), alert?.ok ? view(JSON.stringify(alert.masked_alert, null, 2)) : "", this.showRaw);
    set("#alert-ips", alert?.ok ? Object.entries(alert.ip_context).map(([t, c]) => `${view(t)}: ${c}`).join("\n") || "No IP addresses." : "");
    set("#raw-label", this.showRaw ? "Showing raw values (only on your screen)" : "Showing the masked view the AI reads");

    const entry = this.selected ? this.desk.items.get(this.selected) : null;
    const draft = entry?.draft;
    set("#note-status", draft ? `Guard: ${draft.status.toUpperCase()}` : "No note yet");
    const status = document.querySelector("#note-status");
    if (status) status.dataset.status = draft?.status || "none";
    const checks = document.querySelector("#guard-checks");
    if (checks) {
      const problems = draft?.problems || [];
      checks.replaceChildren(...App.GUARD_RULES.map(([label, re]) => {
        const li = document.createElement("li");
        const hit = problems.filter((p) => re.test(p));
        li.dataset.state = !draft ? "waiting" : hit.length ? "fail" : "pass";
        li.textContent = hit.length ? `${label}: ${hit.join("; ")}` : label;
        return li;
      }));
    }
    App.paintTokens(document.querySelector("#note-json"), draft ? view(JSON.stringify(draft.note, null, 2)) : "", this.showRaw);
    const stepper = document.querySelector("#stepper");
    if (stepper && entry) {
      const steps = [
        ["Masked", true],
        ["Researched", this.desk.searched.size > 0],
        ["Note drafted", Boolean(draft)],
        ["Guard passed", draft?.status === "accepted"],
        ["Decided by a person", Boolean(entry.decision)],
      ];
      stepper.replaceChildren(...steps.map(([label, done]) => Object.assign(document.createElement("li"), { textContent: label, className: done ? "done" : "" })));
    }
    set("#decision-line", entry?.decision ? `Decided: ${entry.decision.decision} by a human analyst at ${entry.decision.decided_at} (log entry ${entry.decision.seq}).` : "Not decided yet.");

    const hits = document.querySelector("#search-hits");
    if (hits && this.lastSearch) {
      hits.replaceChildren(...this.lastSearch.hits.map((h) => {
        const li = document.createElement("li");
        const b = document.createElement("strong");
        b.textContent = h.heading;
        const code = document.createElement("code");
        code.textContent = h.stable_id;
        const p = document.createElement("p");
        p.textContent = `${h.snippet.slice(0, 260)}…`;
        const cite = document.createElement("button");
        cite.type = "button";
        cite.className = "ghost small";
        cite.dataset.cite = h.stable_id;
        cite.textContent = "Cite in my note";
        li.append(b, document.createTextNode(" "), code, p, cite);
        return li;
      }));
    }

    const log = document.querySelector("#log-body");
    if (log) {
      log.replaceChildren(...state.case_log.map((r) => {
        const tr = document.createElement("tr");
        for (const text of [r.seq, r.alert_id, r.decision, r.agreed_with_ai ? "yes" : "no", r.decided_at.slice(11, 19), `${r.hash.slice(0, 12)}…`]) {
          const td = document.createElement("td");
          td.textContent = text;
          tr.append(td);
        }
        return tr;
      }));
    }
    const chain = document.querySelector("#log-check");
    if (chain && state.case_log_check) {
      chain.textContent = state.case_log_check.message;
      chain.dataset.state = state.case_log_check.ok ? "ok" : "broken";
    }
  }
}

export { VERDICTS, SEVERITIES, VERDICT_WORDS };

if (typeof window !== "undefined") {
  await App.start();
}
