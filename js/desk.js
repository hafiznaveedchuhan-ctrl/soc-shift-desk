// The SOC Shift Desk's rules, with no page code: the alert queue, masking, the triage note
// guard and the hash-chained case log. The page (script.js), its actions (site-actions.js),
// the confirmation dialog (site.js), the action bridge and the tests all use this class.
import { MaskMap, maskAlert, maskText, classifyIp, findUnmaskedPii, unmask } from "./masking.js";
import { reviewNote } from "./review.js";

export const VERDICTS = ["TP", "benign_TP", "FP", "needs_info"];
export const SEVERITIES = ["Low", "Medium", "High", "Critical"];
export const VERDICT_WORDS = {
  TP: "True positive: real malicious activity",
  benign_TP: "Benign true positive: real, but expected and allowed",
  FP: "False positive: the rule fired on something harmless",
  needs_info: "Needs more information before a verdict",
};
const MAX_ALERTS = 40;
const MAX_PASTE = 20000;

/**
 * One analyst's shift: a queue of alerts, the masked view the AI may read, draft triage
 * notes checked by a deterministic guard, and the decisions only a person records.
 *
 * Raw values (users, hosts, IPs, emails) live only in this object's MaskMap. Every method
 * that an agent can reach returns the masked view. Refusals return {ok: false, reason,
 * field} and change nothing.
 */
export class Desk {
  /**
   * :param alerts: The alerts to start the shift with, as Wazuh alert objects.
   * :param options: {now: a function returning a Date}, for tests.
   */
  constructor(alerts = [], options = {}) {
    this.now = options.now || (() => new Date());
    this.map = new MaskMap();
    this.items = new Map();
    this.order = [];
    this.searched = new Map();
    this.log = [];
    this.version = 0;
    this.pasteCount = 0;
    this.lastCheck = null;
    for (const alert of alerts) {
      this.enqueue(alert, "lab sample");
    }
  }

  /**
   * Mask one alert with the shift's MaskMap and put it in the queue.
   *
   * :param alert: A Wazuh alert object with an id.
   * :param origin: Where it came from, such as "lab sample" or "pasted by the analyst".
   * :return: The queue entry.
   */
  enqueue(alert, origin) {
    const masked = maskAlert(alert, this.map);
    const entry = {
      alert,
      masked,
      origin,
      added_at: this.now().toISOString(),
      draft: null,
      decision: null,
    };
    this.items.set(alert.id, entry);
    this.order.push(alert.id);
    return entry;
  }

  /**
   * The ids of the alerts in the queue, in queue order.
   *
   * :return: A list of alert ids.
   */
  ids() {
    return [...this.order];
  }

  /**
   * Today's date and the time, for the model, which has no clock.
   *
   * :return: {iso, readable}.
   */
  today() {
    const d = this.now();
    return {
      date: d.toISOString().slice(0, 10),
      readable: d.toUTCString().replace(" GMT", " UTC"),
    };
  }

  /**
   * The status word for one queue entry.
   *
   * :param entry: A queue entry.
   * :return: "decided", "note accepted", "note blocked" or "new".
   */
  static status(entry) {
    if (entry.decision) return "decided";
    if (entry.draft) return entry.draft.status === "accepted" ? "note accepted" : "note blocked";
    return "new";
  }

  /**
   * One line for each queued alert, masked.
   *
   * :param entry: A queue entry.
   * :return: The summary the agent and the queue table show.
   */
  static summary(entry) {
    const a = entry.masked.payload;
    return {
      alert_id: a.id,
      time: a.timestamp || "",
      rule_id: String(a.rule?.id ?? ""),
      level: a.rule?.level ?? null,
      description: a.rule?.description || "",
      mitre_ids: a.rule?.mitre?.id || [],
      what_happened: typeof a.full_log === "string" ? a.full_log.slice(0, 300) : "",
      origin: entry.origin,
      status: Desk.status(entry),
    };
  }

  /**
   * The whole desk as the agent may see it: masked, with no raw values.
   *
   * :return: Plain JSON data.
   */
  getState() {
    const queue = this.order.map((id) => Desk.summary(this.items.get(id)));
    const drafts = this.order
      .map((id) => this.items.get(id))
      .filter((e) => e.draft)
      .map((e) => ({ alert_id: e.alert.id, status: e.draft.status, problems: e.draft.problems, note: e.draft.note }));
    return {
      today: this.today(),
      version: this.version,
      counts: {
        in_queue: queue.length,
        new: queue.filter((q) => q.status === "new").length,
        note_accepted: queue.filter((q) => q.status === "note accepted").length,
        note_blocked: queue.filter((q) => q.status === "note blocked").length,
        decided: queue.filter((q) => q.status === "decided").length,
      },
      queue,
      drafts,
      case_log: this.log.map((e) => ({ ...e })),
      case_log_check: this.lastCheck,
      handbook_pages_cited_this_shift: [...this.searched.keys()],
      privacy: "Users, hosts, IP addresses and emails appear as tokens such as <USER-1>. The raw values stay in this page and are shown only to the analyst.",
    };
  }

  /**
   * The masked alert for one queue entry.
   *
   * :param id: The alert id.
   * :return: {ok: true, alert_id, masked_alert, ip_context, dropped_fields}, or a refusal.
   */
  getAlert(id) {
    const entry = this.items.get(id);
    if (!entry) return { ok: false, reason: `There is no alert ${id} in the queue.`, field: "alert_id" };
    return {
      ok: true,
      alert_id: id,
      status: Desk.status(entry),
      masked_alert: entry.masked.payload,
      ip_context: entry.masked.ipContext,
      dropped_fields: entry.masked.droppedFields,
      ip_note: "ip_context says what kind of address each IP token is: public, private <range> or special <kind>. Only public addresses are worth a reputation check.",
    };
  }

  /**
   * Remember the handbook hits a search returned, so the guard accepts only citations
   * that were really found.
   *
   * :param result: The result of Handbook.search.
   * :return: The same result.
   */
  rememberHits(result) {
    for (const hit of result.hits) {
      if (!this.searched.has(hit.stable_id)) this.searched.set(hit.stable_id, hit);
    }
    return result;
  }

  /**
   * Add an alert the analyst pasted: a Wazuh alert as JSON, or a raw log line.
   *
   * :param text: The pasted text.
   * :return: {ok: true, alert_id, masked_alert, ip_context} or a refusal.
   */
  addPasted(text) {
    const raw = String(text ?? "").trim();
    if (!raw) return { ok: false, reason: "The paste box is empty. Paste a Wazuh alert (JSON) or a log line first.", field: "paste" };
    if (raw.length > MAX_PASTE) return { ok: false, reason: `The paste is longer than ${MAX_PASTE} characters.`, field: "paste" };
    if (this.order.length >= MAX_ALERTS) return { ok: false, reason: `The queue already holds ${MAX_ALERTS} alerts.`, field: "paste" };
    let alert;
    if (raw.startsWith("{")) {
      try {
        alert = JSON.parse(raw);
      } catch {
        return { ok: false, reason: "The paste starts with { but is not valid JSON.", field: "paste" };
      }
      if (!alert || typeof alert !== "object" || Array.isArray(alert)) {
        return { ok: false, reason: "The JSON is not one alert object.", field: "paste" };
      }
    } else {
      alert = { rule: { id: "manual", level: 0, description: "Log line pasted by the analyst" }, full_log: raw };
    }
    this.pasteCount += 1;
    const id = `PASTE-${String(this.pasteCount).padStart(3, "0")}`;
    alert = { ...alert, id, original_id: alert.id === undefined ? undefined : String(alert.id), timestamp: alert.timestamp || this.now().toISOString() };
    if (alert.original_id === undefined) delete alert.original_id;
    if (!alert.rule || typeof alert.rule !== "object") alert.rule = { id: "manual", level: 0, description: "Pasted alert with no rule" };
    this.enqueue(alert, "pasted by the analyst");
    this.version += 1;
    return { ok: true, version: this.version, ...this.getAlert(id) };
  }

  /**
   * Save a triage note for one alert, after the guard checks it. A blocked note is
   * kept too, with its problems, so the analyst sees why.
   *
   * :param args: alert_id, verdict_suggestion, severity, confidence, summary, evidence,
   *   mitre_ids, citations, escalate, next_steps.
   * :return: {ok: true, status, problems, note, version} or a refusal.
   */
  saveNote(args) {
    const entry = this.items.get(args.alert_id);
    if (!entry) return { ok: false, reason: `There is no alert ${args.alert_id} in the queue.`, field: "alert_id" };
    if (entry.decision) return { ok: false, reason: `Alert ${args.alert_id} is already decided. A decided case is not changed.`, field: "alert_id" };
    const note = {
      alert_id: entry.alert.id,
      rule_id: String(entry.alert.rule?.id ?? ""),
      summary: String(args.summary ?? "").trim(),
      evidence: (args.evidence || []).map((e) => ({ fact: String(e.fact ?? "").trim(), source: String(e.source ?? "").trim() })),
      mitre_ids: [...new Set(args.mitre_ids || [])],
      citations: [...new Set(args.citations || [])],
      verdict_suggestion: args.verdict_suggestion,
      severity: args.severity,
      confidence: args.confidence,
      escalate: args.escalate,
      next_steps: (args.next_steps || []).map((s) => String(s).trim()).filter(Boolean),
      final_decision_by: "human",
    };
    const review = reviewNote({
      draft: note,
      handbook: { hits: [...this.searched.values()] },
      alert: entry.masked.payload,
    });
    entry.draft = { status: review.status, problems: review.problems, note: review.note, saved_at: this.now().toISOString() };
    this.version += 1;
    return {
      ok: true,
      alert_id: note.alert_id,
      status: review.status,
      problems: review.problems,
      note: review.note,
      version: this.version,
      next: review.status === "accepted"
        ? "The note passed the guard. Only the analyst can record the final decision."
        : "The guard blocked the note. Fix each problem and save it again.",
    };
  }

  /**
   * Check, without changing anything, whether a decision can be recorded.
   *
   * :param args: alert_id, decision, expectedVersion.
   * :return: {ok: true, entry, details} or a refusal.
   */
  checkDecision(args) {
    const entry = this.items.get(args.alert_id);
    if (!entry) return { ok: false, reason: `There is no alert ${args.alert_id} in the queue.`, field: "alert_id" };
    if (entry.decision) return { ok: false, reason: `Alert ${args.alert_id} is already decided.`, field: "alert_id" };
    if (!VERDICTS.includes(args.decision)) return { ok: false, reason: `Decision must be one of ${VERDICTS.join(", ")}.`, field: "decision" };
    if (!entry.draft) return { ok: false, reason: `Alert ${args.alert_id} has no triage note yet. Save a note that passes the guard first.`, field: "alert_id" };
    if (entry.draft.status !== "accepted") {
      return { ok: false, reason: `The note for ${args.alert_id} is blocked by the guard: ${entry.draft.problems.join("; ")}.`, field: "alert_id" };
    }
    if (args.expectedVersion !== this.version) {
      return { ok: false, reason: `The desk changed since version ${args.expectedVersion}; it is now version ${this.version}. Read the desk again.`, field: "expectedVersion" };
    }
    const note = entry.draft.note;
    return {
      ok: true,
      entry,
      details: {
        "Alert": `${entry.alert.id}: ${entry.masked.payload.rule?.description || ""}`,
        "Your decision": `${args.decision} (${VERDICT_WORDS[args.decision]})`,
        "AI suggested": `${note.verdict_suggestion}, ${note.severity}, confidence ${note.confidence}`,
        "Escalate": note.escalate ? "Yes" : "No",
        "Handbook citations": note.citations.length ? note.citations.join(", ") : "none",
        "Summary": note.summary,
      },
    };
  }

  /**
   * Record the analyst's final decision in the hash-chained case log.
   *
   * :param args: alert_id, decision, expectedVersion.
   * :return: A promise of {ok: true, entry, version} or a refusal.
   */
  async recordDecision(args) {
    const check = this.checkDecision(args);
    if (!check.ok) return check;
    const note = check.entry.draft.note;
    const prev = this.log.length ? this.log[this.log.length - 1].hash : "0".repeat(64);
    const body = {
      seq: this.log.length + 1,
      alert_id: check.entry.alert.id,
      rule_id: note.rule_id,
      decision: args.decision,
      ai_suggestion: note.verdict_suggestion,
      agreed_with_ai: args.decision === note.verdict_suggestion,
      severity: note.severity,
      escalate: note.escalate,
      citations: note.citations,
      decided_by: "human analyst",
      decided_at: this.now().toISOString(),
      prev_hash: prev,
    };
    const hash = await Desk.sha256(Desk.canonical(body));
    const record = { ...body, hash };
    this.log.push(record);
    check.entry.decision = record;
    this.version += 1;
    this.lastCheck = null;
    return { ok: true, entry: record, version: this.version };
  }

  /**
   * Recompute every hash in the case log.
   *
   * :return: A promise of {ok, entries, message}.
   */
  async verifyLog() {
    let prev = "0".repeat(64);
    for (const record of this.log) {
      const { hash, ...body } = record;
      if (body.prev_hash !== prev || (await Desk.sha256(Desk.canonical(body))) !== hash) {
        this.lastCheck = { ok: false, entries: this.log.length, message: `The chain breaks at entry ${record.seq}: it was changed after it was recorded.` };
        return this.lastCheck;
      }
      prev = hash;
    }
    this.lastCheck = { ok: true, entries: this.log.length, message: `All ${this.log.length} entries match their hashes.` };
    return this.lastCheck;
  }

  /**
   * Show what tampering does: change one field of a copy of the log and check the copy.
   * The real log is not touched.
   *
   * :return: A promise of {ok, message}.
   */
  async tamperDemo() {
    if (!this.log.length) return { ok: false, message: "Record a decision first, then try to tamper with a copy of the log." };
    const copy = this.log.map((r) => ({ ...r }));
    const last = copy[copy.length - 1];
    last.decision = last.decision === "FP" ? "TP" : "FP";
    let prev = "0".repeat(64);
    for (const record of copy) {
      const { hash, ...body } = record;
      if (body.prev_hash !== prev || (await Desk.sha256(Desk.canonical(body))) !== hash) {
        return { ok: true, message: `Changed entry ${record.seq} of a copy from ${this.log[record.seq - 1].decision} to ${record.decision}: its hash no longer matches, so the chain breaks there. The real log is untouched.` };
      }
      prev = hash;
    }
    return { ok: false, message: "The copy still verified, which should not happen." };
  }

  /**
   * The raw view of a value, for the analyst's own screen only.
   *
   * :param text: Masked text.
   * :return: The text with tokens replaced by raw values.
   */
  unmaskForAnalyst(text) {
    return unmask(text, this.map);
  }

  /**
   * JSON with sorted keys, so a record always hashes the same way.
   *
   * :param value: Any JSON value.
   * :return: The canonical JSON text.
   */
  static canonical(value) {
    if (Array.isArray(value)) return `[${value.map(Desk.canonical).join(",")}]`;
    if (value && typeof value === "object") {
      return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${Desk.canonical(value[k])}`).join(",")}}`;
    }
    return JSON.stringify(value);
  }

  /**
   * SHA-256 of a text, as hex.
   *
   * :param text: The text.
   * :return: A promise of the hex digest.
   */
  static async sha256(text) {
    const bytes = new TextEncoder().encode(text);
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
}

/**
 * Mask any text with a fresh map, for callers that share no queue, such as another site's
 * agent through the bridge.
 *
 * :param text: A log line or alert text.
 * :return: {masked_text, tokens, ip_context, unmasked_left}.
 */
export function maskPreview(text) {
  const map = new MaskMap();
  const masked = maskText(String(text ?? "").slice(0, MAX_PASTE), map);
  const ip_context = Object.fromEntries(map.tokens("IP").map((t) => [t, classifyIp(map.valueOf(t))]));
  return {
    masked_text: masked,
    tokens: map.tokens().length,
    ip_context,
    unmasked_left: findUnmaskedPii(masked).length,
    note: "Raw values were replaced by tokens in this browser. They are not returned.",
  };
}
