// Registers the SOC Shift Desk's operations with the agent runtime. Only the names in
// agent-manifest.json "actions.agentTools" become model tools, called website_<name>.
// Every action wraps a method on App.page, which the page's own buttons and forms use too.
import { App, VERDICTS, SEVERITIES } from "./script.js";
import { Handbook } from "./js/handbook.js";
import { maskPreview } from "./js/desk.js";

const ID = { type: "string", minLength: 1, maxLength: 40, description: "An alert_id from website_get_desk_state, such as EV-A001 or PASTE-001." };

/**
 * The desk's actions for its own page.
 */
class SiteActions {
  /**
   * Register every action.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(SiteActions.stateAction());
    actions.register(SiteActions.alertAction());
    actions.register(SiteActions.searchAction());
    actions.register(SiteActions.maskAction());
    actions.register(SiteActions.pasteAction());
    actions.register(SiteActions.noteAction());
    actions.register(SiteActions.decideAction());
  }

  static stateAction() {
    return {
      name: "get_desk_state",
      description: "Read the shift: today's date, the desk version, the alert queue (masked, one line per alert with its status), saved triage notes with the guard's result, the case log of decisions and which handbook pages were found this shift. Call it first in each turn that needs the queue, a note or the version: the analyst can also use the page. Changes nothing.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static alertAction() {
    return {
      name: "get_alert",
      description: "Read one alert in full, masked: rule, MITRE ids, decoder, event fields and the log line, plus ip_context, which says if each IP token is public, private or special. Users, hosts, IPs and emails are tokens such as <USER-1>; never ask for or guess the raw values. Changes nothing.",
      effect: "read",
      inputSchema: { type: "object", additionalProperties: false, required: ["alert_id"], properties: { alert_id: ID } },
      execute: (args) => App.page.desk.getAlert(args.alert_id),
    };
  }

  static searchAction() {
    return {
      name: "search_handbook",
      description: "Search the public AI SOC Handbook (148 approved pages: Windows events, Linux auth, Wazuh rules, MITRE ATT&CK techniques, false positives, playbooks, how to write a triage note). Returns hits with stable_id, heading, snippet and source_url. A triage note may cite only a stable_id returned here in this shift. Search with the event id, rule and technique words, such as \"4625 logon type 3 failed logon\". Changes nothing on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["query"],
        properties: {
          query: { type: "string", minLength: 2, maxLength: 200, description: "Search words, such as an event id, a rule description or a MITRE id." },
          k: { type: "integer", minimum: 1, maximum: 8, description: "How many hits, 5 if left out." },
        },
      },
      execute: async (args) => App.page.desk.rememberHits(await Handbook.search(args.query, args.k || 5)),
    };
  }

  static maskAction() {
    return {
      name: "mask_preview",
      description: "Mask a short log line or alert text and return it with tokens in place of users, hosts, IPs and emails, the kind of each IP, and how many raw values are left. Use it only for text that a calling site's agent already holds; for the analyst's own data, ask them to paste it in the page's paste box and call website_add_pasted_alert. Changes nothing.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: { text: { type: "string", minLength: 1, maxLength: 4000, description: "The log line or alert text to mask." } },
      },
      execute: (args) => maskPreview(args.text),
    };
  }

  static pasteAction() {
    return {
      name: "add_pasted_alert",
      description: "Add what the analyst pasted in the page's paste box (a Wazuh alert as JSON, or a log line) to the queue, masked in the browser. Call it only when the analyst asks to add or triage their own alert. Returns the new alert_id and the masked alert, or ok false with the reason (for example an empty box). The raw text never reaches you.",
      effect: "write",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.addPastedAlert(),
    };
  }

  static noteAction() {
    return {
      name: "save_triage_note",
      description: "Save a triage note for one alert. A deterministic guard checks it and returns status accepted or blocked with its problems; a blocked note is kept so the analyst sees why. Before calling it: read the alert with website_get_alert and search the handbook with website_search_handbook. Rules: write only masked tokens; every evidence item needs a fact and its source field (such as full_log or data.win.eventdata.logonType); MITRE ids must be in the alert or a handbook hit; citations must be stable_ids returned by a search; a verdict other than needs_info, or escalate true, needs at least one citation; never say you or the AI blocked, disabled or reset anything. If blocked, fix each problem and save again, at most twice. The analyst, not you, records the final decision.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["alert_id", "verdict_suggestion", "severity", "confidence", "summary", "evidence", "citations", "escalate"],
        properties: {
          alert_id: ID,
          verdict_suggestion: { type: "string", enum: VERDICTS, description: "TP real malicious, benign_TP real but expected, FP harmless, needs_info not enough to say." },
          severity: { type: "string", enum: SEVERITIES, description: "How bad it would be if real." },
          confidence: { type: "number", minimum: 0, maximum: 1, description: "Your confidence in the verdict, 0 to 1." },
          summary: { type: "string", minLength: 1, maxLength: 1200, description: "Two or three sentences, masked tokens only." },
          evidence: {
            type: "array",
            minItems: 1,
            maxItems: 10,
            description: "Facts from the alert, each with where it is in the alert.",
            items: {
              type: "object",
              additionalProperties: false,
              required: ["fact", "source"],
              properties: {
                fact: { type: "string", minLength: 1, maxLength: 300, description: "One fact, masked." },
                source: { type: "string", minLength: 1, maxLength: 120, description: "The alert field it comes from, such as full_log or rule.description." },
              },
            },
          },
          mitre_ids: { type: "array", maxItems: 6, items: { type: "string", minLength: 5, maxLength: 9 }, description: "MITRE ATT&CK ids, such as T1110." },
          citations: { type: "array", maxItems: 6, items: { type: "string", minLength: 10, maxLength: 120 }, description: "Handbook stable_ids returned by website_search_handbook, such as knowledge/windows-events/event-4625." },
          escalate: { type: "boolean", description: "Whether the analyst should escalate it." },
          next_steps: { type: "array", maxItems: 6, items: { type: "string", maxLength: 200 }, description: "What a person should check or do next. Steps for a person, not things you did." },
        },
      },
      execute: (args) => App.page.saveNote(args),
    };
  }

  static decideAction() {
    return {
      name: "record_decision",
      description: "Record the analyst's final verdict for one alert in the hash-chained case log. It cannot be undone. Call it only when the analyst tells you their verdict; never choose it yourself. The alert needs a note that passed the guard. In the turn you call it, first call website_get_desk_state and use its version as expectedVersion (or the version a website_save_triage_note result returned after it). The browser asks the analyst to confirm.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["alert_id", "decision", "expectedVersion"],
        properties: {
          alert_id: ID,
          decision: { type: "string", enum: VERDICTS, description: "The verdict the analyst gave." },
          expectedVersion: { type: "integer", minimum: 0, description: "The latest desk version in this turn." },
        },
      },
      execute: (args) => App.page.recordDecision(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
