// The reads this site shares with other agent sites, through its action bridge. They run
// in a hidden frame on this site's origin, which has no page and no visitor queue, so they
// share only public knowledge: the handbook search and a masking preview.
import { Handbook } from "../js/handbook.js";
import { maskPreview } from "../js/desk.js";

/**
 * Shares two reads with every site. Both return only public facts or masked text.
 */
class BridgeActions {
  static EVERY_SITE = ["*"];

  /**
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register({
      name: "search_handbook",
      description: "Search the public AI SOC Handbook (148 approved pages: Windows events, Linux auth, Wazuh rules, MITRE ATT&CK techniques, false positives, playbooks, triage notes). Returns hits with stable_id, heading, snippet and source_url. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["query"],
        properties: {
          query: { type: "string", minLength: 2, maxLength: 200, description: "Search words, such as an event id, a rule description or a MITRE id." },
          k: { type: "integer", minimum: 1, maximum: 8, description: "How many hits, 5 if left out." },
        },
      },
      execute: (args) => Handbook.search(args.query, args.k || 5),
    });
    actions.register({
      name: "mask_preview",
      description: "Mask a short log line or alert text: users, hosts, IPs and emails become tokens such as <IP-1>, with the kind of each IP (public, private or special). The raw values are not returned. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: { text: { type: "string", minLength: 1, maxLength: 4000, description: "The log line or alert text to mask." } },
      },
      execute: (args) => maskPreview(args.text),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
