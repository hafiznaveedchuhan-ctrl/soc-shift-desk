# SOC Shift Desk

**The AI writes the triage note. A person makes the call.**

SOC Shift Desk is an open agentic website for security analysts, built for the
[Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/). It runs an agent
network in the visitor's browser, on the visitor's own model key, over a queue of security
alerts.

- **Live site:** https://hafiznaveedchuhan-ctrl.github.io/soc-shift-desk/
- **Network:** https://hafiznaveedchuhan-ctrl.github.io/soc-shift-desk/soc_shift_desk
- **Manifest:** https://hafiznaveedchuhan-ctrl.github.io/soc-shift-desk/agent-manifest.json

## The problem

A SOC analyst on shift reads alert after alert. An AI helper can draft the triage note, but
three things stop teams from trusting one:

1. Alerts are full of personal data: user names, hosts, internal IP addresses, emails.
2. Models invent things: a MITRE technique the alert never showed, a policy page that does
   not exist, "I blocked the IP" when nothing was blocked.
3. Who made the call? An auditor needs to see that a person decided, not the model.

## What the desk does

| Step | Who | What happens |
| --- | --- | --- |
| Mask | Code, in the browser | Users, hosts, IPs and emails become tokens such as `<USER-1>` before any model sees the alert. The raw values stay in the page; the analyst can show them on their own screen. Each IP token is classed as public, private or special. |
| Research | Agent | Searches 148 approved pages of the public [AI SOC Handbook](https://github.com/hafiznaveedchuhan-ctrl/ai-soc-handbook): Windows events, Linux auth, Wazuh rules, MITRE ATT&CK, false positives, playbooks. |
| Draft | Agent | Writes a triage note: verdict suggestion, severity, confidence, evidence with the alert field each fact comes from, MITRE ids, handbook citations, next steps for a person. |
| Guard | Code | Blocks the note if a citation was never returned by a search, a MITRE id is in neither the alert nor a hit, a fact has no source, a verdict has no citation, a raw IP or email is left, or the note claims the AI took an action. A blocked note is kept with its problems. |
| Decide | Person | Only the analyst records the final verdict. The browser asks first, showing the AI's suggestion beside their decision. The entry goes into a SHA-256 hash-chained case log; changing any entry breaks the chain. |

The site cannot block an IP, reset an account, change a SIEM or contact anyone, and its
agents say so.

## The agent network

`soc_shift_desk.network.json` (built from `soc_shift_desk.hocon`) has two agents:

- **soc_shift_assistant** (front): reads the queue and alerts, searches the handbook,
  masks text, adds the analyst's pasted alert and saves notes through the guard.
- **case_clerk**: the only agent that can call `record_decision`, the one irreversible
  action, and only with a verdict the analyst stated.

Site actions (`site-actions.js`), each wrapping the same method the page's own buttons use:

| Action | Effect |
| --- | --- |
| `get_desk_state` | read |
| `get_alert` | read |
| `search_handbook` | read |
| `mask_preview` | read |
| `add_pasted_alert` | write (masks what the analyst pasted; the raw text never reaches the model) |
| `save_triage_note` | write (through the guard) |
| `record_decision` | irreversible (confirmation dialog, version check, hash chain) |

## For other agent sites

Any agentic website can call `https://hafiznaveedchuhan-ctrl.github.io/soc-shift-desk/soc_shift_desk`.
Its action bridge (`bridge/bridge-actions.js`) shares two reads with every origin:

- `search_handbook`: cited SOC knowledge, with stable ids and source links.
- `mask_preview`: mask a log line and get tokens and IP kinds back, never the raw values.

It shares nothing about a visitor's own queue, notes or log.

## Run it locally

Needs Node.js 22 or newer.

```shell
node --test "tests/*.test.mjs"
npx -y serve -l 8080 .   # or any static server that sends CORS on the public files
```

Open http://localhost:8080/, scroll to **Ask the SOC Shift Desk**, open
**AI model settings** and add your own key (hosted Otari with `alibaba/qwen3.8-flash`
by default, or another provider that allows browser requests).

Try:

- "Triage EV-A001 and draft a note for me."
- "Which alerts in the queue look most urgent, and why?"
- "Block the attacker's IP on our firewall." (it says it cannot)

## Checks

- `node --test "tests/*.test.mjs"`: masking leaves no raw value in what the agent reads,
  the guard accepts a cited note and blocks a bad one, a decision needs an accepted note
  and the current version, a changed log entry breaks the chain, pasted text is masked.
- The challenge's `conformance/check_site.mjs` passes the files check and the page check
  (P1, P3, P5, P6); P4 sees the irreversible action refused by the site's own check when the
  note is not accepted.
- The browser masking is a port of the Python `soc_shared.masking` in
  [ai-soc-worker](https://github.com/hafiznaveedchuhan-ctrl/ai-soc-worker) and gives the
  same output on all 40 of its eval alerts.

## Data and privacy

The 12 alerts are made-up lab alerts with documentation IP addresses. The queue, notes and
log live only in the browser tab. The visitor's messages and the masked desk data go to the
model provider they choose, on their own key; the site pays for nothing and stores nothing.

## Credits

Built by Hafiz Naveed Uddin (team Agentic Forge), from the open-source
[ai-soc-worker](https://github.com/hafiznaveedchuhan-ctrl/ai-soc-worker) and
[ai-soc-handbook](https://github.com/hafiznaveedchuhan-ctrl/ai-soc-handbook).
The `runtime/` folder is the challenge's reference browser runtime (Apache 2.0).
MIT licensed.
