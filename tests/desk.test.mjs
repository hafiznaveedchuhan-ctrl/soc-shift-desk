// Tests of the SOC Shift Desk's rules, with no browser. Run: node --test "tests/*.test.mjs"
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { Desk, maskPreview, VERDICTS } from "../js/desk.js";
import { Handbook } from "../js/handbook.js";

const here = new URL("..", import.meta.url);
const { alerts } = JSON.parse(fs.readFileSync(new URL("data/alerts.json", here), "utf8"));
const handbookData = JSON.parse(fs.readFileSync(new URL("data/handbook.json", here), "utf8"));
Handbook.loaded = Promise.resolve(Handbook.index(handbookData));
const fixed = () => new Date("2026-12-28T10:00:00Z");
const RAW = ["203.0.113.45", "alice", "lab-ws01", "10.10.20.15", "LAB-KALI"];

function goodNote(desk, hits) {
  return {
    alert_id: "EV-A001",
    verdict_suggestion: "needs_info",
    severity: "Medium",
    confidence: 0.6,
    summary: "8 failed network logons for <HOST-3>\\<USER-1> from <IP-2> in 4 minutes.",
    evidence: [{ fact: "8 failed network logons in 4 minutes", source: "full_log" }],
    mitre_ids: ["T1110"],
    citations: [hits.hits[0].stable_id],
    escalate: false,
    next_steps: ["Ask the account owner if they mistyped their password."],
  };
}

test("the desk and every alert the agent reads hold no raw value", () => {
  const desk = new Desk(alerts, { now: fixed });
  const text = JSON.stringify(desk.getState()) + desk.ids().map((id) => JSON.stringify(desk.getAlert(id))).join("");
  for (const raw of RAW) assert.equal(text.toLowerCase().includes(raw.toLowerCase()), false, raw);
  assert.equal(desk.getState().counts.in_queue, 12);
});

test("the analyst's own screen can unmask a token", () => {
  const desk = new Desk(alerts, { now: fixed });
  const a = desk.getAlert("EV-A001");
  assert.match(desk.unmaskForAnalyst(JSON.stringify(a.masked_alert)), /203\.0\.113\.45/);
});

test("handbook search finds the 4625 page", async () => {
  const r = await Handbook.search("event 4625 failed logon logon type 3", 5);
  assert.ok(r.hits.some((h) => h.stable_id === "knowledge/windows-events/event-4625"));
  assert.equal(r.page_count, 148);
});

test("the guard accepts a sourced, cited note and blocks a bad one", async () => {
  const desk = new Desk(alerts, { now: fixed });
  const hits = desk.rememberHits(await Handbook.search("4625 failed logon", 3));
  const ok = desk.saveNote(goodNote(desk, hits));
  assert.equal(ok.status, "accepted", ok.problems.join("; "));
  const bad = desk.saveNote({
    ...goodNote(desk, hits),
    verdict_suggestion: "TP",
    citations: ["knowledge/made-up/page"],
    mitre_ids: ["T1059"],
    summary: "We blocked 203.0.113.45 already.",
  });
  assert.equal(bad.status, "blocked");
  const p = bad.problems.join("\n");
  assert.match(p, /was not returned by the handbook search/);
  assert.match(p, /T1059 is not in the alert/);
  assert.match(p, /unmasked IP/);
  assert.match(p, /claims the AI took an action/);
});

test("a decision needs an accepted note and the current version, and chains", async () => {
  const desk = new Desk(alerts, { now: fixed });
  assert.equal(desk.checkDecision({ alert_id: "EV-A001", decision: "TP", expectedVersion: 0 }).ok, false);
  const hits = desk.rememberHits(await Handbook.search("4625 failed logon", 3));
  desk.saveNote(goodNote(desk, hits));
  const stale = await desk.recordDecision({ alert_id: "EV-A001", decision: "TP", expectedVersion: desk.version - 1 });
  assert.equal(stale.ok, false);
  assert.equal(desk.log.length, 0);
  const done = await desk.recordDecision({ alert_id: "EV-A001", decision: "TP", expectedVersion: desk.version });
  assert.equal(done.ok, true);
  assert.equal(done.entry.decided_by, "human analyst");
  assert.equal(done.entry.agreed_with_ai, false);
  const again = await desk.recordDecision({ alert_id: "EV-A001", decision: "FP", expectedVersion: desk.version });
  assert.equal(again.ok, false);
  assert.equal(desk.saveNote(goodNote(desk, hits)).ok, false);
  assert.equal((await desk.verifyLog()).ok, true);
  desk.log[0].decision = "FP";
  assert.equal((await desk.verifyLog()).ok, false);
});

test("a pasted log line is masked and queued; bad pastes are refused", () => {
  const desk = new Desk([], { now: fixed });
  assert.equal(desk.addPasted("").ok, false);
  assert.equal(desk.addPasted("{not json").ok, false);
  const r = desk.addPasted("Dec 28 sshd[812]: Failed password for root from 198.51.100.7 port 51522 ssh2 user@corp.com");
  assert.equal(r.ok, true);
  assert.equal(r.alert_id, "PASTE-001");
  const t = JSON.stringify(r);
  assert.equal(t.includes("198.51.100.7"), false);
  assert.equal(t.includes("user@corp.com"), false);
  assert.equal(desk.version, 1);
});

test("mask_preview returns tokens and IP kinds, never raw values", () => {
  const r = maskPreview("login from 8.8.8.8 and 10.0.0.5 by bob@example.org");
  assert.equal(r.masked_text.includes("8.8.8.8"), false);
  assert.deepEqual(Object.values(r.ip_context).sort(), ["private 10.0.0.0/8", "public"]);
  assert.equal(r.unmasked_left, 0);
});

test("every verdict the action schema allows is known to the desk", () => {
  assert.deepEqual(VERDICTS, ["TP", "benign_TP", "FP", "needs_info"]);
});
