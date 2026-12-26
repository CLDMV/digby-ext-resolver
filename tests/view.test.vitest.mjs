/**
 * @fileoverview What status shows to whom (design 11.2).
 */

import { describe, expect, it } from "vitest";
import { view, viewer } from "../src/lib/view.mjs";

const PRIVATE = "10.0.10.1";
const FULL = {
	mode: "forward",
	ready: true,
	reason: null,
	validation: "on",
	root: { ready: true, intercepted: false, since: null, redirected: [4] },
	anchors: { state: "known", reason: null, since: 5, stored: null, full: false, anchors: [{ tag: 1, algorithm: 8, signed: true }] },
	clock: { state: "right", root: 7 },
	forward: { mode: "forward", servers: [{ address: PRIVATE }] },
	ranges: { warning: null, refused: 0 },
	families: { 4: "up", 6: "absent" },
	memory: { store: {}, proofs: {} },
	running: 0,
	fault: 0,
	algorithms: { unsupported: [] },
	bogus: { inside: ["name.example.com."], outside: [] },
	where: { rules: 0, unread: 0, hidden: ["hidden.example.com."] }
};
const BASIC = ["anchors", "clock", "intercepted", "mode", "ready", "reason", "redirected", "root"];
const HEALTH = [...BASIC, "algorithms", "families", "fault", "forward", "keys", "memory", "ranges", "running", "time"].sort();
const ADMIN = [...HEALTH, "bogus", "hidden"].sort();
const beside = { problem: null, stale: false };
const keys = (who) => Object.keys(view(FULL, beside, who)).sort();

describe("who gets which view", () => {
	it("is the person's permission, then the health extension's own work, then everybody", () => {
		const health = { kind: "extension", module: "@cldmv/digby-ext-health" };
		expect(viewer({ kind: "user" }, true)).toBe("admin");
		expect(viewer(health, false)).toBe("health");
		for (const principal of [null, { kind: "user" }, { kind: "local" }, { kind: "extension", module: "@cldmv/digby-ext-server" }]) {
			expect(viewer(principal, false), JSON.stringify(principal)).toBe("everybody");
		}
	});

	it("shows exactly these keys", () => {
		expect([keys("everybody"), keys("health"), keys("admin")]).toEqual([BASIC, HEALTH, ADMIN]);
	});

	it("shows no name, and no forwarder's address but the health extension's and the person's", () => {
		const text = (who) => JSON.stringify(view(FULL, beside, who));
		expect(text("everybody")).not.toMatch(/example\.com|10\.0\.10/);
		expect(text("health")).not.toMatch(/example\.com/);
		expect(text("health")).toContain(PRIVATE);
		expect(text("admin")).toContain("hidden.example.com.");
	});

	it("says IPv6 is off where the setting says so", () => {
		expect(view({ ...FULL, ipv6: "off" }, beside, "admin").families).toEqual({ 4: "up", 6: "off" });
		expect(view({ ...FULL, ipv6: "auto" }, beside, "admin").families).toEqual(FULL.families);
	});

	it("says the clock is unused with checking off, and that the policy couldn't be read", () => {
		expect(view({ ...FULL, validation: "off" }, beside, "everybody").clock.state).toBe("unused");
		expect(view(FULL, { problem: null, stale: true }, "everybody").reason).toBe("store");
		expect(view(undefined, beside, "admin")).toMatchObject({ mode: null, ready: false, root: null, hidden: [] });
	});
});
