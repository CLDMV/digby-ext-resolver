/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/takeover-leaf.test.vitest.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.anchors.fetch` in a composed host (CLDMV/digby#109): who may use it, and what a refusal says.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN, compose, PERSON } from "./helpers/composed.mjs";
import { view } from "../src/lib/view.mjs";

const EDITOR = Object.freeze({ ...PERSON, roles: ["editor"] });
const READER = Object.freeze({ ...ADMIN, readOnly: true });
const AI = Object.freeze({ ...ADMIN, mcp: Object.freeze({ connectionId: "c_1" }) });
const TAKEN = Object.freeze({ tag: 12345, digest: "ab".repeat(32) });

describe("the leaf that asks IANA", () => {
	let t;
	let real;
	let asked = 0;
	let reason = null;
	beforeAll(async () => {
		t = await compose();
		await t.started();
		await t.live(({ hold, peek }) => {
			real = peek();
			const resolver = {
				fetch: async () => {
					asked++;
					return reason === null ? { taken: TAKEN, reason: null } : { taken: null, reason };
				}
			};
			hold({ ...real, resolver });
		});
	}, 300_000);
	afterAll(async () => {
		await t?.live(({ hold }) => hold(real));
		await t?.close();
	});

	const fetch = (who) => t.actions.act("resolver.anchors.fetch", [], who);

	it("K43: gives an administrator the key that was taken", async () => {
		expect(await fetch(ADMIN)).toEqual(TAKEN);
		expect(asked).toBe(1);
	});

	it.each([
		["a person with the permission to edit only", EDITOR],
		["an AI connection", AI],
		["a read-only key", READER],
		["nobody", null]
	])("K43: refuses %s, and nothing is asked", async (_name, who) => {
		asked = 0;
		await expect(fetch(who)).rejects.toThrow();
		expect(asked).toBe(0);
	});

	const REASONS = ["web", "known", "unclear", "early", "wait", "unread", "expired", "soon", "unreachable", "file", "none", "absent", "unsigned", "revoked"];
	it.each(REASONS)("says why: %s", async (code) => {
		reason = code;
		await expect(fetch(ADMIN)).rejects.toMatchObject({ code });
		reason = null;
	});

	it("shows what came of asking to administrators and the health extension, not to everybody", () => {
		const takeover = { running: false, at: 1_800_000_000, next: null, reason: "early" };
		const beside = { problem: null, stale: false };
		expect(["everybody", "health", "admin"].map((who) => view({ takeover }, beside, who).takeover)).toEqual([undefined, takeover, takeover]);
	});
});
