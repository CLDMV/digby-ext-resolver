/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/anchors-leaves.test.vitest.mjs
 *	@Date: 2026-12-25T22:00:00-08:00 (1798264800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T22:00:00-08:00 (1798264800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.anchors.add` and `noted` in a composed host (CLDMV/digby#109): who may use them, what reaches the resolver,
 * how a refusal is answered, and who sees the note. A stand-in takes the resolver's place; how a key is judged is in anchors-offer.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { ADMIN, compose, PERSON } from "./helpers/composed.mjs";
import { view } from "../src/lib/view.mjs";

const EDITOR = Object.freeze({ ...PERSON, roles: ["editor"] });
const READER = Object.freeze({ ...ADMIN, readOnly: true });
const AI = Object.freeze({ ...ADMIN, mcp: Object.freeze({ connectionId: "c_1" }) });
const DIGEST = "ab".repeat(32);
const LINE = `12345 13 2 ${DIGEST}`;

describe("the leaves for a key of the root", () => {
	let t;
	let real;
	/** What reached the resolver's stand-in. */
	const reached = [];
	let reason = null;
	beforeAll(async () => {
		t = await compose();
		await t.started();
		await t.live(({ hold, peek }) => {
			real = peek();
			const resolver = {
				now: () => 1_800_000_000,
				offer: async (records, by) => {
					reached.push(["offer", records.map(({ name, data }) => [name, data.keyTag, data.algorithm, data.digestType, Buffer.from(data.digest).toString("hex")]), by]);
					return reason === null ? { taken: { tag: 12345, digest: DIGEST }, reason: null } : { taken: null, reason };
				},
				noted: async () => {
					reached.push(["noted"]);
					return reason;
				}
			};
			hold({ ...real, resolver });
		});
	}, 300_000);
	afterAll(async () => {
		await t?.live(({ hold }) => hold(real));
		await t?.close();
	});

	const add = (args, who) => t.actions.act("resolver.anchors.add", [args], who);
	const noted = (who) => t.actions.act("resolver.anchors.noted", [], who);

	it("K43: takes an administrator's key and writes down who entered it", async () => {
		const log = vi.spyOn(console, "warn").mockImplementation(() => {});
		try {
			expect(await add({ key: LINE }, ADMIN)).toEqual({ tag: 12345, digest: DIGEST });
			expect(reached).toEqual([["offer", [[".", 12345, 13, 2, DIGEST]], "person"]]);
			expect(log.mock.calls.flat().join("\n")).toMatch(/tag 12345 was entered at 2027-01-15T\S+ by p_ada/);
		} finally {
			log.mockRestore();
		}
		reached.length = 0;
		await noted(ADMIN);
		expect(reached).toEqual([["noted"]]);
	});

	it.each([
		["a person with the permission to edit only", EDITOR],
		["an AI connection", AI],
		["a read-only key", READER],
		["nobody", null]
	])("K43: refuses %s, and nothing reaches the resolver", async (_name, who) => {
		reached.length = 0;
		await expect(add({ key: LINE }, who)).rejects.toThrow();
		await expect(noted(who)).rejects.toThrow();
		expect(reached).toEqual([]);
	});

	it("refuses a line that is no key of the root, without asking", async () => {
		reached.length = 0;
		for (const key of ["nonsense", `12345 13 2 abcd`, `example.com. DS ${LINE}`, undefined]) {
			await expect(add({ key }, ADMIN), String(key)).rejects.toMatchObject({ code: "line", field: "key" });
		}
		expect(reached).toEqual([]);
	});

	const REASONS = ["known", "unclear", "unread", "unanswered", "absent", "unsigned", "revoked", "clock", "full"];
	it.each(REASONS)("answers %s for the field key", async (code) => {
		reason = code;
		await expect(add({ key: LINE }, ADMIN)).rejects.toMatchObject({ code, field: "key" });
		reason = null;
	});

	it("says that the note stays while what is stored can't be read", async () => {
		reason = "unread";
		await expect(noted(ADMIN)).rejects.toMatchObject({ code: "unread" });
		reason = null;
	});

	it("shows the note to administrators and the health extension, not to everybody", () => {
		const taken = { tag: 12345, at: 1_800_000_000, by: "person" };
		const full = { anchors: { stored: null, full: false, taken } };
		const beside = { problem: null, stale: false };
		expect(["everybody", "health", "admin"].map((who) => view(full, beside, who).keys?.taken)).toEqual([undefined, taken, taken]);
	});
});
