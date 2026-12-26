/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/clock-leaves.test.vitest.mjs
 *	@Date: 2026-12-25T19:30:00-08:00 (1798255800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:30:00-08:00 (1798255800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.clock.accept`, `refuse` and `clear` in a composed host: who may press, what reaches the resolver and how a
 * refusal is answered. The composed host has no signature its built-in keys accept, so where a row needs a difference to decide
 * about, a stand-in takes the resolver's place; how the resolver decides is in time-measured and resolver-measured.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ADMIN, compose, PERSON } from "./helpers/composed.mjs";

const KINDS = ["accept", "refuse", "clear"];
const READER = Object.freeze({ ...ADMIN, readOnly: true });
const AI = Object.freeze({ ...ADMIN, mcp: Object.freeze({ connectionId: "c_1" }) });

describe("the clock's leaves", () => {
	let t;
	/** What reached the resolver's stand-in. */
	const reached = [];
	let refusal = null;
	let real;
	beforeAll(async () => {
		t = await compose();
		await t.started();
		await t.live(({ hold, peek }) => {
			real = peek();
			const take = (what) => async (request) => {
				if (refusal !== null) throw Object.assign(new Error(refusal), { code: refusal });
				reached.push([what, request]);
			};
			hold({ ...real, resolver: { decide: take("decide"), clear: take("clear") } });
		});
	}, 300_000);
	afterAll(async () => {
		await t?.live(({ hold }) => hold(real));
		await t?.close();
	});

	const act = (kind, who) => t.actions.act(`resolver.clock.${kind}`, kind === "clear" ? [] : [{ offset: 3600 }], who);

	it("K20c: takes an administrator's word, with who it was", async () => {
		for (const kind of KINDS) await act(kind, ADMIN);
		expect(reached).toEqual([
			["decide", { kind: "accept", offset: 3600, who: "p_ada" }],
			["decide", { kind: "refuse", offset: 3600, who: "p_ada" }],
			["clear", { who: "p_ada" }]
		]);
	});

	it.each([
		["a person", PERSON],
		["an AI connection", AI],
		["a read-only key", READER],
		["nobody", null]
	])("K20c: refuses %s, and nothing reaches the resolver", async (_name, who) => {
		reached.length = 0;
		for (const kind of KINDS) await expect(act(kind, who), kind).rejects.toThrow();
		expect(reached).toEqual([]);
	});

	it.each(["changed", "none"])("K20: answers %s for the field offset", async (code) => {
		refusal = code;
		await expect(act("accept", ADMIN)).rejects.toMatchObject({ code, field: "offset" });
		refusal = null;
	});

	it("passes on what else went wrong", async () => {
		refusal = "full";
		await expect(act("clear", ADMIN)).rejects.not.toMatchObject({ field: "offset" });
		refusal = null;
	});
});
