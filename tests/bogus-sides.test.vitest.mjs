/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/bogus-sides.test.vitest.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The list of names that failed their check is kept once for each side, inside and outside.
 */

import { describe, expect, it } from "vitest";
import { asked, signedWorld, unsigned } from "./helpers/answering-signed.mjs";
import { chain, type } from "./helpers/trusting.mjs";

const ZONE = "example.com.";
const full = (name) => `${name}.${ZONE}`;
const names = Array.from({ length: 21 }, (_, i) => `bad${i}`);

/** Every "bad" name's A records come without their signature. */
const broken = () =>
	signedWorld(chain({ more: { [ZONE]: names.map((name) => `${name} A 10.0.10.1`).join("\n") } }), {
		tree: {
			change: (message, about) =>
				about.type === type.A && asked(about).startsWith("bad") ? { ...message, answers: unsigned(message.answers) } : message
		}
	});

const listed = (list) => list.map((each) => each.name);

describe("the list of names that failed, for each side", () => {
	it("keeps what failed inside when a client outside fails twenty others", async () => {
		const where = await broken();
		await where.ask(full("bad0"));
		for (const name of names.slice(1)) await where.ask(full(name), { lan: false });
		expect(listed(where.resolve.bogus())).toEqual([full("bad0")]);
		const outside = where.resolve.bogus({ lan: false });
		expect([outside.length, outside[0].name, outside.at(-1).name]).toEqual([20, full("bad20"), full("bad1")]);
	});

	it("has a name that failed on both sides in both lists", async () => {
		const where = await broken();
		for (const lan of [true, false]) await where.ask(full("bad0"), { lan });
		expect([listed(where.resolve.bogus({ lan: true })), listed(where.resolve.bogus({ lan: false }))]).toEqual([[full("bad0")], [full("bad0")]]);
	});
});
