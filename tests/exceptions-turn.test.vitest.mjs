/**
 * @fileoverview How the entries for single domains reach the resolver (CLDMV/digby#118): the turn reads them, and no set is made
 * before they were read once.
 */

import { describe, expect, it } from "vitest";
import { excepting, off, said } from "./helpers/excepting.mjs";
import { createTurn } from "../src/lib/turn.mjs";

/** A turn over a record list the test sets, with what the resolver was told. */
function world() {
	const state = { rows: [], fails: true, now: 0, told: [] };
	const turn = createTurn({
		resolver: { apply: (wanted) => state.told.push(wanted), look: () => {} },
		record: async () => [],
		ranges: async () => [],
		exceptions: async () => {
			if (state.fails) throw new Error("read stand-in");
			return state.rows;
		},
		interfaces: () => [],
		now: () => state.now
	});
	return { state, turn, last: () => state.told.at(-1).exceptions };
}

describe("the entries", () => {
	it("are null until they were read once, and the last ones stay when they can't be read", async () => {
		const { state, turn, last } = world();
		await turn.run();
		expect([last(), turn.stale()]).toEqual([null, true]);
		state.fails = false;
		state.rows = [off("broken.com.")];
		state.now = 5_000;
		await turn.run();
		expect([last(), turn.stale()]).toEqual([state.rows, false]);
		const held = state.rows;
		state.fails = true;
		state.rows = [];
		turn.mark("exceptions");
		await turn.run();
		expect([last(), turn.stale()]).toEqual([held, true]);
	});

	it("leave the resolver unready while they are null", async () => {
		const world = await excepting();
		await world.entries(null);
		expect(world.resolver.status()).toMatchObject({ ready: false, reason: "policy" });
		expect(said(await world.question("www.other.com."))).toEqual(["unready"]);
		await world.entries([]);
		expect(said(await world.question("www.other.com."))).toEqual([["203.0.113.121"], true, []]);
	});
});
