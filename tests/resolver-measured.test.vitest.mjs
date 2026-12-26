/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/resolver-measured.test.vitest.mjs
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
 * @fileoverview The resolver with what a time server measured (CLDMV/digby#16): names are answered by the corrected time, a change of
 * it makes one new set, and the job hands the reading on at every turn. The reading is a stand-in; nothing is sent to a time server.
 * The tree's signatures began an hour before `REAL` and end a day after it.
 */

import { describe, expect, it } from "vitest";
import { createTurn } from "../src/lib/turn.mjs";
import { view } from "../src/lib/view.mjs";
import { createMemory, DAY } from "./helpers/anchors.mjs";
import { behind, came, createWorld, forwardTo, FWD, REAL, ROOT, tree, WWW } from "./helpers/resolving.mjs";

const YEAR = 365 * DAY;
const HOUR = 3_600;
const FAR = 20 * DAY;
const NAME = "www.example.com.";

/** A memory that holds the start of a root signature of yesterday: the start is known. */
const known = (clock) => {
	const memory = createMemory(clock);
	memory.value = { start: REAL - DAY, end: REAL + DAY, uptime: 500, boot: "boot-1" };
	return { clock: memory };
};

/** A world whose machine is `off` seconds wrong. The zones were signed before that, so for the right time. */
async function wrongBy(off, { memory = known, next, options } = {}) {
	const world = createWorld({ memory, ...options });
	world.clock.shift(off);
	await world.start(next);
	/** What rummage's `read` gives: the machine is `seconds` ahead, or a value waits for a second server. */
	world.says = async (seconds, { waiting = null } = {}) => {
		const base = world.clock.wall() * 1000 - world.clock.now();
		world.resolver.measured({
			reading: {
				offset: seconds === null ? null : seconds * 1000,
				servers: seconds === null ? 0 : 2,
				since: 1,
				base,
				waiting: waiting === null ? null : { offset: waiting * 1000, since: 2, base }
			},
			servers: ["ntp.example.com"]
		});
		world.resolver.look();
		await world.clock.run(0);
	};
	world.state = () => world.resolver.status().clock;
	return world;
}

/** How often the root's keys have been asked for: once by each set that was made. */
const sets = (world) => world.sent().filter((each) => each === `${ROOT} . DNSKEY`).length;
const answered = async (world) => came(await world.question(NAME));

describe("names by the corrected time", () => {
	it("K10: 20 days ahead fails a signed name until two servers have said so, or one beside the root", async () => {
		const world = await wrongBy(FAR);
		expect((await answered(world)).length, "the failure's code alone").toBe(1);
		expect(world.state().state).toBe("wrong");
		await world.says(FAR);
		expect(await answered(world)).toEqual([[WWW], true]);
		expect(world.state()).toMatchObject({ state: "corrected", offset: FAR, servers: 2, ask: false, by: "digby", why: null });
		expect(world.warnings.at(-1)).toBe("resolver: time wrong -> corrected, 20 days ahead, servers: 2");
		// Everybody sees the difference, not why it isn't used.
		const { clock } = view(world.resolver.status(), { problem: null, stale: false }, "everybody");
		expect(Object.keys(clock)).toEqual(["state", "root", "offset", "servers", "since", "ask", "by"]);
		expect(clock).toMatchObject({ state: "corrected", offset: FAR, servers: 2, ask: false, by: "digby" });

		const one = await wrongBy(FAR);
		await one.says(null, { waiting: FAR });
		expect(await answered(one)).toEqual([[WWW], true]);
		expect(one.state()).toMatchObject({ state: "corrected", servers: 1 });
	});

	it("K10: beside an SOA from a forwarder one server isn't enough", async () => {
		const world = await wrongBy(FAR, { next: forwardTo(FWD), options: { texts: behind(tree(), FWD) } });
		await world.says(null, { waiting: FAR });
		expect(world.state()).toMatchObject({ state: "wrong", offset: FAR, servers: 1, ask: true, by: null, why: "alone" });
	});

	it("K12b: 5 years behind, then what two servers say: one new set, and names work", async () => {
		const world = await wrongBy(-5 * YEAR);
		expect(await answered(world)).toEqual([[WWW], true]);
		expect(world.state().state).toBe("root");
		const before = sets(world);
		await world.says(-5 * YEAR);
		expect(world.state().state).toBe("corrected");
		expect(await answered(world)).toEqual([[WWW], true]);
		expect(sets(world) - before).toBe(1);
		await world.says(-5 * YEAR);
		expect(sets(world) - before, "the same reading again").toBe(1);
	});

	it("K13: a right clock and two servers that say a year ago", async () => {
		const world = await wrongBy(0);
		expect(await answered(world)).toEqual([[WWW], true]);
		const before = sets(world);
		await world.says(YEAR);
		expect(world.state()).toMatchObject({ state: "doubt", why: "line", ask: false });
		expect(await answered(world)).toEqual([[WWW], true]);
		expect(sets(world)).toBe(before);
	});

	it("K20: the button puts the difference in use at once, and clear takes it back", async () => {
		const world = await wrongBy(FAR, { next: forwardTo(FWD), options: { texts: behind(tree(), FWD) } });
		await world.says(null, { waiting: FAR });
		await world.resolver.decide({ kind: "accept", offset: FAR, who: "p_ada" });
		await world.clock.run(0);
		expect(world.state()).toMatchObject({ state: "corrected", by: "person" });
		expect(await answered(world)).toEqual([[WWW], true]);
		expect(world.warnings.at(-1)).toContain("accepted by p_ada");
		await world.resolver.clear({ who: "p_ada" });
		await world.clock.run(0);
		expect(world.state()).toMatchObject({ state: "wrong", ask: true, by: null });
		expect((await answered(world)).length).toBe(1);
		await expect(world.resolver.decide({ kind: "accept", offset: FAR + HOUR, who: "p_ada" })).rejects.toMatchObject({ code: "changed" });
	});

	it("K18: without a reading the line and the machine's clock count", async () => {
		const world = await wrongBy(0);
		world.resolver.measured({ reading: null, servers: [] });
		await world.says(null);
		expect(world.state()).toMatchObject({ state: "right", offset: null, servers: null, since: null, ask: false, by: null, why: null });
		expect(await answered(world)).toEqual([[WWW], true]);
	});
});

describe("the job and the reading", () => {
	/** A turn whose resolver only keeps what it was told, in order. */
	function turned(clock) {
		const told = [];
		const turn = createTurn({
			resolver: { apply: () => told.push("apply"), look: () => told.push("look"), measured: (got) => told.push(got) },
			record: async () => [],
			ranges: async () => [],
			interfaces: () => [],
			now: () => 0,
			clock
		});
		return { told, turn };
	}

	it("K25: hands the reading on at every turn, before anything is applied", async () => {
		let reads = 0;
		const { told, turn } = turned(() => ({ reading: ++reads, servers: [] }));
		await turn.run();
		await turn.run();
		expect(told).toEqual([{ reading: 1, servers: [] }, "apply", "look", { reading: 2, servers: [] }, "look"]);
	});

	it("K18: hands on no reading where reading fails, and goes on", async () => {
		const { told, turn } = turned(() => {
			throw new Error("time stand-in");
		});
		await turn.run();
		expect(told).toEqual([{ reading: null, servers: [] }, "apply", "look"]);
	});
});
