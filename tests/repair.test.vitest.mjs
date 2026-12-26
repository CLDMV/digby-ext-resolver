/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/repair.test.vitest.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Noticing that a domain whose check was switched off is repaired (CLDMV/digby#16): Digby would answer it now with
 * full checking, twice, an hour apart. And that an entry whose time is over is taken away.
 */

import { describe, expect, it } from "vitest";
import { entry, HOUR, repairing } from "./helpers/repairing.mjs";
import { CORP, excepting, off } from "./helpers/excepting.mjs";
import { createExceptions } from "../src/lib/exceptions.mjs";
import { limits } from "../src/lib/limits.mjs";
import { createRepair } from "../src/lib/repair.mjs";
import { settle } from "./helpers/asking.mjs";
import { watched } from "./helpers/resolving.mjs";
import { REAL } from "./helpers/trusting.mjs";

/** The questions about the domain's own name. */
const soa = (sent) => sent.filter((each) => each.endsWith(" lost.com. SOA"));

/** Used, and due. */
async function due(more) {
	const site = await repairing(more);
	await site.used();
	await site.hour();
	return site;
}

describe("D4: the check is on again when the domain is repaired", () => {
	it("stays while the domain stays broken", async () => {
		const site = await due();
		for (let i = 0; i < 3; i++) {
			expect(soa(await site.turn()).length).toBeGreaterThan(0);
			await site.hour();
		}
		expect(site.removed).toEqual([]);
	});

	it("goes after two good rounds an hour apart", async () => {
		const site = await due();
		await site.owner({ broken: false });
		expect(soa(await site.turn()).length).toBeGreaterThan(0);
		expect(site.removed).toEqual([]);
		// Not yet an hour since the last round.
		await site.world.clock.run(HOUR - 60_000);
		expect(await site.turn()).toEqual([]);
		await site.world.clock.run(60_000);
		await site.turn();
		expect(site.removed).toEqual([entry()]);
		expect(site.warned).toEqual(["resolver: lost.com. is repaired and is checked again"]);
	});

	it("starts the count anew after a bad round", async () => {
		const site = await due();
		await site.owner({ broken: false });
		await site.turn();
		await site.owner({ broken: true });
		await site.hour();
		await site.turn();
		await site.owner({ broken: false });
		await site.hour();
		await site.turn();
		expect(site.removed).toEqual([]);
		await site.hour();
		await site.turn();
		expect(site.removed).toHaveLength(1);
	});

	it("goes when the owner takes the signing back", async () => {
		const site = await due();
		await site.owner({ signed: false });
		await site.turn();
		await site.hour();
		await site.turn();
		expect(site.removed).toHaveLength(1);
	});

	it("is not looked at before it has been in force for an hour", async () => {
		const site = await repairing();
		await site.used();
		expect(await site.turn()).toEqual([]);
		await site.hour();
		expect(soa(await site.turn()).length).toBeGreaterThan(0);
	});

	it("needs the name that had failed to be good too", async () => {
		const site = await due();
		await site.owner({ broken: "www.lost.com." });
		for (let i = 0; i < 3; i++) {
			const sent = await site.turn();
			expect(sent.some((each) => each.toLowerCase().endsWith(" www.lost.com. a"))).toBe(true);
			await site.hour();
		}
		expect(site.removed).toEqual([]);
	});

	it("goes when the name that had failed is changed, once clients have asked the new one", async () => {
		const site = await due();
		await site.owner({ broken: false });
		const next = entry({ rowVersion: 2, sample: "host.lost.com." });
		await site.entries([next]);
		expect(await site.turn()).toEqual([]);
		await site.used("host.lost.com.");
		await site.turn();
		await site.hour();
		await site.turn();
		expect(site.removed).toEqual([next]);
	});

	it("asks for all four when all is well", async () => {
		const site = await due();
		await site.owner({ broken: false });
		const sent = await site.turn();
		for (const each of ["lost.com. SOA", "lost.com. A", "www.lost.com. A", "www.lost.com. AAAA"]) {
			expect(sent.some((line) => line.toLowerCase().endsWith(` ${each.toLowerCase()}`)), each).toBe(true);
		}
	});

	it("counts a failed check as bad where the setting would hand the answer out", async () => {
		const site = await due({ how: { validation: "permissive" } });
		for (let i = 0; i < 3; i++) {
			expect(soa(await site.turn()).length).toBeGreaterThan(0);
			await site.hour();
		}
		expect(site.removed).toEqual([]);
	});

	it("goes by what the servers say now, not by what was learnt before", async () => {
		const site = await due();
		await site.owner({ broken: false });
		expect(await site.good()).toBe(true);
		site.parent({ foreign: true });
		expect(await site.good()).toBe(false);
	});

	it("is one round with one set of parts: checking switched off meanwhile lets nothing pass", async () => {
		const site = await due();
		await site.owner({ broken: "www.lost.com." });
		site.world.hold = true;
		const round = watched(site.world.resolver.repaired(entry()));
		await site.world.clock.run(0);
		expect(round.done).toBe(null);
		await site.entries(site.rows, { validation: "off" });
		await site.world.release();
		await site.world.clock.run(1_000);
		expect(round.done?.error?.code).toBe("bogus");
	});

	it("fails the round when the entries change meanwhile", async () => {
		const site = await due();
		await site.owner({ broken: false });
		site.world.hold = true;
		const round = watched(site.world.resolver.repaired(entry()));
		await site.world.clock.run(0);
		expect(round.done).toBe(null);
		await site.entries([entry({ rowVersion: 2, until: REAL + 5 * 86_400 })]);
		await site.world.release();
		await site.world.clock.run(1_000);
		expect(round.done?.error?.code).toBe("unready");
	});

	it("looks at nothing while checking is off", async () => {
		const site = await due({ how: { validation: "off" } });
		expect(await site.turn()).toEqual([]);
		expect(site.removed).toEqual([]);
	});
});

describe("D4b: a zone that is down, an entry that is renewed", () => {
	it("stays while the zone is down", async () => {
		const site = await due();
		await site.owner({ broken: false });
		site.state.silent = true;
		for (let i = 0; i < 3; i++) {
			await site.turn();
			await site.hour();
		}
		expect(site.removed).toEqual([]);
	});

	it("starts the count anew for an entry that was saved again", async () => {
		const site = await due();
		await site.owner({ broken: false });
		await site.turn();
		await site.entries([entry({ rowVersion: 2 })]);
		await site.hour();
		await site.turn();
		expect(site.removed).toEqual([]);
		await site.hour();
		await site.turn();
		expect(site.removed).toEqual([entry({ rowVersion: 2 })]);
	});
});

describe("D4c: no name is asked in public because of an entry", () => {
	const ROUTE = [{ name: "corp.home.", kind: "stub", to: [CORP] }];
	const row = (name, sample) => ({ ...off(name, { until: REAL + 6 * 86_400, sample }), id: "r1", rowVersion: 1 });

	/** The entry in force, clients have asked, an hour later: what a turn of the job asks. */
	async function after(entryRow, ...questions) {
		const world = await excepting({ zones: ROUTE });
		await world.entries([entryRow]);
		for (const [name, more] of questions) await world.question(name, more);
		await world.clock.run(HOUR);
		const { resolver, clock } = world;
		const time = { wall: () => resolver.now(), passed: () => resolver.passed(), now: () => clock.now() };
		const repair = createRepair({ resolver, time, remove: async () => {} });
		const since = world.mark();
		await settle(world, Promise.resolve(repair.run([entryRow])));
		return world.sent(since);
	}

	it.each([
		["a zone behind a route", row("corp.home.", "www.corp.home."), [["www.corp.home."]]],
		["an entry above a route, whose name that had failed lies behind it", row("home.", "www.corp.home."), [["www.corp.home."], ["x.home.", { route: null }]]],
		["a name that was asked by both ways", row("corp.home.", "www.corp.home."), [["www.corp.home.", { route: null }], ["www.corp.home."]]],
		["a name that had failed and was never asked", row("broken.com.", "mail.broken.com."), [["www.broken.com."]]],
		["an entry nobody has used", row("broken.com.", null), []]
	])("%s", async (what, entryRow, questions) => {
		expect(await after(entryRow, ...questions)).toEqual([]);
	});

	it("a chain that leaves the domain is not followed", async () => {
		const site = await due({ rows: [entry({ sample: "alias.lost.com." })] });
		await site.owner({ broken: false });
		await site.used("alias.lost.com.");
		const sent = await site.turn();
		expect(sent.some((each) => each.toLowerCase().includes(" alias.lost.com. "))).toBe(true);
		expect(sent.filter((each) => each.toLowerCase().includes("example.com."))).toEqual([]);
		await site.hour();
		await site.turn();
		expect(site.removed).toHaveLength(1);
	});

	it("an alias to a name of the domain that no client's question went to is not followed", async () => {
		const site = await due({ rows: [entry({ sample: "vpn.lost.com." })] });
		await site.owner({ broken: false });
		// The server answers for the target itself, so it stops there.
		await site.world.question("vpn.lost.com.", { stop: () => true });
		const sent = (await site.turn()).map((each) => each.toLowerCase());
		expect(sent.some((each) => each.includes(" vpn.lost.com. "))).toBe(true);
		expect(sent.filter((each) => each.includes("lan.lost.com."))).toEqual([]);
		await site.hour();
		await site.turn();
		expect(site.removed).toHaveLength(1);
	});

	it("an alias to a name that a client's question went to is followed, and has to be good", async () => {
		const site = await due({ rows: [entry({ sample: "inner.lost.com." })] });
		await site.owner({ broken: "host.lost.com." });
		await site.used("inner.lost.com.");
		for (let i = 0; i < 3; i++) {
			expect((await site.turn()).some((each) => each.toLowerCase().includes(" inner.lost.com. "))).toBe(true);
			await site.hour();
		}
		expect(site.removed).toEqual([]);
	});

	it("remembers the names that were asked last, and not without end", () => {
		const entries = createExceptions({ rows: [entry()], time: { wall: () => REAL } });
		entries.asked("www.lost.com.", false);
		for (let i = 1; i < limits.trust.names; i++) entries.asked(`n${i}.lost.com.`, false);
		expect(entries.direct("lost.com.", "www.lost.com.")).toBe(true);
		entries.asked("WWW.lost.com.", false);
		entries.asked("more.lost.com.", false);
		expect(["www.lost.com.", "n1.lost.com.", "n2.lost.com."].map((name) => entries.direct("lost.com.", name))).toEqual([true, false, true]);
	});

	it("an entry that was used without a route is looked at", async () => {
		expect((await after(row("broken.com.", null), ["www.broken.com."])).length).toBeGreaterThan(0);
	});
});

describe("D4d: an entry whose time is over", () => {
	it("is taken away, at most one try a minute, and doesn't count meanwhile", async () => {
		let tries = 0;
		const site = await repairing({
			rows: [entry({ until: REAL + 600 })],
			remove: async () => {
				tries++;
				throw new Error("delete stand-in");
			}
		});
		await site.world.clock.run(600_000);
		// Over by Digby's time, and not yet by what the root's signatures prove.
		await site.turn();
		expect(tries).toBe(0);
		const left = REAL + 600 - site.world.resolver.passed();
		expect(left).toBeGreaterThan(1);
		await site.world.clock.run((left - 1) * 1000);
		await site.turn();
		expect(tries).toBe(0);
		await site.world.clock.run(1_000);
		await site.turn();
		await site.turn();
		expect(tries).toBe(1);
		await site.world.clock.run(59_000);
		await site.turn();
		expect(tries).toBe(1);
		await site.world.clock.run(1_000);
		await site.turn();
		expect(tries).toBe(2);
		expect((await site.world.question("www.lost.com.")).error?.code).toBe("bogus");
	});

	it("is still there when the machine's clock was ahead for a while", async () => {
		const site = await repairing();
		const week = 7 * 86_400;
		site.world.clock.shift(week);
		expect((await site.world.question("www.lost.com.")).error).toBeDefined();
		await site.turn();
		expect(site.removed).toEqual([]);
		site.world.clock.shift(-week);
		expect((await site.world.question("www.lost.com.")).value?.unchecked).toEqual(["lost.com."]);
	});
});
