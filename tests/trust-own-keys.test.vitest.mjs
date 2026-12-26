/**
 * @fileoverview An administrator gives one domain keys of his own (CLDMV/digby#118): they are the top of its chain.
 */

import { describe, expect, it } from "vitest";
import { another, CORP, excepting, off, own, said } from "./helpers/excepting.mjs";
import { createMemory } from "./helpers/anchors.mjs";
import { watched } from "./helpers/resolving.mjs";
import { REAL } from "./helpers/trusting.mjs";

const ask = async (world, name, more) => said(await world.question(name, more));
const CORP_ROUTE = (above) => [{ name: "corp.home.", kind: "stub", to: [CORP], ...(above !== undefined && { above }) }];
/** The DS questions about these names. */
const dsAsked = (world, ...names) => world.sent().filter((each) => names.some((name) => each.endsWith(` ${name} DS`)));

describe("own keys", () => {
	it("D2: at a name below a domain that isn't checked, they are the closest entry", async () => {
		const world = await excepting();
		await world.entries([off("broken.com."), own("sub.broken.com.", [world.line("sub.broken.com.")])]);
		expect(await ask(world, "www.sub.broken.com.")).toEqual([["203.0.113.131"], true, []]);
		expect(await ask(world, "bad.sub.broken.com.")).toEqual(["bogus"]);
		expect(await ask(world, "www.broken.com.")).toEqual([["203.0.113.101"], false, ["broken.com."]]);
		expect(dsAsked(world, "sub.broken.com.")).toEqual([]);
	});

	it("leave a proof alone whose record belongs to their name", async () => {
		const world = await excepting();
		await world.entries([own("host.other.com.", [world.line("other.com.")])]);
		const out = await world.question("i.other.com.");
		expect([out.error?.code, out.value?.rcode, out.value?.authenticated]).toEqual([undefined, 3, true]);
	});

	it("make a sound zone secure below a broken one", async () => {
		const world = await excepting();
		expect(await ask(world, "www.sub.broken.com.")).toEqual(["bogus"]);
		await world.entries([own("sub.broken.com.", [world.line("sub.broken.com.")])]);
		expect(await ask(world, "www.sub.broken.com.")).toEqual([["203.0.113.131"], true, []]);
	});

	it.each([undefined, "none", "signed", "public"])("D6: check a private zone behind a route that says %s, for every client", async (above) => {
		const good = await excepting({ zones: CORP_ROUTE(above) });
		await good.entries([own("corp.home.", [good.line("corp.home.")])]);
		for (const client of ["inside", "outside"]) expect(await ask(good, "www.corp.home.", { client }), client).toEqual([["10.0.34.1"], true, []]);
		await good.entries([own("corp.home.", [good.line("corp.home.", another("corp.home."))])]);
		for (const client of ["inside", "outside"]) expect(await ask(good, "www.corp.home.", { client }), client).toEqual(["bogus"]);
		expect(dsAsked(good, "corp.home.", "home.", "www.corp.home.")).toEqual([]);

		const stripped = await excepting({
			zones: CORP_ROUTE(above),
			tree: {
				change: (message, about) =>
					about.address === CORP && about.type === 1 ? { ...message, answers: message.answers.filter((each) => each.type !== 46) } : message
			}
		});
		await stripped.entries([own("corp.home.", [stripped.line("corp.home.")])]);
		expect(await ask(stripped, "www.corp.home.")).toEqual(["bogus"]);
	});

	it("D6: a check switched off below them on a route is said, and lasts no longer", async () => {
		const world = await excepting({ zones: CORP_ROUTE() });
		await world.entries([own("corp.home.", [world.line("corp.home.")]), off("www.corp.home.", { until: REAL + 100 })]);
		for (const client of ["inside", "outside"]) {
			const out = await world.question("www.corp.home.", { client });
			expect(said(out), client).toEqual([["10.0.34.1"], false, ["www.corp.home."]]);
			expect(out.value.answers[0].ttl, client).toBeLessThanOrEqual(100);
		}
	});

	it("D6b: wait for no root key", async () => {
		const world = await excepting({ tree: { drop: [{ at: "198.51.100.1", type: "DNSKEY" }] } });
		await world.entries([own("other.com.", [world.line("other.com.")])]);
		expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
	});

	it("D6b: wait for the stored time, which the dates are compared with", async () => {
		// The store never answers: it is given up after 2 s.
		const memory = (clock) => ({ clock: { ...createMemory(clock), read: () => new Promise(() => {}) } });
		const world = await excepting({ parent: ["other.com."], memory });
		await world.entries([own("other.com.", [world.line("other.com.")])]);
		const call = watched(world.resolve("www.other.com."));
		await world.clock.run(1000);
		expect(call.done).toBe(null);
		await world.clock.run(1500);
		expect(said(call.done)).toEqual([["203.0.113.121"], true, []]);
	});

	it("D6b: count, and nothing the parent says does", async () => {
		const world = await excepting({ parent: ["other.com."] });
		expect(await ask(world, "www.other.com.")).toEqual(["bogus"]);
		await world.entries([own("other.com.", [world.line("other.com.")])]);
		expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
		await world.entries([own("other.com.", [world.line("other.com.", another("other.com."))])]);
		expect(await ask(world, "www.other.com.")).toEqual(["bogus"]);
	});

	it("D6c: a signature of a zone above the name counts for nothing below it", async () => {
		const world = await excepting();
		await world.entries([own("www.other.com.", [world.line("other.com.")])]);
		expect(await ask(world, "www.other.com.")).toEqual(["bogus"]);
		expect(await ask(world, "long.other.com.")).toEqual([["203.0.113.124"], true, []]);
	});

	it("D7: with a line for the old key and one for the new, hold before and after the change", async () => {
		// The zone above holds the DS of another key, so that only the lines can make it secure.
		const before = await excepting({ parent: ["other.com."] });
		const after = await excepting({ parent: ["other.com."] });
		const lines = [before.line("other.com."), after.line("other.com.")];
		expect(lines[0]).not.toBe(lines[1]);
		for (const world of [before, after]) {
			await world.entries([own("other.com.", lines)]);
			expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
		}
	});
});
