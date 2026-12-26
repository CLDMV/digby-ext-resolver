/**
 * @fileoverview An administrator switches the DNSSEC check off for one domain for a while (CLDMV/digby#118).
 */

import { describe, expect, it } from "vitest";
import { watched } from "./helpers/resolving.mjs";
import { DAY, excepting, off, own, said } from "./helpers/excepting.mjs";
import { REAL } from "./helpers/trusting.mjs";

const ask = async (world, name, more) => said(await world.question(name, more));
const UNCHECKED = (address, ...names) => [[address], false, names];

describe("a check that is off", () => {
	it("D1: nothing at the name and below it is checked, and nothing else changes", async () => {
		const world = await excepting();
		expect(await ask(world, "www.broken.com.")).toEqual(["bogus"]);
		await world.entries([off("broken.com.")]);
		for (let i = 0; i < 2; i++) {
			expect(await ask(world, "www.broken.com.")).toEqual(UNCHECKED("203.0.113.101", "broken.com."));
			expect(await ask(world, "mail.broken.com.")).toEqual(UNCHECKED("203.0.113.102", "broken.com."));
		}
		expect(await ask(world, "www.notbroken.com.")).toEqual(["bogus"]);
		expect(await ask(world, "bad.other.com.")).toEqual(["bogus"]);
		expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
	});

	it("D1b: a name inside a zone is left unchecked alone", async () => {
		const world = await excepting();
		await world.entries([off("host.other.com.")]);
		expect(await ask(world, "host.other.com.")).toEqual(UNCHECKED("203.0.113.122", "host.other.com."));
		expect(await ask(world, "bad.other.com.")).toEqual(["bogus"]);
		expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
	});

	it("D1c: proofs that don't hold and wildcards go out as they came", async () => {
		const world = await excepting();
		for (const name of ["nothing.broken.com.", "www.broken.com.", "a.wild.broken.com."]) {
			const type = name === "www.broken.com." ? "TXT" : "A";
			expect(await ask(world, name, { type }), name).toEqual(["bogus"]);
		}
		await world.entries([off("broken.com.")]);
		const nx = await world.question("nothing.broken.com.");
		expect([nx.value.rcode, nx.value.authenticated, nx.value.unchecked]).toEqual([3, false, ["broken.com."]]);
		expect(nx.value.authorities.length).toBeGreaterThan(0);
		const nodata = await world.question("www.broken.com.", { type: "TXT" });
		expect([nodata.value.rcode, nodata.value.answers, nodata.value.authenticated]).toEqual([0, [], false]);
		expect(await ask(world, "a.wild.broken.com.")).toEqual(UNCHECKED("203.0.113.103", "broken.com."));
	});

	it("D1d: a denial goes out as it came though the zone above the entry signed its SOA wrongly", async () => {
		const world = await excepting();
		await world.entries([off("www.broken.com.")]);
		expect(await ask(world, "www.broken.com.")).toEqual(UNCHECKED("203.0.113.101", "www.broken.com."));
		for (const [name, rcode] of [
			["www.broken.com.", 0],
			["below.www.broken.com.", 3]
		]) {
			const out = await world.question(name, { type: "TXT" });
			expect([out.error?.code, out.value?.rcode, out.value?.authenticated, out.value?.unchecked], name).toEqual([
				undefined,
				rcode,
				false,
				["www.broken.com."]
			]);
			expect(out.value.authorities.some((record) => record.type === 6), name).toBe(true);
		}
		expect((await world.question("mail.broken.com.", { type: "TXT" })).error?.code).toBe("bogus");
	});

	it.each([
		["a sibling of the zone", off("other.com."), "ox.com.", "A", 3],
		["a sibling inside a zone", off("host.other.com."), "i.other.com.", "A", 3],
		["an unsigned delegation, asked for its DS", off("plain.com."), "plain.com.", "DS", 0]
	])("leaves a proof alone whose record belongs to a name with an entry: %s", async (_, entry, name, type, rcode) => {
		const world = await excepting();
		await world.entries([entry]);
		const out = await world.question(name, { type });
		expect([out.error?.code, out.value?.rcode, out.value?.authenticated, out.value?.unchecked]).toEqual([undefined, rcode, true, undefined]);
	});

	it("is checked in full for a strict call, and nothing unchecked was kept for it (D3f)", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.")]);
		expect(await ask(world, "www.broken.com.")).toEqual(UNCHECKED("203.0.113.101", "broken.com."));
		expect(await ask(world, "www.broken.com.", { strict: true })).toEqual(["bogus"]);
	});

	it("asks for nothing when the client checks for itself", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.")]);
		const out = await world.question("www.broken.com.", { dnssec: { wanted: true, unchecked: true } });
		expect(out.value.unchecked).toBe(undefined);
	});

	it("D3: is on again when its time is over, with no turn of the job", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 100 })]);
		expect(await ask(world, "www.broken.com.")).toEqual(UNCHECKED("203.0.113.101", "broken.com."));
		await ask(world, "www.plain.com.");
		await world.clock.run(101_000);
		expect(await ask(world, "www.broken.com.")).toEqual(["bogus"]);
		// And when the job comes, what was learnt while the check was off is forgotten.
		world.resolver.look();
		await world.clock.run(0);
		expect(await world.forgotten()).toBe(true);
	});

	it("D3g: gives no answer when its time is over before the call is, with no turn of the job", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 1 })]);
		world.hold = true;
		// The alias isn't checked; its target is, and that check waits.
		const call = watched(world.resolve("back.broken.com."));
		await world.clock.run(0);
		expect(call.done).toBe(null);
		await world.clock.run(1000);
		await world.release();
		await world.clock.run(1000);
		expect([call.done?.value?.answers.length, call.done?.error?.code]).toEqual([undefined, "unready"]);
	});

	it("D3b: lets no answer live longer than the check is off, whichever link it is", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 1000 })]);
		for (const [name, address] of [
			["tobroken.other.com.", "203.0.113.105"],
			["back.broken.com.", "203.0.113.121"]
		]) {
			const out = await world.question(name);
			expect(said(out), name).toEqual([[address], false, ["broken.com."]]);
			for (const record of out.value.answers) expect(record.ttl, name).toBeLessThanOrEqual(1000);
			expect(out.value.answers.some((record) => record.ttl > 900), name).toBe(true);
		}
		const sound = await world.question("long.other.com.");
		expect([sound.value.unchecked, sound.value.answers[0].ttl > 1000]).toEqual([undefined, true]);
	});

	it("D3c: leaves the DS of the domain to the zone above, and doesn't take an entry that is off for too long", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.")]);
		expect(await ask(world, "www.broken.com.")).toEqual(UNCHECKED("203.0.113.101", "broken.com."));
		const ds = await world.question("broken.com.", { type: "DS" });
		expect([ds.value.authenticated, ds.value.unchecked]).toEqual([true, undefined]);
		await world.entries([off("broken.com.", { from: REAL - 25 * DAY, until: REAL + 5 * DAY })]);
		expect(await ask(world, "www.broken.com.")).toEqual(["bogus"]);
	});

	it("D3d: names every entry that was used, and lasts as long as the one that ends first", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 2000 }), off("notbroken.com.", { until: REAL + 500 })]);
		const out = await world.question("hop.broken.com.");
		expect(said(out)).toEqual([["203.0.113.112"], false, ["broken.com.", "notbroken.com."]]);
		for (const record of out.value.answers) expect(record.ttl).toBeLessThanOrEqual(500);
	});

	it.each([
		["its entry is taken away", [off("broken.com.")], [], "unready"],
		["another is added", [off("broken.com.")], [off("broken.com."), off("notbroken.com.")], "unready"]
	])("D3e: ends a call that runs when %s", async (_, before, after, code) => {
		const world = await excepting();
		await world.entries(before);
		world.hold = true;
		const call = watched(world.resolve("www.other.com."));
		await world.clock.run(0);
		expect(call.done).toBe(null);
		await world.entries(after);
		await world.release();
		await world.clock.run(1000);
		expect(call.done?.error?.code).toBe(code);
	});

	it("D3e: lets a call finish when only a setting changes", async () => {
		const world = await excepting();
		const entries = [off("broken.com.")];
		await world.entries(entries);
		world.hold = true;
		const call = watched(world.resolve("www.other.com."));
		await world.clock.run(0);
		await world.entries(entries, { timeout: 1600 });
		await world.release();
		await world.clock.run(1000);
		expect(call.done?.value?.authenticated).toBe(true);
	});

	it("D10: keeps and uses no proof for a name with an entry", async () => {
		const world = await excepting();
		await world.entries([off("nx.other.com.")]);
		// In the same gap of the zone as the name of the entry: without the entry the kept proof would answer for that one too.
		expect((await world.question("ny.other.com.")).value.rcode).toBe(3);
		for (let i = 0; i < 2; i++) {
			const since = world.mark();
			const out = await world.question("nx.other.com.");
			expect([out.value.rcode, out.value.authenticated, out.value.unchecked]).toEqual([3, false, ["nx.other.com."]]);
			expect(world.sent(since).filter((each) => each.includes(" nx.other.com. "))).not.toEqual([]);
		}
	});

	it("reads a damaged entry strictly: keys that can't be used fail everything below the name", async () => {
		const world = await excepting();
		await world.entries([own("other.com.", ["1 5 2 ab"])]);
		expect(await ask(world, "www.other.com.")).toEqual(["bogus"]);
		expect(await ask(world, "www.plain.com.")).toEqual([["203.0.113.81"], false, []]);
		await world.entries([off("other.com.", { until: "never" })]);
		expect(await ask(world, "www.other.com.")).toEqual([["203.0.113.121"], true, []]);
	});
});
