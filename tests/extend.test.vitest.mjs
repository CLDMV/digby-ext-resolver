/**
 * @fileoverview The mark `extend: false` (CLDMV/digby#165): a result that is only good for a short time says so, so that nothing
 * keeps it or serves it beyond its TTLs. It is on a listed time server's late answer and on an answer for which a check was left
 * out, and on no other: those don't have the field at all.
 */

import { describe, expect, it } from "vitest";
import { brief } from "../src/lib/answer.mjs";
import { settle } from "./helpers/asking.mjs";
import { DAY, excepting, off, own } from "./helpers/excepting.mjs";
import { createWorld, REAL, tree } from "./helpers/resolving.mjs";

const EXAMPLE = "203.0.113.5";

/** A world whose machine is `ahead` seconds wrong, with `time.example.com` as the one time server. */
async function wrongBy(ahead) {
	const texts = tree({ "example.com.": { at: EXAMPLE, zone: "time A 203.0.113.84\nwww A 203.0.113.80", sign: { algorithm: 13 } } });
	const world = createWorld({ texts });
	world.clock.shift(ahead);
	world.resolver.measured({ reading: null, servers: ["time.example.com"] });
	await world.start();
	return world;
}

const ttls = (value) => [...value.answers, ...value.authorities].map((record) => record.ttl);

describe("an answer that is only good for a short time says so", () => {
	it("E1: a listed name answered the late way, its address and its no such type", async () => {
		const world = await wrongBy(20 * DAY);
		for (const [type, part] of [
			["A", "answers"],
			["AAAA", "authorities"]
		]) {
			const { value } = await world.question("time.example.com.", { type });
			expect([value.extend, value.authenticated, value[part].length > 0], type).toEqual([false, false, true]);
			expect(Math.max(...ttls(value)), type).toBeLessThanOrEqual(60);
		}
	});

	it("E2: a name below a domain whose check is off, a denial there, and a CNAME from outside into it", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 100 })]);
		for (const name of ["long.broken.com.", "nothing.broken.com.", "tobroken.other.com."]) {
			const { value } = await world.question(name);
			expect([value.extend, value.unchecked], name).toEqual([false, ["broken.com."]]);
			expect(ttls(value).length, name).toBeGreaterThan(0);
			expect(Math.max(...ttls(value)), name).toBeLessThanOrEqual(100);
		}
	});

	it("E3: the listed name the strict way, a signed name and an unsigned one have no such field", async () => {
		const world = await wrongBy(0);
		for (const name of ["time.example.com.", "www.example.com.", "www.plain.com."]) {
			const { value } = await world.question(name);
			expect("extend" in value, name).toBe(false);
			expect(Math.min(...ttls(value)), name).toBeGreaterThan(60);
		}
	});

	it("E3b: a client's CD below a check that is off gets no such field", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.")]);
		const { value } = await world.question("long.broken.com.", { dnssec: { wanted: true, unchecked: true } });
		expect(["extend" in value, "unchecked" in value]).toEqual([false, false]);
	});

	it("E3c: own keys, and a strict call below a check that is off, get no such field", async () => {
		const world = await excepting();
		await world.entries([own("other.com.", [world.line("other.com.")])]);
		const keyed = await world.question("www.other.com.");
		expect([keyed.value.authenticated, "extend" in keyed.value]).toEqual([true, false]);
		await world.entries([off("other.com.")]);
		const strict = await world.question("www.other.com.", { strict: true });
		expect([strict.value.authenticated, "extend" in strict.value, "unchecked" in strict.value]).toEqual([true, false, false]);
	});

	it("E5: a chain that ends at a name of ours is marked by what it went through, not by where it points", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 100 })]);
		const from = await world.question("hop.broken.com.", { stop: (name) => name === "x.notbroken.com." });
		expect([from.value.next, from.value.extend, from.value.unchecked]).toEqual(["x.notbroken.com.", false, ["broken.com."]]);
		expect(Math.max(...ttls(from.value))).toBeLessThanOrEqual(100);
		const into = await world.question("tobroken.other.com.", { stop: (name) => name === "x.broken.com." });
		expect([into.value.next, "extend" in into.value, "unchecked" in into.value]).toEqual(["x.broken.com.", false, false]);
	});

	it("E6: two calls at once for one name are both marked", async () => {
		const world = await excepting();
		await world.entries([off("broken.com.", { until: REAL + 100 })]);
		const { value } = await settle(world, Promise.all([world.resolve("long.broken.com."), world.resolve("long.broken.com.")]));
		expect(value.map((each) => [each.extend, each.unchecked])).toEqual([
			[false, ["broken.com."]],
			[false, ["broken.com."]]
		]);
	});

	it("E4: lowers what is above the limit, leaves the rest, and changes nothing that was given", () => {
		const given = Object.freeze({ rcode: 0, answers: Object.freeze([{ ttl: 300 }, { ttl: 30 }]), authorities: Object.freeze([{ ttl: 90 }]), next: null });
		const out = brief(given, 60);
		expect(out).toEqual({ rcode: 0, answers: [{ ttl: 60 }, { ttl: 30 }], authorities: [{ ttl: 60 }], next: null, extend: false });
		expect([out, out.answers, out.answers[0], out.authorities, out.authorities[0]].map((each) => Object.isFrozen(each))).toEqual([true, true, true, true, true]);
		expect(given.answers.map((record) => record.ttl)).toEqual([300, 30]);
	});
});
