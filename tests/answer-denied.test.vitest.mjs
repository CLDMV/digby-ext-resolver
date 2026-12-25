/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/answer-denied.test.vitest.mjs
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
 * @fileoverview Only genuine answers go out: denials, their rcode, what opt-out leaves unproven, shortened names that are proven absent,
 * and calls that end while something is checked (answer.mjs, the NXDOMAIN branch of iterate.mjs).
 */

import { describe, expect, it } from "vitest";
import { lines } from "./helpers/answering.mjs";
import { asked, came, signedWorld, unsigned } from "./helpers/answering-signed.mjs";
import { chain, delegate, signs, type } from "./helpers/trusting.mjs";

const EXAMPLE_ZONE = "example.com.";
const WWW = "www.example.com.";
const NONE = "nx.example.com.";
const DEEP = "a.b.nothing.example.com.";
const ABOVE = "nothing.example.com.";
const NSEC3 = { denial: { salt: new Uint8Array([1]), iterations: 1 } };
const OPTOUT = { denial: { salt: new Uint8Array([1]), iterations: 0, optout: true } };
const KID = "kid.example.com.";
const KID_AT = "203.0.113.8";

const world = ({ sign, more = "", tree } = {}) => {
	const zones = chain({
		more: { [EXAMPLE_ZONE]: `${delegate("kid", "ns1.kid", KID_AT)}\nx.y.ent A 10.0.10.9${more}` },
		sign: { [EXAMPLE_ZONE]: sign }
	});
	zones[KID] = { at: KID_AT, zone: "www A 10.0.10.7\nback CNAME www.example.com." };
	return signedWorld(zones, { tree });
};
/** A zone's own replies to one name changed, of one type when given. Referrals pass as they are. */
const about = (name, edit, kind) => ({
	change: (message, question) =>
		message.flags.aa && asked(question) === name && (kind === undefined || question.type === kind) ? edit(message) : message
});
const rcoded = (rcode) => (message) => ({ ...message, rcode });
const bare = (message) => ({ ...message, authorities: unsigned(message.authorities).filter((each) => each.type === type.SOA) });
const names = (where) => where.asked().map((line) => line.split(" ")[1]);
const shortened = (where, resolver = {}) => where.resolver({ minimise: true, ...resolver });
const has = (value, kind) => value.authorities.some((record) => record.type === kind);

describe("a denial", () => {
	it.each([
		["a name that is not there", NONE, "A", 3, undefined],
		["a type that is not there", WWW, "AAAA", 0, undefined],
		["a name that is not there, with NSEC3", NONE, "A", 3, NSEC3]
	])("is authenticated, with its SOA and proof: %s", async (_, name, kind, rcode, sign) => {
		const where = await world({ sign });
		const out = await where.ask(name, { type: kind, wanted: true });
		expect(came(out)).toEqual([rcode, true]);
		const proof = sign === undefined ? type.NSEC : type.NSEC3;
		expect([has(out.value, type.SOA), has(out.value, type.RRSIG), has(out.value, proof)]).toEqual([true, true, true]);
	});

	it.each([
		["NODATA turned into NXDOMAIN", WWW, "AAAA", 3, undefined, [0, true]],
		["NXDOMAIN turned into NOERROR", NONE, "A", 0, undefined, [3, true]],
		["NODATA turned into NXDOMAIN, opt-out", WWW, "AAAA", 3, OPTOUT, [0, true]],
		["NXDOMAIN turned into NOERROR, opt-out", NONE, "A", 0, OPTOUT, [0, false]]
	])("has the rcode of the proof where there is one: %s", async (_, name, kind, rcode, sign, expected) => {
		const where = await world({ sign, tree: about(name, rcoded(rcode)) });
		expect(came(await where.ask(name, { type: kind }))).toEqual(expected);
	});

	it("is refused when its SOA doesn't hold", async () => {
		const spoil = (message) => ({
			...message,
			authorities: message.authorities.map((each) =>
				each.type === type.SOA ? { ...each, data: { ...each.data, serial: 2 } } : each
			)
		});
		const where = await world({ tree: about(NONE, spoil) });
		expect(came(await where.ask(NONE))).toEqual(["bogus", "signature"]);
	});

	it("hands out nothing it didn't look at", async () => {
		const data = { next: "stray2.example.com.", types: [type.A] };
		const stray = { name: "stray.example.com.", type: type.NSEC, class: 1, ttl: 300, data };
		const where = await world({ tree: about(NONE, (message) => ({ ...message, authorities: [...message.authorities, stray] })) });
		const out = await where.ask(NONE, { wanted: true });
		expect(came(out)).toEqual([3, true]);
		expect(out.value.authorities.filter((record) => record.name.toLowerCase() === stray.name)).toEqual([]);
	});

	it("of a zone that isn't signed goes out as it came", async () => {
		const where = await world();
		const out = await where.ask(`nx.${KID}`, { wanted: true });
		expect([came(out), lines(out.value.authorities).map((line) => line.split(" ")[1])]).toEqual([[3, false], ["SOA"]]);
	});
});

describe("what opt-out leaves", () => {
	it("is refused for an unsigned answer to a name that has its own record", async () => {
		let other = null;
		const where = await world({
			sign: OPTOUT,
			tree: about(WWW, (message) => ({ ...message, answers: unsigned(message.answers), authorities: other ?? [] }), type.A)
		});
		// A genuine proof about another name, put beside the forged answer.
		other = (await where.ask(NONE, { wanted: true })).value.authorities.map((record) => ({ ...record }));
		expect(came(await where.ask(WWW))).toEqual(["bogus", "missing"]);
	});

	it("is not authenticated when only an earlier link of the chain is unsigned", async () => {
		const where = await world();
		expect(came(await where.ask(`back.${KID}`))).toEqual([0, false]);
	});

	it("is not authenticated for a zone that is only passed over", async () => {
		const where = await world({ sign: OPTOUT });
		expect(came(await where.ask(`www.${KID}`))).toEqual([0, false]);
	});
});

describe("a shortened name that gets NXDOMAIN", () => {
	it.each([
		["NSEC", undefined],
		["NSEC3", NSEC3]
	])("ends the walk when the whole name is proven absent, with %s", async (_, sign) => {
		const where = await world({ sign });
		const out = await where.ask(DEEP, { wanted: true, resolve: shortened(where) });
		expect([came(out), has(out.value, type.SOA)]).toEqual([[3, true], true]);
		expect(names(where)).toContain(ABOVE);
		expect(names(where).filter((name) => name.endsWith(`b.${ABOVE}`))).toEqual([]);
	});

	it.each([
		["without a proof", { tree: about(ABOVE, bare) }],
		["with a proof that leaves a name out", { sign: OPTOUT }],
		["in a zone that isn't signed", {}, `a.b.nothing.${KID}`]
	])("has the whole name asked, %s", async (_, options, name = DEEP) => {
		const where = await world(options);
		const out = await where.ask(name, { resolve: shortened(where) });
		expect(came(out)[0]).toBe(3);
		expect(names(where)).toContain(name);
	});

	it("has the whole name asked when the proof is that the name is there", async () => {
		const full = "x.y.ent.example.com.";
		let where;
		// NXDOMAIN, with the signed record of the whole name beside: it is there, and only the type isn't.
		const forged = (message) => {
			const signed = where.tree.signed(EXAMPLE_ZONE);
			const record = signed.filter((each) => each.name === full && (each.type === type.NSEC || signs(each, type.NSEC, full)));
			return { ...message, rcode: 3, authorities: [...message.authorities, ...record] };
		};
		where = await world({ tree: about("ent.example.com.", forged) });
		const out = await where.ask(full, { type: "AAAA", resolve: shortened(where) });
		expect(came(out)).toEqual([0, true]);
		expect(names(where)).toContain(full);
	});

	it("is not looked at in a call that checks nothing", async () => {
		const where = await world();
		await where.ask(DEEP, { unchecked: true, resolve: shortened(where) });
		expect(names(where)).toContain(DEEP);
	});

	it("has its proof looked at once", async () => {
		const where = await world();
		let looked = 0;
		const trust = { ...where.trust, denies: (...args) => (looked++, where.trust.denies(...args)) };
		await where.ask(DEEP, { resolve: shortened(where, { trust }) });
		expect(looked).toBe(1);
	});

	it("fails the call when the call ends while it is looked at", async () => {
		const stop = new AbortController();
		const where = await world();
		const trust = {
			...where.trust,
			denies: (...args) => {
				stop.abort();
				return where.trust.denies(...args);
			}
		};
		const out = await where.ask(DEEP, { signal: stop.signal, resolve: shortened(where, { trust }) });
		expect([out.value, out.error?.cause?.aborted]).toEqual([undefined, true]);
		const before = where.calls().length;
		await where.clock.run(5_000);
		expect([where.calls().length, names(where).includes(DEEP)]).toEqual([before, false]);
	});
});

describe("a call's work", () => {
	it.each([
		["an answer", WWW],
		["a refusal", NONE]
	])("is ended once after %s", async (_, name) => {
		const where = await world({ tree: about(NONE, bare) });
		const ended = [];
		let begun = 0;
		const trust = {
			...where.trust,
			begin: (call) => (begun++, where.trust.begin(call)),
			end: (work) => (ended.push(work), where.trust.end(work))
		};
		await where.ask(name, { resolve: where.resolver({ trust }) });
		expect([begun, ended.length]).toEqual([1, 1]);
	});
});
