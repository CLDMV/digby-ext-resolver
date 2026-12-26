/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-memory.test.vitest.mjs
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
 * @fileoverview What checking remembers and for how long, and what it does with what it remembers (trust.mjs): kept keys and DS
 * sets, the second fetch, zones that rest as bad, and what rests on whose word.
 */

import { describe, expect, it } from "vitest";
import { createClock } from "./helpers/clock.mjs";
import { createStore, usable } from "../src/lib/store.mjs";
import { COM, EXAMPLE, REAL, SUB, chain, createTrustWorld, crowded, delegate, made, said, signedSet, signs, spoil, type, wrong } from "./helpers/trusting.mjs";
import { createSigner } from "./helpers/sign.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const WWW = "www.sub.example.com.";
const MAIL = "mail.sub.example.com.";
const OTHER = "203.0.113.7";

const asksFor = (world, kind, name) => world.asked().filter((line) => line.endsWith(` ${name} ${kind}`));
/** The entries of one kind and name that are still in date. */
const live = (world, kind, name) => world.kept(kind).filter((entry) => entry.key === name && entry.end > world.clock.now());
const badOnes = (world) => world.kept("bad").map((entry) => [entry.key, entry.origin]);

/** A world in which a row can take the signatures off the keys of sub.example.com. from some moment on. */
async function stripping(zones = chain(), options = {}) {
	const switched = { on: false };
	const change = (message, { address, type: asked }) =>
		switched.on && address === SUB && asked === type.DNSKEY
			? { ...message, answers: message.answers.filter((each) => each.type !== type.RRSIG) }
			: message;
	return { switched, world: await createTrustWorld(zones, { ...options, tree: { change } }) };
}

describe("kept keys that don't fit any more", () => {
	it("asks for the DS again where it has run out before the cut has", async () => {
		const world = await createTrustWorld(chain());
		await world.look(WWW);
		world.tree.roll(SUB_ZONE);
		await world.clock.run(7_200_000);
		world.forget();
		expect(said(await world.look(MAIL))).toBe("secure null");
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
	});

	it("fetches both again before it says anything, where the key changed within the hour", async () => {
		const world = await createTrustWorld(chain());
		await world.look(WWW);
		world.tree.roll(SUB_ZONE);
		await world.clock.run(60_000);
		world.forget();
		expect(said(await world.look(MAIL))).toBe("secure null");
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
		expect(asksFor(world, "DNSKEY", SUB_ZONE)).toContain(`${SUB} ${SUB_ZONE} DNSKEY`);
	});

	it("fetches nothing again for keys learnt a moment ago", async () => {
		const world = await createTrustWorld(chain());
		await world.look(WWW);
		world.tree.roll(SUB_ZONE);
		world.forget();
		expect(said(await world.look(MAIL))).toBe("bogus key");
		expect(world.asked()).toEqual([`${SUB} ${MAIL} A`]);
		expect(badOnes(world)).toEqual([]);
	});

	it("says bogus and final when the second fetch brings the same, and then asks nothing", async () => {
		const short = (records, signer) => {
			const rest = records.filter((each) => each.type !== type.DNSKEY && !signs(each, type.DNSKEY, SUB_ZONE));
			const key = { ...signer.key, ttl: 60 };
			return [...rest, key, signer.sign([key])];
		};
		const { world, switched } = await stripping(chain({ sign: { [SUB_ZONE]: { after: short } } }));
		expect(said(await world.zone(SUB_ZONE))).toBe("secure null");
		switched.on = true;
		await world.clock.run(70_000);
		world.forget();
		const out = await world.zone(SUB_ZONE);
		expect([said(out), out.value.final]).toEqual(["bogus missing", true]);
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
		expect(world.asked().filter((line) => line === `${SUB} ${SUB_ZONE} DNSKEY`)).toHaveLength(2);
		world.forget();
		const rested = await world.zone(SUB_ZONE);
		expect([said(rested), rested.value.final]).toEqual(["bogus signature", true]);
		expect(world.asked()).toEqual([]);
	});

	it("keeps keys no longer than the DS they rest on", async () => {
		const ds = (signer) => [{ ...signer.ds(2), ttl: 60 }];
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { ds } } }));
		await world.look(WWW);
		const [keys] = live(world, "keys", SUB_ZONE);
		expect(keys.end - world.clock.now()).toBeLessThanOrEqual(60_000);
	});
});

describe("a zone that rests as bad", () => {
	it("is asked and checked for nothing else until its pause is over, which doubles up to 150 s", async () => {
		const names = Array.from({ length: 100 }, (_, i) => `n${i} A 10.0.10.1`).join("\n");
		const world = await createTrustWorld(chain({ more: { [SUB_ZONE]: names }, sign: { [SUB_ZONE]: crowded() } }));
		await world.look(WWW);
		world.forget();
		for (let i = 0; i < 100; i++) expect(said(await world.look(`n${i}.${SUB_ZONE}`)), `name ${i}`).toBe("bogus signature");
		expect(world.seen.checks).toEqual([]);
		expect(world.asked().filter((line) => !line.endsWith(" A"))).toEqual([]);

		const pause = () => world.kept("bad")[0].value.pause;
		expect(pause()).toBe(5_000);
		for (const next of [10_000, 20_000, 40_000, 80_000, 150_000, 150_000]) {
			await world.clock.run(pause() + 1);
			world.forget();
			expect(said(await world.look(WWW))).toBe("bogus signature");
			expect(world.checked(type.DNSKEY)).toBeGreaterThanOrEqual(16);
			expect(pause()).toBe(next);
		}
	}, 60_000);
});

describe("what the memory says of an unsigned zone", () => {
	it("is enough for the names below it", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: null } }));
		await world.look(WWW);
		world.forget();
		expect(said(await world.look(MAIL))).toBe("insecure null");
		expect(world.asked()).toEqual([`${SUB} ${MAIL} A`]);
		expect(world.seen.checks).toEqual([]);
	});

	it("leaves nothing to ask about a name below one on its parent's server", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: null }, at: { [SUB_ZONE]: EXAMPLE } }));
		await world.look(WWW);
		world.forget();
		expect(said(await world.zone(`a.${SUB_ZONE}`))).toBe("insecure null");
		expect(world.asked()).toEqual([]);
	});

	it("adds nothing for a walk that is apart", async () => {
		const world = await createTrustWorld(chain());
		await world.run((work, call) => world.find(call, WWW));
		const kept = () => world.kept("cut", "ds", "keys", "whole", "bad").map((entry) => `${entry.kind} ${entry.key} ${entry.origin}`).sort();
		const before = kept();
		expect(said(await world.look(WWW, type.A, { how: { apart: true } }))).toBe("secure null");
		expect(kept()).toEqual(before);
	});
});

describe("a name that is no zone", () => {
	it("is bogus as a zone, and a cut kept for it goes", async () => {
		let forged = false;
		const change = (message, { address, name }) => {
			if (forged || address !== EXAMPLE || name !== "x.b.example.com.") return message;
			forged = true;
			return {
				...message,
				flags: { ...message.flags, aa: false },
				authorities: [{ name: "b.example.com.", type: type.NS, class: 1, ttl: 3600, data: { target: "ns.b.example.com." } }],
				additionals: [{ name: "ns.b.example.com.", type: type.A, class: 1, ttl: 3600, data: { address: EXAMPLE } }],
				rcode: 0,
				answers: []
			};
		};
		const world = await createTrustWorld(chain(), { tree: { change } });
		await world.run((work, call) => world.find(call, "x.b.example.com."));
		expect(world.kept("cut").map((entry) => entry.key)).toContain("b.example.com.");
		expect(said(await world.zone("b.example.com."))).toBe("bogus denial");
		expect(world.kept("cut").map((entry) => entry.key)).not.toContain("b.example.com.");
	});
});

describe("on whose word", () => {
	/** A name server's address as one of our own entries gives it: what is learnt from that server has origin none. */
	const ours = (host, address) => ({ address: (asked) => (asked === host ? { addresses: [address] } : null) });
	const NS_SUB = ["ns1.sub.example.com.", SUB];
	const NS_EXAMPLE = ["ns1.example.com.", EXAMPLE];

	it("doesn't keep keys that came from a server of ours, and keeps the public DS", async () => {
		const world = await createTrustWorld(chain());
		expect(said(await world.look(WWW, type.A, ours(...NS_SUB)))).toBe("secure null");
		expect(live(world, "keys", SUB_ZONE)).toEqual([]);
		expect(live(world, "ds", SUB_ZONE).map((entry) => entry.origin)).toEqual(["public"]);
	});

	it("doesn't note a zone as bad on what a server of ours sent as its keys", async () => {
		const { world, switched } = await stripping();
		switched.on = true;
		expect(said(await world.look(WWW, type.A, ours(...NS_SUB)))).toBe("bogus missing");
		expect(badOnes(world)).toEqual([]);
	});

	it("doesn't keep public keys that rest on a DS from a server of ours", async () => {
		const world = await createTrustWorld(chain());
		await world.look(WWW);
		// The DS has run out and the keys with it; the cut to the zone is still kept.
		await world.clock.run(3_700_000);
		expect(said(await world.look(MAIL, type.A, ours(...NS_EXAMPLE)))).toBe("secure null");
		expect(live(world, "keys", SUB_ZONE)).toEqual([]);
	});

	it("doesn't note a zone as bad that failed against a DS from a server of ours", async () => {
		const { world, switched } = await stripping();
		await world.look(WWW);
		await world.clock.run(3_700_000);
		switched.on = true;
		expect(said(await world.look(MAIL, type.A, ours(...NS_EXAMPLE)))).toBe("bogus missing");
		expect(badOnes(world)).toEqual([]);
	});

	const BAD = ["bad1", "bad2", "bad3"];
	it.each([
		["from a server of ours", ours(...NS_SUB), []],
		["from its public servers", {}, [[SUB_ZONE, "public"]]]
	])("notes a public zone as bad for a limit that sets %s used up, or not", async (_, options, noted) => {
		const names = BAD.map((label) => `${label}.${SUB_ZONE}`);
		const more = { [SUB_ZONE]: BAD.map((label) => `${label} A 10.0.10.1`).join("\n") };
		const world = await createTrustWorld(chain({ more, sign: { [SUB_ZONE]: { after: spoil(names) } } }));
		expect(said(await world.look(WWW))).toBe("secure null");
		const out = await world.run(async (work, call) => {
			const states = [];
			for (const name of names) states.push(said({ value: await world.judge(work, call, name) }));
			return states;
		}, options);
		expect(out.value).toEqual(["bogus signature", "bogus signature", "bogus signature"]);
		expect(badOnes(world)).toEqual(noted);
	});

	it("files keys that came over a route under that route only", async () => {
		const seenAs = (request, found) => (request.name === SUB_ZONE && request.type === type.DNSKEY ? { ...found, origin: "route#a" } : found);
		const world = await createTrustWorld(chain(), { seenAs });
		await world.zone(SUB_ZONE);
		expect(world.kept("keys").filter((entry) => entry.key === SUB_ZONE).map((entry) => entry.origin)).toEqual(["route#a"]);
	});

	it("doesn't keep public keys that rest on a DS that came over a route", async () => {
		const seenAs = (request, found) => (request.name === SUB_ZONE && request.type === type.DS ? { ...found, origin: "route#a" } : found);
		const world = await createTrustWorld(chain(), { seenAs });
		expect(said(await world.zone(SUB_ZONE))).toBe("secure null");
		expect(live(world, "keys", SUB_ZONE)).toEqual([]);
	});

	it("takes the next origin's entry where an address of the first one is one of ours", () => {
		const half = createStore({ clock: createClock(), size: 1_000_000 }).for(true);
		half.put("keys", "a.", { origin: "public", value: {}, ttl: 60, said: [{ host: "ns.a.", from: null }] });
		half.put("keys", "a.", { origin: "route#a", value: {}, ttl: 60 });
		const address = (host) => (host === "ns.a." ? { addresses: [] } : null);
		expect(usable(half, "keys", "a.", { address, origins: ["public", "route#a"] })?.origin).toBe("route#a");
	});

	it("doesn't note a zone as bad that failed against a DS that came over a route", async () => {
		const seenAs = (request, found) => (request.name === SUB_ZONE && request.type === type.DS ? { ...found, origin: "route#a" } : found);
		const { world, switched } = await stripping(chain(), { seenAs });
		switched.on = true;
		expect(said(await world.zone(SUB_ZONE))).toBe("bogus missing");
		expect(badOnes(world)).toEqual([]);
	});

	it.each([
		["none", []],
		["public", [[SUB_ZONE, "public"]]]
	])("counts sets of origin %s that use up a limit, against kept public keys", async (origin, noted) => {
		const world = await createTrustWorld(chain());
		await world.zone(SUB_ZONE);
		const out = await world.run(async (work) => {
			const states = [];
			for (const label of ["a", "b", "c"]) {
				const record = { name: `${label}.${SUB_ZONE}`, type: type.A, class: 1, ttl: 300, data: { address: "10.0.10.1" } };
				const set = signedSet(world, SUB_ZONE, [record]);
				const rrset = { ...set, signatures: wrong(set.signatures[0], 8) };
				states.push(said({ value: await world.trust.set(work, rrset, { found: made(SUB_ZONE, { origin }) }) }));
			}
			return states;
		});
		expect(out.value).toEqual(["bogus signature", "bogus signature", "bogus signature"]);
		expect(badOnes(world)).toEqual(noted);
	});

	it("notes nothing against an unsigned zone whose proof a limit left unchecked", async () => {
		const names = ["bad1", "bad2"].map((label) => `${label}.${SUB_ZONE}`);
		const zones = chain({
			more: {
				[SUB_ZONE]: "bad1 A 10.0.10.1\nbad2 A 10.0.10.1",
				[EXAMPLE_ZONE]: delegate("victim", "ns1.victim", OTHER)
			},
			sign: { [SUB_ZONE]: { after: spoil(names) } }
		});
		zones["victim.example.com."] = { at: OTHER, zone: "www A 10.0.10.2" };
		const world = await createTrustWorld(zones);
		await world.look(WWW);
		const out = await world.run(async (work, call) => {
			const states = [];
			for (const name of [...names, "www.victim.example.com."]) states.push(said({ value: await world.judge(work, call, name) }));
			return states;
		});
		expect(out.value.slice(0, 2)).toEqual(["bogus signature", "bogus signature"]);
		expect(out.value[2]).toMatch(/^bogus /);
		expect(badOnes(world)).toEqual([[SUB_ZONE, "public"]]);
	});

	it("keeps with each entry the addresses its cut depended on", async () => {
		const zones = chain();
		zones["."].zone += `\n${delegate("net.", "a.nic.net.", COM)}`;
		zones["net."] = { at: COM, zone: delegate("example.net.", "ns1.example.net.", OTHER) };
		zones["example.net."] = { at: OTHER, zone: `ns A ${EXAMPLE}` };
		// example.com.'s own server is the one without glue: what lies below it depends on that address.
		zones["com."].zone = "example.com. 86400 NS ns.example.net.";
		const world = await createTrustWorld(zones);
		expect(said(await world.look(WWW))).toBe("secure null");
		const hosts = (kind) => world.kept(kind).find((entry) => entry.key === SUB_ZONE).said.map((each) => each.host);
		expect(hosts("cut")).toContain("ns.example.net.");
		for (const kind of ["keys", "ds"]) expect(hosts(kind), kind).toContain("ns.example.net.");
	});
});

/* The DS records that came with a referral, and whose they are. */
describe("a DS that came with a referral", () => {
	it("is not believed without a signature that fits it", async () => {
		const rogue = createSigner({ zone: SUB_ZONE, algorithm: 13, clock: { wall: () => REAL } });
		const change = (message, { address, name }) => {
			if (address !== EXAMPLE || name !== WWW) return message;
			const authorities = message.authorities.map((each) => (each.type === type.DS ? rogue.ds(2) : each));
			return { ...message, authorities };
		};
		const world = await createTrustWorld(chain(), { tree: { change } });
		expect(said(await world.look(WWW))).toBe("secure null");
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
	});

	it("is asked for where its signature was dropped because the server holds a zone in between", async () => {
		const world = await createTrustWorld(chain({ at: { [EXAMPLE_ZONE]: COM } }));
		expect(said(await world.look(WWW))).toBe("secure null");
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${COM} ${SUB_ZONE} DS`]);
	});

	it("is not replaced by a zone further up where a signed zone lies in between", async () => {
		// Somebody who answers for com. refers straight to sub.example.com., with com.'s own proof about example.com.
		let world;
		const change = (message, { address, name }) => {
			if (address !== COM || name !== "probe.sub.example.com.") return message;
			const proof = world.tree.signed("com.").filter((each) => each.type === type.NSEC3 || (each.type === type.RRSIG && each.data.typeCovered === type.NSEC3));
			const referral = { name: SUB_ZONE, type: type.NS, class: 1, ttl: 86400, data: { target: "ns1.sub.example.com." } };
			const glue = { name: "ns1.sub.example.com.", type: type.A, class: 1, ttl: 86400, data: { address: SUB } };
			return { ...message, authorities: [referral, ...proof], additionals: [glue] };
		};
		const denial = { salt: new Uint8Array([1]), iterations: 0 };
		world = await createTrustWorld(chain({ sign: { "com.": { denial } } }), { tree: { change } });
		await world.run((work, call) => world.find(call, "probe.sub.example.com."));
		world.forget();
		expect(said(await world.zone(SUB_ZONE))).toBe("secure null");
		expect(asksFor(world, "DS", SUB_ZONE).length).toBeGreaterThan(0);
	});
});
