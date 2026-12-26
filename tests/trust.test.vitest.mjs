/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust.test.vitest.mjs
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
 * @fileoverview From the root's keys down to a zone, and from the zone to a record set or a denial: what is genuine, what is
 * unsigned and what fails its check (trust.mjs). Every row runs everything real around it, against a signed tree of name servers.
 */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
	COM,
	EXAMPLE,
	REAL,
	ROOT,
	SIGN,
	SUB,
	chain,
	createTrustWorld,
	delegate,
	made,
	said,
	signs,
	type,
	wrong
} from "./helpers/trusting.mjs";
import { createSigner, prove } from "./helpers/sign.mjs";
import { limits } from "../src/lib/limits.mjs";
import { signed } from "../src/lib/life.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const WWW = "www.sub.example.com.";
const OTHER = "203.0.113.7";

/** The questions of a walk for `name` A from the root, one for each of the four zones. */
const down = (name) => [ROOT, COM, EXAMPLE, SUB].map((address) => `${address} ${name} A`);
const asksFor = (world, kind, name) => world.asked().filter((line) => line.endsWith(` ${name} ${kind}`));
const noDs = (world) => world.asked().filter((line) => line.endsWith(" DS"));

describe("the join of R5 and R11a", () => {
	it("keeps the limits both lines rely on and names every leaf once", () => {
		expect(limits.call.time).toBe(4_000);
		expect(limits.wait.most).toBe(1_500);
		expect(limits.wait.tcp).toBe(2);
		expect(limits.health).toBeDefined();
		expect(limits.rest.cut.most).toBe(60_000);
		for (const group of ["memory", "cost", "referral", "prime"]) expect(limits[group], group).toBeDefined();
		expect(limits.rsa.exponent).toBe(5);
		expect(limits.check.covers).toBe(4);
		const source = readFileSync(new URL("../src/lib/codec.mjs", import.meta.url), "utf8");
		const leaves = [.../const REQUIRED = \[([^\]]*)\]/.exec(source)[1].matchAll(/"([^"]+)"/g)].map((found) => found[1]);
		expect(leaves.length).toBeGreaterThan(20);
		expect(leaves.filter((leaf, i) => leaves.indexOf(leaf) !== i)).toEqual([]);
	});
});

describe("how long something signed lasts", () => {
	const at = (ttl, own, originalTtl, left) => signed({ ttl, signature: { ttl: own, data: { originalTtl } }, until: REAL + left }, REAL);

	it("is the lowest of the set's TTL, the signature's, the one it was signed with and the time left", () => {
		expect([at(10, 20, 30, 40), at(20, 10, 30, 40), at(30, 40, 10, 20), at(20, 30, 40, 10)]).toEqual([10, 10, 10, 10]);
		expect(at(20, 30, 40, -5)).toBe(0);
		expect(at(20, 30, 40, 9.9)).toBe(9);
	});
});

describe("the way down", () => {
	it("finds a cold name four zones down genuine, with one DNSKEY question per zone and no DS question", async () => {
		const world = await createTrustWorld(chain());
		const out = await world.look(WWW);
		expect(said(out)).toBe("secure null");
		expect([out.value.zone, out.value.wildcard]).toEqual([SUB_ZONE, false]);
		// The keys of the zone itself are asked for first, before anything is known about the zones above.
		expect(world.asked()).toEqual([
			...down(WWW),
			`${SUB} ${SUB_ZONE} DNSKEY`,
			`${EXAMPLE} ${EXAMPLE_ZONE} DNSKEY`,
			`${COM} com. DNSKEY`
		]);
		expect([world.checked(type.A), world.checked(type.DS), world.checked(type.DNSKEY)]).toEqual([1, 3, 3]);
		expect(world.seen.most).toBe(1);
	});

	it("asks nothing about signatures for a second name of the same zone", async () => {
		const world = await createTrustWorld(chain());
		await world.look(WWW);
		world.forget();
		expect(said(await world.look("mail.sub.example.com."))).toBe("secure null");
		expect(world.asked()).toEqual([`${SUB} mail.sub.example.com. A`]);
		expect([world.seen.checks.length, world.checked(type.A)]).toEqual([1, 1]);
	});

	it("answers for a zone, asking for each DS where no walk has brought it", async () => {
		const world = await createTrustWorld(chain());
		const out = await world.zone(SUB_ZONE);
		expect([said(out), out.value.zone, out.value.origin, out.value.final]).toEqual(["secure null", SUB_ZONE, "public", false]);
		expect(out.value.keys).toHaveLength(1);
		expect(out.value.left).toBeGreaterThan(0);
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([ROOT, COM, EXAMPLE].map((address) => `${address} ${SUB_ZONE} DS`));
	});

	it("finds the signer of a zone that shares its parent's server, and asks for its DS", async () => {
		const world = await createTrustWorld(chain({ at: { [SUB_ZONE]: EXAMPLE } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.zone]).toEqual(["secure null", SUB_ZONE]);
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
	});

	it("goes the same way where a zone and its parent share a server and the zone below has its own", async () => {
		const world = await createTrustWorld(chain({ at: { [EXAMPLE_ZONE]: COM } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.zone]).toEqual(["secure null", SUB_ZONE]);
	});

	const UNSIGNED = [
		["on its own server, below NSEC", {}],
		["on its parent's server, below NSEC", { at: { [SUB_ZONE]: EXAMPLE } }],
		["below NSEC3 with opt-out", { sign: { [EXAMPLE_ZONE]: { denial: { salt: new Uint8Array([7]), iterations: 0, optout: true } } } }]
	];
	it.each(UNSIGNED)("finds an unsigned zone unsigned, cold: %s", async (_, options) => {
		const world = await createTrustWorld(chain({ ...options, sign: { ...options.sign, [SUB_ZONE]: null } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.zone]).toEqual(["insecure null", SUB_ZONE]);
		expect(asksFor(world, "DS", SUB_ZONE).length).toBeLessThanOrEqual(1);
	});

	it("asks the DS of a child once where a call without DO has kept the cuts", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: null } }));
		await world.run((work, call) => world.find(call, WWW), { checking: false });
		world.forget();
		const out = await world.look(WWW);
		expect([said(out), out.value.zone]).toEqual(["insecure null", SUB_ZONE]);
		expect(asksFor(world, "DS", SUB_ZONE)).toHaveLength(1);
	});

	it("takes no DS question for an opt-out proof that came with the referral, three records of it", async () => {
		// A salt with which the three names of the proof are three records.
		let world;
		for (let salt = 0; salt < 64; salt++) {
			const denial = { salt: new Uint8Array([salt]), iterations: 0, optout: true };
			const zones = chain({ more: { [EXAMPLE_ZONE]: "a A 10.0.10.1\nb A 10.0.10.2\nc A 10.0.10.3" }, sign: { [EXAMPLE_ZONE]: { denial }, [SUB_ZONE]: null } });
			world = await createTrustWorld(zones);
			if (prove(world.tree.signed(EXAMPLE_ZONE), SUB_ZONE, type.DS).length === 3) break;
		}
		expect(prove(world.tree.signed(EXAMPLE_ZONE), SUB_ZONE, type.DS)).toHaveLength(3);
		expect(said(await world.look(WWW))).toBe("insecure null");
		expect(noDs(world)).toEqual([]);
		expect(world.checked(type.NSEC3)).toBe(3);
	});
});

describe("something in a signed zone that isn't signed", () => {
	const DEEP = "www.x.y.sub.example.com.";
	const bare = (name) => (records) => records.filter((each) => !signs(each, type.A, name));

	it("is excused by an unsigned zone two labels down, past a name that is no zone", async () => {
		const zones = chain({ more: { [SUB_ZONE]: delegate("x.y", "ns1.x.y", SUB) } });
		zones["x.y.sub.example.com."] = { at: SUB, zone: "www A 10.0.10.7" };
		const world = await createTrustWorld(zones);
		const out = await world.look(DEEP);
		expect([said(out), out.value.zone]).toEqual(["insecure null", "x.y.sub.example.com."]);
		expect(asksFor(world, "DS", "y.sub.example.com.")).toContain(`${SUB} y.sub.example.com. DS`);
	});

	it("is not excused by a name that is no zone", async () => {
		const zones = chain({ more: { [SUB_ZONE]: "www.y A 10.0.10.7" }, sign: { [SUB_ZONE]: { after: bare("www.y.sub.example.com.") } } });
		const world = await createTrustWorld(zones);
		expect(said(await world.look("www.y.sub.example.com."))).toBe("bogus missing");
		expect(asksFor(world, "DS", "y.sub.example.com.")).toEqual([`${SUB} y.sub.example.com. DS`]);
	});

	it("is excused at the top of an unsigned zone", async () => {
		const zones = chain({ more: { [SUB_ZONE]: "@ A 10.0.10.8" }, sign: { [SUB_ZONE]: null }, at: { [SUB_ZONE]: EXAMPLE } });
		const world = await createTrustWorld(zones);
		expect(said(await world.look(SUB_ZONE))).toBe("insecure null");
	});

	it("doesn't excuse a record from outside the zone of an unsigned server", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: null } }));
		const found = made(SUB_ZONE);
		const record = { name: "www.example.net.", type: type.A, class: 1, ttl: 300, data: { address: "10.0.10.9" } };
		const rrset = { name: record.name, type: record.type, records: [record], ttl: record.ttl, signatures: [] };
		const out = await world.run((work) => world.trust.set(work, rrset, { found }));
		expect(said(out)).toBe("bogus missing");
	});

	it("doesn't call a set final bogus for a signature that names no zone", async () => {
		const deep = "www.y.sub.example.com.";
		const after = (records) =>
			records.flatMap((each) => (signs(each, type.A, deep) ? [{ ...each, data: { ...each.data, signerName: "y.sub.example.com." } }, each] : [each]));
		const world = await createTrustWorld(chain({ more: { [SUB_ZONE]: "www.y A 10.0.10.7" }, sign: { [SUB_ZONE]: { after } } }));
		const out = await world.look(deep);
		expect([said(out), out.value.final]).toEqual(["bogus denial", false]);
	});

	it("is checked against the signer closest to it where two are named", async () => {
		const after = (records) =>
			records.flatMap((each) => (signs(each, type.A, WWW) ? [{ ...each, data: { ...each.data, signerName: EXAMPLE_ZONE } }, each] : [each]));
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after } }, at: { [SUB_ZONE]: EXAMPLE } }));
		expect(said(await world.look(WWW))).toBe("secure null");
	});
});

describe("below an unsigned zone", () => {
	const plain = () => chain({ sign: { [EXAMPLE_ZONE]: null, [SUB_ZONE]: null } });

	it("asks nobody for a DS", async () => {
		const world = await createTrustWorld(plain());
		expect(said(await world.look(WWW))).toBe("insecure null");
		expect(world.asked()).toEqual([...down(WWW), `${COM} com. DNSKEY`]);
	});

	it("so an old server that knows no DS there fails nothing", async () => {
		const world = await createTrustWorld(plain(), { tree: { drop: [{ at: EXAMPLE, type: "DS" }] } });
		expect(said(await world.look(WWW))).toBe("insecure null");
		expect(noDs(world)).toEqual([]);
	});

	it("nor in an isolated call, which has no memory of it", async () => {
		const world = await createTrustWorld(plain(), { tree: { drop: [{ at: EXAMPLE, type: "DS" }] } });
		expect(said(await world.look(WWW, type.A, { isolated: true }))).toBe("insecure null");
		expect(noDs(world)).toEqual([]);
	});

	it("goes on to the DS where the zone above is one forged referral for a name that is no zone", async () => {
		let forged = false;
		const change = (message, { address, name }) => {
			if (forged || address !== EXAMPLE || name !== "x.b.example.com.") return message;
			forged = true;
			return {
				...message,
				flags: { ...message.flags, aa: false },
				rcode: 0,
				answers: [],
				authorities: [{ name: "b.example.com.", type: type.NS, class: 1, ttl: 3600, data: { target: "ns.b.example.com." } }],
				additionals: [{ name: "ns.b.example.com.", type: type.A, class: 1, ttl: 3600, data: { address: EXAMPLE } }]
			};
		};
		const zones = chain({ more: { [EXAMPLE_ZONE]: delegate("sub2.b", "ns1.sub2.b", OTHER) } });
		zones["sub2.b.example.com."] = { at: OTHER, zone: "www A 10.0.10.9", sign: SIGN };
		const world = await createTrustWorld(zones, { tree: { change } });
		await world.run((work, call) => world.find(call, "x.b.example.com."));
		expect(world.kept("cut").map((entry) => entry.key)).toContain("b.example.com.");

		const out = await world.zone("sub2.b.example.com.");
		expect(said(out)).toBe("secure null");
		expect(world.kept("cut").map((entry) => entry.key)).not.toContain("b.example.com.");
	});
});

describe("algorithms and digests nobody here can check", () => {
	const wrongDigest = (signer) => ({ ...signer.ds(2), data: { ...signer.ds(2).data, digestType: 250 } });
	const oldDs = (signer) => ({ ...signer.ds(2), data: { ...signer.ds(2).data, algorithm: 1 } });
	const CASES = [
		["an algorithm we don't have", { as: 253 }, "insecure null"],
		["only algorithm 1", { as: 1 }, "insecure null"],
		["a digest we don't have", { ds: (signer) => [wrongDigest(signer)] }, "insecure null"],
		["such a digest beside a good one", { ds: (signer) => [wrongDigest(signer), signer.ds(2)] }, "secure null"],
		["a DS of algorithm 1 beside a good one", { ds: (signer) => [oldDs(signer), signer.ds(2)] }, "secure null"]
	];
	it.each(CASES)("%s", async (_, sign, expected) => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: sign } }));
		expect(said(await world.look(WWW))).toBe(expected);
	});

	it.each([["before"], ["after"]])("never loads a DNSKEY of algorithm 1 that stands %s the good one", async (side) => {
		const after = (records, signer) => {
			const rest = records.filter((each) => each.type !== type.DNSKEY && !signs(each, type.DNSKEY, SUB_ZONE));
			const old = { ...signer.key, data: { ...signer.key.data, algorithm: 1 } };
			const both = side === "before" ? [old, signer.key] : [signer.key, old];
			return [...rest, ...both, signer.sign(both)];
		};
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after } } }));
		expect(said(await world.look(WWW))).toBe("secure null");
		expect(world.seen.loads).toEqual([1, 1, 1]);
	});

	it("fails a set of a secure zone that is signed with algorithm 1 only", async () => {
		const after = (records) =>
			records.map((each) => (signs(each, type.A, WWW) ? { ...each, data: { ...each.data, algorithm: 1 } } : each));
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after } } }));
		expect(said(await world.look(WWW))).toBe("bogus key");
	});

	it("passes over an RRSIG of algorithm 1 beside the good one", async () => {
		const after = (records) =>
			records.flatMap((each) => (signs(each, type.A, WWW) ? [{ ...each, data: { ...each.data, algorithm: 1 } }, each] : [each]));
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after } } }));
		expect(said(await world.look(WWW))).toBe("secure null");
		expect(world.checked(type.A)).toBe(1);
	});
});

describe("forged and lost", () => {
	const without = (kind, name) => (records) => records.filter((each) => !signs(each, kind, name));
	/** The signatures of one set again, naming another signer. */
	const named = (kind, name, signerName) => (records) =>
		records.map((each) => (signs(each, kind, name) ? { ...each, data: { ...each.data, signerName } } : each));

	it("fails a zone whose DS names none of its keys", async () => {
		const ds = (signer) => [{ ...signer.ds(2), data: { ...signer.ds(2).data, digest: new Uint8Array(32) } }];
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { ds } } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.final]).toEqual(["bogus key", true]);
		expect(world.kept("bad").map((entry) => [entry.key, entry.origin])).toEqual([[SUB_ZONE, "public"]]);
		expect(world.kept("cut").map((entry) => entry.key)).not.toContain(SUB_ZONE);
	});

	it("fails a set signed by a key that is not in the zone's set", async () => {
		const other = createSigner({ zone: SUB_ZONE, algorithm: 13, clock: { wall: () => REAL } });
		const after = (records) =>
			records.map((each) => (signs(each, type.A, WWW) ? other.sign(records.filter((r) => r.type === type.A && r.name === WWW)) : each));
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after } } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.zone]).toEqual(["bogus key", SUB_ZONE]);
		expect(world.checked(type.A)).toBe(0);
	});

	it.each([
		["below the owner", `x.${WWW}`],
		["beside it", "other.sub.example.com."],
		["above the zone that answered", EXAMPLE_ZONE]
	])("doesn't take a signer %s", async (_, signerName) => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after: named(type.A, WWW, signerName) } } }));
		expect(said(await world.look(WWW))).toBe("bogus missing");
		expect(world.checked(type.A)).toBe(0);
	});

	it("doesn't take a DS set signed by the zone it names", async () => {
		const world = await createTrustWorld(chain({ sign: { [EXAMPLE_ZONE]: { after: named(type.DS, SUB_ZONE, SUB_ZONE) } } }));
		const out = await world.look(WWW);
		expect(said(out)).toBe("bogus missing");
	});

	it.each([
		["the answer", SUB_ZONE, type.A, WWW],
		["the DS set", EXAMPLE_ZONE, type.DS, SUB_ZONE],
		["the DNSKEY set", SUB_ZONE, type.DNSKEY, SUB_ZONE]
	])("fails %s without its signatures as missing", async (_, zone, kind, name) => {
		const world = await createTrustWorld(chain({ sign: { [zone]: { after: without(kind, name) } } }));
		const began = world.clock.now();
		expect(said(await world.look(WWW))).toBe("bogus missing");
		expect(world.clock.now() - began).toBeLessThan(limits.call.time);
	});

	it("asks no DS for a DNSKEY set without signatures", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { after: without(type.DNSKEY, SUB_ZONE) } } }));
		await world.look(WWW);
		expect(noDs(world)).toEqual([]);
	});

	it("fails a DNSKEY reply without the set as missing, at once", async () => {
		let world;
		const change = (message, { address, type: asked }) => {
			if (address !== SUB || asked !== type.DNSKEY) return message;
			const soa = world.tree.signed(SUB_ZONE).filter((each) => each.type === type.SOA);
			return { ...message, answers: [], authorities: soa };
		};
		world = await createTrustWorld(chain(), { tree: { change } });
		const began = world.clock.now();
		expect(said(await world.look(WWW))).toBe("bogus missing");
		expect(world.clock.now() - began).toBeLessThan(limits.call.time);
	});

	it("keeps a parent's silence the call's own error, never bogus, and notes nothing", async () => {
		const world = await createTrustWorld(chain(), { tree: { drop: [{ at: COM, type: "DS" }] } });
		const out = await world.zone(EXAMPLE_ZONE);
		expect(out.error).toBeDefined();
		expect(world.kept("bad")).toEqual([]);
	});

	it("keeps a DNSKEY question that every server refuses the call's own error", async () => {
		const change = (message, { address, type: asked }) =>
			address === SUB && asked === type.DNSKEY ? { ...message, rcode: 5, answers: [], authorities: [] } : message;
		const world = await createTrustWorld(chain(), { tree: { change } });
		const out = await world.look(WWW);
		expect(out.error).toBeDefined();
		expect(world.kept("bad")).toEqual([]);
	});

	it("finds no bogus zone where a referral an earlier call kept for it was forged: it is asked for again", async () => {
		let forged = false;
		const change = (message, { address, name }) => {
			if (forged || address !== EXAMPLE || name !== "probe.sub.example.com.") return message;
			forged = true;
			return { ...message, additionals: [{ name: "ns1.sub.example.com.", type: type.A, class: 1, ttl: 3600, data: { address: OTHER } }] };
		};
		// The forged server answers everything, and for the keys it has its own.
		const rogue = createSigner({ zone: SUB_ZONE, algorithm: 13, clock: { wall: () => REAL } });
		const both = (message, asked) => {
			if (asked.address !== OTHER) return change(message, asked);
			const answers = asked.type === type.DNSKEY ? [rogue.key, rogue.sign([rogue.key])] : [];
			return { ...message, flags: { ...message.flags, aa: true }, rcode: 0, answers, authorities: [] };
		};
		const zones = chain();
		zones["other."] = { at: OTHER, zone: "www A 10.0.10.9" };
		const world = await createTrustWorld(zones, { tree: { change: both } });
		await world.run((work, call) => world.find(call, "probe.sub.example.com.").catch(() => null));
		expect(forged).toBe(true);
		world.forget();
		expect(said(await world.zone(SUB_ZONE))).toBe("secure null");
	});
});

describe("denials", () => {
	const NSEC3 = { denial: { salt: new Uint8Array([1]), iterations: 1 } };

	it.each([
		["NSEC", undefined],
		["NSEC3", NSEC3]
	])("finds a name and a type proven absent, with %s", async (_, sign) => {
		const world = await createTrustWorld(chain({ sign: { [EXAMPLE_ZONE]: sign } }));
		const gone = await world.look("nx.example.com.");
		expect([said(gone), gone.value.verdict, gone.value.zone]).toEqual(["secure null", "nxdomain", EXAMPLE_ZONE]);
		const empty = await world.look("www.example.com.", type.AAAA);
		expect([said(empty), empty.value.verdict]).toEqual(["secure null", "nodata"]);
	});

	it.each([
		["NSEC", undefined],
		["NSEC3", NSEC3]
	])("finds a wildcard answer genuine and nothing closer, with %s", async (_, sign) => {
		const world = await createTrustWorld(chain({ more: { [EXAMPLE_ZONE]: "*.wild A 10.0.10.4" }, sign: { [EXAMPLE_ZONE]: sign } }));
		const name = "a.wild.example.com.";
		const out = await world.run(async (work, call) => {
			const set = await world.judge(work, call, name);
			const closer = await world.trust.wildcard(work, { name, labels: set.labels, zone: set.zone, found: set.found });
			return { set, closer };
		});
		const { set, closer } = out.value;
		expect([set.state, set.wildcard, set.labels]).toEqual(["secure", true, 3]);
		expect(closer.state).toBe("secure");
	});

	it("passes opt-out on with a name it can't deny", async () => {
		const sign = { denial: { salt: new Uint8Array([1]), iterations: 0, optout: true } };
		const world = await createTrustWorld(chain({ sign: { [EXAMPLE_ZONE]: sign } }));
		const out = await world.look("nx.example.com.");
		expect([out.value.verdict, out.value.optout]).toEqual(["nxdomain", true]);
	});

	it("takes more iterations than it computes as unsigned", async () => {
		const sign = { denial: { salt: new Uint8Array(), iterations: 51 } };
		const world = await createTrustWorld(chain({ sign: { [EXAMPLE_ZONE]: sign, [SUB_ZONE]: null } }));
		expect(said(await world.look(WWW))).toBe("insecure null");
	});

	/** `denies` with records a row picks out of a signed zone. */
	const denying = (world, name, kind, records) =>
		world.run((work) => world.trust.denies(work, { name, type: kind, found: made(EXAMPLE_ZONE, { authorities: records }) }));
	const proofOf = (world, owner) => world.tree.signed(EXAMPLE_ZONE).filter((each) => each.name === owner && (each.type === type.NSEC || signs(each, type.NSEC, owner)));

	it("doesn't let the record of a delegation deny a name below it", async () => {
		const world = await createTrustWorld(chain());
		const out = await denying(world, WWW, type.A, proofOf(world, SUB_ZONE));
		expect(said(out)).toBe("bogus denial");
		expect(world.checked(type.NSEC)).toBe(1);
	});

	it("doesn't let a DNAME's record deny a name below it", async () => {
		const world = await createTrustWorld(chain({ more: { [EXAMPLE_ZONE]: "d DNAME example.net." } }));
		const out = await denying(world, "x.d.example.com.", type.A, proofOf(world, "d.example.com."));
		expect(said(out)).toBe("bogus denial");
	});

	it("doesn't take a proof from a record that a wildcard made", async () => {
		const world = await createTrustWorld(chain({ more: { [EXAMPLE_ZONE]: "*.w A 10.0.10.4" } }));
		const records = proofOf(world, "*.w.example.com.").map((each) => ({ ...each, name: "q.w.example.com." }));
		const out = await denying(world, "q.w.example.com.", type.AAAA, records);
		expect(said(out)).toBe("bogus denial");
	});

	it("never takes a proof of a zone that is not above the name as unsigned", async () => {
		// example.org. is signed; unsigned.example.org. on the same server is not, and has a key of its own lying about.
		const zones = chain();
		zones["."].zone += `\n${delegate("org.", "a.nic.org.", COM)}`;
		zones["org."] = { at: COM, zone: delegate("example.org.", "ns1.example.org.", OTHER), sign: SIGN };
		zones["example.org."] = { at: OTHER, zone: `www A 10.0.10.5\n${delegate("unsigned", "ns1.unsigned", OTHER)}`, sign: SIGN };
		zones["unsigned.example.org."] = { at: OTHER, zone: "x A 10.0.10.6", sign: { ...SIGN, ds: false } };
		const name = "www.example.org.";
		for (const rcode of [0, 3]) {
			let world;
			let forged = 0;
			const change = (message, asked) => {
				if (asked.name !== name || asked.type !== type.A || asked.address !== OTHER) return message;
				forged++;
				const unsigned = world.tree.signed("unsigned.example.org.");
				const owner = "x.unsigned.example.org.";
				const authorities = unsigned.filter((each) => each.name === owner && (each.type === type.NSEC || signs(each, type.NSEC, owner)));
				return { ...message, rcode, answers: [], authorities: [...unsigned.filter((each) => each.type === type.SOA), ...authorities] };
			};
			world = await createTrustWorld(zones, { tree: { change } });
			expect(said(await world.look(name)), `rcode ${rcode}`).toMatch(/^bogus /);
			expect(forged, `rcode ${rcode}`).toBe(1);
		}
	});

	it.each([["first"], ["last"]])("uses the proofs of two zones in one reply, the other zone's %s", async (place) => {
		const world = await createTrustWorld(chain());
		await world.zone(SUB_ZONE);
		const own = proofOf(world, "ftp.example.com.");
		const theirs = world.tree.signed(SUB_ZONE).filter((each) => each.type === type.NSEC || (each.type === type.RRSIG && each.data.typeCovered === type.NSEC));
		const records = place === "first" ? [...theirs, ...own] : [...own, ...theirs];
		const above = await denying(world, "ftp.example.com.", type.AAAA, records);
		expect([said(above), above.value.verdict, above.value.zone]).toEqual(["secure null", "nodata", EXAMPLE_ZONE]);
		const found = made(SUB_ZONE, { authorities: records });
		const below = await world.run((work) => world.trust.denies(work, { name: "www.sub.example.com.", type: type.AAAA, found }));
		expect([said(below), below.value.verdict, below.value.zone]).toEqual(["secure null", "nodata", SUB_ZONE]);
	});

	it("finds the right set behind twelve that are no signer's business", async () => {
		const world = await createTrustWorld(chain());
		const strangers = Array.from({ length: 12 }, (_, i) => {
			const name = `n${i}.example.net.`;
			return { name, type: type.NSEC, class: 1, ttl: 300, data: { next: "z.example.net.", types: [type.A] } };
		});
		const out = await denying(world, "ftp.example.com.", type.AAAA, [...strangers, ...proofOf(world, "ftp.example.com.")]);
		expect(said(out)).toBe("secure null");
	});
});

describe("a server asked again", () => {
	const again = (address) => ({ server: { address, port: 53, origin: "public", route: null } });
	const two = () => chain({ more: { [EXAMPLE_ZONE]: `sub 86400 NS ns2.sub\nns2.sub 86400 A ${OTHER}` }, at: { [SUB_ZONE]: [SUB, OTHER] } });
	const sent = (world) => world.calls().map((call) => `${call.to.address} ${call.transport}`);

	it("leaves it out while there is another", async () => {
		const world = await createTrustWorld(two());
		await world.run((work, call) => world.find(call, WWW));
		world.forget();
		await world.run((work, call) => world.walk.find(call, { name: "mail.sub.example.com.", type: type.A, again: again(SUB) }));
		expect(sent(world)).toEqual([`${OTHER} udp`]);
	});

	it("asks it once over TCP when it is the only one", async () => {
		const world = await createTrustWorld(chain());
		await world.run((work, call) => world.find(call, WWW));
		world.forget();
		const out = await world.run((work, call) => world.walk.find(call, { name: "mail.sub.example.com.", type: type.A, again: again(SUB) }));
		expect(out.error).toBeUndefined();
		expect(sent(world)).toEqual([`${SUB} tcp`]);
	});

	it("holds nothing back from a question with a shortened name", async () => {
		const world = await createTrustWorld(chain());
		const out = await world.run(
			(work, call) => world.walk.find(call, { name: WWW, type: type.A, again: again(COM) }),
			{ minimise: true }
		);
		expect(out.error).toBeUndefined();
		expect(sent(world).filter((line) => line.startsWith(`${COM} `))).toEqual([`${COM} udp`]);
	});
});
