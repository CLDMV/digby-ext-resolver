/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-work.test.vitest.mjs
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
 * @fileoverview The limits on what checking may cost, and how it ends (trust.mjs): signature checks, records, proofs, one check at
 * a time, a call that is let go in the middle.
 */

import { describe, expect, it } from "vitest";
import { SIGN, addresses, chain, createTrustWorld, crowded, delegate, made, said, signedSet, signs, type, wrong } from "./helpers/trusting.mjs";
import { direct } from "./helpers/anchors.mjs";

const SUB_ZONE = "sub.example.com.";
const WWW = "www.sub.example.com.";
const OTHER = "203.0.113.7";

const record = (name, last = 1) => ({ name, type: type.A, class: 1, ttl: 300, data: { address: `10.0.10.${last}` } });
const badOnes = (world) => world.kept("bad").map((entry) => entry.key);
/** The signature of the A set at www, replaced by these. */
const atWww = (replace) => ({ after: (records) => records.flatMap((each) => (signs(each, type.A, WWW) ? replace(each) : [each])) });

describe("signature checks", () => {
	it("stops after sixteen that failed: keys of one tag, eight signatures", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: crowded() } }));
		const out = await world.look(WWW);
		expect([said(out), out.value.final]).toEqual(["bogus signature", true]);
		// Two for the zones above, sixteen for this one, and no seventeenth.
		expect(world.checked(type.DNSKEY)).toBe(18);
		expect(badOnes(world)).toEqual([SUB_ZONE]);
	});

	it("loads none of 33 keys", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: crowded(33) } }));
		expect(said(await world.look(WWW))).toBe("bogus key");
		expect(world.seen.loads).toEqual([1, 1]);
		expect(world.checked(type.DNSKEY)).toBe(2);
	});

	it("passes over eight signatures that no key fits and checks the good one behind them", async () => {
		const others = (signature) => [
			...Array.from({ length: 8 }, (_, i) => ({ ...signature, data: { ...signature.data, keyTag: (signature.data.keyTag + i + 1) & 0xffff } })),
			signature
		];
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: atWww(others) } }));
		expect(said(await world.look(WWW))).toBe("secure null");
		expect(world.checked(type.A)).toBe(1);
	});

	it("tries eight signatures of a set and not the ninth, which is the good one", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: atWww((signature) => [...wrong(signature, 8), signature]) } }));
		expect(said(await world.look(WWW))).toBe("bogus signature");
		expect(world.checked(type.A)).toBe(8);
		expect(badOnes(world)).toEqual([]);
	});

	it("has one check of a call out at a time", async () => {
		const world = await createTrustWorld(chain());
		await world.zone(SUB_ZONE);
		const sets = ["a", "b", "c"].map((label) => signedSet(world, SUB_ZONE, [record(`${label}.${SUB_ZONE}`)]));
		const out = await world.run((work) => Promise.all(sets.map((set) => world.trust.set(work, set, { found: made(SUB_ZONE) }))));
		expect(out.value.map((each) => each.state)).toEqual(["secure", "secure", "secure"]);
		expect(world.seen.most).toBe(1);
	});
});

describe("a set of a denial", () => {
	it("is checked once in a call", async () => {
		const world = await createTrustWorld(chain());
		await world.zone(SUB_ZONE);
		world.forget();
		const name = `ftp.${SUB_ZONE}`;
		const authorities = world.tree.signed(SUB_ZONE).filter((each) => each.type === type.NSEC || (each.type === type.RRSIG && each.data.typeCovered === type.NSEC));
		const found = made(SUB_ZONE, { authorities });
		const out = await world.run(async (work) => {
			await world.trust.denies(work, { name, type: type.AAAA, found });
			const first = world.checked(type.NSEC);
			await world.trust.denies(work, { name, type: type.AAAA, found });
			return [first, world.checked(type.NSEC)];
		});
		const [first, both] = out.value;
		expect(first).toBeGreaterThan(0);
		expect(both).toBe(first);
	});
});

describe("records", () => {
	it.each([
		[500, "secure null", 1],
		[501, "bogus signature", 0]
	])("takes a signed set of %i addresses: %s", async (count, expected, checks) => {
		const world = await createTrustWorld(chain());
		await world.zone(SUB_ZONE);
		world.forget();
		const set = signedSet(world, SUB_ZONE, addresses(WWW, count));
		const out = await world.run((work) => world.trust.set(work, set, { found: made(SUB_ZONE) }));
		expect(said(out)).toBe(expected);
		expect(world.checked(type.A)).toBe(checks);
	});

	it("ends a call that would put more than 5,000 records in order to be checked", async () => {
		const world = await createTrustWorld(chain());
		const out = await world.run(async (work) => {
			const states = [];
			for (let i = 0; i < 11; i++) {
				// The zone's keys first: a set needs its signer.
				await world.trust.zone(work, SUB_ZONE);
				const set = signedSet(world, SUB_ZONE, addresses(`n${i}.${SUB_ZONE}`, 500));
				states.push(await world.trust.set(work, set, { found: made(SUB_ZONE) }).then((each) => each.state, (error) => error.code));
			}
			return states;
		});
		// Six records of the zones on the way, then 500 for each set: the tenth is one too many.
		expect(out.value).toEqual([...Array(9).fill("secure"), "limit", "limit"]);
		expect(badOnes(world)).toEqual([SUB_ZONE]);
	});

	it("checks twelve of 4,000 signed NSEC sets and no more", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { algorithm: 15 } } }));
		await world.zone(SUB_ZONE);
		world.forget();
		const signer = world.tree.signers[SUB_ZONE];
		const authorities = Array.from({ length: 4_000 }, (_, i) => {
			const nsec = { name: `x${i}.${SUB_ZONE}`, type: type.NSEC, class: 1, ttl: 300, data: { next: `x${i}a.${SUB_ZONE}`, types: [type.A] } };
			return [nsec, signer.sign([nsec])];
		}).flat();
		const out = await world.run((work) => world.trust.denies(work, { name: WWW, type: type.AAAA, found: made(SUB_ZONE, { authorities }) }));
		expect(said(out)).toBe("bogus denial");
		expect(world.checked(type.NSEC)).toBe(12);
	}, 60_000);
});

describe("who is noted when a limit is reached", () => {
	/** The chain with sixteen more signed zones below example.com. */
	const many = () => {
		const names = [...Array.from({ length: 15 }, (_, i) => `c${i}`), "good"];
		const zones = chain({ more: { "example.com.": names.map((label) => delegate(label, `ns1.${label}`, OTHER)).join("\n") } });
		for (const label of names) zones[`${label}.example.com.`] = { at: OTHER, zone: "www A 10.0.10.1", sign: SIGN };
		return zones;
	};
	/** `count` sets of a zone checked in one call; stops at the first that is rejected. */
	async function use(world, work, zone, count) {
		for (let i = 0; i < count; i++) {
			const set = signedSet(world, zone, [record(`n${i}.${zone}`)]);
			await world.trust.set(work, set, { found: made(zone) });
		}
	}

	it("nobody, when fifteen zones used six checks each before the zone that used ten", async () => {
		const world = await createTrustWorld(many());
		const out = await world.run(async (work) => {
			for (let i = 0; i < 15; i++) await use(world, work, `c${i}.example.com.`, 4);
			await use(world, work, "good.example.com.", 8);
		});
		expect(out.error?.code).toBe("limit");
		expect(badOnes(world)).toEqual([]);
	});

	it("nobody, when a client asks a sound zone for a name with so many labels that hashing them is too much", async () => {
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { denial: { salt: new Uint8Array([1]), iterations: 50 } } } }));
		// 61 names to hash, 51 rounds each.
		const long = await world.look(`${"a.".repeat(60)}${SUB_ZONE}`);
		expect([said(long), badOnes(world)]).toEqual(["rejected limit", []]);
		expect(said(await world.look(WWW))).toBe("secure null");
	});

	it("the zone that used most of it, not the good one that came last", async () => {
		const world = await createTrustWorld(many());
		const out = await world.run(async (work) => {
			await use(world, work, "c0.example.com.", 58);
			await use(world, work, "good.example.com.", 40);
		});
		expect(out.error?.code).toBe("limit");
		expect(badOnes(world)).toEqual(["c0.example.com."]);
	});
});

describe("the end of a call", () => {
	/** How often a cold lookup asks, and how often it checks. */
	const STEPS = Array.from({ length: 7 }, (_, i) => i + 1);

	it.each(STEPS)("asks nothing more once it is let go at question %i", async (at) => {
		const controller = new AbortController();
		let count = 0;
		const change = (message, { name }) => {
			if (name !== "." && ++count === at) controller.abort();
			return message;
		};
		const world = await createTrustWorld(chain(), { tree: { change } });
		const out = await world.look(WWW, type.A, { signal: controller.signal });
		expect(out.error).toBeDefined();
		const sent = world.asked();
		await world.clock.run(10_000);
		expect(world.asked()).toEqual(sent);
		// At most the questions that were on their way when the call was let go.
		expect(sent.length).toBeLessThanOrEqual(at + 2);
		expect(badOnes(world)).toEqual([]);
	});

	it.each(STEPS)("checks nothing more once it is let go at check %i", async (at) => {
		const controller = new AbortController();
		let count = 0;
		const run = (...args) => {
			if (++count === at) controller.abort();
			return direct(...args);
		};
		const world = await createTrustWorld(chain(), { run });
		const out = await world.look(WWW, type.A, { signal: controller.signal });
		expect(out.error).toBeDefined();
		await world.clock.run(10_000);
		expect(count).toBe(at);
		expect(badOnes(world)).toEqual([]);
	});

	it.each([
		["that ran to its end", undefined],
		["that was let go", 3]
	])("holds nothing of the call in its work after a call %s", async (_, at) => {
		const controller = new AbortController();
		let count = 0;
		const run = (...args) => {
			if (++count === at) controller.abort();
			return direct(...args);
		};
		const world = await createTrustWorld(chain(), { run });
		const sizes = (work) => Object.values(work).filter((each) => each instanceof Map).map((each) => each.size);
		let held;
		let before;
		const out = await world.run(
			async (work, call) => {
				held = work;
				try {
					return await world.judge(work, call, WWW);
				} finally {
					before = sizes(work);
				}
			},
			{ signal: controller.signal }
		);
		// What was still on its way has had its turn.
		await world.clock.run(10_000);
		await new Promise((resolve) => setImmediate(resolve));
		expect(out.error?.code).toBe(at === undefined ? undefined : "timeout");
		expect(before.some((size) => size > 0)).toBe(true);
		expect({ maps: sizes(held), call: held.call, denial: held.denial, leave: held.leave }).toEqual({
			maps: [0, 0, 0, 0, 0, 0],
			call: null,
			denial: null,
			leave: null
		});
	});

	// walk.run aborts the call's signal when the call has ended, so a listener that is left on would run then.
	it("lets the checks go once for a call that ran to its end, not again when the walk aborts its signal", async () => {
		const world = await createTrustWorld(chain());
		const { leave } = world.verify;
		let left = 0;
		world.verify.leave = (call) => {
			left++;
			return leave(call);
		};
		const out = await world.look(WWW);
		expect(said(out)).toBe("secure null");
		expect(left).toBe(1);
	});

	it("gives up a check that is still out when it is let go", async () => {
		const controller = new AbortController();
		// The first check is never answered.
		const run = () => queueMicrotask(() => controller.abort());
		const world = await createTrustWorld(chain(), { run });
		let ended = false;
		await world.run(
			async (work, call) => {
				try {
					return await world.judge(work, call, WWW);
				} finally {
					ended = true;
				}
			},
			{ signal: controller.signal }
		);
		await world.clock.run(0);
		expect(ended).toBe(true);
	});

	it("can be ended twice, and answers nothing after it", async () => {
		const world = await createTrustWorld(chain());
		const out = await world.run(async (work) => {
			world.trust.end(work);
			world.trust.end(work);
			return world.trust.zone(work, SUB_ZONE).then(
				() => "answered",
				(error) => error.code
			);
		});
		expect(out.value).toBe("timeout");
	});
});
