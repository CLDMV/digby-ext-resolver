/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-kept.test.vitest.mjs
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
 * @fileoverview A forged referral that was kept for a zone above (trust.mjs): the cut a walk for a DS or for keys started at goes
 * before the zone below is blamed, at most once in each rest.
 */

import { describe, expect, it } from "vitest";
import { createSigner } from "./helpers/sign.mjs";
import { COM, EXAMPLE, REAL, ROOT, SUB, chain, createTrustWorld, said, signs, type, wrong } from "./helpers/trusting.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const PROBE = "probe.sub.example.com.";
const OTHER = "203.0.113.7";

const glue = (name, address) => ({ name, type: type.A, class: 1, ttl: 3600, data: { address } });

/**
 * A world with a server of its own at OTHER that answers everything with nothing, and keys of its own. Each of `forged` is
 * `[server, probe, host]`: that server's referral for the probe points `host` there, once.
 */
async function forging(forged) {
	const left = new Map(forged.map(([address, probe, host]) => [`${address} ${probe}`, host]));
	const rogue = createSigner({ zone: SUB_ZONE, algorithm: 13, clock: { wall: () => REAL } });
	const change = (message, { address, name, type: kind }) => {
		if (address === OTHER) {
			const answers = kind === type.DNSKEY ? [rogue.key, rogue.sign([rogue.key])] : [];
			return { ...message, flags: { ...message.flags, aa: true }, rcode: 0, answers, authorities: [], additionals: [] };
		}
		const key = `${address} ${name.toLowerCase()}`;
		const host = left.get(key);
		if (host === undefined) return message;
		left.delete(key);
		return { ...message, additionals: [glue(host, OTHER)] };
	};
	const zones = chain();
	zones["other."] = { at: OTHER, zone: "www A 10.0.10.9" };
	const world = await createTrustWorld(zones, { tree: { change } });
	/** The keys of the zones above are kept. Then each step loses a kept cut, and a walk for its probe gets it again, from a referral. */
	world.poison = async (steps) => {
		expect(said(await world.zone(EXAMPLE_ZONE))).toBe("secure null");
		for (const [zone, probe] of steps) {
			world.store.for(true).drop("cut", zone, { origin: "public" });
			await world.run((work, call) => world.find(call, probe).catch(() => null));
		}
		world.forget();
	};
	return world;
}

const times = (world, address, name, kind) => world.asked().filter((line) => line === `${address} ${name} ${kind}`).length;

describe("a forged referral kept for a zone above", () => {
	it("goes before the zone below is blamed, which comes out right in the same call", async () => {
		const world = await forging([[COM, PROBE, "ns1.example.com."]]);
		await world.poison([[EXAMPLE_ZONE, PROBE]]);
		expect(said(await world.zone(SUB_ZONE))).toBe("secure null");
		expect([times(world, OTHER, SUB_ZONE, "DS"), times(world, EXAMPLE, SUB_ZONE, "DS")]).toEqual([1, 1]);
		expect(world.kept("bad")).toEqual([]);
	});

	it("heals in two calls where there are two above one another, and never loops", async () => {
		// The lower cut first: the walk that forges it starts at the kept one above.
		const world = await forging([
			[COM, PROBE, "ns1.example.com."],
			[ROOT, "probe.com.", "a.nic.com."]
		]);
		await world.poison([
			[EXAMPLE_ZONE, PROBE],
			["com.", "probe.com."]
		]);
		const first = said(await world.zone(SUB_ZONE));
		const once = world.asked().length;
		// Past the zone's first rest.
		await world.clock.run(30_000);
		world.forget();
		const second = said(await world.zone(SUB_ZONE));
		expect([first.startsWith("bogus"), second]).toEqual([true, "secure null"]);
		expect(once).toBeLessThan(20);
	});

	it.each([
		["its keys", { after: (records) => records.flatMap((each) => (signs(each, type.DNSKEY, SUB_ZONE) ? wrong(each, 1) : [each])) }]
	])("costs a zone that is really broken in %s exactly one more round, and none while it rests", async (_, sign) => {
		const cold = await createTrustWorld(chain({ sign: { [SUB_ZONE]: sign } }));
		await cold.zone(SUB_ZONE);
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: sign } }));
		await world.zone(EXAMPLE_ZONE);
		world.forget();
		expect(said(await world.zone(SUB_ZONE)).startsWith("bogus")).toBe(true);
		const keys = (where) => times(where, SUB, SUB_ZONE, "DNSKEY");
		expect([keys(cold), keys(world)]).toEqual([1, 2]);
		for (let i = 0; i < 3; i++) {
			world.forget();
			expect(said(await world.zone(SUB_ZONE)).startsWith("bogus")).toBe(true);
			expect([keys(world), times(world, EXAMPLE, SUB_ZONE, "DS")]).toEqual([0, 0]);
		}
	});
});
