/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/anchors-unread.test.vitest.mjs
 *	@Date: 2026-12-25T23:00:00-08:00 (1798268400)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T23:00:00-08:00 (1798268400)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A key for the root that is entered before Digby knows what it has stored, or right after a new set of parts, with the
 * whole resolver (CLDMV/digby#109). The built-in key is the tree's own, "old"; the root's set has it and is signed by "new" alone.
 */

import { describe, expect, it } from "vitest";
import { createMemory } from "./helpers/anchors.mjs";
import { createWorld, INTERFACES, LISTENERS, policy, ROOT, watched } from "./helpers/resolving.mjs";
import { wire } from "./helpers/codec.mjs";
import { createSigner, keyTag } from "./helpers/sign.mjs";
import { createResolver } from "../src/lib/resolver.mjs";

const hex = (ds) => Buffer.from(ds.data.digest).toString("hex");
const refused = (reason) => ({ value: { taken: null, reason } });

/** The stored value with the new key in this state. */
const stored = (signer, state) => ({
	version: 1,
	seen: { start: null, boot: null, uptime: null },
	keys: [{ tag: keyTag(signer.key.data), algorithm: 8, digest: hex(signer.ds(2)), state, since: 1_797_900_000, first: null }]
});

function setup() {
	const signers = {};
	const change = (message, about) => {
		if (signers.old === undefined || about.name !== "." || about.type !== wire.type.parse("DNSKEY")) return message;
		const records = [signers.old.key, signers.fresh.key].map((record) => ({ ...record, ttl: 172_800 }));
		return { ...message, answers: [...records, signers.fresh.sign(records)] };
	};
	// `lost` takes two addresses.
	const world = createWorld({ roots: [ROOT, "198.51.100.9"], tree: { change } });
	const signer = (id) => createSigner({ zone: ".", algorithm: 8, clock: world.clock, id });
	signers.old = signer(".");
	signers.fresh = signer("second");
	const kept = createMemory(world.clock);
	const { read } = kept;
	/** What reading does: the resolver keeps the function it was given, so it is switched behind it. */
	const reading = { now: read };
	kept.read = () => reading.now();
	const apply = (resolver, more) => resolver.apply({ policy: policy(more), ranges: ["10.0.0.0/8"], interfaces: INTERFACES });

	/** A resolver that begins on this memory. */
	function begin() {
		const resolver = createResolver({ ...world.options, memory: { ...world.memory, anchors: kept } });
		resolver.listeners({ listeners: LISTENERS });
		apply(resolver);
		return resolver;
	}
	const state = (resolver) => resolver.status().anchors.state;
	return { world, kept, reading, works: () => (reading.now = read), begin, apply, state, fresh: signers.fresh };
}

const BROKEN = [
	["fails", () => Promise.reject(new Error("read stand-in"))],
	["never answers", () => new Promise(() => {})]
];

describe("while what is stored can't be read", () => {
	it.each(BROKEN)("a revoked key that is entered stays away when the read %s, and afterwards", async (_how, broken) => {
		const { world, kept, reading, works, begin, state, fresh } = setup();
		kept.value = stored(fresh, "revoked");
		reading.now = broken;
		const resolver = begin();
		const out = watched(resolver.offer([fresh.ds(2)], "person"));
		await world.clock.run(6_000);
		expect(out.done).toEqual(refused("unread"));
		expect([state(resolver), kept.writes.length]).toEqual(["lost", 0]);

		works();
		const again = watched(resolver.offer([fresh.ds(2)], "person"));
		await world.clock.run(6_000);
		expect(again.done).toEqual(refused("revoked"));
		expect(state(resolver)).toBe("lost");
		resolver.stop();
	});

	it("nobody is asked about a key", async () => {
		const { world, reading, begin, state, fresh } = setup();
		reading.now = BROKEN[0][1];
		const resolver = begin();
		await world.clock.run(1_000);
		expect(state(resolver)).toBe("lost");
		const mark = world.mark();
		const out = watched(resolver.offer([fresh.ds(2)], "person"));
		await world.clock.run(0);
		expect([out.done, world.sent(mark)]).toEqual([refused("unread"), []]);
		resolver.stop();
	});

	it("the note on a key that was taken over stays, and goes once it is known", async () => {
		const { world, kept, reading, works, begin, fresh } = setup();
		kept.value = { ...stored(fresh, "valid"), note: { digest: hex(fresh.ds(2)), at: 1_797_900_000, by: "person" } };
		reading.now = BROKEN[0][1];
		const resolver = begin();
		await world.clock.run(1_000);
		expect(await resolver.noted()).toBe("unread");

		works();
		await world.clock.run(60_000);
		expect(resolver.status().anchors.taken).toMatchObject({ by: "person" });
		expect(await resolver.noted()).toBe(null);
		await world.clock.run(0);
		expect([resolver.status().anchors.taken, kept.value.note]).toEqual([null, undefined]);
		resolver.stop();
	});
});

describe("right after a new set of parts", () => {
	it.each([
		["a change of the settings", (resolver, apply) => apply(resolver, { timeout: 400 })],
		["a jump of the clock, which makes the set anew", (resolver) => resolver.flush()]
	])("a key that is entered after %s waits for the first round and is taken", async (_what, renew) => {
		const { world, begin, apply, state, fresh } = setup();
		const resolver = begin();
		await world.clock.run(1_000);
		expect(state(resolver)).toBe("lost");
		renew(resolver, apply);
		expect(state(resolver)).toBe("none");
		const out = watched(resolver.offer([fresh.ds(2)], "person"));
		await world.clock.run(1_000);
		expect(out.done?.value).toMatchObject({ taken: { tag: keyTag(fresh.key.data) }, reason: null });
		expect(state(resolver)).toBe("known");
		resolver.stop();
	});
});
