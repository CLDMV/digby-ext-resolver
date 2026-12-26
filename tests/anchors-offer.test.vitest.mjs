/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/anchors-offer.test.vitest.mjs
 *	@Date: 2026-12-25T22:00:00-08:00 (1798264800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T22:00:00-08:00 (1798264800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A Digby that slept through a change of the root's keys (CLDMV/digby#109): when it says `lost`, and what it takes of a
 * key that is offered then. "Old" is the only built-in key (`a`), "new" the one that signs (`c`); `b` is a third.
 */

import { describe, expect, it, vi } from "vitest";
import { createAnchorWorld, createMemory, DAY, HOUR, REAL } from "./helpers/anchors.mjs";
import { HINTED, watch } from "./helpers/root.mjs";
import { createSigner, keyTag, type } from "./helpers/sign.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createAnchors } from "../src/lib/anchors.mjs";
import { createFollow } from "../src/lib/follow.mjs";
import { rootServer } from "../src/lib/hints.mjs";

/** The key with the REVOKE bit. */
const revoked = (signer) => ({ ...signer.key, data: { ...signer.key.data, flags: signer.key.data.flags | 0x80 } });
/** Signs as the revoked key does: under the tag it has with the bit. */
const itself = (signer) => ({ sign: (records, dates) => signer.sign(records, { ...dates, tag: keyTag(revoked(signer).data) }) });
const hex = (ds) => Buffer.from(ds.data.digest).toString("hex");
const state = (anchors) => {
	const { state, reason } = anchors.status();
	return [state, reason];
};
/** A signature that ended long ago. */
const ended = (world) => () => ({ inception: world.real() - 40 * DAY, expiration: world.real() - 10 * DAY });

/** The root serves this set. */
function serve(world, keys, by) {
	world.zone.keys = keys.map((each) => each.key ?? each);
	world.zone.signers = by;
}

/** A world whose root has the new key only, after its first round: `lost`. */
async function slept({ keys, by, kept, options, ...more } = {}) {
	const world = createAnchorWorld(more);
	const { b, c } = world.signers;
	serve(world, keys ?? [c], by ?? [c]);
	const memory = kept === undefined ? createMemory(world.clock) : kept;
	await world.start({ kept: memory, ...options });
	return { world, memory, b, c, a: world.signers.a };
}

/** Offer a key and let what it asks for happen. */
async function offer(world, records, anchors = world.made.anchors) {
	const out = watch(anchors.offer(records));
	await world.clock.run(0);
	return out;
}
const refused = (reason) => ({ taken: null, reason });
/** Do names work again? */
async function works(world) {
	const out = watch(world.made.anchors.ready({ deadline: world.clock.now() + 1000 * HOUR }));
	await world.clock.run(0);
	return out.value !== undefined;
}
/** The resolver stops and starts again with the same memory. */
async function restart(world, memory) {
	world.made.anchors.stop();
	// The key set goes, the root's addresses stay: `world.root` isn't restarted with the anchors.
	world.store.root.set({ ...world.store.root.get(), keys: null });
	world.build({ kept: memory });
	world.made.anchors.start();
	await world.clock.run(0);
}
const asked = (world) => world.asked(type.DNSKEY).length;

describe("K30a: when the root has other keys", () => {
	it("is lost when the set has the new key only", async () => {
		const { world } = await slept();
		expect(state(world.made.anchors)).toEqual(["lost", "unmatched"]);
		await world.clock.run(120_000);
		expect(state(world.made.anchors)).toEqual(["lost", "unmatched"]);
	});

	it("is lost when the old key is still there and signs no longer", async () => {
		const world = createAnchorWorld();
		const { a, c } = world.signers;
		serve(world, [a, c], [c]);
		await world.start();
		expect(state(world.made.anchors)).toEqual(["lost", "unmatched"]);
		await world.clock.run(120_000);
		expect(state(world.made.anchors)).toEqual(["lost", "unmatched"]);
	});

	it("is not lost for a signature that is wrong, with the old key in the set", async () => {
		const world = createAnchorWorld();
		const { a, c } = world.signers;
		serve(world, [a, c], [c]);
		world.zone.forged = true;
		await world.start();
		expect(state(world.made.anchors)).toEqual(["none", "signature"]);
	});

	it("is not lost for a stranger's set that nobody signed", async () => {
		const { world } = await slept({ by: [] });
		expect(state(world.made.anchors)).toEqual(["none", "unsigned"]);
	});
});

describe("K30b: with forwarders that take every name", () => {
	const TWO = HINTED.slice(0, 2);

	/** Anchors that ask these addresses as forwarders. `sets` says, by address, what each gives: `new`, `old`, `bare` (new, not signed), `ended` (old, ended) or nothing. */
	async function forwarding(addresses, sets) {
		const world = createAnchorWorld();
		const { a, c } = world.signers;
		world.zone.answer = (query, { address, type: wanted }) => {
			const which = sets[addresses.indexOf(address)];
			if (which === undefined) return null;
			const signer = which === "old" || which === "ended" ? a : c;
			const dates = which === "ended" ? ended(world)() : undefined;
			if (wanted === type.DNSKEY) return world.keyReply(query, { keys: [signer.key], by: which === "bare" ? [] : [signer], dates });
			return wanted === type.SOA ? world.soaReply(query, { by: signer }) : null;
		};
		world.build();
		const anchors = createAnchors({
			ask: world.ask,
			root: world.root,
			keys: world.made.keys,
			verify: world.made.verify,
			time: world.made.time,
			store: world.store,
			random: world.random,
			later: (ms, fn) => {
				const id = world.clock.timers.set(fn, ms);
				return () => world.clock.timers.clear(id);
			},
			ds: [a.ds(2)],
			world: () => ({ list: addresses.map(rootServer) })
		});
		world.root.start();
		anchors.start();
		await world.clock.run(30_000);
		return anchors;
	}

	it("believes one alone", async () => {
		expect(state(await forwarding(TWO.slice(0, 1), ["new"]))).toEqual(["lost", "unmatched"]);
	});

	it("is lost when one says so and the other is silent", async () => {
		expect(state(await forwarding(TWO, ["new"]))).toEqual(["lost", "unmatched"]);
	});

	it("is not lost when the other's answer isn't signed", async () => {
		expect(state(await forwarding(TWO, ["new", "bare"]))[0]).toBe("none");
	});

	it.each([
		["first", ["ended", "new"]],
		["second", ["new", "ended"]]
	])("is not lost when the %s gives a set that the old key signed and that has ended", async (_which, sets) => {
		expect(state(await forwarding(TWO, sets))[0]).toBe("none");
	});

	it("is not lost when the other gives a set that the old key signs", async () => {
		expect(state(await forwarding(TWO, ["new", "old"]))).toEqual(["known", null]);
	});
});

describe("K30c: a set of strangers that has ended", () => {
	it("says to look at the clock", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = ended(world);
		serve(world, [world.signers.c], [world.signers.c]);
		await world.start();
		expect(state(world.made.anchors)).toEqual(["lost", "clock"]);
	});
});

describe("K37: a key entered by hand", () => {
	it("is taken, names work, and it is still there after a restart", async () => {
		const { world, memory, c } = await slept();
		const out = await offer(world, [c.ds(2)]);
		expect(out.value).toEqual({ taken: { tag: keyTag(c.key.data), digest: hex(c.ds(2)) }, reason: null });
		expect(state(world.made.anchors)).toEqual(["known", null]);
		expect(await works(world)).toBe(true);
		expect(world.made.anchors.status().taken).toMatchObject({ tag: keyTag(c.key.data), by: "person" });
		await restart(world, memory);
		expect(state(world.made.anchors)).toEqual(["known", null]);
		expect(await works(world)).toBe(true);
	});

	it("takes the offered key only, not the others of the set", async () => {
		const world = createAnchorWorld();
		const { b, c } = world.signers;
		serve(world, [c, b], [c, b]);
		await world.start();
		expect((await offer(world, [c.ds(2)])).value.reason).toBe(null);
		expect(world.made.anchors.status().anchors.find((each) => each.tag === keyTag(b.key.data))?.state).toBe("pending");
	});

	it("is not there when one digit is wrong", async () => {
		const { world, c } = await slept();
		const record = c.ds(2);
		record.data.digest[0] ^= 1;
		expect((await offer(world, [record])).value).toEqual(refused("absent"));
		expect(state(world.made.anchors)[0]).toBe("lost");
	});

	it("is not there while a stranger's set comes", async () => {
		const { world, b, c } = await slept();
		serve(world, [b], [b]);
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("absent"));
		expect(world.made.anchors.status().anchors).toHaveLength(1);
	});

	it("is not asked about while Digby knows the root's keys", async () => {
		const world = createAnchorWorld();
		await world.start();
		const before = asked(world);
		expect((await offer(world, [world.signers.c.ds(2)])).value).toEqual(refused("known"));
		expect(asked(world)).toBe(before);
	});

	it("is not asked about while nobody can say whether Digby needs one", async () => {
		const { world, c } = await slept({ by: [] });
		const before = asked(world);
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("unclear"));
		expect(asked(world)).toBe(before);
	});

	it("waits for the first round when it is entered right after the start", async () => {
		const world = createAnchorWorld();
		serve(world, [world.signers.c], [world.signers.c]);
		world.build({ kept: createMemory(world.clock) });
		world.root.start();
		world.made.anchors.start();
		expect((await offer(world, [world.signers.c.ds(2)])).value?.reason).toBe(null);
		expect(state(world.made.anchors)).toEqual(["known", null]);
	});

	it("is ended by a stop while it waits for the first round, and nobody is asked", async () => {
		const world = createAnchorWorld();
		const memory = createMemory(world.clock);
		let read;
		memory.read = () => new Promise((resolve) => (read = resolve));
		world.build({ kept: memory });
		world.root.start();
		world.made.anchors.start();
		const out = await offer(world, [world.signers.c.ds(2)]);
		expect(out.done).toBe(false);
		world.made.anchors.stop();
		read(null);
		await world.clock.run(0);
		expect([out.error?.code, asked(world), memory.value]).toEqual(["unready", 0, null]);
	});
});

describe("K32a: the key has to have signed the set, and the set has to be in date", () => {
	it.each([
		["a key that is in the set and didn't sign it", "unsigned", (world) => serve(world, [world.signers.b, world.signers.c], [world.signers.c]), "b"],
		["a set that the key signed and that has ended", "clock", (world) => (world.zone.keyDates = ended(world)), "c"]
	])("refuses %s, twice, and stores nothing", async (_what, reason, change, which) => {
		const { world, memory } = await slept();
		change(world);
		for (let i = 0; i < 2; i++) expect((await offer(world, [world.signers[which].ds(2)])).value).toEqual(refused(reason));
		expect([memory.value, world.made.anchors.status().anchors.length]).toEqual([null, 1]);
	});
});

describe("K37b: a machine clock that is wrong", () => {
	it("in 1970 is no obstacle, and Digby's time is right afterwards", async () => {
		const { world, c } = await slept({ off: -REAL });
		expect((await offer(world, [c.ds(2)])).value.reason).toBe(null);
		expect(world.made.time.wall()).toBeGreaterThanOrEqual(REAL - 3600);
		expect(await works(world)).toBe(true);
	});

	it("40 days ahead refuses the key and leaves Digby's time where it was", async () => {
		const { world, memory, c } = await slept({ off: 40 * DAY });
		const before = [world.made.time.wall(), world.made.time.status()];
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("clock"));
		expect([world.made.time.wall(), world.made.time.status()]).toEqual(before);
		expect(memory.value).toBe(null);
	});
});

describe("K37d: an old recorded set in 1970", () => {
	it("is taken, since it is what the person said; the next genuine set is used as always", async () => {
		const world = createAnchorWorld({ off: -REAL });
		const { c } = world.signers;
		const then = () => ({ inception: REAL - 365 * DAY - 3600, expiration: REAL - 365 * DAY + 14 * DAY });
		world.zone.keyDates = then;
		world.zone.soaDates = then;
		serve(world, [c], [c]);
		const memory = createMemory(world.clock);
		await world.start({ kept: memory, floor: REAL - 400 * DAY });
		expect(state(world.made.anchors)[0]).toBe("lost");
		expect((await offer(world, [c.ds(2)])).value.reason).toBe(null);
		world.zone.keyDates = () => ({ inception: world.real() - 3600, expiration: world.real() + 14 * DAY });
		world.zone.soaDates = world.zone.keyDates;
		await restart(world, memory);
		expect(state(world.made.anchors)).toEqual(["known", null]);
		expect(world.made.time.status().root).toBeGreaterThanOrEqual(REAL - 3600);
	});
});

describe("K37c: a revoked key never comes back", () => {
	const stored = (c) => ({
		version: 1,
		seen: { start: null, boot: null, uptime: null },
		keys: [{ tag: keyTag(c.key.data), algorithm: 13, digest: hex(c.ds(2)), state: "revoked", since: REAL, first: null }]
	});

	it("is refused when it is stored as revoked, twice, also after a restart", async () => {
		const world = createAnchorWorld();
		const { b, c } = world.signers;
		serve(world, [b, c], [b, c]);
		const memory = createMemory(world.clock);
		memory.value = stored(c);
		await world.start({ kept: memory });
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
		await restart(world, memory);
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
		expect(world.made.anchors.status().anchors.find((each) => each.tag === keyTag(c.key.data))?.state).toBe("revoked");
	});

	it("is refused when the set has it with the mark on it", async () => {
		const world = createAnchorWorld();
		const { b, c } = world.signers;
		serve(world, [revoked(c), b], [b]);
		await world.start();
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
		expect(world.made.anchors.status().anchors).toHaveLength(1);
	});

	/** The first address that is asked for the keys shows C with the mark, signed by B alone. `others` answers for the rest. */
	async function marked(others) {
		const { world, b, c } = await slept();
		let first = null;
		world.zone.answer = (query, { address, type: wanted }) => {
			if (wanted !== type.DNSKEY) return undefined;
			first ??= address;
			return address === first ? world.keyReply(query, { keys: [revoked(c), b.key], by: [b] }) : others(world, query);
		};
		const out = watch(world.made.anchors.offer([c.ds(2)]));
		await world.clock.run(60_000);
		return out.value;
	}

	it("is taken when one address alone shows the mark and another gives the set it signed", async () => {
		expect((await marked(() => undefined))?.reason).toBe(null);
	});

	it("is refused as withdrawn when one address shows the mark and no other answers", async () => {
		expect(await marked(() => null)).toEqual(refused("revoked"));
	});

	it("is not there, rather than withdrawn, when one address shows the mark and the others a set without it", async () => {
		const others = (world, query) => world.keyReply(query, { keys: [world.signers.b.key], by: [world.signers.b] });
		expect(await marked(others)).toEqual(refused("absent"));
	});

	/** Once lost, the first address shows C with the mark, signed by C itself too. The others give the older set, which C signed. */
	async function withdrawn(more) {
		const made = await slept(more);
		const { world, b, c } = made;
		let first = null;
		world.zone.answer = (query, { address, type: wanted }) => {
			if (wanted !== type.DNSKEY) return undefined;
			first ??= address;
			return address === first ? world.keyReply(query, { keys: [revoked(c), b.key], by: [b, itself(c)] }) : undefined;
		};
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
		world.zone.answer = null;
		// B signs from now on too: a set that only a revoked key signs isn't a stranger's.
		serve(world, [b, c], [b, c]);
		return made;
	}

	it("is revoked for good when it signed the mark itself, whatever other addresses still give", async () => {
		const { world, memory, c } = await withdrawn();
		expect(memory.value?.keys.find((each) => each.digest === hex(c.ds(2)))?.state).toBe("revoked");
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
		await restart(world, memory);
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
	});

	const CLOCKS = [
		["far behind", -5 * 365 * DAY],
		["far ahead", 40 * DAY]
	];

	it.each(CLOCKS)("is revoked at an offer by its own signature with the clock %s", async (_how, off) => {
		const { memory, c } = await withdrawn({ off });
		expect(memory.value?.keys.find((each) => each.digest === hex(c.ds(2)))?.state).toBe("revoked");
	});

	it.each(CLOCKS)("is revoked in a round by its own signature with the clock %s, and the other key serves", async (_how, off) => {
		const world = createAnchorWorld({ off, ds: ({ a, b }) => [a.ds(2), b.ds(2)] });
		const { a, b } = world.signers;
		const memory = createMemory(world.clock);
		// Signed by the revoked key alone: nothing in this set can put the clock right.
		serve(world, [revoked(a), b], [itself(a)]);
		await world.start({ kept: memory });
		const states = () => [a, b].map((signer) => world.made.anchors.status().anchors.find((each) => each.tag === keyTag(signer.key.data))?.state);
		expect(states()).toEqual(["revoked", "valid"]);
		expect(memory.value?.keys.find((each) => each.digest === hex(a.ds(2)))?.state).toBe("revoked");

		serve(world, [revoked(a), b], [b, itself(a)]);
		// A clock that is behind is put right by the root itself, one that is ahead by a person.
		if (off > 0) world.clock.shift(-off);
		await world.clock.run(120_000);
		expect([state(world.made.anchors), states()]).toEqual([["known", null], ["revoked", "valid"]]);
		expect(await works(world)).toBe(true);
	});

	it("is refused when what was stored of its revocation is damaged and Digby starts again", async () => {
		const { world, memory, c } = await withdrawn();
		memory.value = { ...memory.value, seen: "junk" };
		await restart(world, memory);
		expect([world.made.anchors.status().stored, state(world.made.anchors)[0]]).toEqual(["unreadable", "lost"]);
		expect((await offer(world, [c.ds(2)])).value).toEqual(refused("revoked"));
	});

	it("is refused when every key was revoked, and one that signs the set now ends that", async () => {
		const world = createAnchorWorld();
		const { a, c } = world.signers;
		serve(world, [a, c], [c, a]);
		const memory = createMemory(world.clock);
		memory.value = { ...stored(c), keys: [{ ...stored(a).keys[0], state: "revoked" }] };
		await world.start({ kept: memory });
		expect(state(world.made.anchors)).toEqual(["lost", "revoked"]);
		expect((await offer(world, [a.ds(2)])).value).toEqual(refused("revoked"));
		expect((await offer(world, [c.ds(2)])).value.reason).toBe(null);
		expect(state(world.made.anchors)).toEqual(["known", null]);
		expect(world.made.anchors.status().anchors.find((each) => each.tag === keyTag(a.key.data))?.state).toBe("revoked");
	});
});

describe("K37e: one at a time", () => {
	/** A world that is lost, with a round out whose question isn't answered. */
	async function held() {
		const world = await slept();
		world.world.zone.answer = (query, { type: wanted }) => (wanted === type.DNSKEY ? null : undefined);
		const before = asked(world.world);
		for (let i = 0; i < 100 && asked(world.world) === before; i++) await world.world.clock.run(250);
		expect(asked(world.world), "a round is out").toBeGreaterThan(before);
		world.world.zone.answer = null;
		return world;
	}

	it("tries the key after the round that runs", async () => {
		const { world, c } = await held();
		const out = watch(world.made.anchors.offer([c.ds(2)]));
		await world.clock.run(0);
		expect(out.done).toBe(false);
		await world.clock.run(60_000);
		expect(out.value?.reason).toBe(null);
		expect(state(world.made.anchors)).toEqual(["known", null]);
	});

	it("takes two offers one after the other", async () => {
		const { world, b, c } = await slept();
		const first = watch(world.made.anchors.offer([c.ds(2)]));
		const second = watch(world.made.anchors.offer([b.ds(2)]));
		await world.clock.run(0);
		expect([first.value?.reason, second.value]).toEqual([null, refused("known")]);
	});

	it("is ended by a stop, and stores nothing", async () => {
		const { world, memory, c } = await slept();
		world.zone.answer = (query, { type: wanted }) => (wanted === type.DNSKEY ? null : undefined);
		const out = watch(world.made.anchors.offer([c.ds(2)]));
		await world.clock.run(0);
		world.made.anchors.stop();
		await world.clock.run(60_000);
		expect([out.error?.code, memory.value]).toEqual(["unready", null]);
	});
});

describe("K37f: writing fails", () => {
	it("uses the key, says so, and writes it later", async () => {
		const { world, memory, c } = await slept();
		const write = memory.write;
		memory.write = async () => {
			throw new Error("full");
		};
		expect((await offer(world, [c.ds(2)])).value.reason).toBe(null);
		expect(await works(world)).toBe(true);
		expect(world.made.anchors.status().stored).toBe("failed");
		memory.write = write;
		await world.clock.run(25 * HOUR);
		expect(memory.value?.keys.map((each) => each.digest)).toContain(hex(c.ds(2)));
		expect(world.made.anchors.status().stored).toBe(null);
	});
});

describe("the lost state is told", () => {
	it("after each round that ended in it, and after no other", async () => {
		const world = createAnchorWorld();
		serve(world, [world.signers.c], [world.signers.c]);
		world.build();
		const lost = vi.fn();
		const anchors = createAnchors({
			ask: world.ask,
			root: world.root,
			keys: world.made.keys,
			verify: world.made.verify,
			time: world.made.time,
			store: world.store,
			random: world.random,
			later: (ms, fn) => {
				const id = world.clock.timers.set(fn, ms);
				return () => world.clock.timers.clear(id);
			},
			ds: [world.signers.a.ds(2)],
			lost
		});
		world.root.start();
		anchors.start();
		await world.clock.run(0);
		expect(lost).toHaveBeenCalledTimes(1);
		await world.clock.run(6_000);
		expect(lost).toHaveBeenCalledTimes(2);
		serve(world, [world.signers.a], [world.signers.a]);
		await world.clock.run(60_000);
		const calls = lost.mock.calls.length;
		expect(anchors.status().state).toBe("known");
		await world.clock.run(48 * HOUR);
		expect(lost).toHaveBeenCalledTimes(calls);
	});
});

describe("K41: a restart of the machine", () => {
	it("renews the boot and the uptime for a set with the same start", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = () => ({ inception: REAL - 3600, expiration: REAL + 14 * DAY });
		const memory = createMemory(world.clock);
		await world.start({ kept: memory });
		const before = memory.value.seen;
		await world.clock.run(HOUR);
		memory.reboot("boot-2");
		await restart(world, memory);
		expect(memory.value.seen.start).toBe(before.start);
		expect(memory.value.seen.boot).toBe("boot-2");
		expect(memory.value.seen.uptime).toBeLessThan(before.uptime);
	});
});

describe("K42 and what follow.mjs keeps of a key that was taken", () => {
	/** A follower over a stored value, with the built-in key `a`. */
	async function follower(value) {
		const world = createAnchorWorld();
		world.build();
		await world.made.keys.prove();
		const memory = createMemory(world.clock);
		memory.value = value;
		const follow = createFollow({ keys: world.made.keys, verify: world.made.verify, time: world.made.time, memory, ds: [world.signers.a.ds(2)] });
		await follow.load();
		return { world, memory, follow, ...world.signers };
	}
	const key = (signer, more) => ({ tag: keyTag(signer.key.data), algorithm: 13, digest: hex(signer.ds(2)), state: "valid", since: REAL, first: null, ...more });
	const value = (keys, note) => ({ version: 1, seen: { start: null, boot: null, uptime: null }, keys, ...(note !== undefined && { note }) });

	it("K42: counts the keys with a note, without one and with junk for one", async () => {
		const { c } = await follower(null);
		const note = { digest: hex(c.ds(2)), at: REAL, by: "person" };
		for (const [given, taken] of [
			[note, { tag: keyTag(c.key.data), at: REAL, by: "person" }],
			[undefined, null],
			[{ digest: "junk", at: REAL, by: "me" }, null],
			["junk", null]
		]) {
			const { follow } = await follower(value([key(c)], given));
			expect(follow.trusts(hex(c.ds(2)))).toBe(true);
			expect(follow.taken()).toEqual(taken);
		}
	});

	it("keeps the note until it has been noted", async () => {
		const { follow, memory, c } = await follower(null);
		expect(follow.take(c.key, "iana")).toBe(null);
		follow.keep();
		await vi.waitFor(() => expect(memory.value?.note?.by).toBe("iana"));
		follow.noted();
		await vi.waitFor(() => expect(memory.value.note).toBeUndefined());
		expect([follow.taken(), follow.trusts(hex(c.ds(2)))]).toEqual([null, true]);
	});

	it("never takes a revoked key", async () => {
		const { follow, c } = await follower(value([key(createSigner({ zone: ".", algorithm: 13, clock: { wall: () => REAL } }))]));
		const world = await follower(value([key(c, { state: "revoked" })]));
		expect(world.follow.take(c.key, "person")).toBe("revoked");
		expect(world.follow.trusts(hex(c.ds(2)))).toBe(false);
		expect(follow.trusted()).toHaveLength(2);
	});

	it("takes nothing and lets no note go before what is stored is known", async () => {
		const { world, a, c } = await follower(null);
		const memory = createMemory(world.clock);
		const note = { digest: hex(c.ds(2)), at: REAL, by: "person" };
		memory.value = value([key(c)], note);
		const follow = createFollow({ keys: world.made.keys, verify: world.made.verify, time: world.made.time, memory, ds: [a.ds(2)] });
		expect([follow.unread(), follow.take(c.key, "person"), follow.noted()]).toEqual([true, "unread", "unread"]);
		expect(follow.trusts(hex(c.ds(2)))).toBe(false);
		await follow.load();
		expect([follow.unread(), follow.taken()?.by, follow.noted(), follow.taken()]).toEqual([false, "person", null, null]);
	});

	it("keeps the revocation of a key it doesn't hold only when that key is offered and there is room", async () => {
		const held = (i) => ({ tag: i, algorithm: 13, digest: String(i).padStart(64, "0"), state: "valid", since: REAL, first: null });
		const others = (count) => Array.from({ length: count }, (_, i) => held(i));
		for (const [count, given, kept] of [
			[0, false, false],
			[0, true, true],
			[15, true, false]
		]) {
			const { follow, c } = await follower(value(others(count)));
			const record = revoked(c);
			await follow.revoke({}, { records: [record], signatures: [itself(c).sign([record])] }, given ? [record] : []);
			expect([follow.revoked(c.ds(2)), follow.status().keys.length], `${count} ${given}`).toEqual([kept, 1 + count + (kept ? 1 : 0)]);
		}
	});

	it("says full when there is no room for one more", async () => {
		const others = Array.from({ length: 15 }, (_, i) => ({ tag: i, algorithm: 13, digest: String(i).padStart(64, "0"), state: "valid", since: REAL, first: null }));
		const { follow, c } = await follower(value(others));
		expect(follow.take(c.key, "person")).toBe("full");
		expect(follow.taken()).toBe(null);
	});
});

/** A signer whose signature is wrong. */
const spoiled = (signer) => ({
	sign(records, dates) {
		const made = signer.sign(records, dates);
		const signature = Uint8Array.from(made.data.signature);
		signature[0] ^= 1;
		return { ...made, data: { ...made.data, signature } };
	}
});

/** The built-in fault: every signature counts, whether the key made it or not. */
const unasked = (...args) => {
	const done = args.pop();
	queueMicrotask(() => done(null, true));
};

describe("random sets and offers", () => {
	const SEEDS = 300;

	/** One offer for each seed. `broken` holds what breaks a rule. */
	async function drive(run) {
		const reasons = new Map();
		const cases = new Set();
		const broken = [];
		let unsignedInSet = 0;
		let revocations = 0;
		for (let seed = 1; seed <= SEEDS; seed++) {
			const random = createRandom({ seed });
			const off = [0, 0, 40 * DAY, -40 * DAY][random.int(4)];
			const world = createAnchorWorld({ seed, off, ...(run && { run }) });
			const { b, c } = world.signers;
			const stranger = createSigner({ zone: ".", algorithm: 13, clock: world.clock });
			const offered = random.int(2) === 0 ? b : c;
			const banned = random.int(6) === 0;
			serve(world, [stranger], [stranger]);
			const memory = createMemory(world.clock);
			if (banned) {
				memory.value = {
					version: 1,
					seen: { start: null, boot: null, uptime: null },
					keys: [{ tag: keyTag(offered.key.data), algorithm: 13, digest: hex(offered.ds(2)), state: "revoked", since: REAL, first: null }]
				};
			}
			await world.start({ kept: memory });
			expect(world.made.anchors.status().state, `seed ${seed}: lost`).toBe("lost");

			const has = random.int(4) !== 0;
			const marked = has && random.int(5) === 0;
			/** The offered key's signature of the set: none, a wrong one or a good one. */
			const signature = ["none", "wrong", "good", "good", "good"][random.int(5)];
			const old = random.int(5) === 0;
			const other = offered === b ? c : b;
			// Drawn last. The key that has the mark signed it itself, or somebody else put it there.
			const confirmed = marked && random.int(2) === 0;
			const keys = [...(has ? [marked ? revoked(offered) : offered] : []), ...(random.int(2) === 0 ? [other] : []), stranger];
			const theirs = confirmed ? [itself(offered)] : marked || signature === "none" ? [] : [signature === "wrong" ? spoiled(offered) : offered];
			serve(world, keys, [stranger, ...theirs]);
			if (old) world.zone.keyDates = ended(world);
			cases.add([off, banned, has, marked, confirmed, signature, old, offered === b, keys.length].join());
			const signs = has && !marked && signature === "good";
			const expected = banned || marked ? "revoked" : !has ? "absent" : !signs ? "unsigned" : old || off > 0 ? "clock" : null;
			if (has && !marked && !signs && !banned) unsignedInSet++;

			const before = [world.made.anchors.status().anchors, memory.value, world.made.time.status(), memory.writes.length];
			const out = await offer(world, [offered.ds(2)]);
			const reason = out.value.reason;
			if (reason !== expected) broken.push(`seed ${seed}: ${reason ?? "taken"} instead of ${expected ?? "taken"}`);
			reasons.set(reason ?? "taken", (reasons.get(reason ?? "taken") ?? 0) + 1);
			if (out.value.taken !== null) {
				if (!signs || old || banned) broken.push(`seed ${seed}: taken`);
				if (off > 0) broken.push(`seed ${seed}: taken with a clock ahead`);
			} else if (confirmed && !banned) {
				const stored = memory.value?.keys.find((each) => each.digest === hex(offered.ds(2)))?.state;
				if (stored !== "revoked") broken.push(`seed ${seed}: its own revocation isn't kept`);
				revocations++;
			} else {
				const after = [world.made.anchors.status().anchors, memory.value, world.made.time.status(), memory.writes.length];
				if (JSON.stringify(after) !== JSON.stringify(before)) broken.push(`seed ${seed}: changed`);
			}
			world.stop();
		}
		return { reasons, cases, broken, unsignedInSet, revocations };
	}

	it(`takes each key that signed the root's set and no other, says why, and changes nothing otherwise, over ${SEEDS} seeds`, async () => {
		const { reasons, cases, broken, unsignedInSet, revocations } = await drive();
		console.log(`different cases: ${cases.size}; reasons: ${[...reasons].map(([reason, n]) => `${reason} ${n}`).join(", ")}`);
		expect(broken).toEqual([]);
		expect(unsignedInSet, "offers that are in the set and didn't sign it").toBeGreaterThan(5);
		expect(revocations, "offered keys that revoke themselves").toBeGreaterThan(0);
		expect(cases.size).toBeGreaterThan(80);
		expect(reasons.get("taken")).toBeGreaterThan(10);
	}, 600_000);

	it("finds a built-in fault: the signature not asked for", async () => {
		const { broken } = await drive(unasked);
		expect(broken.filter((each) => each.endsWith(": taken")).length).toBeGreaterThan(0);
	}, 600_000);
});
