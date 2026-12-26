/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/follow.test.vitest.mjs
 *	@Date: 2026-12-25T18:05:24-08:00 (1798250724)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T18:05:24-08:00 (1798250724)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview How the root's keys change (RFC 5011): which key is trusted when, and what is kept of it. The keys are made at run
 * time. A row tells the life of a key set in visits, each a start of the resolver on a day of its own with the same memory.
 */

import { describe, expect, it } from "vitest";
import { createAnchorWorld, createMemory, DAY, HOUR, REAL } from "./helpers/anchors.mjs";
import { HINTED, watch } from "./helpers/root.mjs";
import { createSigner, keyTag, type } from "./helpers/sign.mjs";
import { rootServer } from "../src/lib/hints.mjs";

/** The key with the REVOKE bit. */
const revoked = (signer) => ({ ...signer.key, data: { ...signer.key.data, flags: signer.key.data.flags | 0x80 } });

/** Signs as the revoked key does: under the tag it has with the bit. `spoiled`: the signature is wrong. */
const own = (signer, { spoiled = false } = {}) => ({
	sign(records, dates) {
		const made = signer.sign(records, { ...dates, tag: keyTag(revoked(signer).data) });
		if (!spoiled) return made;
		const signature = Uint8Array.from(made.data.signature);
		signature[0] ^= 1;
		return { ...made, data: { ...made.data, signature } };
	}
});

/** A world and a memory for what follow.mjs keeps. */
function setup(options) {
	const world = createAnchorWorld(options);
	const kept = createMemory(world.clock);
	let day = 0;
	let started = false;

	/** The resolver stops and starts again, `to` days after the first time, and the root serves this set. */
	async function visit(to, { keys, by, dates } = {}) {
		const more = (to - day) * DAY;
		day = to;
		world.pause(more);
		world.clock.shift(more);
		if (keys !== undefined) world.zone.keys = keys;
		if (by !== undefined) world.zone.signers = by;
		world.zone.keyDates = dates ?? (() => ({ inception: world.real() - 3600, expiration: world.real() + 14 * DAY }));
		if (started) world.made.anchors.stop();
		// The set in hand goes with the old process. The root's addresses stay: `world.root` runs on, and asks for them only when due.
		world.store.root.set({ ...world.store.root.get(), keys: null });
		world.build({ kept });
		if (!started) world.root.start();
		started = true;
		world.made.anchors.start();
		await world.clock.run(0);
	}

	return { world, kept, visit, ...world.signers };
}

const status = (world) => world.made.anchors.status();
/** The state of a key as the status has it, undefined when it isn't held. */
const of = (world, signer) => status(world).anchors.find((each) => each.tag === keyTag(signer.key.data))?.state;
const overall = (world) => [status(world).state, status(world).reason];
/** What `ready` says now. */
async function ready(world) {
	const out = watch(world.made.anchors.ready({ deadline: world.clock.now() + 1000 * HOUR }));
	await world.clock.run(0);
	return out;
}
const handedOut = async (world) => (await ready(world)).value !== undefined;

const both = ({ a, b }) => [a.ds(2), b.ds(2)];
/** A stored key as follow.mjs writes it. */
const entry = (signer, state) => ({
	tag: keyTag(signer.key.data),
	algorithm: 13,
	digest: Buffer.from(signer.ds(2).data.digest).toString("hex"),
	state,
	since: null,
	first: null
});
const value = (...keys) => ({ version: 1, seen: { start: null, boot: null, uptime: null }, keys });
/** What was written of a key last, undefined when it isn't there. */
const keptState = (kept, signer) => kept.value?.keys.find((each) => each.digest === entry(signer).digest)?.state;
/** 14 keys that were revoked long ago, the first of them first, and a key nobody knows. */
const many = (world) => {
	const made = (id) => createSigner({ zone: ".", algorithm: 13, clock: world.clock, id });
	return { olds: Array.from({ length: 14 }, (_, i) => made(`old${i}`)), fresh: made("fresh") };
};
/** No answer to the question for the keys. */
const silent = (query, { type: wanted }) => (wanted === type.DNSKEY ? null : undefined);

describe("a new key", () => {
	it("K2: is trusted after 30 days, not before", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		expect([of(world, a), of(world, b)], "K2: first sight").toEqual(["valid", "pending"]);
		await visit(15);
		await visit(29);
		expect(of(world, b), "K2: after 29 days").toBe("pending");
		await visit(31);
		expect(of(world, b), "K2: after 31 days").toBe("valid");
		world.stop();
	});

	it("K2e: waits for its original TTL when that is longer", async () => {
		const { world, visit, a, b } = setup();
		world.zone.ttl = 40 * DAY;
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(10);
		await visit(20);
		await visit(31);
		expect(of(world, b), "K2e: after 31 days").toBe("pending");
		await visit(41);
		expect(of(world, b), "K2e: after 41 days").toBe("valid");
		world.stop();
	});

	it("K2b: serves when only it signs, the old one missing and still trusted", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(10);
		await visit(20);
		await visit(31);
		await visit(32, { keys: [b.key], by: [b] });
		expect([overall(world), of(world, a), of(world, b)], "K2b: without the old key").toEqual([["known", null], "missing", "valid"]);
		expect(await handedOut(world), "K2b: keys are handed out").toBe(true);
		await visit(33, { keys: [a.key, b.key], by: [a] });
		expect([overall(world), of(world, a)], "K2b: the old one signs again").toEqual([["known", null], "valid"]);
		world.stop();
	});

	it.each([
		["day 17 the clock jumps 14 days ahead", 0, 14],
		["the clock is 14 days ahead from the start", 14, 0]
	])("K3: stays pending when %s", async (_name, ahead, jump) => {
		const { world, visit, a, b } = setup({ off: ahead * DAY });
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(8);
		world.clock.shift(jump * DAY);
		await visit(17);
		expect([overall(world), of(world, b)], "K3: after 17 days").toEqual([["known", null], "pending"]);
		world.stop();
	});

	it("K2d: takes only a key with the SEP bit that isn't revoked", async () => {
		const { world, visit, a, c } = setup();
		const zsk = createSigner({ zone: ".", algorithm: 13, clock: world.clock, flags: 256 });
		await visit(0, { keys: [a.key, zsk.key, revoked(c)], by: [a] });
		expect(status(world).anchors.map((each) => each.state), "K2d: only the built-in key").toEqual(["valid"]);
		world.stop();
	});
});

describe("a revoked key", () => {
	it("K4: is revoked by its own signature, and the other key serves", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [revoked(a), b.key], by: [b, own(a)] });
		expect([overall(world), of(world, a), of(world, b)], "K4: a revoked").toEqual([["known", null], "revoked", "valid"]);
		expect(status(world).anchors.map((each) => each.signed), "K4: b signed").toEqual([false, true]);
		world.stop();
	});

	it.each([
		["missing", []],
		["forged", ["spoiled"]]
	])("K4b: stays trusted while its own signature is %s", async (how, spoil) => {
		const { world, visit, a, b } = setup({ ds: both });
		const by = spoil.length === 0 ? [b] : [b, own(a, { spoiled: true })];
		await visit(0, { keys: [revoked(a), b.key], by });
		expect([overall(world), of(world, a)], `K4b: ${how}`).toEqual([["known", null], "valid"]);
		world.stop();
	});

	it("K4c: is revoked by a set older than the newest one seen", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [a.key, b.key], by: [b] });
		const dates = () => ({ inception: REAL - 10 * DAY, expiration: world.real() + DAY });
		await visit(1, { keys: [revoked(a), b.key], by: [b, own(a)], dates });
		expect(of(world, a), "K4c: from an older set").toBe("revoked");
		world.stop();
	});

	it("K4d: is revoked by a set that no trusted key signs", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [revoked(a), b.key], by: [own(a)] });
		expect(of(world, a), "K4d: signed by the revoked key alone").toBe("revoked");
		world.stop();
	});

	it("K4e: is revoked in the first round of a machine years behind", async () => {
		const { world, visit, a, b } = setup({ ds: both, off: -5 * 365 * DAY });
		await visit(0, { keys: [revoked(a), b.key], by: [b, own(a)] });
		expect([overall(world), of(world, a)], "K4e: a revoked").toEqual([["known", null], "revoked"]);
		world.stop();
	});

	it("K4f: is no longer handed out from the set that was in hand before", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [a.key, b.key], by: [b] });
		world.zone.keys = [revoked(a), b.key];
		world.zone.signers = [own(a)];
		await world.clock.run(25 * HOUR);
		expect(of(world, a), "K4f: a revoked").toBe("revoked");
		const out = await ready(world);
		expect(out.value?.keys.map((each) => each.tag), "K4f: the old set without it").toEqual([keyTag(b.key.data)]);
		world.stop();
	});

	it("K4g: checks nothing with a revoked key that an older set still lists", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [revoked(a), b.key], by: [b, own(a)] });
		await visit(1, { keys: [a.key, b.key], by: [a, b] });
		expect(of(world, a), "K4g: a stays revoked").toBe("revoked");
		expect(world.made.time.status().root, "K4g: an SOA signed by it moves no time").toBe(null);
		expect(await handedOut(world), "K4g: the set serves by the other key").toBe(true);
		world.stop();
	});

	it("K9: ends the set in hand with the last trusted key, and only a good set would end that", async () => {
		const { world, visit, a, c } = setup();
		await visit(0, { keys: [a.key], by: [a] });
		expect(overall(world), "K9: before").toEqual(["known", null]);
		world.zone.keys = [revoked(a)];
		world.zone.signers = [own(a)];
		await world.clock.run(25 * HOUR);
		expect((await ready(world)).error?.code, "K9: gone at once").toBe("unready");
		expect(overall(world), "K9: lost").toEqual(["lost", "revoked"]);
		const asked = world.asked(type.DNSKEY).length;
		await world.clock.run(60_000);
		expect(world.asked(type.DNSKEY).length, "K9: asked again within a minute").toBeGreaterThan(asked);
		world.zone.keys = [c.key];
		world.zone.signers = [c];
		await world.clock.run(120_000);
		expect([overall(world), (await ready(world)).error?.code], "K9: a stranger's key set").toEqual([["lost", "revoked"], "unready"]);
		world.stop();
	});
});

describe("a pending key starts over", () => {
	it("K6: when a valid set comes without it", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(10);
		await visit(20, { keys: [a.key] });
		expect(of(world, b), "K6: not held").toBe(undefined);
		await visit(21, { keys: [a.key, b.key] });
		await visit(31);
		expect(of(world, b), "K6: 31 days after the first sight").toBe("pending");
		await visit(41);
		await visit(52);
		expect(of(world, b), "K6: 31 days after it came back").toBe("valid");
		world.stop();
	});

	it("K6b: not when the set without it is a recorded one from before it", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(10);
		const dates = () => ({ inception: REAL - DAY, expiration: world.real() + DAY });
		await visit(20, { keys: [a.key], dates });
		expect(of(world, b), "K6b: nothing changes").toBe("pending");
		await visit(22, { keys: [a.key, b.key] });
		await visit(31, { keys: [a.key, b.key] });
		expect(of(world, b), "K6b: after 31 days").toBe("valid");
		world.stop();
	});

	it("K6d: and an older set doesn't move the newest start back", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		await visit(5);
		// Both recorded sets reach one running resolver: nothing is read again in between.
		world.zone.keyDates = () => ({ inception: REAL - 2 * DAY, expiration: world.real() + DAY });
		await world.clock.run(25 * HOUR);
		world.zone.keys = [a.key];
		world.zone.keyDates = () => ({ inception: REAL - DAY, expiration: world.real() + DAY });
		await world.clock.run(25 * HOUR);
		expect(of(world, b), "K6d: the second recorded set").toBe("pending");
		await visit(16, { keys: [a.key, b.key] });
		await visit(24);
		await visit(31, { keys: [a.key, b.key] });
		expect(of(world, b), "K6d: after 31 days").toBe("valid");
		world.stop();
	});

	it("K6c: when every key that signed it at first sight is revoked", async () => {
		const { world, visit, a, b, c } = setup({ ds: ({ a: first, c: third }) => [first.ds(2), third.ds(2)] });
		await visit(0, { keys: [a.key, b.key, c.key], by: [a] });
		await visit(10, { keys: [revoked(a), b.key, c.key], by: [c, own(a)] });
		expect([of(world, a), of(world, b)], "K6c: a revoked").toEqual(["revoked", "pending"]);
		await visit(20);
		await visit(31);
		expect(of(world, b), "K6c: 31 days after the first sight").toBe("pending");
		await visit(41);
		expect(of(world, b), "K6c: 31 days after it started over").toBe("valid");
		world.stop();
	});

	it("K6e: when a set may have been missed while nobody looked", async () => {
		const { world, visit, a, b } = setup();
		await visit(0, { keys: [a.key, b.key], by: [a] });
		// For 30 days the root served a alone, and this resolver was off.
		await visit(31);
		expect(of(world, b), "K6e: 31 days after the first sight").toBe("pending");
		await visit(46);
		await visit(60);
		expect(of(world, b), "K6e: 29 days after it started over").toBe("pending");
		await visit(62);
		expect(of(world, b), "K6e: 31 days after it started over").toBe("valid");
		world.stop();
	});
});

describe("what is stored", () => {
	it.each([
		["K7a: nothing there", () => null, "none"],
		["K7b: not an object", () => "keys", "unreadable"]
	])("%s: the built-in keys are used", async (name, stored, said) => {
		const { world, kept, visit, a } = setup();
		kept.value = stored(world.signers);
		world.zone.answer = silent;
		await visit(0);
		expect([status(world).stored, status(world).anchors.map((each) => each.state)], name).toEqual([said, ["valid"]]);
		expect(of(world, a), name).toBe("valid");
		world.stop();
	});

	it.each([
		["K7c: an unknown version", ({ a, b }) => ({ ...value(entry(a, "revoked"), entry(b, "valid")), version: 2 })],
		["K7d: one entry with an unknown state", ({ a, b, c }) => value(entry(a, "revoked"), entry(b, "valid"), entry(c, "gone"))]
	])("%s: what it has as revoked stays revoked, and nothing else in it counts", async (name, stored) => {
		const { world, kept, visit, a, c } = setup({ ds: ({ a: first, c: third }) => [first.ds(2), third.ds(2)] });
		kept.value = stored(world.signers);
		world.zone.answer = silent;
		await visit(0);
		expect([status(world).stored, status(world).anchors.length], name).toEqual(["unreadable", 2]);
		expect([of(world, a), of(world, c)], name).toEqual(["revoked", "valid"]);
		world.stop();
	});

	it("K7e: a read that rejects leaves the built-in keys", async () => {
		const { world, kept, visit, a } = setup();
		kept.read = async () => {
			throw new Error("no store");
		};
		world.zone.answer = silent;
		await visit(0);
		expect([status(world).stored, of(world, a)], "K7e").toEqual(["unreadable", "valid"]);
		world.stop();
	});

	it("K7f: a read that failed is tried again, and nothing is written before it works", async () => {
		const { world, kept, visit, a, b } = setup({ ds: both });
		kept.value = value(entry(a, "revoked"));
		const { read } = kept;
		let failing = true;
		kept.read = async () => {
			if (failing) throw new Error("locked");
			return read();
		};
		world.zone.ttl = 3600;
		await visit(0, { keys: [a.key, b.key], by: [b] });
		expect([status(world).stored, of(world, a), kept.writes.length], "K7f: not read").toEqual(["unreadable", "valid", 0]);
		failing = false;
		await world.clock.run(HOUR + 1000);
		expect([status(world).stored, of(world, a), of(world, b)], "K7f: read an hour later").toEqual([null, "revoked", "valid"]);
		expect([kept.writes.length, keptState(kept, a)], "K7f: written then").toEqual([1, "revoked"]);
		world.stop();
	});

	it("K7g: a late read is joined with what was learnt meanwhile", async () => {
		const { world, kept, visit, a, b, c } = setup({ ds: both });
		kept.value = value(entry(a, "valid"), entry(c, "valid"));
		const { read } = kept;
		let failing = true;
		kept.read = async () => {
			if (failing) throw new Error("locked");
			return read();
		};
		world.zone.ttl = 3600;
		await visit(0, { keys: [revoked(a), b.key], by: [b, own(a)] });
		expect([of(world, a), of(world, c)], "K7g: not read").toEqual(["revoked", undefined]);
		failing = false;
		await world.clock.run(HOUR + 1000);
		expect([a, b, c].map((each) => of(world, each)), "K7g: both").toEqual(["revoked", "valid", "valid"]);
		expect(keptState(kept, a), "K7g: the revocation is stored").toBe("revoked");
		world.stop();
	});

	it("K8: what is stored counts, and a new built-in key is added", async () => {
		const { world, kept, visit, a, b, c } = setup({ ds: ({ a: first, c: third }) => [first.ds(2), third.ds(2)] });
		kept.value = value(entry(a, "revoked"), entry(b, "valid"));
		world.zone.answer = silent;
		await visit(0);
		expect([of(world, a), of(world, b), of(world, c)], "K8: a revoked, b and the new one trusted").toEqual(["revoked", "valid", "valid"]);
		world.zone.answer = null;
		await visit(1, { keys: [b.key], by: [b] });
		expect(overall(world), "K8: the stored key serves").toEqual(["known", null]);
		world.stop();
	});

	it("K8b: a built-in key is valid without waiting", async () => {
		const { world, visit, a } = setup();
		world.zone.answer = silent;
		await visit(0);
		expect(of(world, a), "K8b: before any set").toBe("valid");
		world.stop();
	});

	it("K17: lists the built-in keys first, in their order, then the others", async () => {
		const { world, kept, visit, a, b, c } = setup({ ds: ({ a: first, c: third }) => [first.ds(2), third.ds(2)] });
		kept.value = value(entry(b, "valid"), entry(c, "revoked"), entry(a, "valid"));
		world.zone.answer = silent;
		await visit(0);
		expect(status(world).anchors.map((each) => each.tag), "K17").toEqual([a, c, b].map((each) => keyTag(each.key.data)));
		world.stop();
	});

	it("K11: a stop between the exchange and the write leaves the old value", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [a.key, b.key], by: [b] });
		world.zone.answer = (query, { type: wanted }) => (wanted === type.SOA ? null : undefined);
		await visit(1, { keys: [revoked(a), b.key], by: [b, own(a)] });
		expect(of(world, a), "K11: in memory").toBe("revoked");
		world.zone.answer = silent;
		await visit(1);
		expect(of(world, a), "K11: the next start").toBe("valid");
		world.stop();
	});

	it("K11b: a write that failed is shown, and tried again when nothing else changed", async () => {
		const { world, kept, visit, a, b } = setup();
		const write = kept.write;
		let failing = true;
		kept.write = async (stored) => {
			if (failing) throw new Error("full");
			return write(stored);
		};
		world.zone.ttl = 3600;
		await visit(0, { keys: [a.key, b.key], by: [a] });
		expect([status(world).stored, of(world, b), kept.writes.length], "K11b: failed").toEqual(["failed", "pending", 0]);
		failing = false;
		await world.clock.run(HOUR + 1000);
		expect([status(world).stored, kept.writes.length], "K11b: written then").toEqual([null, 1]);
		world.stop();
	});

	it("K11c: writes once a day however often the resolver is restarted", async () => {
		const { world, kept, visit, a } = setup();
		for (let half = 0; half < 40; half++) await visit(half / 48, { keys: [a.key], by: [a] });
		expect(kept.writes.length, "K11c: 40 starts in one day").toBe(1);
		await visit(2);
		expect(kept.writes.length, "K11c: two days later").toBe(2);
		world.stop();
	});

	it("K11e: writes once a day while the resolver runs", async () => {
		const { world, kept, visit, a } = setup();
		world.zone.ttl = 3600;
		await visit(0, { keys: [a.key], by: [a] });
		await world.clock.run(23 * HOUR);
		expect(world.asked(type.DNSKEY).length, "K11e: the rounds ran").toBeGreaterThan(20);
		expect(kept.writes.length, "K11e: one day").toBe(1);
		await world.clock.run(3 * HOUR);
		expect(kept.writes.length, "K11e: the second day").toBe(2);
		world.stop();
	});

	it("K11d: writes at once when a state changed", async () => {
		const { world, kept, visit, a, b } = setup();
		await visit(0, { keys: [a.key], by: [a] });
		expect(kept.writes.length, "K11d: the first set").toBe(1);
		await visit(1 / 24, { keys: [a.key, b.key] });
		expect(kept.writes.length, "K11d: a new key an hour later").toBe(2);
		world.stop();
	});

	it("K13: asks nothing before what is stored has been read", async () => {
		const { world, kept, visit } = setup();
		let release;
		kept.read = () => new Promise((resolve) => (release = resolve));
		await visit(0);
		expect(world.asked(type.DNSKEY).length, "K13: waiting").toBe(0);
		release(null);
		await world.clock.run(0);
		expect(world.asked(type.DNSKEY).length, "K13: read").toBe(1);
		world.stop();
	});

	it("K41: hands keys out through the life of a change, with a restart after each step", async () => {
		const { world, visit, a, b } = setup({ ds: both });
		const steps = [
			[0, [a.key, b.key], [b]],
			[20, [revoked(a), b.key], [b, own(a)]],
			[21, [revoked(a), b.key], [b, own(a)]],
			[90, [b.key], [b]],
			[91, [b.key], [b]]
		];
		for (const [day, keys, by] of steps) {
			await visit(day, { keys, by });
			expect(await handedOut(world), `K41: day ${day}`).toBe(true);
		}
		expect([of(world, a), of(world, b)], "K41: at the end").toEqual(["revoked", "valid"]);
		world.stop();
	});
});

describe("limits", () => {
	it("K40: holds 16 keys of 40 new ones", async () => {
		const { world, visit, a } = setup();
		world.zone.answer = silent;
		await visit(0);
		// Imported here, so that on a tree without the file the other rows still say what they miss.
		const { createFollow } = await import("../src/lib/follow.mjs");
		const follow = createFollow({ keys: world.made.keys, verify: world.made.verify, time: world.made.time, ds: [a.ds(2)] });
		const many = Array.from({ length: 40 }, (_, i) => createSigner({ zone: ".", algorithm: 13, clock: world.clock, id: `n${i}` }));
		const records = [a.key, ...many.map((each) => each.key)];
		const by = [Buffer.from(a.ds(2).data.digest).toString("hex")];
		follow.seen({ records, signatures: [{ inception: REAL - 3600, originalTtl: 3600 }], by });
		const states = follow.status().keys.map((each) => each.state);
		expect([states.length, states.filter((state) => state === "pending").length], "K40: held").toEqual([16, 15]);
		expect(follow.status().keys[0].state, "K40: a still trusted").toBe("valid");
		world.stop();
	});

	it("K40c: a new key takes the place of the key revoked longest ago that is neither built in nor in the set", async () => {
		const { world, kept, visit, a, b } = setup({ ds: both });
		const { olds, fresh } = many(world);
		kept.value = value(entry(a, "valid"), ...[b, ...olds].map((each, i) => ({ ...entry(each, "revoked"), since: i + 1 })));
		await visit(0, { keys: [a.key, revoked(olds[0]), fresh.key], by: [a] });
		expect([b, olds[0], olds[1], olds[2], fresh].map((each) => keptState(kept, each)), "K40c").toEqual([
			"revoked",
			"revoked",
			undefined,
			"revoked",
			"pending"
		]);
		expect([kept.value.keys.length, status(world).full], "K40c: still 16").toEqual([16, false]);
		world.stop();
	});

	it("K40d: a new key isn't taken when none can go, and the status says so until one can", async () => {
		const { world, kept, visit, a, b } = setup({ ds: both });
		const { olds, fresh } = many(world);
		kept.value = value(entry(a, "valid"), ...[b, ...olds].map((each, i) => ({ ...entry(each, "revoked"), since: i + 1 })));
		await visit(0, { keys: [a.key, ...olds.map(revoked), fresh.key], by: [a] });
		expect([keptState(kept, fresh), status(world).full], "K40d: no room").toEqual([undefined, true]);
		await visit(1, { keys: [a.key, fresh.key] });
		expect([keptState(kept, fresh), status(world).full], "K40d: room again").toEqual(["pending", false]);
		world.stop();
	});

	it("K40e: waiting keys that are gone from the set make room", async () => {
		const { world, kept, visit, a } = setup();
		const { olds, fresh } = many(world);
		const more = createSigner({ zone: ".", algorithm: 13, clock: world.clock, id: "more" });
		await visit(0, { keys: [a.key, ...olds.map((each) => each.key), more.key, fresh.key], by: [a] });
		expect([kept.value?.keys.length, keptState(kept, fresh), status(world).full], "K40e: full").toEqual([16, undefined, true]);
		await visit(1, { keys: [a.key, fresh.key] });
		expect([kept.value?.keys.length, keptState(kept, fresh), status(world).full], "K40e: the next set").toEqual([2, "pending", false]);
		world.stop();
	});

	it("K40b: the test of a forwarder revokes nothing and keeps nothing", async () => {
		const { world, kept, visit, a, b } = setup({ ds: both });
		await visit(0, { keys: [a.key, b.key], by: [b] });
		const writes = kept.writes.length;
		world.zone.keys = [revoked(a), b.key];
		world.zone.signers = [b, own(a)];
		const out = watch(world.made.anchors.one({ ...rootServer(HINTED[0]), origin: "none" }));
		await world.clock.run(0);
		expect(out.value?.dnssec, "K40b: answered").toBe(true);
		expect([of(world, a), kept.writes.length], "K40b: nothing kept").toEqual(["valid", writes]);
		world.stop();
	});
});
