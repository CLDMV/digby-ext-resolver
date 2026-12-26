/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/last-seen-167.test.vitest.mjs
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
 * @fileoverview What is kept of when the root was last seen (CLDMV/digby#167): the stored value is read field by field, a damaged one
 * too, and a time that can't be true is unknown, never "just now".
 */

import { beforeAll, describe, expect, it } from "vitest";
import { createFollow } from "../src/lib/follow.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { FLOOR } from "../src/lib/time.mjs";
import { DAY } from "./helpers/anchors.mjs";
import { createSigner } from "./helpers/sign.mjs";

/** Long enough after the first release that counting from it says "slept". */
const NOW = FLOOR + 90 * DAY;
const keys = createKeys({});
let old;
let fresh;

beforeAll(async () => {
	await keys.prove();
	old = createSigner({ zone: ".", algorithm: 8, clock: { wall: () => NOW }, id: "." });
	fresh = createSigner({ zone: ".", algorithm: 8, clock: { wall: () => NOW }, id: "fresh" });
});

const hex = (signer) => Buffer.from(signer.ds(2).data.digest).toString("hex");
const whole = (seen, ...entries) => ({ version: 1, seen: { start: null, boot: null, uptime: null, ...seen }, keys: entries });
/** Damaged by one key entry that doesn't fit. */
const damaged = (seen) => whole(seen, { state: "gone" });
/** The new key, waiting since `at`. */
function waiting(at = NOW - 40 * DAY) {
	const { tag, algorithm, digest } = keys.fingerprint(fresh.key);
	return { tag, algorithm, digest, state: "pending", since: at, first: { at, start: at, ttl: 3600, by: [hex(old)] } };
}

/** A key that takes no time to wait: `state` is any but pending. */
function standing(signer, state) {
	const { tag, algorithm, digest } = keys.fingerprint(signer.key);
	return { tag, algorithm, digest, state, since: NOW - 40 * DAY, first: null };
}

/** A follower that has read `value`, or that failed at the first try when it `fails`. */
async function read(value, { wall = NOW, boot = "boot-2", uptime = 1_000_000, time, fails = false } = {}) {
	let failing = fails;
	const writes = [];
	const memory = {
		read: async () => {
			if (failing) throw new Error("locked");
			return structuredClone(value);
		},
		write: async (next) => void writes.push(next),
		uptime: () => uptime,
		boot: () => boot
	};
	const clock = time ?? { wall: () => wall };
	const follow = createFollow({ keys, verify: {}, time: clock, memory, ds: [old.ds(2)], wall: () => wall });
	await follow.load();
	/** A good set with both keys, or these, begun at `start`. */
	const see = (start, records = [old.key, fresh.key]) =>
		follow.seen({ records, signatures: [{ inception: start, originalTtl: 3600 }], by: [hex(old)] });
	const held = () => follow.status().keys.find(({ digest }) => digest === hex(fresh))?.state;
	const settle = () => new Promise((resolve) => setImmediate(resolve));
	/** The read works from now on, and is tried again. */
	const again = () => {
		failing = false;
		return follow.load();
	};
	return { follow, writes, see, held, settle, again };
}

describe("a damaged value", () => {
	it.each([
		["L1: one key entry doesn't fit", (seen) => damaged(seen)],
		["L2: the version is unknown", (seen) => ({ ...whole(seen), version: 2 })],
		["L3: the keys are no list", (seen) => ({ ...whole(seen), keys: "keys" })]
	])("%s: the start of the last set counts", async (_name, value) => {
		const { follow } = await read(value({ start: NOW - DAY }));
		expect([follow.status().stored, follow.slept()]).toEqual(["unreadable", false]);
	});

	it("L4: the uptime of this boot counts, without any start", async () => {
		const { follow } = await read(damaged({ start: "yesterday", boot: "boot-2", uptime: 999_000 }));
		expect(follow.slept()).toBe(false);
	});

	it.each([
		["L5: the boot is no name", { boot: 7, uptime: 5 }],
		["L6: the uptime is no number", { boot: "boot-2", uptime: "long" }]
	])("%s: the start still counts", async (_name, seen) => {
		const { follow } = await read(damaged({ start: NOW - DAY, ...seen }));
		expect(follow.slept()).toBe(false);
	});

	it("L7: a start that is long ago is slept through", async () => {
		const { follow } = await read(damaged({ start: NOW - 61 * DAY }));
		expect(follow.slept()).toBe(true);
	});

	it("L8: nothing is written before a good set, and the set whose start was kept writes", async () => {
		const { follow, writes, see, settle } = await read(damaged({ start: NOW - DAY, boot: "boot-2", uptime: 999_000 }));
		follow.keep();
		await settle();
		expect(writes.length).toBe(0);
		// Nothing else in it changes anything.
		see(NOW - DAY, [old.key]);
		follow.keep();
		await settle();
		expect([writes.length, writes[0]?.seen.start]).toEqual([1, NOW - DAY]);
	});
});

describe("a time that can't be true", () => {
	it.each([
		["L9: a whole value", (seen) => whole(seen)],
		["L10: a damaged one", (seen) => damaged(seen)]
	])("%s: a start to come is not just now", async (_name, value) => {
		const { follow } = await read(value({ start: NOW + 400 * DAY }));
		expect(follow.slept()).toBe(true);
	});

	it("L11: a start to come doesn't make every set an older one", async () => {
		const { see, held } = await read(whole({ start: NOW + 400 * DAY }));
		see(NOW - 3600);
		expect(held()).toBe("pending");
	});

	it("L12: what waited since a start to come starts over", async () => {
		const { held, see } = await read(whole({ start: NOW + 400 * DAY }, waiting()));
		expect(held()).toBeUndefined();
		see(NOW - 3600);
		expect(held()).toBe("pending");
	});

	it("L13: what waits without any stored start is kept", async () => {
		const { held } = await read(whole({}, waiting()));
		expect(held()).toBe("pending");
	});

	it.each([
		["L14: within the tolerance it is kept", 300, false],
		["L15: past it, it is not", 301, true]
	])("%s", async (_name, ahead, slept) => {
		const wall = NOW;
		const { follow } = await read(whole({ start: wall + ahead }), { wall });
		expect(follow.slept()).toBe(slept);
	});

	it("L16: Digby's time is loaded first, so a clock that is behind takes no true start for one to come", async () => {
		let now = FLOOR;
		const time = {
			load: async () => {
				now = NOW;
			},
			wall: () => now
		};
		const { held } = await read(whole({ start: NOW - DAY }, waiting()), { time });
		expect(held()).toBe("pending");
	});

	it("L17: a start before the first release counts as the release", async () => {
		const { follow } = await read(whole({ start: 1000 }), { wall: FLOOR + 30 * DAY });
		expect(follow.slept()).toBe(false);
	});

	it("L18: a set may begin before the first release, and an older one still changes nothing", async () => {
		const { see, held } = await read(whole({ start: FLOOR - 5 * DAY }), { wall: FLOOR + DAY });
		see(FLOOR - 15 * DAY);
		expect(held()).toBeUndefined();
	});

	it("L19: an uptime of this boot that the machine hasn't reached is unknown", async () => {
		const { follow } = await read(whole({ start: NOW - 61 * DAY, boot: "boot-2", uptime: 2_000_000 }));
		expect(follow.slept()).toBe(true);
	});

	it("L20: a greater uptime of another boot is no fault", async () => {
		const { follow, writes, settle } = await read(whole({ start: NOW - DAY, boot: "boot-1", uptime: 2_000_000 }, waiting()));
		follow.take(old.key, "person");
		follow.keep();
		await settle();
		expect([writes[0]?.seen.boot, writes[0]?.seen.uptime]).toEqual(["boot-1", 2_000_000]);
	});

	it("L21: an uptime below nought is unknown", async () => {
		const { follow, writes, settle } = await read(whole({ start: NOW - DAY, boot: "boot-1", uptime: -5 }));
		follow.take(old.key, "person");
		follow.keep();
		await settle();
		expect([writes[0]?.seen.boot, writes[0]?.seen.uptime]).toEqual([null, null]);
	});
});

describe("a key that a stored value names and that doesn't count", () => {
	const broken = { state: "gone" };
	const recent = { start: NOW - DAY };

	it.each([
		["L22: one that waited, in a damaged value", () => whole(recent, waiting(), broken)],
		["L23: one that was trusted, in a damaged value", () => whole(recent, standing(fresh, "valid"), broken)],
		["L24: one that waited since a start to come", () => whole({ start: NOW + 400 * DAY }, waiting())]
	])("%s: it isn't held, but IANA may be asked for it", async (_name, value) => {
		const { follow, held } = await read(value());
		expect([held(), follow.trusts(hex(fresh)), follow.waiting(fresh.ds(2)), follow.waiting()]).toEqual([undefined, false, true, true]);
	});

	it.each([
		["L25: a revoked one", () => standing(fresh, "revoked")],
		["L26: a built-in one", () => standing(old, "valid")]
	])("%s is none", async (_name, one) => {
		const { follow } = await read(whole(recent, one(), broken));
		expect([follow.waiting(fresh.ds(2)), follow.waiting(old.ds(2)), follow.waiting()]).toEqual([false, false, false]);
	});

	it("L27: when no key can be read, the 60 days hold", async () => {
		const { follow } = await read(damaged(recent));
		expect([follow.waiting(), follow.slept()]).toEqual([false, false]);
	});

	it("L28: the next good set says which keys wait", async () => {
		const { follow, see } = await read(whole(recent, waiting(), broken));
		expect(follow.waiting()).toBe(true);
		see(NOW - 3600, [old.key]);
		expect(follow.waiting()).toBe(false);
	});

	it("L29: a good set seen before a late read counts, not the damaged value, and is written", async () => {
		const { follow, see, again, writes, settle } = await read(whole(recent, waiting(), broken), { fails: true });
		see(NOW - 3600, [old.key]);
		await again();
		follow.keep();
		await settle();
		expect([follow.waiting(), writes.length, writes[0]?.seen.start]).toEqual([false, 1, NOW - 3600]);
	});
});
