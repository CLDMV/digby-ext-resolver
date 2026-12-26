/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/follow-random.test.vitest.mjs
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
 * @fileoverview The changes of the root's keys, at random, against a small model of RFC 5011 written apart from follow.mjs: keys
 * come, go, sign and are revoked; sets arrive late, twice or recorded; the machine's clock is off by up to 14 days either way; the
 * resolver restarts; writes fail. 200 seeds of anything, and 100 of an honest root with a round a day. The seed of a failure is in
 * its message.
 */

import { createHash } from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import { direct, DAY, REAL } from "./helpers/anchors.mjs";
import { createSigner, keyTag } from "./helpers/sign.mjs";
import { createFollow } from "../src/lib/follow.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { createVerify } from "../src/lib/verify.mjs";

/** mulberry32. */
function generator(seed) {
	let state = seed >>> 0;
	return () => {
		state = (state + 0x6d2b79f5) >>> 0;
		let t = state;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
	};
}

const HOLD = 30 * DAY;
const GAP = 15 * DAY;
const signers = [];
const keys = createKeys({ run: direct });
const counts = {};
const count = (name, by = 1) => (counts[name] = (counts[name] ?? 0) + by);
const shapes = new Set();

beforeAll(async () => {
	await keys.prove();
	for (let i = 0; i < 6; i++) signers.push(createSigner({ zone: ".", algorithm: 13, clock: { wall: () => REAL }, id: `r${i}` }));
});

const hex = (signer) => Buffer.from(signer.ds(2).data.digest).toString("hex");
const marked = (signer) => ({ ...signer.key, data: { ...signer.key.data, flags: signer.key.data.flags | 0x80 } });

/** Lets the writes that are chained finish. */
const settle = () => new Promise((resolve) => setImmediate(resolve));

async function run(seed, honest) {
	const draw = generator(seed);
	/** Pairs of draws that came up: a generator that went round would bring one again. */
	const pairs = new Set();
	let drawn = 0;
	let before = null;
	const random = () => {
		const value = draw();
		if (before !== null) pairs.add(`${before} ${value}`);
		before = value;
		drawn++;
		return value;
	};
	const chance = (p) => random() < p;
	const pick = (list) => list[Math.floor(random() * list.length)];
	const builtIns = honest ? [0, 1] : [0, ...(chance(0.6) ? [1] : [])];

	/** True time, and how far the machine's clock is off. */
	let now = REAL;
	let off = 0;
	/** An honest root also sends its SOA every hour, so the time of its resolver is never behind that (time.mjs). */
	const clock = () => (honest ? Math.max(now + off, now - 3600) : now + off);
	const time = { wall: clock };
	const verify = createVerify({ clock: time, keys, run: direct });
	/**
	 * The model of RFC 5011 as the brief has it: each held key's state and, while it waits, what it was first seen with; and the start
	 * of the newest set that counted. After a restart it is what it was at the last write that worked.
	 */
	const initial = () => ({ newest: null, keys: new Map(builtIns.map((i) => [i, { state: "valid" }])) });
	let model = initial();
	let kept = null;
	const trusts = (i) => ["valid", "missing"].includes(model.keys.get(i)?.state);
	const memory = {
		value: null,
		failing: false,
		read: async () => memory.value,
		write: async (value) => {
			if (memory.failing) throw new Error("full");
			memory.value = value;
			kept = structuredClone(model);
		}
	};
	const ds = builtIns.map((i) => signers[i].ds(2));
	let follow;
	const start = async () => {
		follow = createFollow({ keys, verify, time, memory, ds });
		model = kept === null ? initial() : structuredClone(kept);
		// A start that lies ahead of the clock is unknown, and what waited since it starts over (CLDMV/digby#167).
		if (model.newest !== null && model.newest - clock() > 300) {
			model.newest = null;
			for (const [i, key] of [...model.keys]) if (key.state === "pending") model.keys.delete(i);
			count("starts to come");
		}
		await follow.load();
	};
	await start();

	/** The honest root: which keys are in its set, and which of them have the REVOKE bit. */
	const root = new Map(builtIns.map((i) => [i, false]));
	const history = [];
	/** When the first set that was taken with a key in it began, and which revocations were really signed. */
	const first = new Map();
	const signedRevocations = new Set();
	const storedRevocations = () => (memory.value?.keys ?? []).filter((each) => each.state === "revoked").map((each) => each.digest);
	const trusted = () => new Set(follow.trusted().map((each) => Buffer.from(each.data.digest).toString("hex")));
	const states = () => new Map(follow.status().keys.map((each) => [each.digest, each.state]));
	const shape = [];
	const added = honest ? 2 + Math.floor(random() * 4) : -1;
	let fresh = null;

	for (let round = 0; round < (honest ? 130 : 70); round++) {
		now += honest ? DAY : (1 + Math.floor(random() * 6)) * DAY;
		if (chance(0.12)) {
			off = honest ? pick([0, 14, -14]) * DAY : (Math.floor(random() * 29) - 14) * DAY;
			count("clock jumps");
			shape.push(`o${off / DAY}`);
		}
		if (honest) {
			if (round === added) {
				root.set(2, false);
				shape.push("add");
			}
		} else if (chance(0.3)) {
			const i = Math.floor(random() * signers.length);
			const held = root.get(i);
			if (held === undefined) root.set(i, false);
			else if (held === false && chance(0.5)) root.set(i, true);
			else root.delete(i);
			count(`key changes: ${held === undefined ? "comes" : root.get(i) === true ? "revoked" : "goes"}`);
			shape.push(`k${i}`);
		}
		if (!honest && chance(0.1)) {
			memory.failing = !memory.failing;
			shape.push("fail");
		}
		if (!honest && chance(0.08)) {
			await start();
			count("restarts");
			shape.push("restart");
		}

		const signing = [...root].filter(([, gone]) => !gone).map(([i]) => i);
		const made = {
			start: now - 3600,
			end: now + 14 * DAY,
			keys: [...root],
			by: honest ? signing.filter((i) => i === 0 || i === 1) : signing.filter(() => chance(0.7))
		};
		history.push(made);
		let delivered = made;
		if (!honest && chance(0.2)) {
			delivered = pick(history);
			count("recorded or late sets");
		}
		const times = !honest && chance(0.08) ? 2 : 1;
		if (times === 2) count("sets twice");

		for (let again = 0; again < times; again++) {
			const records = delivered.keys.map(([i, gone]) => (gone ? marked(signers[i]) : signers[i].key));
			const dates = { inception: delivered.start, expiration: delivered.end };
			const inDate = delivered.start - clock() <= 300 && clock() - delivered.end <= 300;
			const signatures = [];
			const forged = !honest && chance(0.1);
			for (const [i, gone] of delivered.keys) {
				if (!gone) continue;
				const signature = signers[i].sign(records, { ...dates, tag: keyTag(marked(signers[i]).data) });
				if (forged) signature.data.signature = Uint8Array.from(signature.data.signature, (octet, at) => (at === 0 ? octet ^ 1 : octet));
				signatures.push(signature);
				const before = states().get(hex(signers[i]));
				if (!forged && before !== undefined) signedRevocations.add(hex(signers[i]));
				if (!forged && model.keys.has(i)) model.keys.set(i, { state: "revoked" });
			}
			await follow.revoke({}, { records, signatures });
			for (const each of delivered.keys) {
				const digest = hex(signers[each[0]]);
				if (signedRevocations.has(digest) && each[1] && !forged) {
					expect(trusted().has(digest), `seed ${seed}: a key that revoked itself is trusted`).toBe(false);
				}
			}

			const vouching = delivered.by.filter(trusts);
			if (inDate && vouching.length > 0) {
				if (model.newest === null || delivered.start >= model.newest) {
					const missed = model.newest !== null && delivered.start - model.newest > GAP;
					if (missed) count("sets missed");
					model.newest = delivered.start;
					for (const [i, key] of [...model.keys]) {
						const unvouched = key.state === "pending" && key.by.every((by) => model.keys.get(by)?.state === "revoked");
						if (unvouched || (missed && key.state === "pending")) model.keys.delete(i);
					}
					const present = new Map(delivered.keys);
					for (const [i, key] of [...model.keys]) {
						if (!present.has(i)) {
							if (key.state === "pending") model.keys.delete(i);
							else if (key.state === "valid") key.state = "missing";
						} else if (key.state === "missing") key.state = "valid";
						else if (key.state === "pending" && !present.get(i) && clock() - key.at >= HOLD && delivered.start - key.start >= HOLD) key.state = "valid";
					}
					for (const [i, gone] of present) {
						if (!gone && !model.keys.has(i)) model.keys.set(i, { state: "pending", at: clock(), start: delivered.start, by: [...vouching] });
					}
				}
				for (const [i, gone] of delivered.keys) if (!gone && !first.has(i)) first.set(i, delivered.start);
				follow.seen({
					records,
					signatures: [{ inception: delivered.start, expiration: delivered.end, originalTtl: 3600 }],
					by: vouching.map((i) => hex(signers[i]))
				});
				count("valid sets");
			}
			follow.keep();
			await settle();
		}

		const held = states();
		const can = trusted();
		const modelled = [...model.keys].map(([i, key]) => `${i} ${key.state}`).sort();
		const followed = signers.flatMap((signer, i) => (held.has(hex(signer)) ? [`${i} ${held.get(hex(signer))}`] : []));
		expect(followed, `seed ${seed}, round ${round}: not as the model has it`).toEqual(modelled);
		for (const [digest, state] of held) count(`state ${state}`);
		for (let i = 0; i < signers.length; i++) {
			const digest = hex(signers[i]);
			if (!can.has(digest) || builtIns.includes(i)) continue;
			expect(first.has(i), `seed ${seed}: a trusted key that was in no set`).toBe(true);
			expect(now - first.get(i), `seed ${seed}: trusted before 30 true days`).toBeGreaterThanOrEqual(HOLD);
		}
		// What was revoked and reached the store, or is revoked now, is never trusted.
		for (const digest of [...storedRevocations(), ...[...held].filter(([, state]) => state === "revoked").map(([d]) => d)]) {
			expect(can.has(digest), `seed ${seed}: a revoked key is trusted`).toBe(false);
			expect(signedRevocations.has(digest), `seed ${seed}: revoked without its own signature`).toBe(true);
		}
		if (can.size === 0) count("no trusted key");

		if (honest && round >= added) {
			fresh ??= held.has(hex(signers[2])) ? now : null;
			// At the latest 60 days after first sight, and 14 more when the clock was ahead then.
			if (fresh !== null && now - fresh >= 74 * DAY) expect(can.has(hex(signers[2])), `seed ${seed}: an honest new key is not trusted`).toBe(true);
			if (can.has(hex(signers[2]))) count("honest key trusted");
		}
	}
	if (honest) expect(fresh, `seed ${seed}: the honest key was never seen`).not.toBe(null);
	expect(pairs.size, `seed ${seed}: the generator went round`).toBe(drawn - 1);
	shapes.add(createHash("sha256").update(`${honest} ${builtIns.join()} ${shape.join(",")} ${JSON.stringify(history)}`).digest("hex"));
}

describe("changes of the root's keys at random", () => {
	it("gains trust only by patience and loses it at once, in 200 runs of anything", async () => {
		for (let seed = 1; seed <= 200; seed++) await run(seed, false);
		console.log(`follow-random anything: ${JSON.stringify(counts)}; different cases: ${shapes.size}`);
		expect(counts["valid sets"]).toBeGreaterThan(500);
		expect(counts["state revoked"]).toBeGreaterThan(0);
		expect(counts["state missing"]).toBeGreaterThan(0);
		expect(counts["state pending"]).toBeGreaterThan(0);
		expect(counts["recorded or late sets"]).toBeGreaterThan(100);
		expect(counts.restarts).toBeGreaterThan(100);
		expect(counts["sets missed"]).toBeGreaterThan(0);
		expect(counts["starts to come"]).toBeGreaterThan(0);
	}, 120_000);

	it("trusts a new key of an honest root 74 days after first sight at the latest, in 100 runs", async () => {
		for (let seed = 1001; seed <= 1100; seed++) await run(seed, true);
		console.log(`follow-random honest: ${JSON.stringify(counts)}; different cases: ${shapes.size}`);
		expect(counts["honest key trusted"]).toBeGreaterThan(100);
	}, 120_000);
});
