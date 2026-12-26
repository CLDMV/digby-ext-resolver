/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/takeover-random.test.vitest.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Many runs of restarts, clock jumps, good and strange root sets and a button, over the real follower (follow.mjs) and
 * takeover.mjs (CLDMV/digby#109). The one thing that must hold: nothing is asked of IANA while a good root set was seen less than 60
 * days ago in this boot of the machine, unless a key is waiting. That a key counts only when the root's set has it and it signed
 * that set is anchors.mjs's, and the run of anchors-offer is about it.
 */

import { describe, expect, it } from "vitest";
import { createFollow } from "../src/lib/follow.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { limits } from "../src/lib/limits.mjs";
import { createTakeover } from "../src/lib/takeover.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { document, entry } from "./helpers/iana.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createSigner } from "./helpers/sign.mjs";

const DAY = 86_400;
const START = 1_800_000_000;
/** What a restart of Digby may forget: the uptime is stored once a day, with the start of a set. */
const SLACK = 2 * DAY;

const settle = async () => {
	for (let i = 0; i < 10; i++) await new Promise((resolve) => setImmediate(resolve));
};

const clockOfSigners = createClock({ wall: START });
const old = createSigner({ zone: ".", algorithm: 8, clock: clockOfSigners, id: "." });
const fresh = createSigner({ zone: ".", algorithm: 8, clock: clockOfSigners, id: "second" });
const oldDigest = Buffer.from(old.ds(2).data.digest).toString("hex");

/** One run. `fault` takes the uptime away, so that only the clock is left to count by. */
async function run(seed, keys, { fault = false } = {}) {
	const random = createRandom({ seed });
	const clock = createClock({ wall: START });
	/** The true time since the start, the machine's uptime and its boot. */
	let real = 0;
	let up = 1000;
	let boot = 1;
	let value = null;
	const memory = {
		read: async () => value,
		write: async (next) => (value = next),
		boot: () => `boot-${boot}`,
		...(!fault && { uptime: () => up })
	};
	/** When a good set was last seen, or null. */
	let seen = null;
	const wrong = [];
	const counts = { asked: 0, good: 0, strange: 0 };
	let follow;
	let takeover;
	const web = async () => {
		counts.asked++;
		const recent = seen !== null && seen.boot === boot && up - seen.up < limits.takeover.after - SLACK;
		if (recent && !follow.waiting()) wrong.push(`seed ${seed}: asked ${Math.floor((up - seen.up) / DAY)} days after a good set`);
		return new Response(document(entry(fresh)), { status: 200 });
	};
	const begin = async () => {
		takeover?.stop();
		follow = createFollow({
			keys,
			verify: {},
			time: { wall: () => START + real },
			memory,
			ds: [old.ds(2)],
			wall: () => clock.wall()
		});
		await follow.load();
		takeover = createTakeover({
			web,
			follow,
			clock: { now: clock.now, wall: () => START + real, timers: clock.timers },
			state: () => "lost",
			offer: async () => ({ taken: null, reason: "absent" })
		});
	};
	await begin();
	for (let step = 0; step < 40; step++) {
		const what = random.int(8);
		if (what === 0) {
			const records = random.int(10) === 0 ? [old.key, fresh.key] : [old.key];
			follow.seen({ records, signatures: [{ inception: START + real - 3600, originalTtl: 172_800 }], by: [oldDigest] });
			follow.keep();
			seen = { up, boot };
			counts.good++;
		} else if (what === 1 || what === 2) {
			takeover.look("unmatched");
			counts.strange++;
		} else if (what === 3) takeover.now();
		else if (what === 4) await begin();
		else if (what === 5) {
			boot++;
			up = 0;
			await begin();
		} else if (what === 6) clock.shift((random.int(3) === 0 ? -1 : 1) * random.int(200) * DAY);
		else {
			const passed = random.int(random.int(2) === 0 ? 3 * DAY : 40 * DAY);
			real += passed;
			up += passed;
			clock.advance(passed * 1000);
		}
		await settle();
	}
	takeover.stop();
	return { wrong, counts };
}

async function many(options) {
	const keys = createKeys({});
	await keys.prove();
	const wrong = [];
	const total = { asked: 0, good: 0, strange: 0 };
	for (let seed = 1; seed <= 300; seed++) {
		const out = await run(seed, keys, options);
		wrong.push(...out.wrong);
		for (const name of Object.keys(total)) total[name] += out.counts[name];
	}
	return { wrong, total };
}

describe("two sets of parts", () => {
	it("asks nothing for one that is lost while the set that answers knows the root's keys", async () => {
		let state = "known";
		let asked = 0;
		const takeover = createTakeover({
			web: async () => (asked++, new Response("", { status: 404 })),
			follow: { sights: () => 0, unread: () => false, slept: () => true, waiting: () => true, revoked: () => false },
			clock: createClock({ wall: START }),
			state: () => state,
			offer: async () => ({ taken: null, reason: "known" })
		});
		takeover.look("unmatched");
		await settle();
		expect([asked, takeover.status().at]).toEqual([0, null]);
		state = "lost";
		takeover.look("unmatched");
		await settle();
		expect(asked).toBe(1);
	});
});

describe("asking IANA, at random", () => {
	it("never asks while a good set was seen less than 60 days ago in this boot", async () => {
		const { wrong, total } = await many();
		console.log(`entries: takeover at random: ${total.asked} requests, ${total.good} good sets, ${total.strange} strange ones`);
		expect(total.asked).toBeGreaterThan(100);
		expect(wrong).toEqual([]);
	}, 120_000);

	it("finds the fault of counting by the clock", async () => {
		const { wrong } = await many({ fault: true });
		expect(wrong.length).toBeGreaterThan(0);
	}, 120_000);
});
