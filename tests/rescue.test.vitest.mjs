/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/rescue.test.vitest.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The names of the time servers while the clock is wrong (CLDMV/digby#16): a listed name is answered when each of its
 * signatures has a moment between the root line and Digby's time, unauthenticated, for a short time and with nothing kept. Every other
 * question is as strict as ever. The tree's signatures began an hour before `REAL` and end a day after it, unless a row gives them
 * other dates; nothing is sent to a time server.
 */

import { beforeEach, describe, expect, it } from "vitest";
import { createTime } from "../src/lib/time.mjs";
import { dated } from "../src/lib/verify.mjs";
import { view } from "../src/lib/view.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createMemory, DAY } from "./helpers/anchors.mjs";
import { unsigned } from "./helpers/answering-signed.mjs";
import { wire } from "./helpers/codec.mjs";
import { RECORDS, STUB } from "./helpers/owned.mjs";
import { createRandom } from "./helpers/random.mjs";
import { came, createWorld, INTERFACES, policy, REAL, ROOT, tree, watched } from "./helpers/resolving.mjs";
import { type } from "./helpers/sign.mjs";

const HOUR = 3_600;
const YEAR = 365 * DAY;
const EXAMPLE = "203.0.113.5";
const PLAIN = "203.0.113.9";

/** The signatures that were changed, as "name type". */
const changed = new Set();
beforeEach(() => changed.clear());

/** The changed ones are really served: those sets were signed anew, or spoilt, and asked for. */
function wentOut(world, ...sets) {
	const asked = world.sent().map((line) => line.split(" ").slice(1).join(" ").toLowerCase());
	for (const [name, kind] of sets) {
		expect(changed, `${name} ${kind}: signed otherwise`).toContain(`${name} ${type[kind]}`);
		expect(asked, `${name} ${kind}: asked for`).toContain(`${name} ${kind}`.toLowerCase());
	}
}

/** Each signature's dates, or its octets, as `pick` says: `[inception, expiration]` from `REAL`, "wrong", or nothing to leave it. */
const resigned = (pick) => (records, signer) =>
	records.map((each) => {
		if (each.type !== type.RRSIG) return each;
		const made = pick(each.name.toLowerCase(), each.data.typeCovered);
		if (made === undefined) return each;
		changed.add(`${each.name.toLowerCase()} ${each.data.typeCovered}`);
		if (made === "wrong") return { ...each, data: { ...each.data, signature: each.data.signature.map((octet, i) => (i === 0 ? octet ^ 1 : octet)) } };
		const set = records.filter((other) => other.type === each.data.typeCovered && wire.domain.equal(other.name, each.name));
		return signer.sign(set, { inception: REAL + made[0], expiration: REAL + made[1] });
	});

/** The names of example.com. with a signature of their own, and what each is for. */
const NAMES = {
	time: 84,
	"below.time": 85,
	target: 86,
	bad: 87,
	old: 88,
	late: 89,
	soon: 90,
	later: 91,
	r1: 101,
	r2: 102,
	r3: 103,
	r4: 104,
	r5: 105,
	r6: 106
};

/**
 * The tree. `dates` gives each zone's `pick` for {@link resigned}; a name of `NAMES` is below example.com., `alias` a CNAME to `target`,
 * and `ntp.plain.com.` lies in the unsigned zone.
 */
function texts(dates = {}) {
	const lines = Object.entries(NAMES).map(([name, last]) => `${name} A 203.0.113.${last}`);
	const out = tree({
		"example.com.": { at: EXAMPLE, zone: `${lines.join("\n")}\nwww A 203.0.113.80\nalias CNAME target`, sign: { algorithm: 13 } },
		"plain.com.": { at: PLAIN, zone: "ntp A 203.0.113.95" }
	});
	return withDates(out, dates);
}

/** The same tree, the zones in `dates` signed anew with their `pick`. */
function withDates(out, dates) {
	for (const [zone, pick] of Object.entries(dates)) out[zone] = { ...out[zone], sign: { ...out[zone].sign, after: resigned(pick) } };
	return out;
}

/** The dates the rows about one name use: all of example.com.'s signatures of that name. */
const named = (table) => (name) => table[name.slice(0, -".example.com.".length)];

const LISTED = ["time.example.com", "ntp.plain.com", "alias.example.com", "bad.example.com", "old.example.com", "late.example.com"];
const RS = ["r1", "r2", "r3", "r4", "r5", "r6"].map((name) => `${name}.example.com`);

/** A world whose machine is `off` seconds wrong, with `listed` as the time servers. */
async function wrongBy(off, { listed = LISTED, next, start = true, ...options } = {}) {
	const world = createWorld({ texts: texts(), ...options });
	world.clock.shift(off);
	world.resolver.measured({ reading: null, servers: listed });
	if (start) await world.start(next);
	/** `[addresses, authenticated]` or the code, and the TTLs, of one question to its end. */
	world.got = async (name, more) => came(await world.question(name, more));
	world.ttls = async (name, more) => (await world.question(name, more)).value.answers.map((record) => record.ttl);
	return world;
}

/** A refusal of the resolver's: a mistake of ours would be "failed". */
const failed = (result) => expect([["bogus"], ["unready"], ["timeout"]]).toContainEqual(result);
const rescued = (world) => world.resolver.status().clock.rescued.map((each) => each.name);

/** Two days ahead the root's keys and com. are still in date, and example.com. isn't: the strict way finds that zone bad. */
const ZONE_ENDED = {
	".": () => [-HOUR, 13 * DAY],
	"com.": () => [-20 * DAY, 7 * DAY],
	"example.com.": () => [-20 * DAY, DAY]
};

/** The zone example.com.'s signatures that ended before the line, and half an hour after it. */
const ENDED = named({ old: [-10 * DAY, -HOUR - DAY], late: [-10 * DAY, -HOUR / 2], bad: "wrong" });

describe("the names of the time servers while the clock is wrong", () => {
	it("K10b: 20 days ahead answers a listed name, and no other, and takes no wrong or old signature", async () => {
		const world = await wrongBy(20 * DAY, { texts: texts({ "example.com.": ENDED }) });
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], false]);
		expect(Math.max(...(await world.ttls("time.example.com.")))).toBeLessThanOrEqual(60);
		expect(await world.got("alias.example.com.")).toEqual([["203.0.113.86"], false]);
		for (const name of ["below.time.example.com.", "target.example.com.", "bad.example.com.", "old.example.com.", "www.example.com."]) {
			failed(await world.got(name));
		}
		wentOut(world, ["bad.example.com.", "A"], ["old.example.com.", "A"]);
	});

	it("K10b2: a right clock answers a signature that ended after the line, and none that ended before it", async () => {
		const world = await wrongBy(0, { texts: texts({ "example.com.": ENDED }) });
		failed(await world.got("old.example.com."));
		expect(await world.got("late.example.com.")).toEqual([["203.0.113.89"], false]);
		expect(Math.max(...(await world.ttls("late.example.com.")))).toBeLessThanOrEqual(60);
		wentOut(world, ["old.example.com.", "A"], ["late.example.com.", "A"]);
	});

	it.each([2, 8, 12])("K10d: %i days ahead at a start, then two servers agree", async (days) => {
		const dates = {
			".": (name, covered) => (covered === type.DNSKEY ? [-20 * DAY, 10 * DAY] : [-HOUR, 13 * DAY]),
			"com.": () => [-20 * DAY, 7 * DAY],
			"example.com.": () => [-20 * DAY, 2 * DAY - HOUR]
		};
		const world = await wrongBy(days * DAY, { texts: texts(dates) });
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], false]);
		expect(await world.got("ntp.plain.com.")).toEqual([["203.0.113.95"], false]);
		wentOut(world, [".", "DNSKEY"], ["com.", "DNSKEY"], ["example.com.", "DNSKEY"]);
		// The key set that has ended serves the late way alone.
		if (days === 12) expect(world.resolver.status().anchors.state).toBe("none");
		const base = world.clock.wall() * 1000 - world.clock.now();
		world.resolver.measured({ reading: { offset: days * DAY * 1000, servers: 2, since: 1, base, waiting: null }, servers: LISTED });
		world.resolver.look();
		await world.clock.run(0);
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], true]);
		expect(await world.got("www.example.com.")).toEqual([["203.0.113.80"], true]);
	});

	it("K10c: a right clock and old signed answers, also with the root's old records, and after a restart", async () => {
		const known = (start) => (clock) => {
			const memory = createMemory(clock);
			memory.value = { start, end: REAL + DAY, uptime: 500, boot: "boot-1" };
			return { clock: memory };
		};
		const replayed = await wrongBy(0, { texts: texts({ "example.com.": ENDED }) });
		failed(await replayed.got("old.example.com."));
		expect(replayed.resolver.status().clock.state).toBe("right");
		const past = () => [-10 * DAY, -2 * DAY];
		const all = { ".": past, "com.": past, "example.com.": past };
		for (const start of [REAL - DAY, REAL - HOUR]) {
			const world = await wrongBy(0, { texts: texts(all), memory: known(start) });
			failed(await world.got("time.example.com."));
			expect(world.resolver.status().clock.state).toBe("right");
			expect(rescued(world)).toEqual([]);
		}
	});

	it("K10f: 5 years behind answers a listed name signed an hour after the root, and no other", async () => {
		const dates = { "example.com.": named({ soon: [0, DAY], later: [0, DAY] }) };
		const world = await wrongBy(-5 * YEAR, { texts: texts(dates), listed: ["soon.example.com"] });
		expect(await world.got("soon.example.com.")).toEqual([["203.0.113.90"], false]);
		failed(await world.got("later.example.com."));
	});

	it("K10g: nothing of the late way is kept", async () => {
		const world = await wrongBy(20 * DAY);
		// Only the late way asks for the keys of zones here: the strict one ends before that, for want of the root's.
		const asked = async (name) => {
			const since = world.mark();
			const result = await world.got(name);
			return { result, keys: world.sent(since).filter((line) => line.endsWith(" DNSKEY") && !line.includes(" . ")).sort() };
		};
		const first = await asked("time.example.com.");
		expect(first.keys.length).toBeGreaterThan(0);
		const second = await asked("time.example.com.");
		expect(second.result).toEqual([["203.0.113.84"], false]);
		expect(second.keys).toEqual(first.keys);
		failed((await asked("www.example.com.")).result);
	});

	it("begins at the root each time, whatever delegations are kept", async () => {
		const world = await wrongBy(20 * DAY);
		await world.got("time.example.com.");
		const since = world.mark();
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], false]);
		// The strict way begins at the kept one. The late one's question for the DS of com. goes to the root in any case.
		const above = world.sent(since).filter((line) => line.startsWith(`${ROOT} com. `) && !line.endsWith(" DS"));
		expect(above.length).toBeGreaterThan(0);
	});

	it("answers two listed names asked at once, below a zone the strict way has just found bad", async () => {
		const world = await wrongBy(2 * DAY, { texts: texts(ZONE_ENDED) });
		const out = ["time.example.com.", "alias.example.com."].map((name) => watched(world.resolve(name)));
		await world.clock.run(0);
		expect(out.map((each) => came(each.done))).toEqual([
			[["203.0.113.84"], false],
			[["203.0.113.86"], false]
		]);
	});

	it("answers when the clock is put right in the middle of the late way", async () => {
		let world = null;
		let asked = 0;
		// The strict way asks for these keys first, the late way after it.
		const change = (message, about) => {
			if (about.address === EXAMPLE && about.name === "example.com." && about.type === type.DNSKEY && ++asked === 2) world.clock.shift(-2 * DAY);
			return message;
		};
		world = await wrongBy(2 * DAY, { texts: texts(ZONE_ENDED), tree: { change } });
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], false]);
		expect(asked).toBe(2);
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], true]);

		// The root's signature of a DS begins a day from now: good only at the old far end.
		const early = { ...ZONE_ENDED, ".": (name, covered) => (covered === type.DS ? [DAY, 13 * DAY] : [-HOUR, 13 * DAY]) };
		const other = await wrongBy(2 * DAY, { texts: texts(early) });
		// The zone rests: then the strict way checks nothing for the next name.
		failed(await other.got("www.example.com."));
		other.hold = true;
		const out = watched(other.resolve("time.example.com."));
		await other.clock.run(0);
		// The late way's first check, its dates already seen to be good: that DS.
		expect([out.done, other.held.length]).toEqual([null, 1]);
		other.clock.shift(-2 * DAY);
		await other.release();
		expect(came(out.done)).toEqual([["203.0.113.84"], false]);
		failed(await other.got("time.example.com."));
	});

	it("takes no unsigned reply of a zone of ours that is known to sign", async () => {
		let stripped = false;
		const change = (message, about) =>
			stripped && about.address === STUB && about.type === type.A ? { ...message, answers: unsigned(message.answers) } : message;
		const name = "www.lan.example.com.";
		const zones = [{ name: "lan.example.com.", kind: "stub", to: [STUB] }];
		const world = await wrongBy(0, { zones, texts: tree({}, "ds"), tree: { change }, listed: [name] });
		const route = { ...world.engine.route(true, name), above: "signed" };
		expect(await world.got(name, { route })).toEqual([["10.0.30.7"], true]);
		stripped = true;
		expect(await world.got(name, { route })).toEqual(["bogus"]);
		expect(rescued(world)).toEqual([]);
	});

	it("answers a time server in an unsigned zone below a zone of ours that rests for its dates, and still takes nothing stripped", async () => {
		let stripped = false;
		const change = (message, about) =>
			stripped && about.address === STUB && about.type === type.A ? { ...message, answers: unsigned(message.answers) } : message;
		const [ours, ntp, www2] = ["lan.example.com.", "ntp.lab.lan.example.com.", "www2.lan.example.com."];
		const home = {
			[ours]: { at: STUB, zone: `${RECORDS}\nlab NS ns1.lab\nns1.lab A ${STUB}`, sign: { algorithm: 13, ds: [2] } },
			"lab.lan.example.com.": { at: STUB, zone: "ntp A 10.0.30.20" }
		};
		// Only the signatures of our own zone have ended by the wrong clock.
		const dates = { ...ZONE_ENDED, "example.com.": ZONE_ENDED["com."], [ours]: ZONE_ENDED["example.com."] };
		const zones = [{ name: ours, kind: "stub", to: [STUB] }];
		const world = await wrongBy(2 * DAY, { zones, texts: withDates(tree(home, "ds"), dates), tree: { change }, listed: [ntp, www2] });
		const got = (name) => world.got(name, { route: { ...world.engine.route(true, name), above: "signed" } });
		// Somebody else's question: the zone rests from now on.
		expect(await got("www.lan.example.com.")).toEqual(["bogus"]);
		expect(await got(ntp)).toEqual([["10.0.30.20"], false]);
		expect(rescued(world)).toEqual([ntp]);
		stripped = true;
		expect(await got(www2)).toEqual(["bogus"]);
		stripped = false;
		expect(await got(www2)).toEqual([["10.0.30.8"], false]);
		// Nobody outside hears a name of ours but the zone's own.
		expect(world.sent().filter((line) => !line.startsWith(`${STUB} `) && line.includes(`.${ours} `))).toEqual([]);
	});

	it("K10g: after a late answer a right clock is as strict as before", async () => {
		const world = await wrongBy(0, { texts: texts({ "example.com.": named({ late: [-10 * DAY, -HOUR / 2], old: [-10 * DAY, -HOUR / 2] }) }), listed: ["late.example.com"] });
		expect(await world.got("late.example.com.")).toEqual([["203.0.113.89"], false]);
		failed(await world.got("old.example.com."));
		expect(await world.got("www.example.com.")).toEqual([["203.0.113.80"], true]);
	});

	it.each([
		["no SOA yet", { tree: { drop: [{ at: ROOT, type: "SOA" }] } }, {}],
		["permissive", { off: 20 * DAY, next: policy({ validation: "permissive" }) }, {}],
		["off", { next: policy({ validation: "off" }) }, {}],
		["the client's CD", { off: 20 * DAY }, { dnssec: { wanted: true, unchecked: true } }],
		["a list of addresses only", { listed: ["10.0.10.9", "2001:db8::1"] }, {}]
	])("K10h: is as it was with %s", async (label, options, more) => {
		const dates = { "example.com.": ENDED };
		const result = async (listed) => {
			const world = await wrongBy(options.off ?? 0, { texts: texts(dates), ...options, listed: listed ?? options.listed ?? LISTED });
			const out = await world.question("late.example.com.", more);
			return [came(out), out.value?.answers.map((record) => record.ttl) ?? null];
		};
		expect(await result()).toEqual(await result([]));
	});

	it("K10i: a question before the first round has ended is answered when it ends", async () => {
		const dates = {
			".": (name, covered) => (covered === type.DNSKEY ? [-20 * DAY, 10 * DAY] : [-HOUR, 13 * DAY]),
			"com.": () => [-20 * DAY, 7 * DAY],
			"example.com.": () => [-20 * DAY, 2 * DAY - HOUR]
		};
		const world = await wrongBy(12 * DAY, { texts: texts(dates), start: false });
		world.hold = true;
		await world.start();
		const out = watched(world.resolve("time.example.com."));
		await world.clock.run(0);
		expect(out.done).toBe(null);
		await world.release();
		expect(came(out.done)).toEqual([["203.0.113.84"], false]);
	});

	it("answers in one go when the root's keys come late, and asks nothing twice", async () => {
		const world = await wrongBy(0, { start: false });
		world.hold = true;
		await world.start();
		const out = watched(world.resolve("time.example.com."));
		await world.clock.run(3_500);
		expect(out.done).toBe(null);
		await world.release();
		expect(came(out.done)).toEqual([["203.0.113.84"], true]);
		expect(world.sent().filter((line) => line.endsWith(" time.example.com. A"))).toEqual([`${EXAMPLE} time.example.com. A`]);
	});

	it("answers a time server at home at once, without the internet", async () => {
		const zones = [{ name: "lan.example.com.", kind: "stub", to: [STUB] }];
		const world = await wrongBy(0, { zones, tree: { drop: [ROOT] }, listed: ["www.lan.example.com"] });
		const from = world.clock.now();
		expect(await world.got("www.lan.example.com.")).toEqual([["10.0.30.7"], false]);
		// Without the root's keys a question that needs them takes its whole time, 4 s.
		expect(world.clock.now() - from).toBeLessThan(1_000);
	});

	it("has a listed name whose check failed in the one list of names that failed", async () => {
		const world = await wrongBy(0, { texts: texts({ "example.com.": ENDED }), listed: ["late.example.com"] });
		expect(await world.got("late.example.com.")).toEqual([["203.0.113.89"], false]);
		failed(await world.got("old.example.com."));
		expect(world.resolver.status().bogus.inside.map((each) => each.name)).toEqual(["old.example.com.", "late.example.com."]);
	});

	it("refuses what waits for a key set when it is stopped", async () => {
		const world = await wrongBy(12 * DAY, { start: false });
		world.hold = true;
		await world.start();
		const out = watched(world.resolve("time.example.com."));
		await world.clock.run(0);
		expect(out.done).toBe(null);
		world.resolver.stop();
		await world.clock.run(0);
		failed(came(out.done));
	});

	it("answers a listed name with a clock 70 years ahead", async () => {
		const world = await wrongBy(70 * YEAR);
		expect(await world.got("time.example.com.")).toEqual([["203.0.113.84"], false]);
	});

	it("is as long in failing as ever with no span", async () => {
		const ends = async (listed) => {
			const world = await wrongBy(0, { listed, start: false });
			world.hold = true;
			await world.start();
			const from = world.clock.now();
			const out = watched(world.resolve("time.example.com."));
			for (let i = 0; i < 200 && out.done === null; i++) await world.clock.run(100);
			return [came(out.done), out.done.error.message, world.clock.now() - from];
		};
		const listed = await ends(LISTED);
		failed(listed[0]);
		expect(listed).toEqual(await ends([]));
	});

	it("K18b: the newest list counts at the next question", async () => {
		const world = await wrongBy(0, { texts: texts({ "example.com.": ENDED }), listed: ["www.example.com"] });
		failed(await world.got("late.example.com."));
		world.resolver.measured({ reading: null, servers: ["LATE.example.com."] });
		expect(await world.got("late.example.com.")).toEqual([["203.0.113.89"], false]);
		world.resolver.measured({ reading: null, servers: [] });
		failed(await world.got("late.example.com."));
	});

	it("lists the last rescued names, each once, for administrators only", async () => {
		const ended = Object.fromEntries(RS.map((name) => [name.slice(0, 2), [-10 * DAY, -HOUR / 2]]));
		const world = await wrongBy(0, { texts: texts({ "example.com.": named(ended) }), listed: RS });
		for (const name of RS) await world.got(`${name}.`);
		expect(rescued(world)).toEqual(["r6", "r5", "r4", "r3", "r2"].map((name) => `${name}.example.com.`));
		world.clock.advance(2_000);
		await world.got("R3.example.com.");
		expect(rescued(world)).toEqual(["r3", "r6", "r5", "r4", "r2"].map((name) => `${name}.example.com.`));
		const status = world.resolver.status();
		expect(status.clock.rescued[0].at).toBeGreaterThan(status.clock.rescued[1].at);
		expect(status.clock.rescued[0].at).toBeLessThanOrEqual(world.resolver.now());
		const seen = (who) => view(status, { problem: null, stale: false }, who).clock;
		expect(seen("admin").rescued).toEqual(status.clock.rescued);
		for (const who of ["everybody", "health"]) expect(seen(who)).not.toHaveProperty("rescued");
	});

	it("goes the ordinary way below a domain whose check is off", async () => {
		const world = await wrongBy(20 * DAY, { start: false });
		world.listen();
		const from = REAL + 20 * DAY - 100;
		const exceptions = [{ name: "example.com.", kind: "unchecked", from, until: from + DAY, sample: "time.example.com.", note: "" }];
		world.resolver.apply({ policy: policy(), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions });
		await world.clock.run(0);
		const out = await world.question("time.example.com.");
		expect(came(out)).toEqual([["203.0.113.84"], false]);
		expect(out.value.unchecked).toEqual(["example.com."]);
		expect(rescued(world)).toEqual([]);
	});
});

/** `createRescue` on its own: what it asks, in which order and with which options, and what it gives back. */
function stood({ span = { from: 1, to: 2 }, strict, late } = {}) {
	const asked = [];
	const given = [];
	const way = (name, answer) => async (question, options) => {
		asked.push(name);
		given.push(options);
		return answer();
	};
	let now = 0;
	const parts = {
		resolve: way("resolve", () => "as ever"),
		strict: way("strict", strict),
		late: way("late", late),
		listed: () => true,
		span: () => span,
		note: () => asked.push("note"),
		// Each look at it is a second later.
		clock: { now: () => (now += 1_000) }
	};
	// Imported where it is used, so that the rows about the resolver still load without this file of its own.
	const run = async (options = {}) => {
		const { createRescue } = await import("../src/lib/rescue.mjs");
		return createRescue(parts)({ name: "time.example.com." }, options);
	};
	return { asked, given, run };
}
const refusal = (code, which) => () => {
	throw Object.assign(new Error(which), { code });
};
const LATE = () => ({ authenticated: true, answers: [], authorities: [] });

describe("which way a listed name is asked", () => {
	it("asks once where the strict way answers", async () => {
		const { asked, run } = stood({ strict: () => "strictly" });
		expect(await run()).toBe("strictly");
		expect(asked).toEqual(["strict"]);
	});

	it("goes the late way after a failed check and for want of keys in date, when there is a span", async () => {
		for (const code of ["bogus", "unready"]) {
			const { asked, run } = stood({ strict: refusal(code, "strict"), late: LATE });
			expect((await run()).authenticated, code).toBe(false);
			expect(asked, code).toEqual(["strict", "late", "note"]);
		}
	});

	it("gives the strict way's error with no span", async () => {
		for (const code of ["bogus", "unready"]) {
			const { asked, run } = stood({ span: null, strict: refusal(code, "strict"), late: LATE });
			await expect(run(), code).rejects.toThrow("strict");
			expect(asked, code).toEqual(["strict"]);
		}
	});

	it("gives the strict way's error where the late way fails too, or can't help", async () => {
		for (const code of ["bogus", "unready"]) {
			const { asked, run } = stood({ strict: refusal(code, "strict"), late: refusal("timeout", "late") });
			await expect(run(), code).rejects.toThrow("strict");
			expect(asked, code).toEqual(["strict", "late"]);
		}
		const other = stood({ strict: refusal("timeout", "strict"), late: LATE });
		await expect(other.run()).rejects.toThrow("strict");
		expect(other.asked).toEqual(["strict"]);
	});

	it("gives both ways one end, the caller's or that of a call", async () => {
		for (const [options, end] of [
			[{ deadline: 700 }, 700],
			[{}, 5_000]
		]) {
			const { given, run } = stood({ strict: refusal("unready", "strict"), late: LATE });
			await run(options);
			expect(given.map(({ deadline, isolated }) => [deadline, isolated])).toEqual([
				[end, undefined],
				[end, true]
			]);
		}
	});
});

describe("the dates of the late way", () => {
	it("takes no signature that ends before it begins", () => {
		expect(dated({ inception: 100_000, expiration: 50_000 }, 0, 200_000)).toBe("expired");
		expect(dated({ inception: 100_600, expiration: 100_000 }, 0, 200_000)).toBe(null);
	});

	it("takes one that lasts longer than 68 years, with a span and without", () => {
		const long = { inception: 0, expiration: REAL + 20 * YEAR };
		expect(long.expiration).toBeGreaterThan(2 ** 31);
		expect(dated(long, REAL)).toBe(null);
		expect(dated(long, REAL, REAL + DAY)).toBe(null);
	});

	it("ends a span within reach of its start, however far ahead the clock is", async () => {
		const clock = createClock({ wall: REAL + 70 * YEAR });
		const time = createTime({ clock, memory: createMemory(clock) });
		await time.load();
		time.root(REAL - HOUR, REAL + DAY);
		const { from, to } = time.span();
		expect(to - from).toBe(315_360_000);
	});

	it("has a span only from a root signature that was accepted in this run", async () => {
		const clock = createClock({ wall: REAL });
		const memory = createMemory(clock);
		memory.value = { start: REAL - HOUR, end: REAL + DAY, uptime: 500, boot: "boot-1" };
		const time = createTime({ clock, memory });
		await time.load();
		expect(time.span()).toBe(null);
		time.root(REAL - 2 * DAY, REAL - DAY);
		expect(time.span()).toBe(null);
		time.root(REAL - HOUR, REAL + DAY);
		expect(time.span()).toEqual({ from: expect.any(Number), to: time.wall() });
	});
});

/* ---- the random run ---- */

/** The windows a signature can have, from `REAL`. */
const WINDOWS = {
	good: [-30 * DAY, 30 * DAY],
	short: [-30 * DAY, DAY],
	old: [-30 * DAY, -2 * DAY],
	recent: [-30 * DAY, -HOUR / 2],
	soon: [0, 30 * DAY],
	future: [4 * DAY, 30 * DAY],
	wrong: "wrong"
};
const OFF = [0, 2 * DAY, 8 * DAY, 20 * DAY, -5 * YEAR];
/** The signatures on the way to a name of example.com.: the zone that signs, the owner and the type. */
const WAY = [
	[".", ".", type.DNSKEY],
	[".", "com.", type.DS],
	["com.", "com.", type.DNSKEY],
	["com.", "example.com.", type.DS],
	["example.com.", "example.com.", type.DNSKEY],
	["example.com.", "time.example.com.", type.A]
];

/** `runs` random worlds, each beside one with no time server. `fault` signs the root's SOA two weeks earlier than the check believes. */
async function random(runs, fault = false) {
	const counts = { same: 0, rescued: 0, refused: 0, listed: 0, violations: 0, missed: 0, cases: 0 };
	const cases = new Set();
	for (let seed = 1; seed <= runs; seed++) {
		const pick = createRandom({ seed });
		const window = () => (pick.int(10) < 6 ? "good" : Object.keys(WINDOWS)[pick.int(Object.keys(WINDOWS).length)]);
		const chosen = WAY.map(() => window());
		const off = OFF[pick.int(OFF.length)];
		const listed = pick.int(5) > 0;
		cases.add(`${chosen.join()} ${off} ${listed}`);
		counts.cases = cases.size;
		const dates = {};
		for (const zone of [".", "com.", "example.com."]) {
			dates[zone] = (name, covered) => {
				if (covered === type.SOA && zone === ".") return fault ? [-HOUR - 14 * DAY, 13 * DAY] : [-HOUR, 13 * DAY];
				// The same dates for the name that isn't listed.
				const owner = name === "www.example.com." ? "time.example.com." : name;
				const at = WAY.findIndex(([signs, of, kind]) => signs === zone && of === owner && kind === covered);
				return at === -1 ? WINDOWS.good : WINDOWS[chosen[at]];
			};
		}
		const run = async (servers) => {
			const world = await wrongBy(off, { texts: texts(dates), listed: servers });
			const ask = async (name) => {
				const out = await world.question(name);
				return { result: came(out), ttls: out.value?.answers.map((record) => record.ttl) ?? null };
			};
			const state = world.resolver.status().clock.state;
			return { listed: await ask("time.example.com."), other: await ask("www.example.com."), state, now: world.resolver.now() };
		};
		const servers = listed ? ["time.example.com"] : [];
		const [got, plain] = [await run(servers), await run([])];
		const why = `seed ${seed}: ${chosen.join(" ")} off ${off / DAY} days, ${JSON.stringify([got, plain])}`;
		expect(got.other, why).toEqual(plain.other);
		// The span as the design says it, from the true dates.
		const from = REAL - HOUR;
		const to = got.state === "root" ? from + 50_400 : got.now;
		const right = (each) => each !== "wrong";
		const proven = right(chosen[0]) && WINDOWS[chosen[0]][0] <= -HOUR + 300 && WINDOWS[chosen[0]][1] >= -HOUR - 300;
		const fits = chosen.every((each) => right(each) && REAL + WINDOWS[each][1] >= from - 300 && REAL + WINDOWS[each][0] <= to + 300);
		if (listed) counts.listed++;
		if (plain.listed.result.length === 2 || !listed) {
			counts.same++;
			expect(got.listed, why).toEqual(plain.listed);
		} else if (got.listed.result.length === 2) {
			counts.rescued++;
			const good = proven && fits && got.listed.result[1] === false && got.listed.ttls.every((ttl) => ttl <= 60);
			if (!good) counts.violations++;
			if (!fault) expect(good, why).toBe(true);
		} else {
			counts.refused++;
			if (proven && fits) counts.missed++;
			if (!fault) expect(proven && fits, why).toBe(false);
		}
	}
	return counts;
}

describe("random dates in every link", () => {
	it("answers a listed name exactly when its way fits the span, and every other name as before", async () => {
		const counts = await random(300);
		console.log(`rescue random: ${JSON.stringify(counts)}`);
		expect(counts.rescued).toBeGreaterThan(20);
		expect(counts.refused).toBeGreaterThan(20);
		expect(counts.same).toBeGreaterThan(20);
		// The generator doesn't repeat itself.
		expect(counts.cases).toBeGreaterThan(150);
	}, 120_000);

	it("finds a span that starts two weeks too early", async () => {
		const counts = await random(60, true);
		console.log(`rescue random with the fault: ${JSON.stringify(counts)}`);
		expect(counts.violations).toBeGreaterThan(0);
	}, 60_000);
});
