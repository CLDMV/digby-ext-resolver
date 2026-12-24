/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/cut-privacy.test.vitest.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What one client's lookup taught is never found by a client it wasn't meant for, and nothing a referral says is kept
 * against the conditions of design 5.4: a row for each kind, origin and side, and a random run against a plain model.
 */

import { describe, expect, it } from "vitest";
import { a, createWorld, message, nothing, ns, rcodes, types, value } from "./helpers/referrals.mjs";
import { createRandom } from "./helpers/random.mjs";

const ORIGINS = ["public", "route#a", "route#b"];
const SIDES = [true, false];
const CUT = "sub.example.com.";

/** The two kinds this package keeps here: how one is put and how it is looked for. */
const KINDS = {
	cut: {
		keep: (cuts, half, origin) => cuts.keep(half, value(CUT), { origin }),
		find: (cuts, half, origins) => cuts.find(half, `www.${CUT}`, types.A, { address: nothing, origins })
	},
	address: {
		keep: (cuts, half, origin) => cuts.address.keep(half, "ns1.example.net.", 4, { addresses: ["10.0.40.5"], origin, found: origin, ttl: 600 }),
		find: (cuts, half, origins) => cuts.address.find(half, "ns1.example.net.", 4, { address: nothing, origins })
	}
};

describe("who finds what was learnt", () => {
	for (const [kind, { keep, find }] of Object.entries(KINDS)) {
		it(`finds the ${kind} on its own side under its own origin and nowhere else`, () => {
			for (const side of SIDES) {
				for (const origin of ORIGINS) {
					const world = createWorld();
					expect(keep(world.cuts, world.store.for(side), origin)).not.toBeNull();
					for (const asking of SIDES) {
						for (const wanted of [...ORIGINS, "none"]) {
							const found = find(world.cuts, world.store.for(asking), [wanted]);
							expect(found !== null, `kept ${side} ${origin}, asked ${asking} ${wanted}`).toBe(asking === side && wanted === origin);
						}
					}
				}
			}
		});

		it(`keeps no ${kind} for an isolated call or of origin none`, () => {
			const world = createWorld();
			expect(keep(world.cuts, world.store.for(true, { isolated: true }), "public")).toBeNull();
			expect(keep(world.cuts, world.store.for(true), "none")).toBeNull();
			expect(world.store.entries()).toEqual([]);
		});
	}

	it("leaves a cut on its side and under its origin when it is noted as wanting full names", () => {
		const world = createWorld();
		const half = world.store.for(true);
		world.cuts.whole(half, KINDS.cut.keep(world.cuts, half, "route#a"));
		expect(world.store.entries().map((entry) => [entry.side, entry.origin, entry.value.whole])).toEqual([["inside", "route#a", true]]);
	});
});

/* The random run. Names are lists of labels here, the model's own way of saying what lies below what. */

const LABELS = ["a", "b", "c", "example", "badexample", "net"];
const SERVERS = [
	{ address: "203.0.113.53", standard: false },
	{ address: "10.0.20.53", standard: true },
	{ address: "64:ff9b::a00:1435", standard: false },
	{ address: "198.51.100.53", standard: false }
];
/** Every address with what the model knows about it. The world's list is 198.51.100.0/24, its own networks are below. */
const ADDRESSES = [
	...["203.0.113.60", "203.0.113.61", "203.0.113.62", "203.0.113.63", "203.0.113.64", "2001:db8::1", "2001:db8::2"].map((address) => [address, "public"]),
	...["10.0.40.5", "::ffff:10.0.40.6", "fd00::5", "64:ff9b::a00:2805", "64:ff9b:1::5"].map((address) => [address, "private"]),
	...["198.51.100.7", "64:ff9b::c633:6408"].map((address) => [address, "list"]),
	...["203.0.113.201", "2001:db8:5:1ff::2"].map((address) => [address, "own"]),
	...["0.0.0.0", "224.0.0.1", "ff02::1"].map((address) => [address, "never"])
];
const OWN = [
	{ address: "203.0.113.200", prefix: 29 },
	{ address: "2001:db8:5:100::1", prefix: 64 }
];

const textOf = (labels) => (labels.length === 0 ? "." : `${labels.join(".")}.`);
const below = (labels, zone) => zone.length <= labels.length && zone.every((label, i) => labels[labels.length - zone.length + i] === label);
/** The text form of an address as the codec writes it, to compare with what came out of a packet. */
const written = (message) => message.additionals.map((each) => each.data.address);

/** One made-up referral and what was asked. */
function scene(seed) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	const labels = (count) => Array.from({ length: count }, () => pick(LABELS));
	const mixed = (name) => [...textOf(name)].map((letter) => (random.int(2) === 1 ? letter.toUpperCase() : letter)).join("");

	const zone = labels(random.int(3));
	const relation = pick(["below", "below", "below", "below", "itself", "above", "sideways"]);
	const owner =
		relation === "below"
			? [...labels(1 + random.int(2)), ...zone]
			: relation === "itself"
				? zone
				: relation === "above"
					? zone.slice(1)
					: labels(1 + random.int(3));
	const name = random.int(8) === 0 ? labels(1 + random.int(3)) : [...labels(random.int(2)), ...owner];
	const targets = Array.from({ length: 1 + random.int(6) }, () => (random.int(3) === 0 ? labels(1 + random.int(3)) : [...labels(1 + random.int(2)), ...zone]));
	const second = random.int(10) === 0 ? [...labels(1), ...owner] : null;
	const additionals = Array.from({ length: random.int(24) }, () => {
		const host = random.int(5) === 0 ? labels(1 + random.int(3)) : pick(targets);
		const [address, group] = pick(ADDRESSES);
		return { host, address, group };
	});
	return {
		zone,
		owner,
		name,
		targets,
		second,
		additionals,
		server: pick(SERVERS),
		lan: random.int(2) === 1,
		origin: pick(["public", "route#a", "none"]),
		rcode: random.int(12) === 0 ? rcodes.NXDOMAIN : rcodes.NOERROR,
		reply: (self) =>
			message({
				rcode: self.rcode,
				authorities: [
					...self.targets.map((target) => ns(mixed(self.owner), mixed(target))),
					...(self.second === null ? [] : [ns(textOf(self.second), "ns.example.net.")])
				],
				additionals: self.additionals.map((each) => a(mixed(each.host), each.address))
			})
	};
}

/** What the model says the referral teaches: null, or the glue as "host address" lines. */
function expected(made) {
	const { zone, owner, name, targets, second, additionals, server, lan, rcode } = made;
	const two = second !== null && textOf(second) !== textOf(owner);
	if (rcode !== rcodes.NOERROR || two || !below(owner, zone) || owner.length === zone.length || !below(name, owner)) return null;
	const hosts = new Set(targets.map(textOf));
	const taken = new Map();
	for (const { host, address, group } of additionals) {
		if (!hosts.has(textOf(host)) || !below(host, zone)) continue;
		const followed = group === "public" || (group === "own" && lan) || (group !== "never" && server.standard);
		if (!followed) continue;
		const family = `${textOf(host)} ${address.includes(":") ? 6 : 4}`;
		const list = taken.get(family) ?? [];
		if (!list.includes(address) && list.length < 4) list.push(address);
		taken.set(family, list);
	}
	return [...taken].flatMap(([family, list]) => list.map((address) => `${family.split(" ")[0]} ${address}`)).sort();
}

/** The breaks of 5.4 that the code commits over 300 seeds, and the cases it met. `more` builds in a fault. */
function run({ ranges, zoneRead } = {}) {
	const wrong = [];
	const cases = new Set();
	const scenes = new Set();
	for (let seed = 1; seed <= 300; seed++) {
		const made = scene(seed);
		// The functions are left out by JSON: what is left is what was made up.
		scenes.add(JSON.stringify(made));
		const world = createWorld({ seed, list: ["198.51.100.0/24"], own: OWN, ranges });
		const reply = made.reply(made);
		const server = { address: made.server.address, port: 53, origin: made.origin, route: null, from: null };
		const found = world.cuts.read(reply, { name: textOf(made.name), zone: zoneRead ?? textOf(made.zone), server, lan: made.lan });
		const model = expected(made);
		if ((found === null) !== (model === null)) wrong.push(`seed ${seed}: a referral ${found !== null}, the model ${model !== null}`);
		if (found === null || model === null) {
			cases.add(`none ${made.rcode} ${made.second !== null}`);
			continue;
		}
		// The model names addresses as they were made up, the codec writes them its own way: compare by their place in the reply.
		const asWritten = written(reply);
		const madeUp = (address) => made.additionals[asWritten.indexOf(address)].address;
		const got = found.glue.map((each) => `${each.host} ${madeUp(each.address)}`).sort();
		if (JSON.stringify(got) !== JSON.stringify(model)) wrong.push(`seed ${seed}: glue ${got.join(", ")} where the model has ${model.join(", ")}`);
		if (found.glue.some((each) => each.origin !== made.origin)) wrong.push(`seed ${seed}: glue of another origin`);
		if (found.zone !== textOf(made.owner)) wrong.push(`seed ${seed}: cut ${found.zone}`);
		const hosts = found.names.map((each) => each.host).sort();
		if (JSON.stringify(hosts) !== JSON.stringify([...new Set(made.targets.map(textOf))].sort())) wrong.push(`seed ${seed}: names ${hosts.join(" ")}`);

		const half = world.store.for(made.lan);
		world.cuts.keep(half, found, { origin: made.origin });
		const held = world.store.entries().map((entry) => [entry.kind, entry.side, entry.origin, entry.key]);
		const should = made.origin === "none" ? [] : [["cut", made.lan ? "inside" : "outside", made.origin, textOf(made.owner)]];
		if (JSON.stringify(held) !== JSON.stringify(should)) wrong.push(`seed ${seed}: kept ${JSON.stringify(held)}`);

		for (const each of made.additionals) cases.add(`${each.group} ${made.server.address} ${made.lan} ${below(each.host, made.zone)}`);
		cases.add(`cut ${made.origin} ${made.lan} ${model.length > 0}`);
	}
	return { wrong, cases, scenes };
}

describe("a random run", () => {
	it("keeps no host and no address against a condition of 5.4, over seeds 1 to 300", () => {
		const { wrong, cases, scenes } = run();
		console.log(`cut-privacy random run: seeds 1 to 300, ${scenes.size} different scenes, ${cases.size} different cases`);
		// Each seed has to make a scene of its own, or the run covers less than it says.
		expect(scenes.size).toBeGreaterThan(290);
		expect(wrong).toEqual([]);
		for (const group of ["public", "private", "list", "own", "never"]) {
			for (const server of SERVERS) expect([...cases].some((each) => each.startsWith(`${group} ${server.address} `)), `${group} from ${server.address}`).toBe(true);
		}
		expect([...cases].some((each) => each.startsWith("none "))).toBe(true);
	});

	it("finds a built-in fault: ranges that follow everything, and a zone taken too wide", () => {
		expect(run({ ranges: { follow: () => true } }).wrong.length).toBeGreaterThan(0);
		expect(run({ zoneRead: "." }).wrong.length).toBeGreaterThan(0);
	});
});
