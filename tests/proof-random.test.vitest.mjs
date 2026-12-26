/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/proof-random.test.vitest.mjs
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
 * @fileoverview Answers from kept proofs against a model that knows the true zone (design 9.11). `example.com.` changes while it
 * is asked: names come and go, its servers lag, time passes, and two sides ask. Beside it a delegation, a forward zone of ours and
 * a hidden one. The model holds, for each side, the records the servers gave it, by its own reading of which of two stays.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { createOwned, EXAMPLE, SIGN, signedTree, STUB } from "./helpers/owned.mjs";
import { proofs } from "./helpers/proving.mjs";
import { createRandom } from "./helpers/random.mjs";
import { order, prove, signZone, type } from "./helpers/sign.mjs";

const ZONE = "example.com.";
const KID_AT = "203.0.113.8";
/** How long the records of the zone are good, in ms: their TTL, the SOA's and its MINIMUM. */
const GOOD = 300_000;
const COMING = ["a", "c", "e", "x.b", "x.d", "*.w"].map((each) => `${each}.${ZONE}`);
const ASKED = ["a", "b", "c", "d", "e", "x.b", "x.d", "w", "q.w", "r.w"].map((each) => `${each}.${ZONE}`);
const THEIRS = `t.k.${ZONE}`;
const OURS = `y.f.${ZONE}`;
const HIDDEN = `y.h.${ZONE}`;
const ZONES = [
	{ name: `f.${ZONE}`, kind: "forward", to: [STUB] },
	{ name: `h.${ZONE}`, kind: "hosted", hidden: true }
];

const record = (name, kind, data) => ({ name, type: kind, class: 1, ttl: 300, data });
const under = (name, above) => name === above || name.endsWith(`.${above}`);
const up = (name) => name.slice(name.indexOf(".") + 1);

/** The records of one version of the zone, unsigned. */
function recordsOf(names, key) {
	const data = { mname: `ns.${ZONE}`, rname: `hostmaster.${ZONE}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 };
	return [
		record(ZONE, type.SOA, data),
		key,
		record(`k.${ZONE}`, type.NS, { target: `ns1.k.${ZONE}` }),
		record(`ns1.k.${ZONE}`, type.A, { address: KID_AT }),
		...[...names].map((name) => record(name, type.A, { address: "203.0.113.9" }))
	];
}

/** What a right server of this version says to a question. */
function reply(version, name, kind) {
	const { records, signed } = version;
	const signature = (owner, covered) =>
		signed.filter((each) => each.type === type.RRSIG && each.name === owner && each.data.typeCovered === covered);
	const exists = (each) => records.some((held) => under(held.name, each));
	const denial = () => prove(signed, name, kind).flatMap((set) => [...set.records, set.signature]);
	const soa = () => [...records.filter((each) => each.type === type.SOA), ...signature(ZONE, type.SOA)];
	let owner = name;
	if (!exists(name)) {
		let encloser = up(name);
		while (!exists(encloser)) encloser = up(encloser);
		owner = `*.${encloser}`;
		if (!exists(owner)) return { rcode: 3, answers: [], authorities: [...soa(), ...denial()] };
	}
	const matched = records.filter((each) => each.name === owner && each.type === kind);
	if (matched.length === 0) return { rcode: 0, answers: [], authorities: [...soa(), ...denial()] };
	const answers = [...matched, ...signature(owner, kind)].map((each) => ({ ...each, name }));
	return { rcode: 0, answers, authorities: owner === name ? [] : denial() };
}

/* ---- the model: it reads the records by itself ---- */

const covers = (held, name) =>
	order(held.owner, name) < 0 && (order(held.owner, held.next) >= 0 || order(name, held.next) < 0);
const clash = (one, other) => one.owner === other.owner || covers(one, other.owner) || covers(other, one.owner);

/** The NSEC records of a list of records, each with when its signature began. */
const nsecOf = (list) =>
	list
		.filter((each) => each.type === type.NSEC)
		.map((each) => {
			const own = list.find(
				(other) => other.type === type.RRSIG && other.data.typeCovered === type.NSEC && other.name.toLowerCase() === each.name.toLowerCase()
			);
			return {
				owner: each.name.toLowerCase(),
				next: each.data.next.toLowerCase(),
				types: each.data.types,
				inception: own.data.inception,
				ttl: each.ttl
			};
		});

/** One reply's records joined to what a side holds. */
function learn(held, records, now) {
	if (held.list.every((each) => each.end <= now)) held.list = [];
	for (const each of nsecOf(records)) {
		const against = held.list.filter((other) => clash(other, each));
		if (against.some((other) => other.inception > each.inception)) continue;
		held.list = [...held.list.filter((other) => !against.includes(other)), { ...each, end: now + GOOD }];
	}
}

/** Which kind of proof these records are for the name and type, or null when they prove nothing. */
function proves(records, name, kind, rcode) {
	const cut = (held) => held.types.includes(type.NS) && !held.types.includes(type.SOA) && name !== held.owner && under(name, held.owner);
	const lacks = (held) => !held.types.includes(kind) && !held.types.includes(type.CNAME);
	const over = (other) => records.find((held) => covers(held, other) && !(other === name && cut(held)));
	const matched = records.find((held) => held.owner === name);
	if (matched !== undefined) return rcode === 0 && lacks(matched) ? "nodata" : null;
	const cover = over(name);
	if (cover === undefined) return null;
	if (under(cover.next, name)) return rcode === 0 ? "names below" : null;
	let encloser = up(name);
	while (!under(cover.owner, encloser) && !under(cover.next, encloser)) encloser = up(encloser);
	const star = records.find((held) => held.owner === `*.${encloser}`);
	if (star !== undefined) return rcode === 0 && lacks(star) ? "wildcard without the type" : null;
	return over(`*.${encloser}`) !== undefined && rcode === 3 ? "nxdomain" : null;
}

/** One seed: a zone that changes, and questions from both sides. What the model objects to is returned. */
async function run(seed, remember, tally) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	const wrong = [];
	const names = new Set(COMING.filter(() => random.int(2) === 0));
	let signer;
	let site;
	const sides = { inside: { list: [] }, outside: { list: [] } };
	const versions = [];
	let side = "inside";

	const change = (message, about) => {
		const name = about.name.toLowerCase();
		const kind = about.type;
		const ours = about.address === EXAMPLE && under(name, ZONE) && !under(name, `k.${ZONE}`) && name !== ZONE;
		if (!ours || (kind !== type.A && kind !== type.AAAA)) return message;
		// A server that lags answers from one of the last versions.
		const version = random.int(4) === 0 ? pick(versions.slice(-3)) : versions.at(-1);
		const said = reply(version, name, kind);
		if (said.answers.length === 0) learn(sides[side], said.authorities, site.clock.now());
		return { ...message, ...said, flags: { ...message.flags, aa: true } };
	};

	const base = signedTree();
	const sign = {
		...SIGN,
		after: (records, own) => {
			signer = own;
			return records;
		}
	};
	const tree = {
		".": base["."],
		"com.": base["com."],
		"org.": base["org."],
		"example.org.": base["example.org."],
		[ZONE]: { at: EXAMPLE, zone: `k 300 NS ns1.k\nns1.k 300 A ${KID_AT}`, sign },
		[`k.${ZONE}`]: { at: KID_AT, zone: "t A 10.0.40.1" },
		[`f.${ZONE}`]: { at: STUB, zone: "y A 10.0.30.9" }
	};
	site = await createOwned({ zones: ZONES, tree, seed, servers: { change }, proofs: remember });
	const publish = () => {
		const records = recordsOf(names, signer.key);
		versions.push({ records, signed: signZone(records, { signer, denial: "nsec" }) });
	};
	await site.clock.run(2_000);
	publish();

	for (let step = 0; step < 30; step++) {
		if (random.int(4) === 0) {
			const name = pick(COMING);
			if (!names.delete(name)) names.add(name);
			// A version signed in another second.
			await site.clock.run(2_000);
			publish();
		}
		if (random.int(8) === 0) await site.clock.run(30_000 + random.int(200_000));

		side = random.int(2) === 0 ? "inside" : "outside";
		const what = random.int(10);
		const name = what === 0 ? OURS : what === 1 ? HIDDEN : what === 2 ? THEIRS : pick(ASKED);
		if (name === HIDDEN && side === "inside") continue;
		const asked = random.int(3) === 0 ? "AAAA" : "A";
		const kind = type[asked];
		const mark = site.mark();
		const out = await site.question(name, { client: side, type: asked });
		const now = site.clock.now();
		const sent = site.all(mark).some((line) => line.split(" ")[1] === name);
		const where = `seed ${seed}, step ${step}: ${name} ${asked} ${side}`;

		if (name === HIDDEN) {
			if (out.error?.code !== "address" || sent) wrong.push(`${where}: a hidden name got ${out.error?.code ?? "an answer"}`);
			tally.hidden++;
			continue;
		}
		if (out.value === undefined) {
			if (name !== OURS) wrong.push(`${where}: ${out.error.code}`);
			continue;
		}
		if (sent) continue;
		// From here on: an answer nobody was asked for.
		if (name === OURS) {
			wrong.push(`${where}: a name of ours was answered from a proof`);
			continue;
		}
		if (out.value.answers.length > 0) {
			wrong.push(`${where}: an answer with records and no question`);
			continue;
		}
		const used = nsecOf(out.value.authorities);
		for (const each of used) {
			const held = sides[side].list.find(
				(other) => other.owner === each.owner && other.next === each.next && other.inception === each.inception
			);
			if (held === undefined) wrong.push(`${where}: ${each.owner} NSEC ${each.next} is not what this side holds`);
			else if (held.end <= now) wrong.push(`${where}: ${each.owner} NSEC ${each.next} has run out`);
			else if (now + each.ttl * 1000 > held.end + 1_000) wrong.push(`${where}: ${each.ttl} s is longer than the record is good`);
		}
		const proof = proves(used, name, kind, out.value.rcode);
		if (proof === null) wrong.push(`${where}: rcode ${out.value.rcode} is not proven by what goes with it`);
		else tally.kinds[proof] = (tally.kinds[proof] ?? 0) + 1;
		tally.answers++;
		tally.names.add(name);
		tally.different.add(`${name} ${asked} ${proof} ${side}`);
	}
	return wrong;
}

const fresh = () => ({ answers: 0, hidden: 0, kinds: {}, names: new Set(), different: new Set() });

/**
 * A memory with a fault built in: it keeps both of two records that contradict each other, by keeping every proof apart and asking
 * the newest first.
 */
function keepingBoth(clock) {
	const kept = [];
	return {
		keep(call, found) {
			const one = proofs(clock);
			one.keep(call, found);
			kept.unshift({ lan: call.lan, one });
		},
		async known(call, question) {
			for (const each of kept) {
				const out = each.lan === call.lan ? await each.one.known(call, question) : null;
				if (out !== null) return out;
			}
			return null;
		},
		drop() {}
	};
}

describe("answers from kept proofs, at random", () => {
	it("rest on what the side was told and still holds, prove what they say, and are never for a name of ours", async () => {
		const tally = fresh();
		const wrong = [];
		for (let seed = 1; seed <= 300 && wrong.length === 0; seed++) wrong.push(...(await run(seed, proofs, tally)));
		console.log(
			`proof random: ${tally.answers} answers from proofs, ${tally.names.size} different names, ${tally.different.size} different cases, ${tally.hidden} hidden names, ${JSON.stringify(tally.kinds)}`
		);
		expect(wrong).toEqual([]);
		expect(tally.different.size).toBeGreaterThan(50);
		for (const kind of ["nxdomain", "nodata", "names below", "wildcard without the type"]) expect(tally.kinds[kind], kind).toBeGreaterThan(0);
	}, 420_000);

	it("finds a memory that keeps two records that contradict each other", async () => {
		const tally = fresh();
		let found = [];
		let seeds = 0;
		while (seeds < 300 && found.length === 0) found = await run(++seeds, keepingBoth, tally);
		console.log(`proof random: the built-in fault was found at seed ${seeds}: ${found[0]}`);
		expect(found.join("\n")).toContain("is not what this side holds");
	}, 420_000);
});
