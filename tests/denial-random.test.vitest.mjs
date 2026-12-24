/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/denial-random.test.vitest.mjs
 *	@Date: 2026-12-24T04:01:14-08:00 (1798113674)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T04:01:14-08:00 (1798113674)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A random run over whole zones, NSEC and NSEC3, against a plain model that looks into the zone: what a
 * right server sends leads to the model's verdict, and no choice of a zone's genuine records denies what exists.
 */

import { describe, expect, it } from "vitest";
import { createDenial } from "../src/lib/denial.mjs";
import { createClock } from "./helpers/clock.mjs";
import "./helpers/codec.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createSigner, prove, signZone, signedSets, type } from "./helpers/sign.mjs";

const { A, NS, CNAME, SOA, MX, TXT, DNAME, DS, NSEC } = type;
const zone = "example.org.";
const signer = createSigner({ zone, algorithm: 13, clock: createClock() });
const denial = createDenial();

const record = (name, kind, data) => ({ name, type: kind, class: 1, ttl: 3600, data });
const soa = (name) => record(name, SOA, { mname: `ns.${zone}`, rname: `admin.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 });
const address = (name) => record(name, A, { address: "198.51.100.7" });
const text = (name) => record(name, TXT, { strings: [Buffer.from("here")] });

/* ---- the random run ---- */

const SEED = 8_160_001;
const ZONES = 500;
const QUERIES = 20;

/** A random source that counts its draws. */
function counted(seed) {
	const random = createRandom({ seed });
	const source = {
		draws: 0,
		int(max) {
			source.draws++;
			return random.int(max);
		},
		pick: (list) => list[source.int(list.length)]
	};
	return source;
}

const WORDS = ["a", "b", "c", "d", "e", "f"];
const parentOf = (name) => name.slice(name.indexOf(".") + 1);
/** The name and all above it, without the apex. */
const upward = (name) => {
	const out = [];
	for (let at = name; at !== zone; at = parentOf(at)) out.push(at);
	return out;
};

/** 5 to 40 owner names with what stands at each. Nothing is below a delegation or a DNAME. */
function plan(random) {
	const owners = new Map([[zone, { kind: "apex", types: [SOA, NS] }]]);
	const closed = (name) => upward(name).some((at, i) => i > 0 && ["cut", "secure", "dname"].includes(owners.get(at)?.kind));
	const filled = (name) => [...owners.keys()].some((other) => other !== name && upward(other).includes(name));
	const wanted = 5 + random.int(36);
	for (let tries = 0; owners.size < wanted && tries < 400; tries++) {
		let name = zone;
		for (let depth = 1 + random.int(3); depth > 0; depth--) name = `${random.pick(WORDS)}.${name}`;
		if (random.int(7) === 0) name = `*.${parentOf(name)}`;
		if (owners.has(name) || closed(name)) continue;
		const kind = name.startsWith("*.") ? "wildcard" : random.pick(["plain", "plain", "plain", "cut", "secure", "dname", "cname"]);
		if (["cut", "secure", "dname"].includes(kind) && filled(name)) continue;
		const types = {
			plain: () => random.pick([[A], [TXT], [A, TXT]]),
			wildcard: () => random.pick([[A], [TXT], [A, TXT], [CNAME]]),
			cut: () => [NS],
			secure: () => [NS, DS],
			dname: () => [DNAME],
			cname: () => [CNAME]
		}[kind]();
		owners.set(name, { kind, types });
	}
	return owners;
}

function recordsOf(owners) {
	const make = {
		[SOA]: soa,
		[NS]: (name) => record(name, NS, { target: `ns.${zone}` }),
		[A]: address,
		[TXT]: text,
		[CNAME]: (name) => record(name, CNAME, { target: `t.${zone}` }),
		[DNAME]: (name) => record(name, DNAME, { target: "example.net." }),
		[DS]: (name) => record(name, DS, { keyTag: 1, algorithm: 13, digestType: 2, digest: new Uint8Array(32) })
	};
	const out = [];
	for (const [name, { types }] of owners) for (const kind of types) out.push(make[kind](name));
	return out;
}

/** What the model knows about names, from the plan alone. */
function model(owners, mode) {
	const optout = mode.optout === true;
	const hashedKind = mode !== "nsec";
	const exists = (name) => [...owners.keys()].some((other) => other === name || upward(other).includes(name) || name === zone);
	/** Has a record in the chain: with opt-out, not an unsigned delegation nor a name that only leads to such. */
	const chained = (name) =>
		name === zone || [...owners].some(([other, { kind }]) => (other === name || upward(other).includes(name)) && !(optout && kind === "cut"));
	const cutOf = (name) => upward(name).findLast((at) => ["cut", "secure"].includes(owners.get(at)?.kind));
	const dnameAbove = (name) => upward(name).some((at, i) => i > 0 && owners.get(at)?.kind === "dname");
	const above = (name, test) => (name === zone ? zone : (upward(name).slice(1).find(test) ?? zone));
	const star = (encloser) => owners.get(`*.${encloser}`);
	/** Left out of the chain on purpose, so that no proof about it is authenticated. */
	const hidden = (name) => optout && (upward(name).some((at) => exists(at) && !chained(at)) || owners.get(cutOf(name))?.kind === "cut");

	/** The verdict on the sets a right server sends. */
	function expected(name, kind) {
		if (dnameAbove(name)) return { verdict: "bogus" };
		if (name === zone && kind === DS) return { verdict: "bogus" };
		const own = owners.get(name);
		const no = (types) => types.includes(kind) || types.includes(CNAME);
		const ds = (value) => (kind === DS ? value : null);
		if (exists(name) && (!hashedKind || chained(name))) {
			const types = own?.types ?? [];
			return no(types) ? { verdict: "bogus" } : { verdict: "nodata", cut: ds(types.includes(NS)), optout: false };
		}
		const encloser = above(name, hashedKind ? chained : exists);
		if (optout && kind === DS) return { verdict: "insecure", optout: true };
		const wildcard = star(encloser);
		if (wildcard) return no(wildcard.types) ? { verdict: "bogus" } : { verdict: "nodata", cut: ds(false), optout };
		return { verdict: "nxdomain", cut: null, optout };
	}

	/** Is this verdict a claim the zone contradicts? */
	function wrong(name, kind, { verdict, optout: unauthenticated, cut }) {
		if (verdict === "bogus") return false;
		const excused = unauthenticated && hidden(name);
		if (verdict === "insecure") return !(kind === DS && optout && !chained(name));
		const under = dnameAbove(name) || (cutOf(name) !== undefined && !(cutOf(name) === name && kind === DS));
		const wildcard = exists(name) ? undefined : star(above(name, exists));
		const nameThere = under || exists(name) || wildcard !== undefined;
		const types = under ? [kind] : ((exists(name) ? owners.get(name)?.types : wildcard?.types) ?? []);
		const typeThere = types.includes(kind) || types.includes(CNAME);
		if (verdict === "nxdomain") return nameThere && !excused;
		/* NODATA also says that the name, or a wildcard for it, is there, and for DS whether there is a cut. */
		const cutWrong = kind === DS && cut !== types.includes(NS);
		return (typeThere || !nameThere || cutWrong) && !excused;
	}

	/** Does `*.encloser` answer the name? */
	const answers = (encloser, name) => !exists(name) && above(name, exists) === encloser && cutOf(name) === undefined && !dnameAbove(name);

	return { exists, expected, wrong, answers, hidden, cutOf };
}

/** Names to ask for: owners, names between, names below, and names that aren't there. */
function ask(random, owners) {
	const names = [...owners.keys()];
	let name = random.pick(names);
	const way = random.int(5);
	if (way === 1) name = parentOf(name) === "org." ? zone : parentOf(name);
	if (way === 2) name = `${random.pick(WORDS)}.${name}`;
	if (way === 3) name = `q.${random.pick(WORDS)}.${name}`;
	if (way === 4) name = `${random.pick(["g", "h", "b"])}.${random.pick(WORDS)}.${zone}`;
	return { name, kind: random.pick([A, TXT, MX, NS, DS, DS, CNAME]) };
}

/**
 * Ask one zone. `subject` is the denial being tried.
 * @returns {Promise<string[]>} what it claimed that isn't so
 */
async function tryZone(subject, random, { owners, mode, signedZone }, seen) {
	const truth = model(owners, mode);
	const all = signedSets(signedZone).filter((one) => one.type === NSEC || one.type === type.NSEC3);
	const subset = () => {
		const keep = 1 + random.int(4);
		return all.filter(() => random.int(4) < keep);
	};
	const claims = [];
	for (let q = 0; q < QUERIES; q++) {
		const { name, kind } = ask(random, owners);
		const run = (sets, more = {}) => subject.judge(subject.begin(), { zone, name: more.name ?? name, type: more.type ?? kind, sets, referral: more.referral });
		const cut = truth.cutOf(name);
		const referred = cut !== undefined && !(cut === name && kind === DS);

		const found = await run(prove(signedZone, name, kind), referred ? { name: cut, type: DS, referral: true } : {});
		let want = referred ? truth.expected(cut, DS) : truth.expected(name, kind);
		/* A referral takes no NXDOMAIN and no "there is no cut here". */
		if (referred && (want.verdict === "nxdomain" || want.cut === false)) want = { verdict: "bogus" };
		seen.verdicts[found.verdict] = (seen.verdicts[found.verdict] ?? 0) + 1;
		for (const [key, value] of Object.entries(want)) {
			if (found[key] !== value) claims.push(`proof for ${name} ${kind}: ${key} ${found[key]}, the model says ${value}`);
		}

		for (let s = 0; s < 3; s++) {
			const sets = s === 0 ? all : subset();
			const result = await run(sets);
			if (truth.wrong(name, kind, result)) claims.push(`${name} ${kind}: ${result.verdict}, optout ${result.optout}, from ${sets.length} of ${all.length}`);
		}
	}

	for (const owner of owners.keys()) {
		if (!owner.startsWith("*.")) continue;
		const encloser = parentOf(owner);
		const labels = encloser.split(".").length - 1;
		for (let n = 0; n < 6; n++) {
			let name = encloser;
			for (let depth = 1 + random.int(3); depth > 0; depth--) name = `${random.pick([...WORDS, "g"])}.${name}`;
			const sets = n === 0 ? all : n === 1 ? prove(signedZone, name, TXT) : subset();
			const result = await subject.wildcard(subject.begin(), { zone, name, labels, sets });
			seen.wildcards[result.verdict] = (seen.wildcards[result.verdict] ?? 0) + 1;
			if (result.verdict !== "proven" || truth.answers(encloser, name)) continue;
			if (!(result.optout && truth.hidden(name))) claims.push(`wildcard ${owner} for ${name}: proven, optout ${result.optout}`);
		}
	}
	return claims;
}

function zones(random, count) {
	const modes = ["nsec", { iterations: 0 }, { iterations: 2 }, { iterations: 0, optout: true }, { iterations: 1, optout: true }];
	return Array.from({ length: count }, (_, i) => {
		const owners = plan(random);
		const picked = modes[i % modes.length];
		const mode = picked === "nsec" ? picked : { salt: Uint8Array.from([i & 0xff]), ...picked };
		return { owners, mode, signedZone: signZone(recordsOf(owners), { signer, denial: mode }) };
	});
}

describe("random zones", () => {
	it("leads what a right server sends to the model's verdict, and denies nothing that exists", { timeout: 1_200_000 }, async () => {
		console.log(`random source: seed ${SEED}`);
		const random = counted(SEED);
		const seen = { verdicts: {}, wildcards: {} };
		const different = new Set();
		const claims = [];
		for (const made of zones(random, ZONES)) {
			different.add(JSON.stringify([[...made.owners], made.mode]));
			claims.push(...(await tryZone(denial, random, made, seen)));
		}
		console.log(`random run: ${different.size} different zones of ${ZONES}, verdicts ${JSON.stringify(seen.verdicts)}, wildcard answers ${JSON.stringify(seen.wildcards)}`);
		expect(claims.slice(0, 10)).toEqual([]);
		expect(different.size).toBeGreaterThan(ZONES * 0.9);
		for (const verdict of ["nxdomain", "nodata", "insecure", "bogus"]) expect(seen.verdicts[verdict] ?? 0, verdict).toBeGreaterThan(0);
		for (const verdict of ["proven", "bogus"]) expect(seen.wildcards[verdict] ?? 0, verdict).toBeGreaterThan(0);

		/* The generator doesn't come round within the draws used. */
		const again = createRandom({ seed: SEED });
		const next = () => again.int(4294967296);
		const first = [next(), next(), next(), next()];
		let window = [...first];
		let repeats = 0;
		for (let i = 4; i < random.draws; i++) {
			window = [window[1], window[2], window[3], next()];
			if (window.every((value, k) => value === first[k])) repeats++;
		}
		expect(repeats).toBe(0);
	});

	it("finds a built-in fault: a denial that forgets opt-out, and one that takes no record as proof", async () => {
		const forgetful = {
			...denial,
			judge: async (...args) => ({ ...(await denial.judge(...args)), optout: false })
		};
		const eager = {
			...denial,
			judge: async (...args) => {
				const result = await denial.judge(...args);
				return result.verdict === "bogus" ? { ...result, verdict: "nxdomain" } : result;
			}
		};
		for (const [fault, subject] of Object.entries({ forgetful, eager })) {
			const random = counted(SEED);
			const claims = [];
			for (const made of zones(random, 40)) claims.push(...(await tryZone(subject, random, made, { verdicts: {}, wildcards: {} })));
			console.log(`built-in fault ${fault}: ${claims.length} claims found`);
			expect(claims.length, fault).toBeGreaterThan(0);
		}
	});
});
