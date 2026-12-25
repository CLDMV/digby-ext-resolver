/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-random.test.vitest.mjs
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
 * @fileoverview Trees made up from a seed (trust.mjs). A plain model says whether each zone is secure or unsigned, and what the
 * zones and their sets come out as must agree. Then one thing of one reply is changed: nothing that isn't in the tree may come out
 * as secure, and nothing in a zone the model calls secure as unsigned.
 */

import { describe, expect, it } from "vitest";
import { REAL, ROOT, SIGN, createTrustWorld, delegate, type } from "./helpers/trusting.mjs";
import { createRandom } from "./helpers/random.mjs";

/** What a zone can be: signed; not signed; signed with an algorithm nobody has; not signed, below opt-out. */
const KINDS = ["signed", "signed", "signed", "unsigned", "unknown", "optout"];
const CHANGES = ["a record left out", "a signature turned", "signatures left out", "another address", "another zone's denial", "another rcode"];

const within = (name, above) => (above === "." ? name : `${name}.${above}`);

/** The tree of a seed: the zones for createTree, and for each name the state the model says and the address the tree has. */
function plan(seed) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	const zones = [{ name: ".", parent: null, kind: "signed", at: ROOT, secure: true }];
	const count = 1 + random.int(5) + 1;
	for (let i = 1; i < count; i++) {
		const parent = zones[random.int(zones.length)];
		const kind = pick(KINDS);
		const at = parent.parent !== null && random.int(4) === 0 ? parent.at : `203.0.113.${10 + i}`;
		zones.push({ name: within(`z${i}`, parent.name), parent, kind, at, secure: parent.secure && kind === "signed" });
	}
	const names = [];
	const texts = {};
	for (const [i, zone] of zones.entries()) {
		const below = zones.filter((each) => each.parent === zone);
		const host = pick(["www", "h.e", "c.b.a"]);
		const name = within(host, zone.name);
		const address = `10.0.${i}.${1 + random.int(250)}`;
		names.push({ name, zone, address });
		const lines = [`${name} A ${address}`, ...below.map((child) => delegate(child.name, `ns.${child.name}`, child.at))];
		const signedKind = zone.kind === "signed" || zone.kind === "unknown";
		const optout = below.some((child) => child.kind === "optout");
		const denial = optout || random.int(3) === 0 ? { salt: new Uint8Array([seed & 255]), iterations: 0, optout } : "nsec";
		texts[zone.name] = { at: zone.at, zone: lines.join("\n") };
		if (signedKind) texts[zone.name].sign = { ...SIGN, denial, ...(zone.kind === "unknown" ? { as: 253 } : {}) };
	}
	return { texts, names, random };
}

/** One change to one reply; false when there was nothing of that sort to change. */
function changed(kind, message, world, random) {
	const records = [...message.answers, ...message.authorities];
	const some = (list) => list[random.int(list.length)];
	const rebuilt = (each) => ({
		...message,
		answers: message.answers.flatMap(each),
		authorities: message.authorities.flatMap(each)
	});
	const signatures = records.filter((each) => each.type === type.RRSIG);
	if (kind === "a record left out") {
		if (records.length === 0) return null;
		const gone = some(records);
		return rebuilt((each) => (each === gone ? [] : [each]));
	}
	if (kind === "a signature turned") {
		if (signatures.length === 0) return null;
		const turned = some(signatures);
		const octets = new Uint8Array(turned.data.signature);
		octets[random.int(octets.length)] ^= 1;
		return rebuilt((each) => (each === turned ? [{ ...each, data: { ...each.data, signature: octets } }] : [each]));
	}
	if (kind === "signatures left out") return signatures.length === 0 ? null : rebuilt((each) => (each.type === type.RRSIG ? [] : [each]));
	if (kind === "another address") {
		if (!message.answers.some((each) => each.type === type.A)) return null;
		return { ...message, answers: message.answers.map((each) => (each.type === type.A ? { ...each, data: { address: "10.0.99.99" } } : each)) };
	}
	if (kind === "another zone's denial") {
		const denials = (each) => each.type === type.NSEC || each.type === type.NSEC3 || (each.type === type.RRSIG && [type.NSEC, type.NSEC3].includes(each.data.typeCovered));
		if (!message.authorities.some(denials)) return null;
		const others = world.tree.signed(".").filter(denials);
		return { ...message, authorities: [...message.authorities.filter((each) => !denials(each)), ...others] };
	}
	return { ...message, rcode: message.rcode === 3 ? 0 : 3 };
}

/** What is wrong with what came out, or null. */
function wrongly(out, { name, zone, address }) {
	if (out.error !== undefined) return null;
	const { state, found, verdict } = out.value;
	if (state === "insecure" && zone.secure) return `${name} of a secure zone came out unsigned`;
	if (state !== "secure") return null;
	if (!zone.secure) return `${name} of an unsigned zone came out secure`;
	if (verdict !== undefined) return `${name}, which is there, was proven absent`;
	const given = found.reply.message.answers.filter((each) => each.type === type.A && each.name.toLowerCase() === name).map((each) => each.data.address);
	return given.length === 1 && given[0] === address ? null : `${name} came out secure with ${given.join(" ")}`;
}

/** A tree of a seed, one name of it looked up: unchanged, or with one change in one reply. */
async function play(seed, { change, ...options } = {}) {
	const made = plan(seed);
	const target = made.names[made.random.int(made.names.length)];
	const counted = { replies: 0, applied: false };
	let world;
	const altering = (message, { name }) => {
		if (name === ".") return message;
		counted.replies++;
		if (change === undefined || counted.replies !== change.at) return message;
		const out = changed(change.kind, message, world, change.random);
		counted.applied = out !== null;
		return out ?? message;
	};
	world = await createTrustWorld(made.texts, { seed, tree: { change: altering }, ...options });
	const out = await world.look(target.name);
	return { world, out, target, counted };
}

/** The same, the change drawn again until it changes something. */
async function changedPlay(seed, replies, options) {
	const random = createRandom({ seed: seed + 100_000 });
	for (let attempt = 0; attempt < 30; attempt++) {
		const change = { kind: options?.kind ?? CHANGES[random.int(CHANGES.length)], at: 1 + random.int(replies), random };
		const run = await play(seed, { ...options, change });
		if (run.counted.applied) return { ...run, kind: change.kind };
	}
	return null;
}

describe("trees made up from a seed", () => {
	it.each([1, 101, 201, 301])(
		"agree with a plain model, and stay right after one change: seeds from %i",
		async (first) => {
			const tally = new Map();
			const add = (key) => tally.set(key, (tally.get(key) ?? 0) + 1);
			const faults = [];
			for (let seed = first; seed < first + 100; seed++) {
				const plain = await play(seed);
				const expected = plain.target.zone.secure ? "secure" : "insecure";
				add(`${plain.target.zone.kind} zone, ${expected}`);
				if (plain.out.value?.state !== expected) {
					faults.push(`seed ${seed}: ${plain.target.name} ${plain.out.value?.state ?? plain.out.error?.code}, the model ${expected}`);
					continue;
				}
				const run = await changedPlay(seed, plain.counted.replies);
				if (run === null) continue;
				add(`changed: ${run.kind}`);
				const fault = wrongly(run.out, run.target);
				if (fault !== null) faults.push(`seed ${seed}, ${run.kind}: ${fault}`);
			}
			console.log(`seeds ${first} to ${first + 99}: ${JSON.stringify(Object.fromEntries([...tally].sort()))}`);
			expect(faults).toEqual([]);
		},
		600_000
	);

	it("find a fault that is built in: every check said to be good", async () => {
		const verdict = () => ({ ok: true, reason: null, wildcard: false, until: REAL + 86_400 });
		let found = 0;
		for (let seed = 1; seed <= 60; seed++) {
			const plain = await play(seed, { verdict });
			const run = await changedPlay(seed, plain.counted.replies, { verdict, kind: "another address" });
			if (run !== null && wrongly(run.out, run.target) !== null) found++;
		}
		console.log(`with every check said to be good, ${found} of 60 seeds showed it`);
		expect(found).toBeGreaterThan(0);
	}, 600_000);
});
