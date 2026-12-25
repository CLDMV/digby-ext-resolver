/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/answer-random.test.vitest.mjs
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
 * @fileoverview Random chains over signed zones: unchanged, an answer is what a plain model of the zones says; with one reply changed it
 * is that or a refusal, never other data from a signed zone and never `authenticated` for a changed set. After each changed question a
 * second, unchanged one, so that a zone that rests wrongly shows.
 */

import { describe, expect, it } from "vitest";
import { lines } from "./helpers/answering.mjs";
import { asked, signedWorld } from "./helpers/answering-signed.mjs";
import { createRandom } from "./helpers/random.mjs";
import { chain, type, wrong } from "./helpers/trusting.mjs";

const ZONES = ["example.com.", "sub.example.com."];
const SEEDS = 500;

/** A chain of up to six links and what it ends in, with the lines of its zones and what the answer must be. */
function drawn(seed) {
	const random = createRandom({ seed });
	const below = (count) => random.int(count);
	const links = below(7);
	const more = { "example.com.": [], "sub.example.com.": [] };
	const want = [];
	const kinds = [];
	let zone = ZONES[below(2)];
	/** Set when a DNAME has fixed what the next name is. */
	let fixed = null;
	let name = null;
	const fresh = (i) => `n${i}.${zone}`;
	for (let i = 0; i < links; i++) {
		const owner = fixed;
		const kind = owner === null ? ["cname", "wild", "dname"][below(3)] : "cname";
		fixed = null;
		const next = ZONES[below(2)];
		let target = `n${i + 1}.${next}`;
		let from = owner?.name ?? fresh(i);
		const at = owner?.zone ?? zone;
		if (kind === "wild") from = `x.w${i}.${at}`;
		if (kind === "dname") from = `x.d${i}.${at}`;
		// The name the link before pointed at.
		if (i > 0 && owner === null) kinds.at(-1).retarget(from);
		else if (i === 0) name = from;
		if (kind === "dname") {
			target = `x.t${i}.${next}`;
			more[at].push(`d${i}.${at} DNAME t${i}.${next}`);
			want.push(`d${i}.${at} DNAME t${i}.${next}`, `${from} CNAME ${target}`);
			fixed = { name: target, zone: next };
			kinds.push({ kind, retarget: () => {} });
		} else {
			const line = { at, owner: kind === "wild" ? `*.w${i}.${at}` : from, shown: from, target };
			kinds.push({ kind, line, retarget: (to) => (line.target = to) });
		}
		zone = next;
	}
	const last = fixed?.name ?? `n${links}.${zone}`;
	const at = fixed?.zone ?? zone;
	const end = ["a", "type", "name"][below(3)];
	// A name after the last link that was not fixed by a DNAME is where that link points.
	if (links > 0 && fixed === null) kinds.at(-1).retarget(last);
	if (links === 0) name = last;
	for (const { line } of kinds) {
		if (line === undefined) continue;
		more[line.at].push(`${line.owner} CNAME ${line.target}`);
	}
	const address = `10.0.${1 + below(200)}.${1 + below(200)}`;
	if (end !== "name") more[at].push(`${last} A ${address}`);
	// CNAME lines in the order of the chain, each DNAME's two lines where it stands.
	const answers = [];
	let dnames = 0;
	for (const { kind, line } of kinds) {
		if (kind === "dname") answers.push(want[dnames++ * 2], want[dnames * 2 - 1]);
		else answers.push(`${line.shown} CNAME ${line.target}`);
	}
	if (end === "a") answers.push(`${last} A ${address}`);
	return {
		name,
		type: end === "type" ? "AAAA" : "A",
		rcode: end === "name" ? 3 : 0,
		answers: answers.sort(),
		more: Object.fromEntries(Object.entries(more).flatMap(([zone, text]) => (text.length === 0 ? [] : [[zone, text.join("\n")]]))),
		shape: `${links} ${kinds.map((each) => each.kind).join(",")} ${end}`,
		random: below
	};
}

/** What is changed in one reply: each gives another message, or the same one when it has nothing to change there. */
const CHANGES = {
	"wrong signatures": (message) => {
		const spoil = (records) => records.flatMap((each) => (each.type === type.RRSIG ? wrong(each, 1) : [each]));
		return { ...message, answers: spoil(message.answers), authorities: spoil(message.authorities) };
	},
	"no signatures": (message) => {
		const strip = (records) => records.filter((each) => each.type !== type.RRSIG);
		return { ...message, answers: strip(message.answers), authorities: strip(message.authorities) };
	},
	"another address": (message) => ({
		...message,
		answers: message.answers.map((each) => (each.type === type.A ? { ...each, data: { address: "10.0.250.1" } } : each))
	}),
	"no denial": (message) => (message.answers.length === 0 && message.flags.aa ? { ...message, authorities: [] } : message)
};

const sent = (value) =>
	lines(value.answers)
		.filter((line) => !line.includes(" RRSIG "))
		.sort();

/** One seed: the unchanged question, and in a world of its own the changed one with an unchanged one after it. */
async function run(seed, { validation = "on" } = {}) {
	const model = drawn(seed);
	const options = { wanted: model.random(2) === 1 };
	const unchecked = model.random(8) === 0;
	const zones = () => chain({ more: model.more });
	const plain = await signedWorld(zones(), { seed });
	const honest = await plain.ask(model.name, { type: model.type, unchecked, ...options });

	const change = Object.keys(CHANGES)[model.random(4)];
	const which = model.random(8);
	const questions = [];
	let touched = null;
	let armed = false;
	const tree = {
		change: (message, question) => {
			if (!armed) return message;
			const key = `${asked(question)} ${question.type}`;
			if (!questions.includes(key)) questions.push(key);
			if (questions.indexOf(key) !== which) return message;
			const out = CHANGES[change](message);
			const plain = (_, value) => (typeof value === "bigint" ? String(value) : value);
			const count = (each) => JSON.stringify([each.answers, each.authorities], plain);
			if (count(out) !== count(message)) touched = question.type;
			return out;
		}
	};
	const world = await signedWorld(zones(), { seed, tree });
	const resolve = world.resolver({ validation });
	armed = true;
	const out = await world.ask(model.name, { type: model.type, unchecked, resolve, ...options });
	armed = false;
	const after = await world.ask("ftp.example.com.", { resolve });
	return { model, honest, out, after, change, touched, unchecked };
}

const same = (value, model) => value.rcode === model.rcode && JSON.stringify(sent(value)) === JSON.stringify(model.answers);

describe("random chains", () => {
	it("are what the model says unchanged, and that or a refusal with one reply changed", { timeout: 600_000 }, async () => {
		const tally = new Map();
		const count = (what) => tally.set(what, (tally.get(what) ?? 0) + 1);
		const shapes = new Set();
		for (let seed = 1; seed <= SEEDS; seed++) {
			const { model, honest, out, after, change, touched, unchecked } = await run(seed);
			const where = `seed ${seed} ${model.shape} ${change}`;
			shapes.add(model.shape);
			expect(honest.value && same(honest.value, model), `${where} unchanged: ${honest.error?.code}`).toBe(true);
			expect(honest.value.authenticated, where).toBe(!unchecked);
			if (touched === null) {
				count("nothing changed");
				continue;
			}
			if (out.error !== undefined) {
				expect(out.error.code, where).toBe("bogus");
				count(`${change}: refused`);
			} else if (!unchecked) {
				expect(same(out.value, model), where).toBe(true);
				count(`${change}: the model's answer`);
			} else count(`${change}: unchecked`);
			// A changed reply about keys may leave the zone resting, rightly.
			if (touched !== type.DNSKEY && touched !== type.DS) expect(after.value?.rcode, `${where} second: ${after.error?.code}`).toBe(0);
		}
		console.log(`random: ${SEEDS} seeds, ${shapes.size} different cases`, Object.fromEntries(tally));
		expect(shapes.size).toBeGreaterThan(100);
		expect(tally.get("another address: refused")).toBeGreaterThan(0);
		expect(tally.get("wrong signatures: refused")).toBeGreaterThan(0);
	});

	it("finds a built-in fault: with nothing checked a changed address goes out", { timeout: 600_000 }, async () => {
		let found = 0;
		for (let seed = 1; seed <= SEEDS; seed++) {
			const { model, out, change, touched } = await run(seed, { validation: "off" });
			if (change === "another address" && touched !== null && out.value !== undefined && !same(out.value, model)) found++;
		}
		console.log(`random: fault found ${found} times`);
		expect(found).toBeGreaterThan(0);
	});
});
