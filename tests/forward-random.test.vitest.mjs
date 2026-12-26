/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward-random.test.vitest.mjs
 *	@Date: 2026-12-25T16:00:00-08:00 (1798243200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T16:00:00-08:00 (1798243200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Forwarders at random: one to three of them, public and private, living, dead, away or refusing everything, asked by
 * clients inside and outside. What has to hold always is looked at, and a list that is not the administrator's has to be found.
 * A second run has checking behind them: some leave the signatures out, and no signed name may come through unchecked.
 */

import { describe, expect, it } from "vitest";
import { unsigned } from "./helpers/answering-signed.mjs";
import { clientsOf, forwarder } from "./helpers/forwarding.mjs";
import { createOwned, signedTree } from "./helpers/owned.mjs";
import { createRandom } from "./helpers/random.mjs";
import { qname } from "./helpers/walking.mjs";
import { serve } from "./helpers/watching.mjs";
import { createSite } from "./helpers/zones.mjs";

const SEEDS = 300;
const QUESTIONS = 6;
const KINDS = ["living", "dead", "away", "servfail", "mute"];
const NAS = "nas.lan.example.com.";
/** The zones with a server of their own: it alone is asked for their names. */
const OWN = { "stub.example.com.": "10.0.10.60", "fwd.example.com.": "10.0.10.61", "sub.home.example.": "10.0.10.62" };
/** The delegation's server: the one that is asked itself, as an internet server is. */
const DELEGATED = OWN["sub.home.example."];
const zones = [
	{ name: "lan.example.com.", kind: "hosted", hidden: true, records: [`${NAS} A 10.0.10.20`] },
	{ name: "stub.example.com.", kind: "stub", to: [OWN["stub.example.com."]] },
	{ name: "fwd.example.com.", kind: "forward", to: [OWN["fwd.example.com."]] },
	{ name: "home.example.", kind: "hosted", records: ["sub NS ns1.sub.home.example.", `ns1.sub A ${DELEGATED}`] }
];

/**
 * One run. `fault` changes what the resolver is given and not what is expected: "reversed" the order, "open" every private one marked
 * for outside.
 */
async function run(seed, seen, fault) {
	const random = createRandom({ seed });
	const list = Array.from({ length: 1 + random.int(3) }, (_, i) => {
		const open = random.int(2) === 1;
		return {
			address: open ? `203.0.113.${50 + i}` : `10.0.10.${31 + i}`,
			public: open,
			outside: random.int(3) === 0,
			kind: KINDS[random.int(KINDS.length)]
		};
	});
	let to = list.map(({ address, outside }) => ({ address, outside }));
	if (fault === "reversed") to = [...to].reverse();
	if (fault === "open") to = to.map((each) => ({ ...each, outside: true }));
	const records = Object.fromEntries(Array.from({ length: QUESTIONS }, (_, q) => [`a${q}.example.org.`, [["CNAME", NAS]]]));
	const site = createSite({ zones, forwarders: { mode: "forward", to }, watching: true, seed });
	for (const each of list) {
		const state = forwarder(site, each.address, { records });
		state.up = each.kind !== "dead";
		if (each.kind === "away") {
			state.home.add("nas.example.net.");
			state.internet = "silent";
		}
		if (each.kind === "servfail") state.internet = "servfail";
		// It drops every made-up name and answers everything else.
		if (each.kind === "mute") state.checks = "ignore";
		seen[each.kind]++;
	}

	for (const address of Object.values(OWN)) if (address !== DELEGATED) forwarder(site, address);
	serve(site, DELEGATED);

	const wrong = [];
	for (let q = 0; q < QUESTIONS; q++) {
		const client = random.int(2) === 0 ? "inside" : "outside";
		const what = random.int(7);
		let name = `q${q}.example.net.`;
		if (what === 1) name = `a${q}.example.org.`;
		if (what === 2 && client === "outside") name = `h${q}.lan.example.com.`;
		const zone = [null, null, null, null, ...Object.keys(OWN)][what];
		if (zone !== null) name = `q${q}.${zone}`;
		const allowed = list.filter((each) => client === "inside" || each.public || each.outside);
		const from = site.exchange.calls.length;
		const at = site.clock.now();
		const out = await site.question(name, { client });
		if (out.value === undefined && out.error === undefined) wrong.push(`${q}: no end`);
		if (site.clock.now() - at > 4_000) wrong.push(`${q}: took too long`);
		const asked = clientsOf(site, from).filter((call) => qname(call.data) === name);
		const places = zone === null ? asked.map((call) => allowed.findIndex((each) => each.address === call.to.address)) : [];
		if (zone !== null && asked.some((call) => call.to.address !== OWN[zone])) wrong.push(`${q}: a zone's name went elsewhere`);
		if (places.includes(-1)) wrong.push(`${q}: ${client} asked one that is not for it`);
		if (name.startsWith("h") && asked.length > 0) wrong.push(`${q}: a hidden name went out`);
		// One that answers clients, or its checks in some way, is never down: nobody after it is asked while it isn't.
		const answers = ["living", "servfail", "mute"];
		const steady = allowed.findIndex((each) => answers.includes(each.kind));
		const first = places.find((place) => answers.includes(allowed[place]?.kind));
		if (zone === null && name.startsWith("q") && steady >= 0 && first !== steady) wrong.push(`${q}: the order`);
		seen[out.error?.code ?? "answered"] = (seen[out.error?.code ?? "answered"] ?? 0) + 1;
		if (random.int(3) === 0) await site.clock.run(random.int(20_000));
	}
	if (site.exchange.calls.some((call) => call.entry === "recursion" && call.to.address !== DELEGATED)) wrong.push("the internet was asked");
	if (clientsOf(site).some((call) => qname(call.data) === NAS)) wrong.push("the hidden target went out");
	return wrong.map((each) => `seed ${seed}, question ${each}`);
}

const fresh = () => Object.fromEntries(KINDS.map((kind) => [kind, 0]));

describe("forwarders at random", () => {
	it(`holds over ${SEEDS} seeds`, async () => {
		const seen = fresh();
		const wrong = [];
		for (let seed = 1; seed <= SEEDS; seed++) wrong.push(...(await run(seed, seen)));
		console.log("forward random", JSON.stringify(seen));
		expect(wrong.slice(0, 10)).toEqual([]);
		expect(Object.values(seen).every((count) => count > 0)).toBe(true);
	}, 600_000);

	it("finds a list in another order, and private ones opened to outside", async () => {
		const found = { reversed: 0, open: 0 };
		for (const fault of Object.keys(found)) {
			for (let seed = 1; seed <= 60; seed++) found[fault] += (await run(seed, fresh(), fault)).length;
		}
		console.log("forward faults", JSON.stringify(found));
		expect([found.reversed > 0, found.open > 0]).toEqual([true, true]);
	}, 120_000);
});

const SIGNED = ["living", "stripped", "dead"];
const RIGHT = { "www.example.com.": "203.0.113.80", "www.example.org.": "10.0.30.7", "www2.example.org.": "10.0.30.8" };

/**
 * One run with checking. `fault` "off": the resolver doesn't check, though what is expected stays.
 */
async function checked(seed, seen, fault) {
	const random = createRandom({ seed });
	const list = Array.from({ length: 1 + random.int(3) }, (_, i) => {
		const open = random.int(2) === 1;
		return {
			address: open ? `203.0.113.${50 + i}` : `10.0.10.${31 + i}`,
			public: open,
			outside: random.int(3) === 0,
			kind: SIGNED[random.int(SIGNED.length)]
		};
	});
	for (const each of list) seen[each.kind]++;
	const of = (address) => list.find((each) => each.address === address)?.kind;
	const change = (message, about) => {
		if (of(about.address) === "dead") return null;
		if (of(about.address) !== "stripped") return message;
		return { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) };
	};
	const at = list.map((each) => each.address);
	const tree = Object.fromEntries(Object.entries(signedTree()).map(([zone, each]) => [zone, { ...each, at: [each.at].flat().concat(at) }]));
	const forwarders = list.map(({ address, outside }) => ({ address, outside }));
	const validation = fault === "off" ? "off" : undefined;
	const site = await createOwned({ zones: [], tree, servers: { change }, forwarders, validation, seed });
	await site.clock.run(60_000);

	const wrong = [];
	for (let q = 0; q < QUESTIONS; q++) {
		const client = random.int(2) === 0 ? "inside" : "outside";
		const name = Object.keys(RIGHT)[random.int(3)];
		const allowed = list.filter((each) => client === "inside" || each.public || each.outside);
		const from = site.exchange.calls.length;
		const out = await site.question(name, { client });
		const asked = site.exchange.calls.slice(from).filter((call) => qname(call.data) !== ".");
		if (asked.some((call) => !allowed.some((each) => each.address === call.to.address))) wrong.push(`${q}: ${client} asked one that is not for it`);
		const got = out.value?.answers.map((record) => record.data.address).filter(Boolean);
		if (got !== undefined && (String(got) !== RIGHT[name] || out.value.authenticated !== true)) wrong.push(`${q}: came through unchecked`);
		if (got !== undefined && !allowed.some((each) => each.kind === "living")) wrong.push(`${q}: answered without signatures`);
		if (allowed.length > 0 && allowed.every((each) => each.kind === "living") && got === undefined) wrong.push(`${q}: not answered`);
		seen[out.error?.code ?? "answered"] = (seen[out.error?.code ?? "answered"] ?? 0) + 1;
	}
	return wrong.map((each) => `seed ${seed}, question ${each}`);
}

const none = () => Object.fromEntries(SIGNED.map((kind) => [kind, 0]));

describe("checking behind forwarders at random", () => {
	it(`holds over ${SEEDS} seeds with checking`, async () => {
		const seen = none();
		const wrong = [];
		for (let seed = 1; seed <= SEEDS; seed++) wrong.push(...(await checked(seed, seen)));
		console.log("forward checked", JSON.stringify(seen));
		expect(wrong.slice(0, 10)).toEqual([]);
		expect(Object.values(seen).every((count) => count > 0)).toBe(true);
	}, 600_000);

	it("finds a resolver that doesn't check", async () => {
		let found = 0;
		for (let seed = 1; seed <= 60; seed++) found += (await checked(seed, none(), "off")).length;
		console.log("forward unchecked", found);
		expect(found > 0).toBe(true);
	}, 120_000);
});
