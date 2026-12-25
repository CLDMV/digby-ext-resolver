/**
 * @fileoverview Seeded runs: each address family has a line in time of honest, redirected either way and silent, a router in front
 * answers for names of its own, and lookups come at random times. A plain model reads the packets and the replies the root is shown.
 */

import { describe, expect, it } from "vitest";
import { decode, types } from "./helpers/asking.mjs";
import { createRandom } from "./helpers/random.mjs";
import { createNetwork, house } from "./helpers/network.mjs";
import { familyOf } from "../src/lib/servers.mjs";

const SEEDS = 400;
const NAMES = [
	"www.example.com.",
	"mail.example.com.",
	"www.example.net.",
	"www.example.org.",
	"docs.example.org.",
	"router.",
	"nas.lan.example.com.",
	"nas.home.example.com."
];
const HOW = [null, null, "ra", "aa", "silent"];

/** What a seed makes happen, in order of time. */
function story(seed) {
	const random = createRandom({ seed });
	const pick = (list) => list[random.int(list.length)];
	// In a third of the runs one family is honest from start to end.
	const honest = seed % 3 === 0 ? pick([4, 6]) : null;
	const events = [];
	for (const family of [4, 6]) {
		if (family === honest) continue;
		for (let i = random.int(5); i > 0; i--) events.push({ at: random.int(200_000), family, how: pick(HOW) });
	}
	for (let i = random.int(3); i > 0; i--) events.push({ at: random.int(200_000), router: pick([null, "router.", "nas.lan.example.com."]) });
	for (let i = 5 + random.int(26); i > 0; i--) {
		const name = pick(NAMES);
		events.push({ at: random.int(200_000), name, route: name === "nas.home.example.com.", isolated: random.int(6) === 0 });
	}
	return { honest, events: events.sort((a, b) => a.at - b.at) };
}

/**
 * The model: after signs from two root addresses of a family, nothing but `. NS` goes to a server of the internet of that family
 * until a genuine reply to `. NS`. It is lenient where the root knows more than it shows: a packet counts as a fault only while the
 * family's line redirects, and has done so since before the second sign.
 */
function watched(world) {
	const model = { signs: { 4: new Set(), 6: new Set() }, suspect: { 4: null, 6: null }, changed: { 4: 0, 6: 0 }, faults: [] };
	world.hooks.notice = (info, call, verdict) => {
		const { address } = info.server;
		if (info.cut !== "." || !world.roots.includes(address)) return;
		const family = familyOf(address);
		if (verdict !== "no") {
			model.signs[family].delete(address);
			if (info.name === "." && verdict === "yes" && info.message.answers.some((each) => each.type === types.NS)) {
				model.suspect[family] = null;
				for (const number of [4, 6]) if (model.suspect[number] === null) model.signs[number].clear();
			}
		} else if (!call.isolated && info.name !== "." && model.suspect[family] === null) {
			model.signs[family].add(address);
			if (model.signs[family].size >= 2) model.suspect[family] = world.clock.now();
		}
	};
	world.hooks.packet = (sent) => {
		const { address } = sent.to;
		if (address.startsWith("10.")) return;
		const family = familyOf(address);
		const since = model.suspect[family];
		const { how } = world.line[family];
		if (since === null || (how !== "ra" && how !== "aa") || model.changed[family] > since) return;
		const { name, type } = decode(sent.data).questions[0];
		if (name !== "." || type !== types.NS) model.faults.push(`${address} ${name} ${type}`);
	};
	return model;
}

/** One run to its end: what the model found, and how often each state was reached. */
async function play(seed, options = {}) {
	const { honest, events } = story(seed);
	const world = createNetwork({ seed, present: [4, 6], ...options });
	await world.start();
	const model = watched(world);
	const start = world.clock.now();
	const lookups = [];
	const reached = { foreign: false, silent: false, intercepted: false };
	const sample = () => {
		const { intercepted, redirected } = world.root.status();
		if (intercepted) reached.intercepted = true;
		if (redirected?.length > 0) reached.foreign = true;
		if ([4, 6].some((family) => world.root.family?.shut(family) && !redirected?.includes(family))) reached.silent = true;
	};
	for (const event of events) {
		await world.clock.run(Math.max(0, start + event.at - world.clock.now()));
		sample();
		if (event.family !== undefined) {
			world.redirect(event.family, event.how);
			model.changed[event.family] = world.clock.now();
		} else if (event.router !== undefined) world.router(event.router);
		else {
			const at = world.clock.now();
			const from = event.route ? house() : undefined;
			lookups.push({ name: event.name, at, lookup: world.find(event.name, { start: from, isolated: event.isolated }) });
		}
	}
	await world.clock.run(10_000);
	for (let i = 0; i < 100 && world.running() > 0; i++) await world.clock.run(100);
	sample();
	return { world, model, lookups, reached, honest };
}

describe("seeded runs", () => {
	it(
		"rule 10: no name goes to a redirected family after its second sign, and every lookup ends in time",
		async () => {
			const seen = { foreign: 0, silent: 0, intercepted: 0, waited: 0 };
			for (let seed = 1; seed <= SEEDS; seed++) {
				const { world, model, lookups, reached, honest } = await play(seed);
				expect(model.faults, `seed ${seed}`).toEqual([]);
				for (const { name, at, lookup } of lookups) {
					expect(lookup.done, `seed ${seed}: ${name} ended`).toBe(true);
					expect(lookup.at - at, `seed ${seed}: ${name} within its deadline`).toBeLessThanOrEqual(4_000);
					if (honest !== null) expect(lookup.error?.code === "unready", `seed ${seed}: ${name} with IPv${honest} honest`).toBe(false);
				}
				expect(world.clock.pending(), `seed ${seed}: the root's timers only`).toBeLessThanOrEqual(2);
				for (const state of ["foreign", "silent", "intercepted"]) if (reached[state]) seen[state]++;
				if (world.count.waited > 0) seen.waited++;
				world.root.stop();
			}
			console.log(`family states over ${SEEDS} seeds: ${JSON.stringify(seen)}`);
			for (const [what, count] of Object.entries(seen)) expect(count, `${what} is reached`).toBeGreaterThan(0);
		},
		300_000
	);

	it(
		"the model finds a fault that is built in: a gate that never bars and never holds",
		async () => {
			let faults = 0;
			for (let seed = 1; seed <= 100; seed++) {
				const { world, model } = await play(seed, { gate: { shut: () => false, held: () => false, settled: async () => {} } });
				faults += model.faults.length;
				world.root.stop();
			}
			expect(faults).toBeGreaterThan(0);
		},
		120_000
	);
});
