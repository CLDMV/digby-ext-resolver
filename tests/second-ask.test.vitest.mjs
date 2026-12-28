/**
 * @fileoverview A lost packet and a lookup that hangs (CLDMV/digby#134): the second question to the one known server goes out beside
 * the lookup of the zone's other servers.
 */

import { describe, expect, it } from "vitest";
import { answer, asked, createWorld as createAsking, serve, server, settle } from "./helpers/asking.mjs";
import { wire } from "./helpers/codec.mjs";
import { createRandom } from "./helpers/random.mjs";
import { answered, basic, createWorld, kept, look, qname, types } from "./helpers/walking.mjs";

const KNOWN = "203.0.113.5";
const OTHER = "203.0.113.40";
/** The servers of the root and of net. */
const ABOVE = ["198.51.100.1", "198.51.100.2"];
const SLOW = ["203.0.113.31", "203.0.113.32", "203.0.113.33", "203.0.113.34"];
const NAME = "www.example.net.";
/** A name that example.net. is asked for in two steps: SHORT first. */
const DEEP = "a.b.example.net.";
const SHORT = "b.example.net.";
const CODES = ["timeout", "unreachable", "address", "failed", "busy", "limit"];

/**
 * example.net. has ns1 with glue, one server that is known, and `hosts` in slow.net. whose address has to be looked up. slow.net. says
 * `ns` is `found`, and nothing else. `lose` packets of the name `lost` to KNOWN are lost; `change` sees what else is sent.
 */
function setup({ hosts = ["ns"], lose = 0, two = false, silent = [], delay = {}, change, found = OTHER, seed = 1, lost = NAME } = {}) {
	const slow = SLOW.map((address, i) => `slow.net. NS n${i + 1}.slow.net.\nn${i + 1}.slow.net. A ${address}`).join("\n");
	const names = hosts.map((host) => `example.net. NS ${host}.slow.net.`).join("\n");
	const second = two ? "example.net. NS ns2.example.net.\nns2.example.net. A 203.0.113.6\n" : "";
	const zones = {
		...basic({ net: `${second}${names}\n${slow}` }),
		"example.net.": { at: [KNOWN, "203.0.113.6", OTHER], zone: "www A 203.0.113.80\na.b A 203.0.113.80" },
		"slow.net.": { at: SLOW, zone: `ns A ${found}` }
	};
	let left = lose;
	const world = createWorld(zones, {
		seed,
		tree: {
			change(message, sent) {
				if (sent.address === KNOWN && sent.name === lost && left > 0) {
					left--;
					return null;
				}
				return change === undefined ? message : change(message, sent);
			}
		}
	});
	for (const address of silent) world.exchange.silent(address);
	for (const [address, ms] of Object.entries(delay)) world.exchange.delay(address, ms);
	return world;
}

const sent = (world, address) => world.exchange.calls.filter((call) => call.to.address === address);
const over = (call) => call.at + call.timeout;
/** What is noted against the silent servers of example.net. */
const marks = (world) => kept(world, "failed").filter((line) => line.startsWith(`${wire.domain.key("example.net.")} `));

/** Counts the questions that leave while the same one is still out to the same address. */
function doubled(world) {
	const flying = new Set();
	const count = { twice: 0, at: [] };
	for (const transport of ["udp", "tcp"]) {
		const real = world.exchange[transport];
		world.exchange[transport] = Object.assign((options) => {
			const key = `${transport} ${options.to.address} ${qname(options.data)}`;
			if (flying.has(key)) {
				count.twice++;
				count.at.push(options.to.address);
			}
			flying.add(key);
			return real(options).finally(() => flying.delete(key));
		}, real);
	}
	return count;
}

/** One call that goes on for a while after its reply: what was still out for it has time to show. */
async function lingering(world, { accept } = {}) {
	let reply = null;
	const run = world.walk.run({ lan: true, address: () => null }, async (call) => {
		reply = await world.walk.find(call, { name: NAME, type: types.A, accept });
		await new Promise((resolve) => world.clock.timers.set(resolve, 3000));
	});
	await world.clock.run(0);
	for (let i = 0; i < 500 && world.clock.pending() > 0; i++) await world.clock.run(10);
	await run;
	return reply;
}

describe("one lost packet", () => {
	it("S1: asks the known server again beside a lookup that hangs", async () => {
		const world = setup({ lose: 1, silent: SLOW });
		const out = await look(world, NAME);
		expect(answered(out)).toEqual(["203.0.113.80"]);
		const [one, two] = sent(world, KNOWN);
		expect(two.at - over(one)).toBeLessThan(50);
		// The reply ends it: the lookup isn't waited for.
		expect(world.clock.now() - two.at).toBeLessThan(700);
		expect(sent(world, KNOWN)).toHaveLength(2);
	});

	it("S2: sends nothing further when nothing is lost", async () => {
		const world = setup({ silent: SLOW });
		const out = await look(world, NAME);
		expect(answered(out)).toEqual(["203.0.113.80"]);
		expect([sent(world, KNOWN).length, SLOW.flatMap((each) => sent(world, each)).length]).toEqual([1, 0]);
	});

	it("S3: asks a server that the lookup found while the second question is still out", async () => {
		const world = setup({ silent: [KNOWN] });
		const out = await look(world, NAME);
		expect(answered(out)).toEqual(["203.0.113.80"]);
		expect(sent(world, KNOWN)).toHaveLength(2);
		const second = sent(world, KNOWN)[1];
		expect(sent(world, OTHER)).toHaveLength(1);
		expect(sent(world, OTHER)[0].at).toBeLessThan(over(second));
	});

	it("S4: takes the second question's reply while the found server is still asked", async () => {
		const world = setup({ lose: 1, silent: [OTHER], delay: { [KNOWN]: 500 } });
		const out = await look(world, NAME);
		expect(answered(out)).toEqual(["203.0.113.80"]);
		const second = sent(world, KNOWN)[1];
		expect(sent(world, OTHER)).toHaveLength(1);
		expect(sent(world, OTHER)[0].at).toBeGreaterThanOrEqual(second.at);
		expect(world.clock.now() - second.at).toBeLessThan(700);
	});

	it("S5: ends as before when every server and the lookup stay silent, and marks nothing", async () => {
		const world = setup({ silent: [KNOWN, ...SLOW] });
		const out = await look(world, NAME);
		expect(out.error?.code).toBe("timeout");
		expect(sent(world, KNOWN)).toHaveLength(2);
		expect(marks(world)).toEqual([]);
	});

	it("S6: sends no more than before to a silent server when the lookup finds nothing", async () => {
		const world = setup({ hosts: ["none"], silent: [KNOWN] });
		const out = await look(world, NAME);
		expect(out.error?.code).toBe("timeout");
		expect(sent(world, KNOWN)).toHaveLength(3);
		expect(marks(world)).toHaveLength(1);
	});

	it("S7: a question that lost sends nothing more", async () => {
		const world = setup({
			lose: 1,
			delay: { [KNOWN]: 100, [OTHER]: 400 },
			change: (message, { address }) => (address === OTHER ? { ...message, rcode: 1 } : message)
		});
		const reply = await lingering(world);
		expect(reply?.server.address).toBe(KNOWN);
		expect(sent(world, OTHER)).toHaveLength(1);
	});

	it("S8: a question that lost is shown to nobody", async () => {
		const world = setup({ lose: 1, delay: { [KNOWN]: 100, [OTHER]: 400 } });
		const taken = [];
		await lingering(world, { accept: (reply, server) => taken.push(server.address) > 0 });
		expect([sent(world, OTHER).length, taken]).toEqual([1, [KNOWN]]);
	});

	it("S9: looks up no further host once the reply is there", async () => {
		const delay = Object.fromEntries(SLOW.map((address) => [address, 300]));
		const world = setup({ hosts: ["u1", "u2", "u3", "u4"], lose: 1, delay: { ...delay, [KNOWN]: 100 } });
		await lingering(world);
		const looked = new Set(SLOW.flatMap((each) => sent(world, each)).map((call) => qname(call.data)));
		// Which hosts is drawn by chance. Two are looked up at once, and no third one begins.
		expect(looked.size).toBe(2);
	});

	it("S10: gives one of two silent servers its second question beside the lookup", async () => {
		const world = setup({ two: true, silent: [KNOWN, "203.0.113.6", ...SLOW] });
		const out = await look(world, NAME);
		expect(out.error?.code).toBe("timeout");
		expect(sent(world, KNOWN).length + sent(world, "203.0.113.6").length).toBe(3);
	});

	it("S12: doesn't ask the address again that the lookup names while its second question is out", async () => {
		const world = setup({ silent: [KNOWN], found: KNOWN });
		const count = doubled(world);
		const out = await look(world, NAME, { isolated: true });
		expect([out.error?.code, count.twice]).toEqual(["timeout", 0]);
		expect(sent(world, KNOWN).length).toBeGreaterThan(2);
	});
});

describe("a server that the lost packet marks as down", () => {
	it("S16: gets no second question beside the lookup, and one that isn't down gets it", async () => {
		/** How many questions for NAME have left while a lookup is waited for, after `before` other names stayed unanswered. */
		async function during(before) {
			const world = createAsking();
			const to = server(KNOWN);
			serve(world, to, () => null);
			for (let i = 0; i < before; i++) {
				await settle(world, world.ask.one(world.call(), { name: `n${i}.example.net.`, type: types.A, server: to, cut: "example.net." }));
			}
			const other = server(OTHER);
			serve(world, other, answer);
			let count = null;
			const more = async ({ waits } = {}) => {
				waits?.();
				await new Promise((resolve) => world.clock.timers.set(resolve, 100));
				count = asked(world).length - before;
				return [other];
			};
			const out = await settle(world, world.ask.cut(world.call(), { name: NAME, type: types.A, list: [to], cut: "example.net.", more }));
			expect(out.value?.server.address).toBe(OTHER);
			return count;
		}
		expect([await during(1), await during(2)]).toEqual([2, 1]);
	});
});

describe("one lost packet of a shortened name", () => {
	const names = (world, address) => sent(world, address).map((call) => qname(call.data));

	it("S13: asks the known server again beside a lookup that hangs, and goes on shortening there", async () => {
		const world = setup({ lose: 1, lost: SHORT, silent: SLOW });
		expect(answered(await look(world, DEEP))).toEqual(["203.0.113.80"]);
		expect(names(world, KNOWN)).toEqual([SHORT, SHORT, DEEP]);
		const [one, two] = sent(world, KNOWN);
		expect(two.at - over(one)).toBeLessThan(50);
		expect(world.clock.now() - two.at).toBeLessThan(700);
		const cut = world.store.entries().find((entry) => entry.kind === "cut" && entry.value.zone === "example.net.");
		expect(cut?.value.whole).toBe(false);
	});

	it("S14: asks for it twice at most, then for the whole name", async () => {
		const world = setup({ hosts: ["none"], lose: 9, lost: SHORT });
		expect(answered(await look(world, DEEP))).toEqual(["203.0.113.80"]);
		expect(names(world, KNOWN)).toEqual([SHORT, SHORT, DEEP]);
	});

	it("S15: asks a server that the lookup found while the second question is still out", async () => {
		const world = setup({ silent: [KNOWN] });
		expect(answered(await look(world, DEEP))).toEqual(["203.0.113.80"]);
		expect(names(world, KNOWN).slice(0, 2)).toEqual([SHORT, SHORT]);
		expect(names(world, OTHER)).toEqual([SHORT, DEEP]);
		expect(sent(world, OTHER)[0].at).toBeLessThan(over(sent(world, KNOWN)[1]));
	});
});

describe("lost packets and lookups at random", () => {
	it("S11: never asks a server twice at once, keeps the limits and answers one lost packet (200 seeds)", async () => {
		const seen = {};
		const cases = new Set();
		const note = (what) => (seen[what] = (seen[what] ?? 0) + 1);
		for (let seed = 1; seed <= 200; seed++) {
			const random = createRandom({ seed });
			const pick = (list) => list[random.int(list.length)];
			const hosts = pick([[], ["ns"], ["ns", "u1"], ["u1", "u2", "u3"], ["u1", "ns", "u2"]]);
			const lose = pick([0, 1, 1, 9]);
			const silent = [...(pick([true, false]) ? SLOW : []), ...(pick([true, false, false]) ? [OTHER] : [])];
			const delay = { [KNOWN]: random.int(400), [OTHER]: random.int(400) };
			for (const address of SLOW) delay[address] = random.int(300);
			const two = pick([true, false, false]);
			const found = pick([OTHER, OTHER, KNOWN]);
			const isolated = pick([true, false]);
			const deep = pick([true, false]);
			const world = setup({ hosts, lose, silent, delay, two, found, seed, lost: deep ? SHORT : NAME });
			const count = doubled(world);
			const out = await look(world, deep ? DEEP : NAME, { isolated });
			const label = `seed ${seed}`;
			expect(out, label).not.toBeNull();
			// Two lookups of hosts in an isolated call share nothing: each asks the zones above by itself.
			expect(isolated ? count.at.filter((address) => !ABOVE.includes(address)) : count.at, label).toEqual([]);
			expect(world.exchange.calls.length, label).toBeLessThanOrEqual(80);
			expect(world.clock.pending(), label).toBe(0);
			if (lose <= 1) expect(answered(out), label).toEqual(["203.0.113.80"]);
			if (out.error !== undefined) expect(CODES, `${label}: ${out.error.stack}`).toContain(out.error.code);
			cases.add(JSON.stringify([hosts, lose, silent, two, found, isolated, deep, delay]));
			if (deep && lose === 1 && silent.includes(SLOW[0]) && hosts.length > 0) note("a shortened name lost beside a lookup that hangs");
			if (found === KNOWN && hosts.includes("ns")) note("a lookup that names the known address");
			note(out.error?.code ?? "answer");
			note(`lost ${lose}`);
			if (silent.includes(SLOW[0]) && hosts.length > 0) note("a lookup that hangs");
		}
		console.log(`second-ask random, seeds 1 to 200: ${JSON.stringify(seen)}; different cases: ${cases.size}`);
		for (const what of [
			"answer",
			"timeout",
			"lost 1",
			"a lookup that hangs",
			"a lookup that names the known address",
			"a shortened name lost beside a lookup that hangs"
		]) {
			expect(seen[what] ?? 0, what).toBeGreaterThan(0);
		}
	});
});
