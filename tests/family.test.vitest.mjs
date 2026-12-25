/**
 * @fileoverview The state of each address family, question by question: who waits for a check, what starts one, and what `stop`,
 * `start`, `probe` and an isolated call do with it. `ask.one` and `ask.cut` are used here, the walk is in family-walk.
 */

import { getEventListeners } from "node:events";
import { describe, expect, it } from "vitest";
import { decode, record, types } from "./helpers/asking.mjs";
import { packet, rootServer, watch } from "./helpers/root.mjs";
import {
	COM,
	EXAMPLE_COM,
	EXAMPLE_ORG,
	HOUSE,
	ORG,
	ROOT4,
	ROOT6,
	ZONES,
	answered,
	createNetwork,
	done,
	lines,
	listed,
	look,
	of,
	times
} from "./helpers/network.mjs";

/** The name that the router in front answers for. */
const NAME = "nas.lan.example.com.";
const WWW = "www.example.org.";

async function network(options) {
	const world = createNetwork(options);
	await world.start();
	return world;
}

/** One question to one server, watched. */
function ask(world, address, { name = NAME, cut = ".", call = world.call(), server } = {}) {
	return watch(world.ask.one(call, { name, type: types.A, server: server ?? rootServer(address), cut }));
}

/** Two signs from two root addresses of a family. */
async function signs(world, addresses = ROOT4, options) {
	const out = [ask(world, addresses[0], options), ask(world, addresses[1], options)];
	await world.clock.run(0);
	return out;
}

/** Hold the replies of these servers. `release` lets one of them, or all, go. */
function hold(exchange, addresses) {
	const holds = new Map(addresses.map((address) => [address, exchange.hold(address)]));
	return { release: (address) => (address === undefined ? holds.forEach((each) => each.release()) : holds.get(address).release()) };
}

const status = (world) => world.root.status();

describe("a check holds the family", () => {
	it("rule 10: a new question and a repeat after TC wait, and go on at the first genuine reply", async () => {
		const world = await network();
		world.router(NAME);
		const leaf = EXAMPLE_ORG[0];
		let first = true;
		world.real.udp.answer(leaf, (query) => {
			const tc = first;
			first = false;
			return packet(query, { tc });
		});
		const slow = world.real.hold(leaf);
		const repeat = ask(world, leaf, { name: WWW, cut: "example.org." });
		const check = hold(world.real, ROOT4);
		await signs(world);
		const fresh = ask(world, EXAMPLE_COM, { name: "www.example.com.", cut: "example.com." });
		const own = ask(world, HOUSE, {
			name: "nas.home.example.com.",
			cut: "home.example.com.",
			server: { address: HOUSE, port: 53, origin: "public", route: "stub" }
		});
		slow.release();
		await world.clock.run(0);
		expect([fresh.done, repeat.done], "rule 10: both wait").toEqual([false, false]);
		expect(own.done, "rule 1: a server in the house doesn't wait").toBe(true);
		expect(world.exchange.calls.length, "rule 10: no packet of either").toBe(6);
		expect(status(world), "rule 2: no state yet").toMatchObject({ intercepted: false, redirected: [] });

		// One of the two that the check asked answers. The other stays silent.
		const pair = world.exchange.calls.filter((call) => ROOT4.includes(call.to.address)).slice(2);
		check.release(pair[0].to.address);
		await world.clock.run(0);
		expect([fresh.value?.reply !== undefined, repeat.value?.reply !== undefined], "rule 3: the first good reply lets both go").toEqual([
			true,
			true
		]);
		expect(lines(world).slice(0, 6)).toEqual([
			`${leaf} ${WWW} A`,
			`R4 ${NAME} A`,
			`R4 ${NAME} A`,
			"R4 . NS",
			"R4 . NS",
			`${HOUSE} nas.home.example.com. A`
		]);
		expect(listed(world, 6)).toEqual([`${EXAMPLE_COM} www.example.com. A`, `${leaf} ${WWW} A`].sort());
		expect(world.exchange.calls.at(-1).transport === "tcp" || world.exchange.calls.at(-2).transport === "tcp").toBe(true);
		check.release();
	});

	it("rule 10: a lookup whose deadline or signal comes while it waits ends then, and leaves nothing", async () => {
		// Not started: no root address has answered yet, so each of the check's two waits the full time, and no other timer runs.
		const world = createNetwork({ start: false });
		world.router(NAME);
		const check = hold(world.real, ROOT4);
		await signs(world);
		const before = world.clock.pending();
		const controller = new AbortController();
		const late = ask(world, EXAMPLE_COM, { cut: "example.com.", call: world.call({ deadline: world.clock.now() + 500 }) });
		const gone = ask(world, EXAMPLE_COM, { cut: "example.com.", call: world.call({ signal: controller.signal }) });
		await world.clock.run(0);
		expect([late.done, gone.done]).toEqual([false, false]);
		controller.abort();
		await world.clock.run(0);
		expect([gone.error?.code, late.done], "rule 10: the signal ends the wait").toEqual(["timeout", false]);
		await world.clock.run(500);
		expect(late.error?.code, "rule 10: the deadline ends the wait").toBe("timeout");
		expect([world.clock.pending(), getEventListeners(controller.signal, "abort").length]).toEqual([before, 0]);
		expect(lines(world)).toEqual([`R4 ${NAME} A`, `R4 ${NAME} A`, "R4 . NS", "R4 . NS"]);
		check.release();
	});

	it("rule 10: held once more when it wakes up: it waits again, and sends nothing meanwhile", async () => {
		let holds = 2;
		const waits = [];
		let world = null;
		const gate = { shut: () => false, held: () => holds-- > 0, settled: async () => void waits.push(world.exchange.calls.length) };
		world = await network({ gate });
		const out = ask(world, EXAMPLE_COM, { name: "www.example.com.", cut: "example.com." });
		await world.clock.run(0);
		expect(waits, "rule 10: it waits again, with nothing sent").toEqual([0, 0]);
		expect([out.value?.reply !== undefined, world.exchange.calls.length]).toEqual([true, 1]);
	});

	it("rule 2: redirection begins between two questions of a lookup: after the second sign only `. NS` goes to the family", async () => {
		const world = await network();
		const slow = world.real.hold(ORG[0]);
		const lookup = world.find(WWW);
		await world.clock.run(0);
		expect(lines(world)).toEqual(["R4 org. A", `${ORG[0]} example.org. A`]);
		world.redirect(4, "ra");
		const from = world.exchange.calls.length;
		await signs(world);
		slow.release();
		await done(world, lookup);
		expect(of(world, 4, from), "rule 2: nothing but the root's own question").toEqual([...times(2, `R4 ${NAME} A`), ...times(2, "R4 . NS")]);
		expect(answered(lookup)).toEqual(["203.0.113.85"]);
	});

	it("rule 3: a check without a reply ends after 2 s, and a lookup with a server over IPv6 left is answered", async () => {
		const roots = [...ROOT4, "198.51.100.5", "198.51.100.6", ...ROOT6];
		// The root isn't started and only the probe runs, so that at most one root address is known to answer fast: each pair of the
		// check waits the full time.
		const world = createNetwork({ start: false, zones: { ...ZONES, ".": { ...ZONES["."], at: roots } } });
		world.servers.families.addresses(["10.0.10.2"]);
		await world.clock.run(0);
		world.exchange.calls.length = 0;
		world.router(NAME);
		world.redirect(4, "silent");
		await signs(world);
		expect(lines(world).filter((line) => line === "R4 . NS").length, "rule 2: the check asks two at once").toBe(2);
		const list = EXAMPLE_ORG.map((address) => rootServer(address));
		const lookup = watch(world.ask.cut(world.call(), { name: WWW, type: types.A, list, cut: "example.org." }));
		await world.clock.run(1_999);
		expect(world.root.family.shut(4), "rule 3: still checked").toBe(false);
		await world.clock.run(1);
		expect(world.root.family.shut(4), "rule 3: the check has 2 s").toBe(true);
		await world.clock.run(0);
		expect(lookup.value?.reply.message.answers.map((each) => each.data.address)).toEqual(["203.0.113.85"]);
		expect(of(world, 4).filter((line) => line.includes(WWW)), "nothing over IPv4").toEqual([]);
		expect(status(world)).toMatchObject({ intercepted: false, redirected: [] });
	});

	it("rule 4: the other family is held while it is checked", async () => {
		const world = await network();
		world.redirect(4, "ra");
		const check = hold(world.real, ROOT6);
		await signs(world);
		const lookup = ask(world, EXAMPLE_ORG[1], { name: WWW, cut: "example.org." });
		await world.clock.run(0);
		expect([lookup.done, status(world).redirected], "rule 4: a lookup over IPv6 waits").toEqual([false, [4]]);
		expect(lines(world)).toEqual([`R4 ${NAME} A`, `R4 ${NAME} A`, "R4 . NS", "R4 . NS", "R6 . NS", "R6 . NS"]);
		check.release();
		await world.clock.run(0);
		expect(lookup.value?.reply).toBeDefined();
		expect(lines(world).slice(6)).toEqual([`${EXAMPLE_ORG[1]} ${WWW} A`]);
	});

	it("rule 3: two signs while a check of rule 8 runs: that check decides, and no second one starts beside it", async () => {
		const world = await network();
		world.real.udp.answer(COM[0], (query) => packet(query, { aa: false, ra: true }));
		world.router(NAME);
		const check = hold(world.real, ROOT4);
		ask(world, COM[0], { name: "www.example.com.", cut: "com." });
		await world.clock.run(0);
		await signs(world);
		const waits = ask(world, EXAMPLE_COM, { name: "www.example.com.", cut: "example.com." });
		await world.clock.run(0);
		expect([of(world, 4).filter((line) => line === "R4 . NS").length, waits.done], "rule 3: one check, and it holds").toEqual([2, false]);
		check.release();
		await world.clock.run(0);
		expect(waits.value?.reply, "rule 3: it lets them go").toBeDefined();
		expect([world.root.family.shut(4), status(world).redirected]).toEqual([false, []]);
	});

	it("rule 3: the root's names without an address shut no family that was open, and open none", async () => {
		const world = await network();
		const bare = (query) => packet(query, { answers: [record(".", types.NS, { target: "a.root-servers.net." })] });
		for (const address of ROOT4) world.real.udp.answer(address, bare);
		world.real.udp.answer(COM[0], (query) => packet(query, { aa: false, ra: true }));
		ask(world, COM[0], { name: "www.example.com.", cut: "com." });
		await world.clock.run(0);
		expect(status(world).redirected, "rule 3: nobody else answered").toEqual([]);
		expect(world.root.family.shut(4)).toBe(false);
		world.router(NAME);
		await signs(world);
		expect([world.root.family.shut(4), status(world).redirected], "rule 3: without a set it isn't open").toEqual([true, []]);
	});

	it("rule 1: an old sign and a new one lead to a check, not to the state, and a root never started sets no timer", async () => {
		const world = createNetwork({ start: false });
		world.router(NAME);
		ask(world, ROOT4[0]);
		await world.clock.run(0);
		world.clock.advance(21 * 24 * 3_600_000);
		ask(world, ROOT4[1]);
		await world.clock.run(0);
		expect(lines(world), "rule 2: the second sign starts a check").toEqual([`R4 ${NAME} A`, `R4 ${NAME} A`, "R4 . NS", "R4 . NS"]);
		expect(status(world)).toMatchObject({ intercepted: false, redirected: [] });
		expect(world.root.family.shut(4)).toBe(false);

		const redirected = createNetwork({ start: false });
		redirected.redirect(4, "ra");
		await signs(redirected);
		expect(status(redirected).redirected).toEqual([4]);
		expect(redirected.clock.pending(), "rule 9: no timer for the minute").toBe(0);
	});
});

describe("what ends a check", () => {
	it("rule 5: a check that ends after `probe` has opened the family changes nothing", async () => {
		const world = await network();
		world.redirect(4, "ra");
		// The replies to the check, which is the first `. NS` from here on, are held back.
		let check = null;
		world.hooks.packet = (sent) => {
			if (decode(sent.data).questions[0].name === ".") check ??= hold(world.other, ROOT4);
		};
		await signs(world);
		world.redirect(4, null);
		const probe = watch(world.root.probe(4));
		await world.clock.run(0);
		expect(probe.value).toBe(true);
		// Without a check there is nothing to release, and the next line says so.
		check?.release();
		await world.clock.run(0);
		expect(status(world).redirected, "rule 5: the old check is not believed").toEqual([]);
		expect(world.root.family.shut(4)).toBe(false);
	});

	it("rule 9: `stop` while held: the family is silent, whoever waits goes on, and a later sign changes nothing", async () => {
		const world = await network();
		world.router(NAME);
		const check = hold(world.real, ROOT4);
		await signs(world);
		const lookup = ask(world, EXAMPLE_COM, { cut: "example.com." });
		await world.clock.run(0);
		expect(lookup.done).toBe(false);
		world.root.stop();
		await world.clock.run(0);
		expect(lookup.value, "rule 9: it goes on, and finds the family shut").toEqual({ next: "off", shut: true });
		expect([world.root.family.shut(4), world.root.family.shut(6), status(world).intercepted]).toEqual([true, false, false]);
		const from = world.exchange.calls.length;
		const late = await signs(world, ROOT6);
		expect(late.map((each) => each.value?.next), "rule 9: dropped").toEqual(["foreign", "foreign"]);
		expect(lines(world, from)).toEqual([`R6 ${NAME} A`, `R6 ${NAME} A`]);
		expect([world.root.family.shut(6), world.running(), world.clock.pending()]).toEqual([false, 0, 0]);
		check.release();
	});

	it("rule 9: `stop` and `start` during a check: the new check decides, and the stopped one changes nothing", async () => {
		const world = await network();
		world.router(NAME);
		const check = hold(world.real, ROOT4);
		await signs(world);
		world.root.stop();
		check.release();
		world.root.start();
		await world.clock.run(0);
		expect(status(world).redirected).toEqual([]);
		expect(world.root.family.shut(4), "rule 9: `start` checked it at once").toBe(false);
	});

	it("rule 4: `stop` while held, and redirected after `start`: the other family is held and checked too", async () => {
		const world = await network();
		world.router(NAME);
		const check = hold(world.real, ROOT4);
		await signs(world);
		world.root.stop();
		check.release();
		world.redirect(4, "ra");
		const from = world.exchange.calls.length;
		world.root.start();
		await world.clock.run(0);
		expect(status(world).redirected).toEqual([4]);
		// One of IPv6's three is the round's.
		expect(listed(world, from), "rule 4: a check of IPv6").toEqual([...times(2, "R4 . NS"), ...times(3, "R6 . NS")].sort());
		expect(world.root.family.shut(6)).toBe(false);
	});

	it("rule 9: `stop` and `start` with a redirected family check it again at once", async () => {
		const world = await network();
		world.redirect(4, "ra");
		await signs(world);
		expect(status(world).redirected, "rule 4: it stays foreign when the other family opens").toEqual([4]);
		world.root.stop();
		let from = world.exchange.calls.length;
		world.root.start();
		expect(world.root.family.shut(4), "rule 9: shut during the check").toBe(true);
		await world.clock.run(0);
		expect(status(world).redirected).toEqual([4]);
		expect(listed(world, from), "rule 9: `start` checks it at once").toEqual([...times(2, "R4 . NS"), "R6 . NS"].sort());
		world.redirect(4, null);
		world.root.stop();
		from = world.exchange.calls.length;
		world.root.start();
		await world.clock.run(0);
		expect([world.root.family.shut(4), status(world).redirected]).toEqual([false, []]);
		expect(of(world, 4, from)).toContain("R4 . NS");
	});
});

describe("an isolated call", () => {
	it("holds nothing, but waits and is barred like the others", async () => {
		const world = await network();
		world.router(NAME);
		const isolated = () => world.call({ isolated: true });
		ask(world, ROOT4[0], { call: isolated() });
		ask(world, ROOT4[1], { call: isolated() });
		await world.clock.run(0);
		expect(lines(world), "rule 1: its signs start nothing").toEqual([`R4 ${NAME} A`, `R4 ${NAME} A`]);

		const check = hold(world.real, ROOT4);
		await signs(world);
		const waits = ask(world, EXAMPLE_COM, { cut: "example.com.", call: isolated() });
		await world.clock.run(0);
		expect(waits.done, "rule 10: it waits").toBe(false);
		check.release();
		await world.clock.run(0);
		expect(waits.value?.reply).toBeDefined();

		world.router(null);
		world.redirect(4, "ra");
		await signs(world);
		const barred = ask(world, EXAMPLE_COM, { cut: "example.com.", call: isolated() });
		await world.clock.run(0);
		expect(barred.value, "rule 10: it is barred").toEqual({ next: "off", shut: true });
	});
});

describe("a top-level domain's server", () => {
	it("rule 8: RA without AA over IPv4 checks IPv4, though IPv6 has the better rank", async () => {
		const world = await network({ present: [6] });
		await look(world, "www.example.com.");
		world.redirect(4, "ra");
		const from = world.exchange.calls.length;
		const out = ask(world, COM[0], { name: "www.example.com.", cut: "com." });
		await world.clock.run(0);
		expect(out.value?.next).toBe("lame");
		expect(status(world), "rule 8: IPv4 is checked, not what a round asks").toMatchObject({ intercepted: false, redirected: [4] });
		expect(lines(world, from), "rule 4: and then IPv6").toEqual([
			`${COM[0]} www.example.com. A`,
			...times(2, "R4 . NS"),
			...times(2, "R6 . NS")
		]);
	});

	it("rule 8: one lame server in a good network: a check a minute at most, and nobody waits", async () => {
		const world = await network();
		world.real.udp.answer(COM[0], (query) => packet(query, { aa: false, ra: true }));
		for (let i = 0; i <= 18; i++) {
			const out = ask(world, COM[0], { name: "www.example.com.", cut: "com." });
			await world.clock.run(0);
			expect(out.value?.next, "rule 8: nobody waits").toBe("lame");
			expect(status(world).redirected, "rule 8: nothing is shut").toEqual([]);
			await world.clock.run(10_000);
		}
		expect(of(world, 4).filter((line) => line === "R4 . NS"), "rule 8: at 0, 60, 120 and 180 s").toEqual(times(8, "R4 . NS"));
		expect(status(world)).toMatchObject({ intercepted: false, redirected: [] });
	});
});
