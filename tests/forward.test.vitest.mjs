/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/forward.test.vitest.mjs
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
 * @fileoverview Forwarders that take every name (design 10): the list, where a walk begins, who is on it for which client, and
 * whom it asks next. All times are of the test clock.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { settle } from "./helpers/asking.mjs";
import { checksOf, clientsOf, forwarder, reached } from "./helpers/forwarding.mjs";
import { qname } from "./helpers/walking.mjs";
import { createRig, internet, question, serve, settled, types, until } from "./helpers/watching.mjs";
import { createSite, got, publicDns } from "./helpers/zones.mjs";

const A = "10.0.10.31";
const B = "10.0.10.32";
const C = "10.0.10.33";
const ULA = "fd00::31";
const PUBLIC = "203.0.113.53";
const GATEWAY = "10.0.10.1";
const name = (label) => `${label}.example.net.`;

/** A rig of the asking layer with its global forwarders, each a stand-in. */
function rigFor(addresses) {
	const rig = createRig({ forwarders: addresses.map((address) => ({ address })) });
	return { rig, states: addresses.map((address) => forwarder(rig, address)) };
}
const listOf = (rig, lan = true) => rig.where.world({ name: "x.", address: () => null, lan, isolated: false }).list;
const ask = (rig, label) => settled(rig, question(rig, listOf(rig), name(label)));
/** One question: who was asked, in order, and who answered or what came of it. */
async function went(rig, label) {
	const from = rig.exchange.calls.length;
	const out = await ask(rig, label);
	return { asked: clientsOf(rig, from).map((call) => call.to.address), end: out.error?.code ?? out.value.server.address };
}

/** The whole resolver with stand-ins for the forwarders. */
function siteFor(to, { records, ...options } = {}) {
	const site = createSite({ forwarders: { mode: "forward", to }, watching: true, ...options });
	const states = to.map(({ address, port }) => forwarder(site, address, { port, records }));
	return { site, states };
}

describe("the list of forwarders", () => {
	it("says why it can't be used", () => {
		const { rig } = rigFor([A]);
		const many = Array.from({ length: 14 }, (_, i) => ({ address: `10.0.10.${40 + i}` }));
		expect(
			[
				[],
				many,
				[{ address: "gateway.example.net" }],
				[{ address: A, port: 0 }],
				[{ address: A }, { address: `::ffff:${A}`, port: 53 }],
				[{ address: "10.0.10.11" }],
				[{ address: A, tls: {} }, { address: B }],
				[{ address: A, tls: {} }],
				[{ address: A }, { address: A, port: 5353 }]
			].map((to) => rig.forward.wrong(to))
		).toEqual(["empty", "many", "address", "port", "twice", "own", "mixed", "encrypted", null]);
	});

	it("is unusable before the first set, with an unknown mode and with a wrong list", () => {
		const site = createSite({ forwarders: "unset" });
		const seen = [site.forward.current().mode];
		for (const given of [{ mode: "other", to: [{ address: A }] }, { mode: "forward", to: [] }, { mode: "recursive" }]) {
			site.forward.set(given);
			seen.push(site.forward.current().mode);
		}
		site.forward.set({ mode: "forward", to: [{ address: A }] });
		const held = site.forward.current();
		expect([seen, held, Object.isFrozen(held.servers[0])]).toEqual([
			["unusable", "unusable", "unusable", "recursive"],
			{ mode: "forward", servers: [{ address: A, port: 53, outside: false }] },
			true
		]);
	});
});

describe("whom a forwarded question goes to", () => {
	it("F1: the next one for this question only, and the next name starts at the first", async () => {
		const seen = [];
		for (const how of ["dead", "broken", "refused", "garbled", "unreachable"]) {
			const { rig, states } = rigFor([A, B]);
			await ask(rig, "known");
			if (how === "unreachable") rig.exchange.refuse(A);
			else states[0][how].add(name("one"));
			const first = await went(rig, "one");
			if (how === "unreachable") rig.exchange.fail(A, null);
			const second = await went(rig, "two");
			seen.push([how, first.asked.join(" "), first.end, second.asked.join(" ")]);
		}
		expect(seen).toEqual(["dead", "broken", "refused", "garbled", "unreachable"].map((how) => [how, `${A} ${B}`, B, A]));
	});

	it("H3: SERVFAIL from all is failed, for this question only", async () => {
		const { rig, states } = rigFor([A, B]);
		for (const state of states) state.broken.add(name("one"));
		expect([(await went(rig, "one")).end, (await went(rig, "two")).end]).toEqual(["failed", A]);
	});

	it("H21: always the first of the list, whatever is faster or IPv4", async () => {
		const { rig, states } = rigFor([ULA, B, C]);
		rig.servers.families.addresses(["10.0.10.11"]);
		rig.exchange.delay(ULA, 50);
		rig.exchange.delay(B, 1);
		const seen = [];
		for (let i = 0; i < 8; i++) seen.push((await went(rig, `n${i}`)).asked.join(" "));
		states[0].dead.add(name("one"));
		const failed = await went(rig, "one");
		const after = await went(rig, "two");
		expect([new Set(seen), failed.asked, after.asked]).toEqual([new Set([ULA]), [ULA, B], [ULA]]);
	});

	it("H19: four dead domains in a row take no forwarder down", async () => {
		const { rig, states } = rigFor([A, B]);
		await ask(rig, "known");
		const from = rig.exchange.calls.length;
		const seen = [];
		for (let i = 0; i < 4; i++) {
			states[0].dead.add(name(`dead${i}`));
			await ask(rig, `dead${i}`);
			const first = listOf(rig)[0];
			seen.push([rig.servers.down(first), rig.servers.away(first)]);
		}
		const second = clientsOf(rig, from).filter((call) => call.to.address === B);
		expect([seen, second.length]).toEqual([Array(4).fill([false, false]), 4]);
	});

	it("F6a: all down: each is asked once with 200 ms, then timeout, and nothing is noted", async () => {
		const { rig, states } = rigFor([A, B]);
		await ask(rig, "known");
		await rig.clock.run(10_000);
		for (const state of states) state.up = false;
		await ask(rig, "one");
		await ask(rig, "two");
		await rig.clock.run(6_000);
		await ask(rig, "three");
		await rig.clock.run(1_000);
		const notes = rig.store.entries().length;
		const from = rig.exchange.calls.length;
		const out = await ask(rig, "four");
		expect([listOf(rig).map((each) => rig.servers.down(each)), out.error?.code, out.took]).toEqual([[true, true], "timeout", 400]);
		// A check of the second, which never answered one, asks for the root's SOA and may fall in this time.
		const asked = clientsOf(rig, from).filter((call) => qname(call.data) === name("four"));
		expect([asked.map((call) => [call.to.address, call.timeout]), rig.store.entries().length]).toEqual([
			[
				[A, 200],
				[B, 200]
			],
			notes
		]);
	});

	it("H14: a forwarder's reply clears nothing that an outage noted", async () => {
		const { rig } = rigFor([A]);
		const dead = internet("203.0.113.10");
		serve(rig, "203.0.113.11");
		await rig.clock.run(5);
		const call = rig.ask.begin({ lan: true });
		for (const each of ["a.", "b.", "c."]) rig.servers.silent(call, dead, each);
		const noted = () => rig.store.entries().filter((entry) => entry.kind === "server" && entry.key.includes("203.0.113.10")).length;
		await rig.clock.run(60_000);
		await ask(rig, "forwarded");
		const after = noted();
		await settled(rig, question(rig, [internet("203.0.113.11")], name("public")));
		expect([after, noted()]).toEqual([1, 0]);
	});
});

describe("where a walk without a route begins", () => {
	it("W1: every name goes to the forwarder, a target and a name server's host too; a delegation's server is asked itself", async () => {
		const { site } = siteFor([{ address: A }], {
			zones: [
				{ name: "home.example.", kind: "hosted" },
				{ name: "lab.home.example.", kind: "delegation", servers: ["ns.example.com."] }
			],
			records: {
				"www.example.org.": [["CNAME", "target.example.net."]],
				"ns.example.com.": [["A", "10.0.10.40"]]
			}
		});
		serve(site, "10.0.10.40");
		const chain = await site.question("www.example.org.");
		const delegated = await site.question("x.lab.home.example.");
		await site.question("example.org.", { type: "DS" });
		expect([got(chain), got(delegated)]).toEqual([["203.0.113.80"], ["203.0.113.80"]]);
		const direct = site.exchange.calls.filter((call) => call.entry === "recursion").map((call) => call.to.address);
		expect([direct, site.readies.length]).toEqual([["10.0.10.40"], 0]);
		expect(reached(site)).toEqual([
			`${A} www.example.org.`,
			`${A} target.example.net.`,
			`${A} ns.example.com.`,
			"10.0.10.40 x.lab.home.example.",
			`${A} example.org.`
		]);
	});

	it("F2a: the whole name goes, with RD", async () => {
		const { site } = siteFor([{ address: A }]);
		await site.question("a.b.c.example.net.");
		const [call] = clientsOf(site);
		expect([reached(site), wire.decode(call.data).flags.rd, call.entry]).toEqual([[`${A} a.b.c.example.net.`], true, "forward"]);
	});

	it("F4: another port than 53 has its own entry", async () => {
		const { site } = siteFor([{ address: A, port: 5353 }]);
		await site.question("www.example.net.");
		expect(clientsOf(site).map((call) => [call.to.port, call.entry])).toEqual([[5353, "forward.any"]]);
	});

	it("W2: a cut that was kept doesn't send the name past the forwarder", async () => {
		const zone = "example.com. NS ns.example.com.\nns.example.com. A 198.51.100.10";
		const tree = publicDns({
			com: zone,
			more: {
				"example.com.": {
					at: "198.51.100.10",
					zone: `${zone}\nwww.example.com. A 203.0.113.1\nmail.example.com. A 203.0.113.2`
				}
			}
		});
		const site = createSite({ tree, forwarders: { mode: "recursive" }, watching: true });
		forwarder(site, A);
		const before = await site.question("www.example.com.");
		site.forward.set({ mode: "forward", to: [{ address: A }] });
		const from = site.exchange.calls.length;
		await site.question("mail.example.com.");
		expect([got(before), reached(site, from)]).toEqual([["203.0.113.1"], [`${A} mail.example.com.`]]);
	});

	it("W3: with forwarders that can't be used a question is unready, and never goes to the root", async () => {
		const seen = [];
		for (const forwarders of [
			"unset",
			{ mode: "forward", to: [] },
			{ mode: "forward", to: [{ address: A, tls: {} }] },
			{ mode: "forward", to: [{ address: A, tls: {} }, { address: B }] }
		]) {
			const site = createSite({ forwarders });
			const out = await site.question("www.example.net.");
			seen.push([out.error?.code, site.exchange.calls.length, site.readies.length]);
		}
		expect(seen).toEqual(Array(4).fill(["unready", 0, 0]));
	});

	it("W4: a call ends with the forwarders it began with, whatever the root says of itself", async () => {
		const records = { "www.example.org.": [["CNAME", "target.example.net."]] };
		const { site } = siteFor([{ address: A }], { records, intercepted: true });
		forwarder(site, B);
		const held = site.exchange.hold(A);
		const asked = site.resolve({ name: "www.example.org.", type: types.A, class: 1 }, site.optionsFor("inside", "www.example.org."));
		await site.clock.run(0);
		site.forward.set({ mode: "forward", to: [{ address: B }] });
		held.release();
		const out = await settle(site, asked);
		expect([got(out), reached(site)]).toEqual([["203.0.113.80"], [`${A} www.example.org.`, `${A} target.example.net.`]]);
	});
});

describe("a client outside and the forwarders", () => {
	const zones = [{ name: "lan.example.com.", kind: "hosted", hidden: true, records: ["nas.lan.example.com. A 10.0.10.20"] }];

	it("P17: a private forwarder is not asked for a client outside", async () => {
		const { site } = siteFor([{ address: GATEWAY }], { zones });
		const hidden = await site.question("nas.lan.example.com.", { client: "outside" });
		const theirs = await site.question("printer.home.example.", { client: "outside" });
		const sent = site.exchange.calls.length;
		const inside = await site.question("printer.home.example.");
		expect([hidden.error?.code, theirs.error?.code, sent, got(inside)]).toEqual(["address", "address", 0, ["203.0.113.80"]]);
	});

	it("P17e: a call that finds no forwarder for it is refused once, however many names it looks up", async () => {
		const { site } = siteFor([{ address: GATEWAY }], {
			zones: [
				{ name: "home.example.", kind: "hosted" },
				{ name: "lab.home.example.", kind: "delegation", servers: ["ns1.example.com.", "ns2.example.com."] }
			]
		});
		const out = await site.question("x.lab.home.example.", { client: "outside" });
		expect([out.error?.code, site.where.status().rules.route, site.exchange.calls.length]).toEqual(["address", 1, 0]);
	});

	it("P17c: marked for outside it is asked, and no hidden name is sent to it", async () => {
		const records = { "alias.example.org.": [["CNAME", "nas.lan.example.com."]] };
		const { site } = siteFor([{ address: GATEWAY, outside: true }], { zones, records });
		const hidden = await site.question("nas.lan.example.com.", { client: "outside" });
		const alias = await site.question("alias.example.org.", { client: "outside" });
		const normal = await site.question("www.example.org.", { client: "outside" });
		expect([hidden.error?.code, alias.error?.code, got(normal)]).toEqual(["address", "address", ["203.0.113.80"]]);
		expect(reached(site)).toEqual([`${GATEWAY} alias.example.org.`, `${GATEWAY} www.example.org.`]);
	});

	it("P17d: of a private and a public forwarder, outside asks the public one only", async () => {
		const { site } = siteFor([{ address: GATEWAY }, { address: PUBLIC }]);
		await site.question("out.example.org.", { client: "outside" });
		await site.question("in.example.org.");
		expect(reached(site)).toEqual([`${PUBLIC} out.example.org.`, `${GATEWAY} in.example.org.`]);
	});
});
