/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/intercept.test.vitest.mjs
 *	@Date: 2026-12-25T08:50:31-08:00 (1798217431)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T08:50:31-08:00 (1798217431)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Networks that redirect DNS questions: what counts as a sign (`genuine`), when the root's set stops being handed out,
 * and the hook in `ask.mjs` that drops a foreign reply before anything is noted from it.
 */

import { describe, expect, it } from "vitest";
import { decode, rcodes, record, types } from "./helpers/asking.mjs";
import { wire } from "./helpers/codec.mjs";
import {
	HINTED,
	HINTED4,
	HOSTS,
	addressesOf,
	askedAddresses,
	createRootWorld,
	cutOf,
	hijacked,
	packet,
	primingReply,
	questions,
	rootServer,
	serveAll,
	silenceAll,
	times,
	gaps,
	watch
} from "./helpers/root.mjs";
import { genuine } from "../src/lib/hints.mjs";

const NAME = "nas.lan.example.com.";
const [ONE, TWO, THREE] = HINTED4;
const TLD = { address: "203.0.113.200", port: 53, origin: "public", route: null };
const ds = { keyTag: 1, algorithm: 13, digestType: 2, digest: new Uint8Array(32) };
const aRecord = (name = NAME) => record(name, types.A, { address: "10.0.10.1" });

/** A reply of a resolver in between: recursion offered, no authority. */
const ra = (query) => packet(query, { aa: false, ra: true });
/** An authoritative answer with an address for whatever was asked. */
const answering = (query) => packet(query, { answers: [aRecord(decode(query).questions[0].name)] });
const nxdomain = (query) => packet(query, { rcode: rcodes.NXDOMAIN });
const nodata = (query) => packet(query);

/** One question to one address, as a client's call would ask it. */
async function ask(world, address, { name = NAME, type = types.A, cut = ".", call = world.call(), server } = {}) {
	const out = watch(world.ask.one(call, { name, type, server: server ?? rootServer(address), cut }));
	await world.clock.run(100);
	return out.value ?? out.error;
}

/** A world that isn't started: each address answers with the function given. */
function world(rules) {
	const made = createRootWorld();
	for (const [address, fn] of rules) serveAll(made, [address], fn);
	return made;
}

/** A world that has a set: started, and the first round done. */
async function primed(options) {
	const made = createRootWorld(options);
	serveAll(made, [...HINTED, ...addressesOf(HOSTS)], primingReply);
	made.root.start();
	await made.clock.run(0);
	return made;
}

/** Entries without their times. */
const stored = (made) => made.store.entries().map(({ side, kind, key, origin, value }) => ({ side, kind, key, origin, value }));

describe("is it the root that answers?", () => {
	const reply = (more) => ({ name: NAME, cut: ".", rcode: 0, aa: true, ra: false, message: { answers: [] }, ...more });
	const answers = (...list) => ({ message: { answers: list } });
	const rrsig = (typeCovered) => ({ type: types.RRSIG, data: { typeCovered } });

	it("rule 7: takes recursion offered without authority as a sign, whatever the rcode and whatever the cut", () => {
		for (const rcode of [0, 2, 3, 5]) {
			expect(genuine(reply({ aa: false, ra: true, rcode })), `genuine: RA without AA, rcode ${rcode}`).toBe("no");
			expect(genuine(reply({ aa: false, ra: true, rcode, cut: "com." }))).toBe("no");
		}
		expect(genuine(reply({ ra: true }))).toBe("yes");
	});

	it("rule 7: takes any record but DS, NSEC and their signatures about a name below as a sign", () => {
		expect(genuine(reply(answers(aRecord()))), "genuine: an A record").toBe("no");
		expect(genuine(reply(answers({ type: types.CNAME, data: {} }))), "genuine: a CNAME").toBe("no");
		expect(genuine(reply(answers(rrsig(types.A)))), "genuine: a signature over A").toBe("no");
		const proofs = [{ type: types.DS, data: {} }, { type: types.NSEC, data: {} }, rrsig(types.DS), rrsig(types.NSEC)];
		expect(genuine(reply(answers(...proofs))), "genuine: the root's proofs").toBe("yes");
		expect(genuine(reply(answers(...proofs, aRecord())))).toBe("no");
	});

	it("rule 7: lets the root answer for itself, arpa and its servers' names", () => {
		for (const name of [".", "arpa.", "ns.arpa.", "root-servers.net.", "a.root-servers.net.", "A.ROOT-SERVERS.NET."]) {
			expect(genuine(reply({ name, ...answers(aRecord()) })), `genuine: ${name} is the root's own`).toBe("yes");
		}
		expect(genuine(reply({ name: "notarpa.", ...answers(aRecord()) }))).toBe("no");
		expect(genuine(reply({ name: "root-servers.net.example.org.", ...answers(aRecord()) }))).toBe("no");
	});

	it("rule 7: takes the answer of a top-level domain's server for what it is", () => {
		expect(genuine(reply({ cut: "com.", ...answers(aRecord()) })), "genuine: an answer below the root").toBe("yes");
	});

	it("W15b: takes NXDOMAIN, an empty answer and a referral", () => {
		expect(genuine(reply({ rcode: rcodes.NXDOMAIN }))).toBe("yes");
		expect(genuine(reply())).toBe("yes");
		expect(genuine(reply({ name: "com.", aa: false }))).toBe("yes");
	});

	it("calls a reply that says nothing useless", () => {
		expect(genuine(reply({ rcode: 2 }))).toBe("useless");
		expect(genuine(reply({ rcode: rcodes.REFUSED, aa: false }))).toBe("useless");
		expect(genuine(reply({ name: ".", aa: false })), "genuine: the root is the authority for itself").toBe("useless");
	});
});

describe("when the network intercepts", () => {
	it("W15b: passes on NXDOMAIN, NODATA and DS from two root addresses, and finds nothing wrong", async () => {
		const made = world([
			[
				ONE,
				(query) => {
					const [question] = decode(query).questions;
					if (question.type === types.DS) return packet(query, { answers: [record(question.name, types.DS, ds)] });
					return nxdomain(query);
				}
			],
			[TWO, (query) => (decode(query).questions[0].type === types.DS ? packet(query, { answers: [record(decode(query).questions[0].name, types.DS, ds)] }) : nodata(query))]
		]);
		const asked = [
			["printer.home.", types.A, ONE],
			["nosuch.", types.A, ONE],
			["nas.", types.A, TWO],
			["com.", types.DS, ONE],
			["com.", types.DS, TWO]
		];
		for (const [name, type, address] of asked) {
			const out = await ask(made, address, { name, type });
			expect(out.reply?.rcode, `W15b: ${name} passed on`).toBeDefined();
		}
		expect(made.root.status().intercepted, "W15b: not intercepted").toBe(false);
	});

	it("P23: finds it at priming, hands out nothing and keeps nothing of those replies", async () => {
		const made = createRootWorld();
		serveAll(made, HINTED, hijacked);
		const at = made.clock.wall();
		made.root.start();
		const ready = watch(made.root.ready({ deadline: made.clock.now() + 60_000 }));
		await made.clock.run(0);
		expect(made.root.status(), "P23: intercepted").toEqual({ ready: false, intercepted: true, since: at });
		expect(ready.error?.code, "P23: the waiter is rejected").toBe("unready");
		expect([made.root.cut(), made.store.root.get()]).toEqual([null, null]);
		expect(stored(made), "P23: nothing is noted").toEqual([]);
	});

	it("P23: finds it at a client's question, and hands no reply over", async () => {
		const made = world([
			[ONE, answering],
			[TWO, answering]
		]);
		const out = watch(made.ask.cut(made.call(), { name: NAME, type: types.A, list: [rootServer(ONE), rootServer(TWO)], cut: "." }));
		await made.clock.run(100);
		expect([out.value, out.error?.code], "P23: no reply is handed over").toEqual([undefined, "failed"]);
		expect(made.root.status().intercepted, "P23: intercepted").toBe(true);
		expect(stored(made), "P23: nothing is noted").toEqual([]);
		const ready = watch(made.root.ready());
		await made.clock.run(0);
		expect(ready.error?.code).toBe("unready");
	});

	it("P23: rejects with unready while it is intercepted, though there is a set", async () => {
		const made = await primed();
		serveAll(made, [ONE, TWO], answering);
		serveAll(made, addressesOf(HOSTS), hijacked);
		await ask(made, ONE);
		await ask(made, TWO);
		const ready = watch(made.root.ready());
		await made.clock.run(0);
		expect([ready.error?.code, ready.value, made.root.cut()], "P23: a set is not handed out").toEqual(["unready", undefined, null]);
	});

	it("rule 8: rejects a waiting ready at the moment the state begins", async () => {
		const made = world([
			[ONE, ra],
			[TWO, ra]
		]);
		const ready = watch(made.root.ready({ deadline: made.clock.now() + 60_000 }));
		await ask(made, ONE);
		expect(ready.done).toBe(false);
		await ask(made, TWO);
		expect(ready.error?.code, "rule 8: the waiter is rejected at once").toBe("unready");
		expect(made.clock.pending()).toBe(0);
	});

	it("rule 7: doesn't count one address twice", async () => {
		const made = world([
			[ONE, ra],
			[TWO, ra]
		]);
		await ask(made, ONE);
		await ask(made, ONE);
		expect(made.root.status().intercepted, "rule 7: one address is not two").toBe(false);
		const at = made.clock.wall();
		await ask(made, TWO);
		expect(made.root.status(), "rule 7: since is the wall clock").toEqual({ ready: false, intercepted: true, since: at });
	});

	it("rule 7: takes an address out again when it answers without a sign", async () => {
		let honest = false;
		const made = world([
			[ONE, (query) => (honest ? nxdomain(query) : ra(query))],
			[TWO, ra]
		]);
		await ask(made, ONE);
		honest = true;
		await ask(made, ONE, { name: "nosuch." });
		await ask(made, TWO);
		expect(made.root.status().intercepted, "rule 7: the clean address is taken out").toBe(false);
	});

	it("rule 7: a good round leaves the sign of an address it didn't ask", async () => {
		const made = await primed();
		serveAll(made, [ONE, TWO, TLD.address], ra);
		await ask(made, ONE);
		// A round at once (rule 9), which asks the set's addresses and none of the hints'.
		const from = made.exchange.calls.length;
		await ask(made, TLD.address, { cut: "com.", server: TLD });
		const asked = askedAddresses(made).slice(from);
		expect([asked.length, asked.includes(ONE), made.root.cut() !== null]).toEqual([2, false, true]);
		// From here on the round that the state begins with fails.
		serveAll(made, addressesOf(HOSTS), hijacked);
		await ask(made, TWO);
		expect(made.root.status().intercepted, "rule 7: a good round leaves another address's sign").toBe(true);
	});

	it("rule 7: takes `ns.arpa.` and `a.root-servers.net.` with AA as the root's own", async () => {
		const made = world([
			[ONE, answering],
			[TWO, answering]
		]);
		for (const name of ["ns.arpa.", "a.root-servers.net."]) {
			for (const address of [ONE, TWO]) expect((await ask(made, address, { name })).reply, `rule 7: ${name} passes`).toBeDefined();
		}
		expect(made.root.status().intercepted).toBe(false);
	});

	it("rule 7: hears a sign from an address of the present set", async () => {
		const made = await primed();
		serveAll(made, addressesOf(HOSTS), ra);
		await ask(made, "203.0.113.1");
		await ask(made, "203.0.113.2");
		expect(made.root.status().intercepted, "rule 7: the set's addresses count").toBe(true);
	});

	it("rule 8: asks every minute while intercepted, and ends it with the first good round", async () => {
		const made = createRootWorld();
		serveAll(made, HINTED, hijacked);
		made.root.start();
		await made.clock.run(180_000);
		expect(gaps(times(made)), "rule 8: a round every minute").toEqual([60_000, 60_000, 60_000]);
		serveAll(made, HINTED, primingReply);
		await made.clock.run(60_000);
		expect(made.root.status(), "rule 8: the state ends").toEqual({ ready: true, intercepted: false, since: null });
		expect(made.root.cut()).toEqual(cutOf(HOSTS));
	});

	it("rule 8: goes on every minute after a failed round while intercepted", async () => {
		const made = createRootWorld();
		serveAll(made, HINTED, hijacked);
		const t0 = made.clock.now();
		made.root.start();
		await made.clock.run(0);
		silenceAll(made, HINTED);
		const from = made.exchange.calls.length;
		await made.clock.run(200_000);
		// Each silent round takes the 4 s of a call, so a pause of a minute shows as 64 s between the starts.
		const starts = times(made, from).filter((at, i, all) => i === 0 || at - all[i - 1] > 4_000);
		expect(starts.map((at) => at - t0), "rule 8: every minute after a failed round").toEqual([60_000, 124_000, 188_000]);
	});

	it("rule 8: asks at once when the state begins, so that a router answering for its own names stops nothing", async () => {
		const made = await primed();
		serveAll(made, [ONE, TWO], answering);
		await ask(made, ONE);
		const ready = watch(made.root.ready());
		await ask(made, TWO);
		expect([made.root.status().intercepted, questions(made).length], "rule 8: a round as soon as the state begins").toEqual([false, 4]);
		expect([ready.value, made.root.cut()]).toEqual([cutOf(HOSTS), cutOf(HOSTS)]);
	});

	it("rule 8: a network that redirects IPv4 alone stays intercepted no longer than a round", async () => {
		const hosts = [1, 2].map((i) => ({ host: `ns${i}.example.net.`, addresses: [`203.0.113.${i}`, `2001:db8:1::${i}`] }));
		const made = createRootWorld();
		const all = [...HINTED, ...addressesOf(hosts)];
		const sixes = all.filter((address) => address.includes(":"));
		serveAll(made, all, hijacked);
		serveAll(made, sixes, (query) => primingReply(query, { hosts }));
		made.root.start();
		await made.clock.run(0);
		expect(made.root.status()).toEqual({ ready: true, intercepted: false, since: null });
		// What `servers.mjs` does each time the rest of IPv4 is over.
		const probe = watch(made.root.probe(4));
		await made.clock.run(100);
		expect([probe.value, made.root.status().intercepted], "rule 8: over with the reply over IPv6").toEqual([false, false]);
		expect(made.root.cut()).toEqual(cutOf(hosts));
	});

	it("rule 9: starts a round at once on RA without AA from a top-level domain's server, at most one a minute", async () => {
		const made = await primed();
		serveAll(made, [TLD.address], ra);
		const rounds = () => questions(made).filter((question) => question === `. ${types.NS}`).length;
		const first = await ask(made, TLD.address, { cut: "com.", server: TLD });
		expect(first.next, "rule 9: notice lets it pass").toBe("lame");
		expect(rounds(), "rule 9: a round at once").toBe(2);
		await made.clock.run(30_000);
		await ask(made, TLD.address, { cut: "org.", server: TLD });
		expect(rounds(), "rule 9: at most one a minute").toBe(2);
		await made.clock.run(30_000);
		await ask(made, TLD.address, { cut: "net.", server: TLD });
		expect(rounds(), "rule 9: again after a minute").toBe(3);
		expect(made.root.status().intercepted).toBe(false);
	});

	it("rule 9: does nothing for a server of a deeper zone, nor when stopped", async () => {
		const made = await primed();
		serveAll(made, [TLD.address], ra);
		await ask(made, TLD.address, { cut: "example.com.", server: TLD });
		expect(questions(made).length, "rule 9: a deeper zone starts nothing").toBe(2);
		made.root.stop();
		await ask(made, TLD.address, { cut: "com.", server: TLD });
		expect([questions(made).length, made.clock.pending()]).toEqual([3, 0]);
	});

	it("rule 10: drops a foreign reply of an isolated call, and remembers and starts nothing", async () => {
		const made = await primed();
		serveAll(made, [ONE, TWO, TLD.address], ra);
		const isolated = () => made.call({ isolated: true });
		const before = questions(made).length;
		expect((await ask(made, ONE, { call: isolated() })).next, "rule 10: dropped").toBe("foreign");
		expect((await ask(made, TWO, { call: isolated() })).next).toBe("foreign");
		await ask(made, TLD.address, { cut: "com.", server: TLD, call: isolated() });
		expect(made.root.status().intercepted, "rule 10: nothing is remembered").toBe(false);
		expect(questions(made).length, "rule 10: no round").toBe(before + 3);
	});

	it("rule 10: doesn't take a sign out because an isolated call got a good reply", async () => {
		let honest = false;
		const made = world([
			[ONE, (query) => (honest ? nxdomain(query) : ra(query))],
			[TWO, ra]
		]);
		await ask(made, ONE);
		honest = true;
		await ask(made, ONE, { name: "nosuch.", call: made.call({ isolated: true }) });
		await ask(made, TWO);
		expect(made.root.status().intercepted, "rule 10: the sign stays").toBe(true);
	});

	it("rule 11: a probe that gets only foreign replies gives false, and their signs count", async () => {
		const made = createRootWorld();
		serveAll(made, HINTED, hijacked);
		const probe = watch(made.root.probe(4));
		await made.clock.run(100);
		expect([probe.value, made.root.status().intercepted], "rule 11: foreign is not genuine").toEqual([false, true]);
	});

	it("rule 8: stays intercepted over stop and start, until a good reply", async () => {
		const made = createRootWorld();
		serveAll(made, HINTED, hijacked);
		made.root.start();
		await made.clock.run(0);
		made.root.stop();
		serveAll(made, HINTED, primingReply);
		made.root.start();
		expect(made.root.status().intercepted, "rule 8: still intercepted").toBe(true);
		await made.clock.run(0);
		expect(made.root.status()).toEqual({ ready: true, intercepted: false, since: null });
	});
});

describe("the hook in ask.mjs", () => {
	it("hands on what a reply said, after decoding it, for a server of the internet only", async () => {
		const heard = [];
		const made = createRootWorld({
			notice: (info, call) => {
				heard.push([info, call]);
				return true;
			}
		});
		serveAll(made, [ONE], (query) => packet(query, { aa: true, ra: true }));
		const call = made.call();
		const server = rootServer(ONE);
		await ask(made, ONE, { server, call });
		expect(heard.length, "hook: called once").toBe(1);
		const [info, got] = heard[0];
		expect({ ...info, message: typeof info.message.id }).toEqual({
			server,
			name: NAME,
			type: types.A,
			cut: ".",
			rcode: 0,
			aa: true,
			ra: true,
			message: "number"
		});
		expect(got).toBe(call);
		await ask(made, ONE, { server: { ...server, route: "forward" } });
		await ask(made, ONE, { server: { ...server, route: "stub" } });
		expect(heard.length, "hook: not for a route").toBe(1);
	});

	it("doesn't pass on a packet without a question", async () => {
		const heard = [];
		const made = createRootWorld({
			notice: (info) => {
				heard.push(info.rcode);
				return true;
			}
		});
		const bare = (query) => {
			const asked = decode(query);
			const flags = { qr: true, aa: false, tc: false, rd: false, ra: false };
			return wire.encode({ id: asked.id, flags, rcode: rcodes.FORMERR, questions: [] });
		};
		serveAll(made, [ONE], (query) => (decode(query).edns === null ? answering(query) : bare(query)));
		await ask(made, ONE);
		expect(heard, "hook: a bare packet is not passed on").toEqual([0]);
	});

	it("drops the reply when the hook throws", async () => {
		const made = createRootWorld({
			notice: () => {
				throw new Error("broken");
			}
		});
		serveAll(made, [ONE], answering);
		const out = await ask(made, ONE);
		expect([out.reply, out.next], "hook: a throw drops the reply").toEqual([undefined, "foreign"]);
		expect(stored(made)).toEqual([]);
	});

	it("drops a truncated foreign reply before it asks over TCP", async () => {
		const made = world([[ONE, (query) => packet(query, { aa: false, ra: true, tc: true })]]);
		expect((await ask(made, ONE)).next, "hook: a truncated reply is dropped").toBe("foreign");
		expect(made.exchange.calls.map((call) => call.transport), "hook: before TC is acted on").toEqual(["udp"]);
	});

	it("notes nothing from a foreign reply of a server and a cut that have nothing noted", async () => {
		let foreign = false;
		const made = world([[ONE, (query) => (foreign ? ra(query) : nxdomain(query))]]);
		await ask(made, ONE, { name: "nosuch." });
		const before = stored(made);
		expect(before.length).toBeGreaterThan(0);
		foreign = true;
		expect((await ask(made, ONE)).next).toBe("foreign");
		expect(stored(made), "hook: a foreign reply notes nothing").toEqual(before);
	});

	it("ends the silences at a foreign reply, and notes nothing else", async () => {
		let foreign = false;
		const made = world([[ONE, (query) => (foreign ? ra(query) : nxdomain(query))]]);
		await ask(made, ONE, { name: "nosuch." });
		const call = made.call();
		const server = rootServer(ONE);
		made.servers.silent(call, server, "one");
		made.servers.silent(call, server, "two");
		made.servers.failed.note(call, "", "public", "three");
		const before = stored(made);
		foreign = true;
		expect((await ask(made, ONE)).next).toBe("foreign");
		const expected = before
			.filter((entry) => entry.kind !== "failed")
			.map((entry) => ({ ...entry, value: { ...entry.value, names: [], until: 0, pause: 0, trial: false } }));
		expect(stored(made), "hook: the silences are over").toEqual(expected);
	});

	it("notes nothing at the first reply after an outage, when it is foreign", async () => {
		const made = world([[ONE, ra]]);
		const call = made.call();
		made.clock.advance(20_000);
		made.servers.lame.note(call, rootServer(TWO), "");
		const before = stored(made);
		made.clock.advance(20_000);
		await ask(made, ONE);
		expect(stored(made), "hook: servers.good is not called").toEqual(before);
	});
});
