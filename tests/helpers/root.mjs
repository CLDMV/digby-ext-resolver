/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/root.mjs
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
 * @fileoverview A world for the rows about the root: the fake clock and network, the real codec, store, `servers.mjs` and
 * `ask.mjs`, and a root wired to both the way the resolver will wire it. Nothing here waits for a real time.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";
import { createRandom } from "./random.mjs";
import { decode, record, types } from "./asking.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createRoot } from "../../src/lib/hints.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";

/** A built-in list of the test's own: four names with one address of each family. */
export const HINTS = [1, 2, 3, 4].map((i) => ({ host: `${"abcd"[i - 1]}.root.example.`, addresses: [`198.51.100.${i}`, `2001:db8::${i}`] }));
export const HINTED = HINTS.flatMap((hint) => hint.addresses);
export const HINTED4 = HINTED.filter((address) => !address.includes(":"));
export const HINTED6 = HINTED.filter((address) => address.includes(":"));

/** The hosts of the set a priming reply brings unless a row says otherwise. */
export const HOSTS = [1, 2, 3, 4, 5].map((i) => ({ host: `ns${i}.example.net.`, addresses: [`203.0.113.${i}`] }));
export const addressesOf = (hosts) => hosts.flatMap((each) => each.addresses);

/** The cut that a priming reply with these hosts makes. */
export const cutOf = (hosts) => ({
	zone: ".",
	names: hosts.map(({ host }) => ({ host, from: null })),
	glue: hosts.flatMap(({ host, addresses }) => addresses.map((address) => ({ host, address, origin: "public" }))),
	ds: null,
	whole: false
});

export const rootServer = (address) => ({ address, port: 53, origin: "public", route: null });

/** A reply with any section, to the question in `query`. */
export function packet(query, { rcode = 0, aa = true, ra = false, tc = false, answers = [], additionals = [] } = {}) {
	const asked = decode(query);
	return wire.encode({
		id: asked.id,
		flags: { qr: true, aa, tc, rd: asked.flags.rd, ra },
		rcode,
		questions: asked.questions,
		answers,
		additionals,
		edns: asked.edns === null ? null : { udpSize: 1232, version: 0, dnssecOk: asked.edns.dnssecOk, options: [] }
	});
}

const addressRecord = (host, address) => record(host, address.includes(":") ? types.AAAA : types.A, { address });

/** The root's reply to `. NS`. `strays` are addresses of hosts that aren't among the NS. */
export function primingReply(query, { hosts = HOSTS, strays = [], ttl = 518400, owner = ".", ...rest } = {}) {
	return packet(query, {
		answers: hosts.map(({ host }) => record(owner, types.NS, { target: host }, ttl)),
		additionals: [...hosts, ...strays].flatMap(({ host, addresses }) => addresses.map((address) => addressRecord(host, address))),
		...rest
	});
}

/** A resolver in between: recursion offered, no authority. */
export const hijacked = (query) => primingReply(query, { aa: false, ra: true });

export function createRootWorld({ seed = 1, hints = HINTS, ipv6, notice } = {}) {
	const clock = createClock();
	const random = createRandom({ seed });
	const exchange = createExchange({ clock });
	const store = createStore({ clock, size: 4_000_000 });
	let root;
	const servers = createServers({ clock, random, store, probe: (family) => root.probe(family) });
	const ask = createAsk({
		exchange,
		clock,
		random,
		servers,
		may: () => true,
		notice: notice ?? ((info, call) => root.notice(info, call)),
		gate: {
			shut: (family) => root.family.shut(family),
			held: (family) => root.family.held(family),
			settled: (family, options) => root.family.settled(family, options),
			unsent: (family) => root.family.unsent?.(family)
		}
	});
	/** How often each was called, so that a row can see a call that was never ended. */
	const count = { begin: 0, end: 0 };
	const counted = {
		begin: (options) => {
			count.begin++;
			return ask.begin(options);
		},
		end: (call) => {
			count.end++;
			ask.end(call);
		},
		one: ask.one
	};
	const cuts = createCuts({ ranges: createRanges({ list: [], own: [] }), clock, random });
	root = createRoot({ ask: counted, clock, random, store, cuts, hints, ipv6 });
	return { clock, random, exchange, store, servers, ask, root, count, call: (options = {}) => ask.begin({ lan: true, checking: true, ...options }) };
}

/** What every one of these addresses does. */
export function serveAll(world, addresses, fn) {
	for (const address of addresses) {
		world.exchange.udp.answer({ address, port: 53 }, fn);
		world.exchange.tcp.answer({ address, port: 53 }, fn);
	}
}
export const refuseAll = (world, addresses) => addresses.forEach((address) => world.exchange.refuse({ address, port: 53 }));
export const restoreAll = (world, addresses) => addresses.forEach((address) => world.exchange.fail({ address, port: 53 }, null));
export const silenceAll = (world, addresses) => addresses.forEach((address) => world.exchange.silent({ address, port: 53 }));

/** Whether a promise has settled and how, to be read after the clock has run. It never waits. */
export function watch(promise) {
	const state = { done: false, value: undefined, error: undefined, at: null };
	promise.then(
		(value) => Object.assign(state, { done: true, value }),
		(error) => Object.assign(state, { done: true, error })
	);
	return state;
}

export const askedAddresses = (world) => world.exchange.calls.map((call) => call.to.address);
/** Every question that went out as `name type`. */
export const questions = (world) =>
	world.exchange.calls.map((call) => {
		const [question] = decode(call.data).questions;
		return `${question.name} ${question.type}`;
	});
/** The distinct times at which something went out, from the call with index `from`. */
export const times = (world, from = 0) => [...new Set(world.exchange.calls.slice(from).map((call) => call.at))];
export const gaps = (list) => list.slice(1).map((at, i) => at - list[i]);
