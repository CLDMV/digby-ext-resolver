/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/watching.mjs
 *	@Date: 2026-12-25T14:00:00-08:00 (1798236000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T14:00:00-08:00 (1798236000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview For the rows about checks and about questions that come back: a rig that asks servers of a route through the real
 * ask, servers, where, watch and back over the stand-in exchange and clock, servers that live, die and ask back as a row says, and the
 * ways to read what went out. Test names are shown as "*".
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";
import { createRandom } from "./random.mjs";
import { qname, respond } from "./walking.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createBack } from "../../src/lib/back.mjs";
import { createForward } from "../../src/lib/forward.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";
import { createWatch } from "../../src/lib/watch.mjs";
import { createWhere } from "../../src/lib/where.mjs";

export const types = wire.constants.type();
export const OURS = "10.0.10.11";
export const ZONE = "corp.example.net.";
export const ANSWER = "203.0.113.80";

/** A server of a route. */
export const route = (address, { zone = ZONE, kind = "stub", id = "a", port = 53 } = {}) => ({
	address,
	port,
	origin: `route#${id}`,
	route: kind,
	from: { kind, zone, id }
});

/** A server of the internet. */
export const internet = (address) => ({ address, port: 53, origin: "public", route: null });

/**
 * @param {object} [options] `may(question, server, call, real)` in place of where's, `clockOfWatch` another clock for the checks
 *   alone (its timers), `listen` for `own.set`, `forwarders` the list of the global ones
 */
export function createRig({ seed = 1, may, clockOfWatch, listen, forwarders } = {}) {
	const clock = createClock();
	const random = createRandom({ seed });
	const exchange = createExchange({ clock });
	const store = createStore({ clock, size: 4_000_000 });
	const servers = createServers({ clock, random, store, marked: (server) => back.has(server.address, server.port) });
	let watch;
	let back;
	/** The `address` of a call, for `may`: what walk.question is in use. */
	const asking = new WeakMap();
	const ranges = createRanges({ list: ["10.0.0.0/8"] });
	const forward = forwarders === undefined ? undefined : createForward({ ranges, own: { has: (server) => where.own.has(server) } });
	const where = createWhere({
		ranges,
		forward,
		question: (call) => asking.get(call),
		asks: (server, address) => back.asks(server, address)
	});
	where.own.set(listen ?? { listeners: [{ address: OURS, port: 53 }], outside: [], interfaces: [OURS] });
	const ask = createAsk({
		exchange,
		clock,
		random,
		servers,
		may: may === undefined ? where.may : (question, server, call) => may(question, server, call, where.may),
		watch: {
			asked: (...args) => watch.asked(...args),
			silent: (...args) => watch.silent(...args),
			spoke: (...args) => watch.spoke(...args),
			passed: (...args) => watch.passed(...args)
		},
		back: { sent: (...args) => back.sent(...args) }
	});
	forward?.set({ mode: "forward", to: forwarders });
	watch = createWatch({ ask, clock: clockOfWatch?.(clock) ?? clock, servers, own: where.own, random, listed: forward?.has });
	back = createBack({ clock, random, ask, own: where.own });
	return { clock, random, exchange, store, servers, where, forward, ask, watch, back, asking };
}

/**
 * One question to the servers of a zone. `done` is null until it has ended, then `{ value | error, took }`; `call` is the call.
 * @param {object} rig
 * @param {object[]} list
 */
export function question(rig, list, name, { type = types.A, lan = true, isolated = false, deadline, zone = list[0].from?.zone ?? "." } = {}) {
	const start = rig.clock.now();
	const call = rig.ask.begin({ lan, isolated, ...(deadline !== undefined && { deadline: start + deadline }) });
	// Nothing is hidden. A client outside needs an `address` that says so.
	rig.asking.set(call, () => null);
	const asked = { call, done: null };
	const ended = (out) => {
		rig.ask.end(call);
		asked.done = { ...out, took: rig.clock.now() - start };
		return asked.done;
	};
	asked.promise = rig.ask.cut(call, { name, type, list, cut: zone, origin: list[0].origin }).then(
		(value) => ended({ value }),
		(error) => ended({ error })
	);
	return asked;
}

/** Run to a moment of the test clock. */
export const until = (rig, at) => rig.clock.run(at - rig.clock.now());

/** A question run to its end on the test clock. */
export async function settled(rig, asked) {
	await rig.clock.run(0);
	while (asked.done === null) await rig.clock.run(10);
	return asked.done;
}

/**
 * A server at an address: `state.up`, `state.checks` (answers SOA), `state.dead` (names it stays silent about), `state.refuse` (REFUSED
 * to SOA). `state.back(name, query, address)` handles a query of a router that asks Digby: it returns a reply, null for silence, or
 * undefined to answer itself.
 */
export function serve(rig, address, { port = 53, answer = ANSWER } = {}) {
	const state = { up: true, checks: true, refuse: false, dead: new Set(), back: null };
	const reply = (query) => {
		if (!state.up) return null;
		const name = qname(query);
		const type = wire.decode(query).questions[0].type;
		if (type === types.SOA) return state.checks ? respond(query, { rcode: state.refuse ? 5 : 0 }) : null;
		if (state.dead.has(name)) return null;
		const own = state.back?.(name, query, address);
		if (own !== undefined) return own;
		return respond(query, { answers: type === types.A ? [{ name, type, class: 1, ttl: 300, data: { address: answer } }] : [] });
	};
	rig.exchange.udp.answer({ address, port }, reply);
	rig.exchange.tcp.answer({ address, port }, reply);
	return state;
}

export const HEX = /^[0-9a-f]{32}\./;
/** "address name TYPE" for every exchange, a test name's digits as "*". */
export const sent = (rig, from = 0) =>
	rig.exchange.calls.slice(from).map((call) => {
		const { name, type } = wire.decode(call.data).questions[0];
		const port = call.to.port === 53 ? "" : `:${call.to.port}`;
		return `${call.to.address}${port} ${name.toLowerCase().replace(HEX, "*.")} ${wire.type.mnemonic(type)}`;
	});

/** The exchanges that are checks (SOA), to one address when given. */
export const checks = (rig, address) =>
	rig.exchange.calls.filter((call) => wire.decode(call.data).questions[0].type === types.SOA && (address === undefined || call.to.address === address));

/** The exchanges with a test name. */
export const tests = (rig, address) =>
	rig.exchange.calls.filter((call) => HEX.test(wire.decode(call.data).questions[0].name.toLowerCase()) && (address === undefined || call.to.address === address));

/** The exchanges that are neither: a client's question, or a copy of one. */
export const questions = (rig, address) => {
	const special = new Set([...checks(rig), ...tests(rig)]);
	return rig.exchange.calls.filter((call) => !special.has(call) && (address === undefined || call.to.address === address));
};

/** The state of a server, or undefined. */
export const stateOf = (rig, address) => rig.watch.status().find((each) => each.address === address);

/** A query as a router sends it: the question of `query` under an id of its own, or `id`. */
export const reasked = (query, id) => {
	const copy = new Uint8Array(query);
	const value = id ?? (((copy[0] << 8) | copy[1]) ^ 0x5555);
	copy[0] = value >> 8;
	copy[1] = value & 0xff;
	return copy;
};

/** A query for a name, as a client or a router sends one. */
export const queryFor = (name, { id = 7, type = types.A } = {}) =>
	wire.encode({ id, flags: { rd: true }, questions: [{ name, type, class: 1 }], edns: null });

/** A router that asks Digby (at `rig.back`) for whatever `knows` doesn't name, with an id of its own. */
export function routerAsks(rig, state, address, knows = []) {
	const log = [];
	state.back = (name, query) => {
		if (knows.includes(name)) return undefined;
		const result = rig.back.arrived(reasked(query), { address });
		log.push({ name, result });
		return result === "back" ? respond(query, { rcode: 2 }) : null;
	};
	return log;
}
