/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/forwarding.mjs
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
 * @fileoverview A stand-in for a forwarder: a server that looks names up, lives, dies, loses its internet, refuses, or asks Digby
 * back, as a row says. Over watching.mjs or zones.mjs: both give an exchange.
 */

import { wire } from "./codec.mjs";
import { qname, respond } from "./walking.mjs";
import { reasked, types } from "./watching.mjs";

/** What a check of a global forwarder asks, and a test name that goes to one. */
export const CHECK = /^[0-9a-f]{32}\.com\.$/;
export const TEST = /^[0-9a-f]{32}\.invalid\.$/;

const record = (name, type, value) => ({
	name,
	type: types[type],
	class: 1,
	ttl: 300,
	data: type === "CNAME" ? { target: value } : { address: value }
});

/**
 * A forwarder at an address of `on.exchange`. What a row may set:
 * `up` false: silent to everything. `internet` "silent" or "servfail": that to every name it doesn't know itself. `home` the names it
 * knows itself. `dead` names it is silent about, `broken` names it says SERVFAIL to, `refused` names it says REFUSED to, `garbled`
 * names whose reply can't be read. `checks` "ignore" or "refused". `asks`: what it doesn't know itself it asks Digby (`on.back`),
 * with an id of its own. `relays`: an address it sends Digby the very packet from. `local`: it answers names below `invalid.` itself.
 * `nodata` names it says have nothing, with a SOA.
 * `records`: name to lines [type, value, owner], the owner the name unless said; every other name has the address 203.0.113.80.
 * The root's SOA it always has, as one that keeps answers does.
 */
export function forwarder(on, address, { port = 53, records = {} } = {}) {
	const state = {
		up: true,
		internet: "on",
		checks: "as",
		asks: false,
		relays: null,
		local: false,
		nodata: new Set(),
		home: new Set(),
		dead: new Set(),
		broken: new Set(),
		refused: new Set(),
		garbled: new Set()
	};
	const soa = (name) => {
		const data = { mname: "ns.example.net.", rname: "hostmaster.example.net.", serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: 300 };
		return { name, type: types.SOA, class: 1, ttl: 300, data };
	};
	const answer = (query, name, type) => {
		if (state.nodata.has(name)) return respond(query, { aa: false, authorities: [soa(name)] });
		if (CHECK.test(name) || TEST.test(name)) return respond(query, { rcode: 3 });
		const lines = records[name] ?? [["A", "203.0.113.80"]];
		const answers = lines
			.filter(([kind]) => kind === "CNAME" || types[kind] === type)
			.map(([kind, value, owner = name]) => record(owner, kind, value));
		return respond(query, { aa: false, answers });
	};
	const reply = (query) => {
		if (!state.up) return null;
		const name = qname(query);
		const { type } = wire.decode(query).questions[0];
		if (name === "." && type === types.SOA) return respond(query);
		if (state.home.has(name)) return answer(query, name, type);
		if (state.local && TEST.test(name)) return respond(query, { rcode: 3 });
		if (state.asks) return on.back.arrived(reasked(query), { address }) === "back" ? respond(query, { rcode: 2 }) : null;
		if (state.relays !== null) return on.back.arrived(query, { address: state.relays }) === "back" ? respond(query, { rcode: 2 }) : null;
		if (state.dead.has(name)) return null;
		if (state.broken.has(name)) return respond(query, { rcode: 2 });
		if (state.refused.has(name)) return respond(query, { rcode: 5 });
		if (CHECK.test(name) && state.checks === "ignore") return null;
		if (CHECK.test(name) && state.checks === "refused") return respond(query, { rcode: 5 });
		if (state.internet === "silent") return null;
		if (state.internet === "servfail") return respond(query, { rcode: 2 });
		if (state.garbled.has(name)) return answer(query, name, type).slice(0, -3);
		return answer(query, name, type);
	};
	on.exchange.udp.answer({ address, port }, reply);
	on.exchange.tcp.answer({ address, port }, reply);
	return state;
}

const named = (call) => qname(call.data);
/** Is it a client's name? Not a check and not a test name, of either kind of server. */
const clients = (call) => !/^[0-9a-f]{32}\./.test(named(call)) && (named(call) === "." || wire.decode(call.data).questions[0].type !== types.SOA);

/** The exchanges that are checks of a global forwarder. */
export const checksOf = (on, address) =>
	on.exchange.calls.filter((call) => CHECK.test(named(call)) && (address === undefined || call.to.address === address));

/** The exchanges with a client's name (a copy of one too), from the `from`th exchange on. */
export const clientsOf = (on, from = 0) => on.exchange.calls.slice(from).filter(clients);

/** "address name" of each of them. */
export const reached = (on, from = 0) => clientsOf(on, from).map((call) => `${call.to.address} ${named(call)}`);
