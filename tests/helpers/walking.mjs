/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/walking.mjs
 *	@Date: 2026-12-24T03:51:23-08:00 (1798113083)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T03:51:23-08:00 (1798113083)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A world for the rows about walking: a tree of name servers from zone texts with the real codec, store, servers,
 * ask, ranges and cuts around the walk. The root is a stand-in with the two calls the walk makes (`ready` and `status`): its
 * servers are the addresses of the tree's ".", its names a.root-servers.net. and so on.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createRandom } from "./random.mjs";
import { createTree } from "./tree.mjs";
import { settle } from "./asking.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createWalk } from "../../src/lib/iterate.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";

export const types = wire.constants.type();
export const nothing = () => null;

export function createWorld(zones, { seed = 1, may = () => true, list, own = [], tree = {} } = {}) {
	const clock = createClock();
	const { exchange } = createTree(zones, { clock, ...tree });
	const random = createRandom({ seed });
	const store = createStore({ clock, size: 8_000_000 });
	const servers = createServers({ clock, random, store });
	const ask = createAsk({ exchange, clock, random, servers, may });
	const ranges = createRanges({ list, own });
	const cuts = createCuts({ ranges, clock, random });
	const addresses = [zones["."].at].flat();
	const hosts = addresses.map((address, i) => `${String.fromCharCode(97 + i)}.root-servers.net.`);
	const rootCut = {
		zone: ".",
		names: hosts.map((host) => ({ host, from: null })),
		glue: addresses.map((address, i) => ({ host: hosts[i], address, origin: "public" })),
		ds: null,
		whole: false
	};
	const rootState = { intercepted: false };
	const root = { ready: async () => rootCut, status: () => rootState };
	const walk = createWalk({ ask, cuts, ranges, root, clock, random, store });
	return { clock, exchange, random, store, servers, ask, ranges, cuts, root, rootState, walk };
}

/** One `find` in a call of its own, run to its end: `{ value }` or `{ error }`. */
export const look = (world, name, { type = "A", start, accept, address = nothing, ...options } = {}) =>
	settle(
		world,
		world.walk.run({ lan: true, address, ...options }, (call) => world.walk.find(call, { name, type: types[type], start, accept }))
	);

/** The question of a packet, its name in small letters. */
export const qname = (query) => wire.decode(query).questions[0].name.toLowerCase();
const qtype = (query) => wire.type.mnemonic(wire.decode(query).questions[0].type);

/** Every exchange in order, as "address name TYPE". */
export const asked = (world) => world.exchange.calls.map((call) => `${call.to.address} ${qname(call.data)} ${qtype(call.data)}`);

/** The addresses in an answer. */
export const answered = (out) => out?.value?.reply.message.answers.filter((each) => each.data.address).map((each) => each.data.address);

/** A reply to the question in `query`, with every section. */
export function respond(query, { rcode = 0, aa = true, answers = [], authorities = [], additionals = [] } = {}) {
	const question = wire.decode(query);
	return wire.encode({
		id: question.id,
		flags: { qr: true, aa, rd: question.flags.rd },
		rcode,
		questions: question.questions,
		answers,
		authorities,
		additionals,
		edns: question.edns === null ? null : { udpSize: 1232, version: 0, dnssecOk: question.edns.dnssecOk, options: [] }
	});
}

/** A configured route as a walk's start: one server for the zone. */
export function route(address, zone, { kind = "stub", id = "a" } = {}) {
	const from = { kind, zone };
	const origin = `route#${id}`;
	return { zone, list: [{ address, port: 53, origin, route: kind, from }], origin, from };
}

/** The entries of one kind, as "key origin". */
export const kept = (world, kind) =>
	world.store
		.entries()
		.filter((entry) => entry.kind === kind)
		.map((entry) => `${Array.isArray(entry.key) ? entry.key.join(" ") : entry.key} ${entry.origin}`)
		.sort();

/** The root, net. and example.net., each with one server: what most rows start from. `more` adds lines to a zone. */
export const basic = ({ root = "", net = "", example = "" } = {}) => ({
	".": { at: "198.51.100.1", zone: `net. NS a.nic.net.\na.nic.net. A 198.51.100.2\n${root}` },
	"net.": { at: "198.51.100.2", zone: `example.net. NS ns1.example.net.\nns1.example.net. A 203.0.113.5\n${net}` },
	"example.net.": { at: "203.0.113.5", zone: `www A 203.0.113.80\n${example}` }
});
