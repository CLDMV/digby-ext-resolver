/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/zones.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A stand-in for the engine around the whole resolver: our own zones, a client inside and one outside, and the
 * `route`, `stop` and `address` the engine would give them. It follows `src/lib/engine/zone.mjs` of digby-ext-server at commit
 * 8c1f631 (`findZone`, `addressOf`, `serverAddresses`, `delegationRoute`, `stops`); E8 is `hiddenAt` as point 3 of the engine
 * brief S7d says it, which that commit doesn't have yet. Left out: views, wildcards, `aside`, held zones and the reserved list.
 *
 * A zone is `{ name, kind, hidden, disabled, failed, records | to | servers }`. `kind` is "hosted" (`records`: lines "owner TYPE value",
 * NS below the apex is a delegation), "stub" or "forward" (`to`), or "delegation" (`servers`: host names; it lies in the closest
 * hosted zone above it). `disabled` is "lan" or "all". `failed`: the engine couldn't load it, so it names no server. The public DNS is the tree of walking.mjs, and `private` servers are
 * zones of that same tree at private addresses.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createRandom } from "./random.mjs";
import { createTree } from "./tree.mjs";
import { settle } from "./asking.mjs";
import { wellFormed } from "./shape.mjs";
import { createResolve } from "../../src/lib/answer.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createBack } from "../../src/lib/back.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createForward } from "../../src/lib/forward.mjs";
import { createWalk } from "../../src/lib/iterate.mjs";
import { createWatch } from "../../src/lib/watch.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";
import { createWhere } from "../../src/lib/where.mjs";
import { walls } from "./walls.mjs";

export const types = wire.constants.type();
const { domain } = wire;
const fold = (name) => domain.canonical(name).toLowerCase();
const at = (name, zone) => zone === "." || domain.within(name, zone);

/** The engine's zones, asked as `zone.mjs` asks them. */
export function createEngine(zones) {
	const all = zones.map((zone) => ({
		hidden: false,
		disabled: null,
		...zone,
		name: fold(zone.name),
		records: (zone.records ?? []).map((line) => {
			const [owner, type, value] = line.split(/\s+/);
			return { name: domain.canonical(owner, fold(zone.name)).toLowerCase(), type, value: type === "NS" || type === "CNAME" ? fold(value) : value };
		})
	}));
	const stored = all.filter((zone) => zone.kind !== "delegation").sort((a, b) => domain.count(b.name) - domain.count(a.name));

	function findZone(name, lan) {
		for (const zone of stored) {
			if (!at(name, zone.name)) continue;
			if (zone.disabled !== null) {
				if (lan || zone.disabled === "all") return { ...zone, closed: "disabled" };
			} else if (lan || !zone.hidden) return zone.failed ? { ...zone, closed: "failed" } : zone;
		}
		return null;
	}

	function hiddenAt(name) {
		for (const zone of stored) {
			if (!at(name, zone.name)) continue;
			if (zone.disabled === null) return zone.hidden;
			if (zone.disabled === "lan") return true;
		}
		return false;
	}

	const addressesAt = (zone, name) => zone.records.filter((each) => each.name === name && (each.type === "A" || each.type === "AAAA")).map((each) => each.value);

	function serverAddresses(lan, target) {
		const zone = findZone(target, lan);
		if (zone === null || zone.closed || zone.kind !== "hosted") return [];
		return addressesAt(zone, target);
	}

	/** The cut of a delegation in a hosted zone at or above a name, the one nearest the apex, or null. */
	function cutAt(zone, name) {
		const listed = all
			.filter((each) => each.kind === "delegation" && domain.within(each.name, zone.name) && at(name, each.name))
			.map((each) => ({ name: each.name, servers: each.servers.map(fold) }));
		const written = zone.records
			.filter((each) => each.type === "NS" && each.name !== zone.name && at(name, each.name))
			.map((each) => ({ name: each.name, servers: zone.records.filter((other) => other.type === "NS" && other.name === each.name).map((other) => other.value) }));
		return [...listed, ...written].sort((a, b) => domain.count(a.name) - domain.count(b.name))[0] ?? null;
	}

	function delegationRoute(lan, cut) {
		const servers = cut.servers.map((name) => ({ name, addresses: serverAddresses(lan, name) }));
		const named = servers
			.map((server) => `${server.name}=${[...server.addresses].sort().join(",")}`)
			.sort()
			.join(";");
		return { kind: "delegation", id: `cut#${cut.name}#${named}`, zone: cut.name, servers };
	}

	const routeOf = (zone) => ({ kind: zone.kind, id: `${zone.kind}#${zone.name}#${zone.to.join(",")}`, zone: zone.name, to: [...zone.to] });

	function address(lan, host, from) {
		const name = fold(host);
		if (from?.kind === "hidden" && !lan) return hiddenAt(name) ? { addresses: [] } : null;
		const zone = findZone(name, lan);
		if (zone === null) {
			if (!lan && hiddenAt(name)) return from === null || from === undefined ? null : { addresses: [] };
			return null;
		}
		if (from?.kind === "delegation" && at(name, from.zone) && !at(zone.name, from.zone)) return null;
		if (zone.closed) return { addresses: [] };
		if (zone.kind === "forward" || zone.kind === "stub") return { route: routeOf(zone) };
		const cut = cutAt(zone, name);
		if (cut !== null) return { route: delegationRoute(lan, cut) };
		return { addresses: addressesAt(zone, name) };
	}

	function stops(name, { lan, route = null, type }) {
		const target = fold(name);
		if (type === types.DS && route !== null && route.zone === target) return true;
		const found = findZone(target, lan);
		if (found === null) return false;
		if (route !== null && (route.kind === "forward" || route.kind === "stub") && found.name === route.zone) return false;
		if (route !== null && route.kind === "delegation" && at(target, route.zone) && !at(found.name, route.zone)) return false;
		return true;
	}

	/** The route the engine gives a question: a route object, null for the public DNS, or "engine" when it answers by itself. */
	function route(lan, name) {
		const folded = fold(name);
		const zone = findZone(folded, lan);
		if (zone === null) return null;
		if (zone.closed) return "engine";
		if (zone.kind === "forward" || zone.kind === "stub") return routeOf(zone);
		const cut = cutAt(zone, folded);
		return cut === null ? "engine" : delegationRoute(lan, cut);
	}

	return { findZone, hiddenAt, address, stops, route };
}

export const PUBLIC = Object.freeze({ ROOT: "198.51.100.1", NET: "198.51.100.2", ORG: "198.51.100.3", COM: "198.51.100.4" });
export const OURS = "10.0.10.11";

/** The root and net., org. and com., with the lines a row adds to each. `more` are further zones of the tree. */
export function publicDns({ root = "", net = "", org = "", com = "", more = {} } = {}) {
	const names = ["net", "org", "com"];
	return {
		".": { at: PUBLIC.ROOT, zone: [...names.map((name) => `${name}. NS a.nic.${name}.\na.nic.${name}. A ${PUBLIC[name.toUpperCase()]}`), root].join("\n") },
		"net.": { at: PUBLIC.NET, zone: net },
		"org.": { at: PUBLIC.ORG, zone: org },
		"com.": { at: PUBLIC.COM, zone: com },
		...more
	};
}

/**
 * The whole resolver in front of the stand-in engine.
 * @param {object} options `zones` of the engine, `tree` the servers (walking.mjs), `list` and `networks` for ranges, `own` for
 *   `where.own.set` (null: it is never called), `seed`, `servers` options of createTree, `watching` for watch.mjs and back.mjs,
 *   `forwarders` what `forward.set` gets ("unset": it is never called), `intercepted` what the root says of itself
 */
export function createSite({ zones = [], tree = publicDns(), list = ["10.0.0.0/8"], networks = [], own, seed = 1, servers: treeOptions = {}, watching = false, forwarders, intercepted = false } = {}) {
	const clock = createClock();
	const { exchange } = createTree(tree, { clock, ...treeOptions });
	const random = createRandom({ seed });
	const real = createStore({ clock, size: 8_000_000 });
	// One side instead of two, when a row takes that wall down.
	const store = { ...real, for: (lan, options) => real.for(walls.sides ? true : lan, options) };
	const servers = createServers({ clock, random, store, marked: (server) => back?.has(server.address, server.port) === true });
	const ranges = createRanges({ list, own: networks });
	let walk;
	let watch;
	let back;
	const forward = forwarders === undefined ? undefined : createForward({ ranges, own: { has: (server) => where.own.has(server) } });
	const where = createWhere({
		ranges,
		forward,
		question: (call) => walk.question(call),
		asks: (server, address) => back?.asks(server, address) === true
	});
	if (own !== null) where.own.set(own ?? { listeners: [{ address: OURS, port: 53 }], outside: [], interfaces: [OURS] });
	const later = (target, names) => Object.fromEntries(names.map((name) => [name, (...args) => target()[name](...args)]));
	const hooks = watching && {
		watch: later(() => watch, ["asked", "silent", "spoke", "passed"]),
		back: later(() => back, ["sent"])
	};
	const ask = createAsk({ exchange, clock, random, servers, may: where.may, ...hooks });
	if (watching) {
		watch = createWatch({ ask, clock, servers, own: where.own, random, listed: forward?.has });
		back = createBack({ clock, random, ask, own: where.own });
	}
	const cuts = createCuts({ ranges, clock, random });
	const addresses = [tree["."].at].flat();
	const hosts = addresses.map((address, i) => `${String.fromCharCode(97 + i)}.root-servers.net.`);
	const rootCut = {
		zone: ".",
		names: hosts.map((host) => ({ host, from: null })),
		glue: addresses.map((address, i) => ({ host: hosts[i], address, origin: "public" })),
		ds: null,
		whole: false
	};
	if (forwarders !== undefined && forwarders !== "unset") forward.set(forwarders);
	/** How often a walk asked for the root. */
	const readies = [];
	const root = {
		ready: async () => {
			readies.push(clock.now());
			return rootCut;
		},
		status: () => ({ intercepted })
	};
	walk = createWalk({ ask, cuts, ranges, root, clock, random, store, where });
	const engine = createEngine(zones);
	const resolve = createResolve({ walk, start: where.start, hidden: where.hidden, clock });
	/** Every `address` question the engine was asked, as "host kind". */
	const questions = [];

	/** The options of a question, as the engine gives them to a client inside or outside. */
	function optionsFor(client, name, { type = "A", route, isolated = false, wanted = false, unchecked = false, stop, address, asker } = {}) {
		const lan = client === "inside";
		const way = route !== undefined ? route : engine.route(lan, name);
		const code = types[type];
		return {
			lan,
			view: lan ? "home" : "stranger",
			route: way,
			isolated,
			...(asker !== undefined && { asker }),
			dnssec: { wanted, unchecked },
			stop: stop ?? ((each) => engine.stops(each, { lan, route: way, type: code })),
			address:
				address ??
				((host, from) => {
					questions.push(`${host} ${from === null || from === undefined ? from : from.kind}`);
					return engine.address(lan, host, from);
				})
		};
	}

	/** One question to its end: `{ value }` or `{ error }`. */
	async function question(name, { client = "inside", type = "A", ...more } = {}) {
		const asked = { name, type: types[type], class: 1 };
		const out = await settle(site, resolve(asked, optionsFor(client, name, { type, ...more })));
		if (out.value !== undefined && !wellFormed(out.value, asked)) throw new Error(`the answer for ${name} is not well formed`);
		return out;
	}

	const site = { clock, exchange, store: real, servers, ranges, where, forward, readies, ask, watch, back, cuts, walk, engine, resolve, optionsFor, question, questions };
	return site;
}

/** Every exchange in order, as "address name TYPE", with the port when it isn't 53. */
export const asked = (site) =>
	site.exchange.calls.map((call) => {
		const { name, type } = wire.decode(call.data).questions[0];
		const port = call.to.port === 53 ? "" : `:${call.to.port}`;
		return `${call.to.address}${port} ${name.toLowerCase()} ${wire.type.mnemonic(type)}`;
	});

/** What was asked since `from` exchanges. */
export const since = (site, from) => asked(site).slice(from);

/** The entries of the store but for the health notes of servers, as "side kind key origin", sorted. */
export const kept = (site) =>
	site.store
		.entries()
		.filter((entry) => entry.kind !== "server")
		.map((entry) => `${entry.side} ${entry.kind} ${Array.isArray(entry.key) ? entry.key.join(" ") : entry.key} ${entry.origin}`)
		.sort();

/** Every entry of the store that has `text` anywhere in it, health notes too. */
export const holding = (site, text) => site.store.entries().filter((entry) => JSON.stringify(entry).toLowerCase().includes(text));

/** What an answer gives: the addresses, or the code of the rejection. */
export const got = (out) =>
	out.error !== undefined ? out.error.code : out.value.answers.filter((record) => record.data.address).map((record) => record.data.address);
