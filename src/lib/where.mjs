/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/where.mjs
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
 * @fileoverview Where a question may go (design 7 and 8.3). Four questions, each answered here and nowhere else: is this address
 * Digby itself (`own.has`), where does a walk begin and over which servers of a route (`start`), may this client know this name
 * (`hidden`), and may this name go to this server (`may`, asked before every packet).
 *
 * A server that is known to ask Digby back (back.mjs) is not sent a question that came from its own address.
 *
 * Where a walk without a route begins is said here too (`world`): at the root, or at the forwarders that take every name
 * (forward.mjs).
 *
 * The strict side counts: what can't be decided goes nowhere. No message names a rule or an address.
 */

import { rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";
import { globalAt } from "./servers.mjs";

const PORT = 53;
/** An address without its zone (`%eth0`). */
export const unzoned = (text) => String(text).split("%")[0];

/** The octets of an address for comparing: the zone taken off, `::ffff:` read as the IPv4 address. null for what is no address. */
function octetsOf(text) {
	if (typeof text !== "string") return null;
	const { octets, inner } = wire().address;
	const given = octets(unzoned(text));
	if (given === null || given.length === 4) return given;
	const carried = inner(given);
	return carried?.form === "mapped" ? carried.octets : given;
}

/**
 * One form of an address for comparing, as `own.has` compares them.
 * @returns {string | null} null: it is no address
 */
export function addressKey(text) {
	const octets = octetsOf(text);
	return octets === null ? null : octets.join(".");
}

/** A port there is. */
export const isPort = (port) => Number.isInteger(port) && port >= 1 && port <= 65535;

/**
 * One server of a forward or stub zone: `address`, `address:port` or `[v6]:port`.
 * @returns {{ address: string, port: number } | null} null: it can't be read
 */
function endpoint(text) {
	if (typeof text !== "string") return null;
	let address = text;
	let port = PORT;
	const bracket = /^\[([^\]]*)\](?::([0-9]{1,5}))?$/.exec(text);
	if (bracket !== null) {
		if (!bracket[1].includes(":")) return null;
		address = bracket[1];
		port = Number(bracket[2] ?? PORT);
	} else {
		const parts = text.split(":");
		if (parts.length === 2) {
			if (!/^[0-9]{1,5}$/.test(parts[1])) return null;
			address = parts[0];
			port = Number(parts[1]);
		}
	}
	return isPort(port) && octetsOf(address) !== null ? { address, port } : null;
}

/** A value that may be a rejected promise mustn't end the process. */
function quiet(value) {
	if (typeof value?.then === "function") value.then(undefined, () => {});
	return value;
}

/**
 * @param {{ ranges: object, question: (call: object) => Function | undefined }} options `ranges` from ranges.mjs. `question` gives
 *   the guarded `address` of a call: `walk.question`. `asks(server, address)` says whether a query from that address comes from that
 *   server, which is known to ask Digby back: `back.asks`. `forward` from forward.mjs; without it everything begins at the root.
 *   `kept(name)`: does this name stay in the house, and go to no server without a route (`homes.holds`)? Without it none does
 */
export function createWhere({ ranges, question, asks = () => false, forward, kept = () => false }) {
	/** Digby's own addresses, as `own.set` gave them; null before the first time. */
	let mine = null;
	/** How often each rule said no, what couldn't be read, and the names `hidden` stopped. */
	const rules = { unready: 0, route: 0, target: 0, loop: 0, hidden: 0, zone: 0, never: 0, outside: 0 };
	const unread = { route: 0, own: 0 };
	const stoppedNames = [];
	/** For the `address` of one call: what it said about each name. */
	const memos = new WeakMap();
	/** For the `address` of one call: the address its question came from. */
	const askers = new WeakMap();
	/** For the `address` of one call: the zones of the routes it has begun a walk at, each with the `above` of its start. */
	const begun = new WeakMap();
	/** The checks and test names of our own. */
	const ourCalls = new WeakSet();
	/** The entries of `own` that `add` made, the oldest first: a stranger can cause them, so there are only so many. */
	const added = new Set();

	function count(rule, isolated) {
		if (!isolated) rules[rule]++;
	}

	/** An address and port as `exact` holds them, or null. */
	function exactly({ address, port = PORT }) {
		const octets = octetsOf(address);
		return mine === null || octets === null || !isPort(port) ? null : `${octets.join(".")} ${port}`;
	}

	const own = Object.freeze({
		/** Whole, each time. An entry that can't be read is left out and counted. */
		set({ listeners, outside, interfaces }) {
			if (![listeners, outside, interfaces].every(Array.isArray)) throw new TypeError("where.own.set: listeners, outside, interfaces are lists");
			const next = { exact: new Set(), any: new Set(), outside: new Set(), interfaces: new Set() };
			let bad = 0;
			for (const each of interfaces) {
				const octets = octetsOf(each);
				if (octets === null) bad++;
				else next.interfaces.add(octets.join("."));
			}
			for (const each of listeners) {
				const octets = octetsOf(each?.address);
				if (octets === null || !isPort(each.port)) bad++;
				else if (octets.every((octet) => octet === 0)) next.any.add(`${octets.length} ${each.port}`);
				else next.exact.add(`${octets.join(".")} ${each.port}`);
			}
			for (const each of outside) {
				const octets = octetsOf(each);
				if (octets === null) bad++;
				else next.outside.add(octets.join("."));
			}
			unread.own = bad;
			mine = next;
			added.clear();
		},

		/** One more address of our own, kept until the next `set`. */
		add(server) {
			const key = exactly(server);
			if (key === null || mine.exact.has(key)) return;
			if (added.size >= limits.back.names) {
				const [oldest] = added;
				added.delete(oldest);
				mine.exact.delete(oldest);
			}
			added.add(key);
			mine.exact.add(key);
		},

		/** It wasn't ours after all. What `set` gave stays. */
		drop(server) {
			const key = exactly(server);
			if (added.delete(key)) mine.exact.delete(key);
		},

		/**
		 * This call is a check or a test name of ours: it holds nothing of a client's, so `may` doesn't ask who it is for. For
		 * watch.mjs and back.mjs, right after `begin`, and nobody else.
		 */
		call(call) {
			ourCalls.add(call);
		},

		/** @param {{ address: string, port?: number }} server */
		has({ address, port = PORT }) {
			const octets = octetsOf(address);
			if (mine === null || octets === null) return false;
			const text = octets.join(".");
			if (mine.exact.has(`${text} ${port}`)) return true;
			if (port === PORT && mine.outside.has(text)) return true;
			if (!mine.any.has(`${octets.length} ${port}`)) return false;
			// A listener on every address: the machine's interfaces and its loopback.
			const loopback = octets.length === 4 ? octets[0] === 127 : octets.every((octet, i) => octet === (i === 15 ? 1 : 0));
			return loopback || mine.interfaces.has(text);
		}
	});

	/**
	 * May this client not know the name? Asked of `address` once for each name of a call. Only `null` is no.
	 * @param {Function} address the call's
	 */
	function concealed(name, address, isolated) {
		if (typeof address !== "function") return true;
		let memo = memos.get(address);
		if (memo === undefined) memos.set(address, (memo = new Map()));
		const folded = fold(name);
		const key = wire().domain.key(folded);
		let answer = memo.get(key);
		if (answer !== undefined) return answer;
		try {
			answer = quiet(address(folded, { kind: "hidden" })) !== null;
		} catch {
			answer = true;
		}
		memo.set(key, answer);
		if (answer && !isolated) {
			rules.hidden++;
			stoppedNames.push(folded);
			if (stoppedNames.length > limits.hidden.list) stoppedNames.shift();
		}
		return answer;
	}

	/** May the client of these options not be told of this name, nor anything be asked about it for them? */
	function hidden(name, options) {
		return options.lan !== true && concealed(name, options.address, options.isolated);
	}

	/**
	 * How good an address is for the servers of one route (design 7.2): 0 is public, 1 is refused by the list or the machine's networks
	 * only, 2 is private. Inside all are equal. null: nobody is there.
	 */
	function rank(server, lan) {
		const why = ranges.refused(unzoned(server.address), { lan });
		if (why === "never") return null;
		if (lan === true || why === null) return 0;
		return why === "private" ? 2 : 1;
	}

	/** The addresses our own zones give for a name server that the route lists by name only. []: Digby doesn't know them by itself. */
	function known(host, route, address) {
		try {
			const addresses = quiet(address(host, route))?.addresses;
			return Array.isArray(addresses) && addresses.every((each) => octetsOf(each) !== null) ? addresses : [];
		} catch {
			return [];
		}
	}

	/**
	 * What a route lists: for each server its addresses, or its host name when it has none.
	 * @returns {{ parts: { host?: string, servers: object[] }[], bad: number, whole: boolean }} `bad` counts what can't be read. `whole`:
	 *   nothing was left unread for being too much
	 */
	function listed(route, entry) {
		const delegated = route.kind === "delegation";
		const all = (delegated ? route.servers : route.to) ?? [];
		const parts = [];
		let whole = all.length <= limits.lookup.listed;
		let bad = 0;
		for (const each of all.slice(0, limits.lookup.listed)) {
			if (!delegated) {
				const at = endpoint(each);
				if (at === null) bad++;
				else parts.push({ servers: [entry(at.address, at.port)] });
				continue;
			}
			const given = each.addresses ?? [];
			if (given.length === 0) {
				parts.push({ host: fold(each.name), servers: [] });
				continue;
			}
			const taken = given.slice(0, 2 * limits.lookup.addresses);
			if (taken.length < given.length) whole = false;
			const able = taken.filter((address) => octetsOf(address) !== null);
			bad += taken.length - able.length;
			parts.push({ servers: able.map((address) => entry(address, PORT)) });
		}
		return { parts, bad, whole };
	}

	/** May this server be sent a question from `asker`: it isn't Digby itself, and doesn't ask us for what came from there. */
	const free = (server, asker) => !own.has(server) && !asks(server, asker);

	/**
	 * Nobody is left to ask. `takes` says which of the servers this client may be sent to at all.
	 * @throws `loop` when one was left out for being Digby or for asking this question, else `address`
	 */
	function refused(name, servers, takes, asker, isolated) {
		const ours = servers.length > 0 && servers.every((server) => own.has(server));
		const loop = ours || servers.some((server) => takes(server) && !own.has(server) && asks(server, asker));
		count(loop ? "loop" : "route", isolated);
		throw rejection(loop ? "loop" : "address", `${name} may not be asked`);
	}

	/**
	 * The start of a walk at a route: the first `lookup.names` of the servers this client may be sent to. For a client outside they are
	 * chosen here, once, from what Digby knows by itself: the best rank the whole route has, with Digby's own addresses counted. When
	 * anything about the route isn't known, that may be a public server, so only public ones are asked. `takes` says so of a server that
	 * is found later.
	 */
	function begin(name, route, { address, lan, isolated, asker = askers.get(address) }) {
		const origin = origins.route(route.id);
		const entry = (address, port) => ({ address, port, origin, route: route.kind, from: route });
		const { parts, bad, whole } = listed(route, entry);
		if (!isolated) unread.route += bad;
		const named = parts.filter((part) => part.host !== undefined);
		if (lan !== true) for (const part of named) part.servers = known(part.host, route, address).map((each) => entry(each, PORT));
		const servers = parts.flatMap((part) => part.servers);
		const all = whole && bad === 0 && parts.every((part) => part.servers.length > 0);
		const best = all ? Math.min(...servers.map((server) => rank(server, lan) ?? Infinity)) : 0;
		const takes = (server) => rank(server, lan) === best;
		const chosen = parts
			.map((part) => ({ ...part, taken: part.servers.filter((server) => takes(server) && free(server, asker)) }))
			.filter(({ host, servers: its, taken }) => taken.length > 0 || (host !== undefined && its.length === 0))
			.slice(0, limits.lookup.names);
		if (chosen.length === 0) refused(name, servers, takes, asker, isolated);
		const list = chosen.flatMap((part) => (part.host === undefined ? part.taken : []));
		const names = chosen
			.filter((part) => part.host !== undefined)
			.map(({ host, taken }) => {
				const addresses = taken.map((server) => server.address);
				return { host, from: route, given: addresses.length > 0 ? { addresses } : undefined };
			});
		// May the public parent be asked about this zone's DS (trust.mjs)? Never for a delegation: its parent is ours.
		const above = route.kind !== "delegation" && ["public", "signed"].includes(route.above) ? route.above : "none";
		const zone = fold(route.zone);
		if (typeof address === "function") {
			const zones = begun.get(address) ?? new Map();
			begun.set(address, zones);
			// A route that `address` gave carries no `above`, and takes nothing from what the call's own route says.
			if (above !== "none" || !zones.has(zone)) zones.set(zone, above);
		}
		return { zone, list, names, origin, from: route, takes: lan === true ? null : takes, above };
	}

	/**
	 * Is this name on the way of a route that the call has begun at? One in the route's zone is: `start` sends every such name over the
	 * route, so whoever is asked was named on that way. Where the public parent may be asked for the zone's DS, so are the names above
	 * the zone: checking needs their keys, and the zone's own name, which goes out then, holds them all. This goes by the walk and
	 * not by the server: who named a server says nothing about the walk it is asked in.
	 */
	function onRoute(name, address) {
		const { within } = wire().domain;
		return [...(begun.get(address) ?? [])].some(([zone, above]) => within(name, zone) || (above !== "none" && within(zone, name)));
	}

	/**
	 * Where a walk without a route begins: what goes to the public DNS. For iterate.mjs, once for each call.
	 * @param {{ name: string, address: Function, lan: boolean, isolated: boolean, asker?: string }} options the call's. `asker` only
	 *   where `start` hasn't been asked for this call
	 * @returns {object | null} null: at the root. Else a start at the forwarders this client may be sent to, in the administrator's
	 *   order. A client outside is sent to the public ones and to those marked `outside`, however few that leaves
	 * @throws `unready`, never the root in its place; `address` or `loop`
	 */
	function world({ name, address, lan, isolated, asker = askers.get(address) }) {
		const now = forward?.current();
		if (now === undefined || now.mode === "recursive") return null;
		if (now.mode !== "forward") {
			count("unready", isolated);
			throw rejection("unready", "the forwarders that are set up can't be used");
		}
		const servers = [];
		const taken = new Set();
		for (const each of now.servers) {
			const server = globalAt(each);
			servers.push(server);
			const best = rank(server, lan);
			if (best === 0 || (best !== null && each.outside)) taken.add(server);
		}
		const takes = (server) => taken.has(server);
		const list = servers.filter((server) => takes(server) && free(server, asker));
		if (list.length === 0) refused(name, servers, takes, asker, isolated);
		return { zone: ".", list, names: [], origin: "public", from: null, takes: null };
	}

	/** A walk that would begin without a route: not for a name that stays in the house (`kept`), before anything is asked. */
	function unrouted(name, apart) {
		if (kept(name)) throw rejection("address", `${name} may not be asked`);
		return { start: null, apart };
	}

	/**
	 * Where the walk for one name of a chain begins.
	 * @param {string} name
	 * @param {object} options the question's: `route`, `address`, `lan`, `isolated`
	 * @param {object | null | undefined} from the `from` of the reply that named a target; left out for the question's own name
	 * @returns {{ start: object | null, apart: boolean }} `apart`: the walk leaves the call's route
	 * @throws `unready`, `address` or `loop`
	 */
	function start(name, options, from) {
		const { route, isolated } = options;
		if (mine === null) {
			count("unready", isolated);
			throw rejection("unready", "Digby's own addresses aren't known yet");
		}
		// A lookup over a route has no `asker` of its own: it goes by that of the call, which `may` needs too.
		if (options.asker !== undefined && typeof options.address === "function") askers.set(options.address, options.asker);
		// Before the walk, or the names above a hidden one would be asked on the way to it.
		if (hidden(name, options)) throw rejection("address", `${name} may not be asked`);
		const routed = route !== null && route !== undefined;
		const first = from === undefined;
		if (first && !routed) return unrouted(name, false);
		if (routed && wire().domain.within(name, route.zone)) return { start: begin(name, route, options), apart: false };
		if (first) throw rejection("failed", `${name} is not below its route`);
		let given;
		try {
			given = quiet(options.address(fold(name), from));
		} catch {
			given = undefined;
		}
		if (given === null) return unrouted(name, routed);
		// What is ours and visible has ended at `stop`.
		count("target", isolated);
		throw rejection("address", `${name} may not be asked`);
	}

	/**
	 * May this question go to this server, now? Asked right before every packet.
	 * @param {{ name: string, type: number }} asked
	 * @param {{ address: string, port: number, origin: string, learnt?: string, route: string | null, from?: object | null }} server
	 * @param {object} call
	 * @returns {true | "may" | "loop"}
	 */
	function may(asked, server, call) {
		const outside = call.lan !== true;
		const no = (rule) => {
			count(rule, call.isolated);
			return rule === "loop" ? "loop" : "may";
		};
		const ours = ourCalls.has(call);
		const address = ours ? undefined : question(call);
		// A call that nobody knows. (`concealed` counts for itself.)
		if (outside && !ours && (address === undefined || concealed(asked.name, address, call.isolated))) return "may";
		// `start` has seen to this for every other call.
		if (ours && mine === null) return no("unready");
		if (own.has(server) || asks(server, askers.get(address))) return no("loop");
		if (server.route !== null && server.route !== undefined) {
			const zone = server.from?.zone ?? (server.route === "forward" ? "." : null);
			if (zone === null || !wire().domain.within(asked.name, zone)) return no("zone");
			return true;
		}
		// A name of the house goes to no server without a route: this catches what `start` never sees.
		if (!ours && kept(asked.name) && !onRoute(asked.name, address)) return "may";
		const why = ranges.refused(unzoned(server.address), { lan: call.lan });
		if (why === "never") return no("never");
		// `learnt` is the origin of a server that a walk apart hands on as `none`.
		if (outside && why !== null && (server.learnt ?? server.origin) === "public") return no("outside");
		return true;
	}

	return Object.freeze({
		own,
		start,
		world,
		hidden,
		may,
		/** `rules`: how often each said no. `hidden`: the last names that `hidden` stopped. */
		status: () => ({ rules: { ...rules }, unread: { ...unread }, hidden: [...stoppedNames] })
	});
}
