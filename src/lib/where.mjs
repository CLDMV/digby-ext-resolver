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
 * The strict side counts: what can't be decided goes nowhere. No message names a rule or an address.
 */

import { fold } from "./answer.mjs";
import { rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";

const PORT = 53;
/** The rank of a private address, the last one (`rank`). */
const WORST = 2;
/** An address without its zone (`%eth0`). */
const unzoned = (text) => String(text).split("%")[0];

/** The octets of an address for comparing: the zone taken off, `::ffff:` read as the IPv4 address. null for what is no address. */
function octetsOf(text) {
	if (typeof text !== "string") return null;
	const { octets, inner } = wire().address;
	const given = octets(unzoned(text));
	if (given === null || given.length === 4) return given;
	const carried = inner(given);
	return carried?.form === "mapped" ? carried.octets : given;
}

/** A port there is. */
const isPort = (port) => Number.isInteger(port) && port >= 1 && port <= 65535;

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
 *   the guarded `address` of a call: `walk.question`
 */
export function createWhere({ ranges, question }) {
	/** Digby's own addresses, as `own.set` gave them; null before the first time. */
	let mine = null;
	/** How often each rule said no, what couldn't be read, and the names `hidden` stopped. */
	const rules = { unready: 0, route: 0, target: 0, loop: 0, hidden: 0, zone: 0, never: 0, outside: 0 };
	const unread = { route: 0, own: 0 };
	const stoppedNames = [];
	/** For the `address` of one call: what it said about each name. */
	const memos = new WeakMap();

	function count(rule, isolated) {
		if (!isolated) rules[rule]++;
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

	/**
	 * Which servers of a route's own zone a client's question may go to: those of the best rank the route has, whether they are listed
	 * or were looked up. One sieve is for one visit to the zone, since what is known about its servers grows on the way.
	 * @param {number} [least] the best rank that is known already. 0 is also for a route of which something can't be known
	 */
	function sieve(lan, least = WORST) {
		let best = least;
		let held = [];
		const release = () => held.splice(0).map(({ server }) => server);
		return Object.freeze({
			best: () => best,
			/** Servers as they become known. Gives those that can be asked now; one that a better one may still replace waits. */
			take(servers) {
				for (const server of servers) {
					const at = rank(server, lan);
					if (at === null) continue;
					best = Math.min(best, at);
					held.push({ server, at });
				}
				held = held.filter(({ at }) => at <= best);
				return best === 0 ? release() : [];
			},
			/** No better one can come any more: those that waited. */
			rest: release
		});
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

	/**
	 * The start of a walk at a route: the first `lookup.names` of the servers this client may be sent to. They are chosen from the whole
	 * list, and Digby itself counts there too: a public server that can't be asked is still one the route has.
	 */
	function begin(name, route, { lan, isolated }) {
		const origin = origins.route(route.id);
		const { parts, bad, whole } = listed(route, (address, port) => ({ address, port, origin, route: route.kind, from: route }));
		if (!isolated) unread.route += bad;
		const servers = parts.flatMap((part) => part.servers);
		// A server that isn't known may be a public one.
		const known = whole && bad === 0 && (parts.length <= limits.lookup.names || parts.every((part) => part.host === undefined));
		const sift = sieve(lan, known ? WORST : 0);
		const best = new Set([...sift.take(servers), ...sift.rest()].filter((server) => !own.has(server)));
		const chosen = parts
			.map((part) => ({ ...part, servers: part.servers.filter((server) => best.has(server)) }))
			.filter((part) => part.host !== undefined || part.servers.length > 0)
			.slice(0, limits.lookup.names);
		const list = chosen.flatMap((part) => part.servers);
		const names = chosen.filter((part) => part.host !== undefined).map((part) => ({ host: part.host, from: route }));
		if (list.length === 0 && names.length === 0) {
			const loop = servers.length > 0 && servers.every((server) => own.has(server));
			count(loop ? "loop" : "route", isolated);
			throw rejection(loop ? "loop" : "address", `${name} may not be asked`);
		}
		return { zone: fold(route.zone), list, names, origin, from: route, sift: lan === true ? null : () => sieve(lan, sift.best()) };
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
		// Before the walk, or the names above a hidden one would be asked on the way to it.
		if (hidden(name, options)) throw rejection("address", `${name} may not be asked`);
		const routed = route !== null && route !== undefined;
		const first = from === undefined;
		if (first && !routed) return { start: null, apart: false };
		if (routed && wire().domain.within(name, route.zone)) return { start: begin(name, route, options), apart: false };
		if (first) throw rejection("failed", `${name} is not below its route`);
		let given;
		try {
			given = quiet(options.address(fold(name), from));
		} catch {
			given = undefined;
		}
		if (given === null) return { start: null, apart: routed };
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
		if (outside) {
			const address = question(call);
			// A call that nobody knows. (`concealed` counts for itself.)
			if (address === undefined || concealed(asked.name, address, call.isolated)) return "may";
		}
		if (own.has(server)) return no("loop");
		if (server.route !== null && server.route !== undefined) {
			const zone = server.from?.zone ?? (server.route === "forward" ? "." : null);
			if (zone === null || !wire().domain.within(asked.name, zone)) return no("zone");
			return true;
		}
		const why = ranges.refused(unzoned(server.address), { lan: call.lan });
		if (why === "never") return no("never");
		// `learnt` is the origin of a server that a walk apart hands on as `none`.
		if (outside && why !== null && (server.learnt ?? server.origin) === "public") return no("outside");
		return true;
	}

	return Object.freeze({
		own,
		start,
		hidden,
		may,
		/** `rules`: how often each said no. `hidden`: the last names that `hidden` stopped. */
		status: () => ({ rules: { ...rules }, unread: { ...unread }, hidden: [...stoppedNames] })
	});
}
