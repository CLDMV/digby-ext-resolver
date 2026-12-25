/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/answering.mjs
 *	@Date: 2026-12-25T09:34:00-08:00 (1798220040)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T09:34:00-08:00 (1798220040)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview For the rows about answers: the walking world with three zones below three top-level ones, servers that say what a row
 * gives them, and one way to ask, which holds every result against the engine's `wellFormed`.
 */

import { expect } from "vitest";
import { wire } from "./codec.mjs";
import { settle } from "./asking.mjs";
import { wellFormed } from "./shape.mjs";
import { createWorld, nothing, qname, respond, types } from "./walking.mjs";
import { createResolve } from "../../src/lib/answer.mjs";

export const NET = "203.0.113.5";
export const ORG = "203.0.113.6";
export const COM = "203.0.113.7";
/** The zones of the rows and where their servers are. */
export const AT = Object.freeze({ "example.net.": NET, "example.org.": ORG, "example.com.": COM });

export const record = (name, type, data, ttl = 300) => ({ name, type, class: 1, ttl, data });
export const a = (name, address, ttl) => record(name, types.A, { address }, ttl);
export const cname = (name, target, ttl) => record(name, types.CNAME, { target }, ttl);
export const dname = (name, target, ttl) => record(name, types.DNAME, { target }, ttl);
export const soa = (zone, ttl = 300, minimum = ttl) =>
	record(zone, types.SOA, { mname: `ns.${zone}`, rname: `hostmaster.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum }, ttl);

/** The tree: the root, net., org. and com., and example. below each. `more` adds lines to a zone's text, `net` servers to example.net. */
export function zones({ net = "", org = "", com = "", second = false } = {}) {
	const tld = (name, at) => ({ at, zone: `example.${name} NS ns1.example.${name}\nns1.example.${name} A ${AT[`example.${name}`]}` });
	const trees = {
		".": {
			at: "198.51.100.1",
			zone: ["net.", "org.", "com."].map((name, i) => `${name} NS a.nic.${name}\na.nic.${name} A 198.51.100.${i + 2}`).join("\n")
		},
		"net.": tld("net.", "198.51.100.2"),
		"org.": tld("org.", "198.51.100.3"),
		"com.": tld("com.", "198.51.100.4"),
		"example.net.": { at: NET, zone: net },
		"example.org.": { at: ORG, zone: org },
		"example.com.": { at: COM, zone: com }
	};
	if (second) {
		trees["net."].zone += "\nexample.net. NS ns2.example.net.\nns2.example.net. A 203.0.113.8";
		trees["example.net."].at = [NET, "203.0.113.8"];
	}
	return trees;
}

export const world = (more, options) => createWorld(zones(more), options);

/**
 * A server that says what `table` has for a name (in small letters): the parts of a reply, or a function of the question that gives them.
 * Every other name gets NOERROR with nothing in it.
 */
export function says(where, address, table) {
	const serve = (query) => {
		const entry = table[qname(query)];
		return respond(query, (typeof entry === "function" ? entry(query) : entry) ?? {});
	};
	where.exchange.udp.answer(address, serve);
	where.exchange.tcp.answer(address, serve);
}

/** The options of a question, as the engine gives them. */
export const optionsFor = ({ wanted = false, ...more } = {}) => ({
	lan: true,
	view: "home",
	route: null,
	dnssec: { wanted, unchecked: false },
	stop: () => false,
	address: nothing,
	...more
});

/** A `stop` that notes what it is asked, and says yes for the names given. */
export function stopper(...yes) {
	const stop = (name) => {
		stop.calls.push(name);
		return yes.includes(name);
	};
	stop.calls = [];
	return stop;
}

/**
 * One question to its end: `{ value }` or `{ error }`. A value is checked against the engine's `wellFormed`.
 * @param {object} where the world
 * @param {string} name
 * @param {object} [options] `type` is a mnemonic, `resolver` goes to createResolve, the rest to the question's options
 */
export async function ask(where, name, { type = "A", resolver = {}, ...options } = {}) {
	const resolve = createResolve({ walk: where.walk, clock: where.clock, ...resolver });
	const question = { name, type: types[type] ?? wire.type.parse(type), class: 1 };
	const out = await settle(where, resolve(question, optionsFor(options)));
	if (out?.value !== undefined) expect(wellFormed(out.value, question)).toBe(true);
	return out;
}

const shown = (entry) => {
	const { type, data } = entry;
	if (type === types.CNAME || type === types.DNAME) return data.target;
	if (type === types.A) return data.address;
	if (type === types.RRSIG) return wire.type.mnemonic(data.typeCovered);
	return "";
};
/**
 * Records as lines: "owner TYPE what". An RRSIG says which type it covers. Names are in small letters: the tree echoes the letters of a
 * question, which are mixed at random. A row about letters reads the records itself.
 */
export const lines = (records) =>
	records.map((entry) => {
		const type = wire.type.mnemonic(entry.type);
		const what = shown(entry);
		return `${entry.name.toLowerCase()} ${type} ${entry.type === types.RRSIG ? what : what.toLowerCase()}`.trim();
	});
export const ttls = (records) => records.map((entry) => entry.ttl);
