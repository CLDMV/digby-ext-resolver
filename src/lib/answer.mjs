/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/answer.mjs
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
 * @fileoverview What the engine calls: from its question to one clean chain (design 3). The walk finds the reply for each name of the
 * chain. Here `read` goes through that reply once, link by link, and only what lies within the zone of the server that spoke is believed.
 * Whether the reply is taken and what is taken from it both come from that one reading. Every target is put to `follow` before anything
 * about it is asked or handed out, and what comes out are new, frozen records. Nothing is checked for DNSSEC yet, so nothing is
 * ever `authenticated`.
 *
 * A call keeps nothing of its `options` once it has ended, and hangs no listener of its own.
 */

import { redirects, rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { sets } from "./sets.mjs";

/** The codes of design 3.4. Anything else is `failed`. */
const CODES = new Set(["timeout", "unreachable", "bogus", "read-only", "limit", "busy", "unready", "address", "failed", "loop"]);

/** A name as `stop`, `hidden` and `address` get it: folded as the engine folds its names. */
export const fold = (name) => wire().domain.canonical(name).toLowerCase();

/** For CNAME and ANY the records at the name itself are the answer, and nothing is followed. */
function followed(type) {
	const types = wire().constants.type();
	return type !== types.CNAME && type !== types.ANY;
}

/** The records that count: class IN, with an owner within the zone of the server that spoke (the root for the whole reply). */
function spoken(records, zone) {
	const { domain, constants } = wire();
	const IN = constants.class().IN;
	return records.filter((record) => record.class === IN && domain.within(record.name, zone));
}

/** A question that has a route can't be answered where nobody says how to start there. */
function unrouted(name, options) {
	if (options.route === null || options.route === undefined) return { start: null, apart: false };
	throw rejection("failed", "there is no way to a route here");
}

/**
 * May the chain go on to this target? Nothing about a target is asked or handed out before this, in this order: a name the chain has had or one link too many
 * ends the call, then `stop` is asked, then whether the target may go out at all.
 * @param {string} target
 * @param {{ seen: Set<string>, stop: (name: string) => boolean, hidden: (name: string) => boolean }} way `seen` holds the folded names of
 *   the chain, the question's first; a target that goes on is added to it
 * @returns {{ name: string, stopped: boolean }} `name` is the folded target
 */
export function follow(target, { seen, stop, hidden }) {
	const name = fold(target);
	if (seen.has(name)) throw rejection("limit", "the chain leads back to a name it has had");
	if (seen.size > limits.call.links) throw rejection("limit", `the chain has more than ${limits.call.links} links`);
	let stopped;
	try {
		stopped = stop(name);
	} catch (cause) {
		throw rejection("failed", "stop failed", { cause });
	}
	if (stopped) return { name, stopped: true };
	// Only a clear no lets a name go out.
	if (hidden(name) !== false) throw rejection("address", "the target may not be asked for");
	seen.add(name);
	return { name, stopped: false };
}

/**
 * A reply's answer records: class IN and within the zone of the server, as record sets by owner.
 * @param {object} message the decoded reply
 * @param {string} zone
 * @returns {Map<string, object[]> | null} null: it has more records than one reply gets read
 */
function indexOf(message, zone) {
	const { domain } = wire();
	// Counted before anything is done with them.
	if (message.answers.length + message.authorities.length > limits.reply.records) return null;
	const index = new Map();
	for (const set of sets(spoken(message.answers, zone))) {
		const key = domain.key(set.name);
		if (!index.has(key)) index.set(key, []);
		index.get(key).push(set);
	}
	return index;
}

/** The DNAME that redirects a name: that of the owner above it nearest the root, as a server meets them on its way down. */
function redirecting(index, name) {
	const { domain } = wire();
	const count = domain.count(name);
	for (let i = 0; i <= count; i++) {
		const set = index.get(domain.key(domain.last(name, i)))?.find((each) => redirects(each, name));
		if (set !== undefined) return set;
	}
	return undefined;
}

/** The name a DNAME gives a name below its owner, null when that would be too long. */
const rewritten = (name, dname) => wire().domain.rebase(name, dname.name, dname.records[0].data.target);

/** A name has one CNAME and one DNAME: records of either that lead to different targets contradict each other. */
function single(set) {
	const { domain, constants } = wire();
	const { CNAME, DNAME } = constants.type();
	if (set.type !== CNAME && set.type !== DNAME) return true;
	return set.records.every((record) => domain.equal(record.data.target, set.records[0].data.target));
}

/**
 * What a reply says about one name, for a question of one type. In this order, for every type: a DNAME above the name, below which
 * nothing exists `[RFC 6672 §2.4]`; the records asked for; the name's CNAME.
 * @returns {{ end?: object[], cname?: object, signatures?: object[], dnames?: object[], long?: true } | null} `end`: the records that
 *   settle the name, with their signatures. `cname`: the link to the next name, with its signatures and the DNAMEs it came from. `long`:
 *   a DNAME leads to a name that is too long. Nothing at all: the reply has nothing. null: what it has contradicts itself
 */
function step(index, name, type) {
	const { domain, constants } = wire();
	const types = constants.type();
	const held = index.get(domain.key(name)) ?? [];
	const all = (set) => [...set.records, ...set.signatures];
	const sent = held.find((set) => set.type === types.CNAME);
	const link = () => ({ ...sent.records[0], ttl: sent.ttl });

	const above = redirecting(index, name);
	if (above !== undefined) {
		if (!single(above)) return null;
		const target = rewritten(name, above);
		if (target === null) return { long: true };
		if (sent !== undefined && !sent.records.every((record) => domain.equal(record.data.target, target))) return null;
		const made = { name, type: types.CNAME, class: constants.class().IN, ttl: above.ttl, data: { target } };
		return { cname: sent === undefined ? made : link(), signatures: sent?.signatures ?? [], dnames: all(above) };
	}

	const asked = type === types.ANY ? held : held.filter((set) => set.type === type);
	if (!asked.every(single)) return null;
	// A signature lies with the set it covers, so those that are asked for are in several places.
	const end =
		type === types.RRSIG ? held.flatMap((set) => (set.type === types.RRSIG ? set.records : set.signatures)) : asked.flatMap(all);
	if (end.length > 0) return { end };

	if (sent === undefined) return {};
	return single(sent) ? { cname: link(), signatures: sent.signatures, dnames: [] } : null;
}

/**
 * The one reading of a reply: from the name asked, link by link, as far as the reply goes. It asks nobody and hands nothing out: that is
 * for the caller, which puts each target to `follow` first.
 * @param {object} message the decoded reply to the whole name
 * @param {{ name: string, type: number }} question
 * @param {string} zone the zone of the server that sent it
 * @returns {{ links: object[], found: object | null } | null} `links` are steps with a `cname`; `found` is the step at the name after
 *   the last of them, null when that name has to be asked by itself: it lies outside the zone, or what is said about it contradicts
 *   itself. null in place of all: the reply is of no use for the name asked, and the next server is asked
 */
function read(message, { name, type }, zone) {
	const index = indexOf(message, zone);
	if (index === null) return null;
	const links = [];
	for (let at = name; ; at = links.at(-1).cname.data.target) {
		const found = step(index, at, type);
		if (found === null) return links.length === 0 ? null : { links, found: null };
		if (found.cname === undefined) return { links, found };
		links.push(found);
		// One link more than `follow` lets through is enough, for a chain that goes in a circle too.
		const over = !followed(type) || links.length > limits.call.links;
		if (over || !wire().domain.within(found.cname.data.target, zone)) return { links, found: null };
	}
}

/** New objects all the way down, frozen, with octets of their own, so that no packet stays alive through a result. */
function frozen(value) {
	// A byte array can't be frozen.
	if (value instanceof Uint8Array) return new Uint8Array(value);
	if (Array.isArray(value)) return Object.freeze(value.map(frozen));
	if (value !== null && typeof value === "object") {
		return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, each]) => [key, frozen(each)])));
	}
	return value;
}

/**
 * What the client gets of a list of records: each set once, with its lowest TTL and its signatures, one record of a CNAME or DNAME, and
 * without the records of DNSSEC that it didn't ask for. For both sections.
 * @param {object[]} records
 * @param {{ type: number, wanted: boolean }} question
 * @param {string | null} at the name the chain ended at, where the type asked for counts
 * @returns {object[]}
 */
function seenBy(records, { type, wanted }, at) {
	const { domain, constants } = wire();
	const types = constants.type();
	const dnssec = [types.RRSIG, types.NSEC, types.NSEC3];
	const shows = (record) =>
		wanted || !dnssec.includes(record.type) || (at !== null && record.type === type && domain.equal(record.name, at));
	const alone = (set) => (set.type === types.CNAME || set.type === types.DNAME ? set.records.slice(0, 1) : set.records);
	return sets(records).flatMap((set) =>
		[
			...alone(set).map((record) => [record, set.ttl]),
			...set.signatures.map((record) => [record, Math.min(record.ttl, set.ttl)])
		]
			.filter(([record]) => shows(record))
			.map(([record, ttl]) => Object.freeze({ name: record.name, type: record.type, class: record.class, ttl, data: frozen(record.data) }))
	);
}

/**
 * The result in the order of design 3.2: the CNAMEs, the DNAMEs that made one, the signatures of the CNAMEs, the end of the chain. Then,
 * as the last step, the second look at every owner (design 8.3 rule 5): `unseen` is null for a client inside.
 */
function shaped(parts, question) {
	const { domain, constants } = wire();
	const types = constants.type();
	const links = seenBy([...parts.cnames, ...parts.signatures], question, parts.at);
	// The DNAMEs and the end of the chain in one pass: a DNAME that is both comes out once.
	const tail = seenBy([...parts.dnames, ...parts.end], question, parts.at);
	const owners = new Set(parts.dnames.map((record) => domain.key(record.name)));
	const redirected = (record) =>
		(record.type === types.DNAME || (record.type === types.RRSIG && record.data.typeCovered === types.DNAME)) &&
		owners.has(domain.key(record.name));
	const answers = [
		...links.filter((record) => record.type === types.CNAME),
		...tail.filter(redirected),
		...links.filter((record) => record.type !== types.CNAME),
		...tail.filter((record) => !redirected(record))
	];
	let authorities = seenBy(parts.authorities, question, null);
	const { unseen } = question;
	if (unseen !== null) {
		if (answers.some((record) => unseen(record.name))) throw rejection("address", "the answer has a name that may not be given out");
		// Every record of such an owner goes, its signatures with it.
		authorities = authorities.filter((record) => !unseen(record.name));
	}
	return Object.freeze({
		rcode: parts.rcode,
		answers: Object.freeze(answers),
		authorities: Object.freeze(authorities),
		authenticated: false,
		next: parts.next
	});
}

/**
 * What a reply says in its authority section about a name it denies: the SOA at or above it and within the zone of the server, and the
 * NSEC and NSEC3 records of that zone.
 * @returns {{ soa: object | undefined, records: object[] }}
 */
function denialOf(message, name, zone) {
	const { domain, constants } = wire();
	const types = constants.type();
	const within = spoken(message.authorities, zone);
	const [soa] = within
		.filter((record) => record.type === types.SOA && domain.within(name, record.name))
		.sort((a, b) => domain.count(b.name) - domain.count(a.name));
	const records = sets(within)
		.filter(
			(set) =>
				set.type === types.NSEC || set.type === types.NSEC3 || (soa !== undefined && set.type === types.SOA && domain.equal(set.name, soa.name))
		)
		.flatMap((set) => [...set.records, ...set.signatures]);
	return { soa, records };
}

/**
 * @param {object} options `walk` from iterate.mjs. `start(name, options, from)` gives `walk.find`'s `start` and `apart` for each name of
 *   a chain (where.mjs); without it a question with a route fails. `hidden(name, options)`: may this name not go out, nor be given to
 *   this client? Without it nothing is hidden. `minimise` is the setting
 * @returns {(question: { name: string, type: number, class: number }, options: object) => Promise<object>}
 */
export function createResolve({ walk, start = unrouted, hidden = () => false, minimise = true }) {
	/** The chain of one call, from the question's name to where it ends. */
	async function chain(call, question, options) {
		const { domain, constants } = wire();
		const types = constants.type();
		const { type } = question;
		// With the call's own `address`, so that `hidden` asks it once for each name, here and before every packet.
		const reach = { ...options, address: walk.question?.(call) ?? options.address };
		const unseen = options.lan === true ? null : (name) => hidden(fold(name), reach) !== false;
		const asks = { type, wanted: options.dnssec?.wanted === true, unseen };
		const parts = { rcode: constants.rcode().NOERROR, cnames: [], signatures: [], dnames: [], end: [], at: null, authorities: [], next: null };
		let name = domain.canonical(question.name);
		const way = { seen: new Set([fold(name)]), stop: (each) => options.stop(each), hidden: (each) => hidden(each, reach) };

		/** The `from` of the reply that named the next target; left out for the question's own name. */
		let from;
		for (;;) {
			// One `find` for each name the replies before didn't settle.
			const asked = name;
			const begin = start(asked, reach, from);
			/** Of the reply the walk took: the last one it put to `accept`. */
			let reading = null;
			const accept = (each, server, zone) => {
				reading = read(each.message, { name: asked, type }, zone);
				return reading !== null;
			};
			const { reply, zone, from: named } = await walk.find(call, { name: asked, type, start: begin.start, apart: begin.apart, accept });
			from = named;
			const { links, found } = reading;

			for (const { cname, signatures, dnames } of links) {
				parts.cnames.push(cname);
				parts.signatures.push(...signatures);
				parts.dnames.push(...dnames);
				if (!followed(type)) return shaped(parts, asks);
				const { target } = cname.data;
				const went = follow(target, way);
				if (went.stopped) {
					parts.next = went.name;
					return shaped(parts, asks);
				}
				name = target;
			}
			if (found === null) continue;
			if (found.long) throw rejection("failed", "a DNAME leads to a name that is too long");
			if (found.end !== undefined) {
				parts.end = found.end;
				parts.at = name;
				return shaped(parts, asks);
			}
			const denial = denialOf(reply.message, name, zone);
			// A target the reply says nothing about is asked for by itself.
			if (links.length > 0 && reply.kind !== "negative" && denial.soa === undefined) continue;
			if (reply.rcode === constants.rcode().NXDOMAIN) parts.rcode = reply.rcode;
			parts.authorities = denial.records;
			return shaped(parts, asks);
		}
	}

	/** A rejection of this file: the code, a line that names the question and nothing else, and what happened in `cause`. */
	function failure(question, cause) {
		const code = CODES.has(cause?.code) ? cause.code : "failed";
		let type = question?.type;
		try {
			type = wire().type.mnemonic(type);
		} catch {
			// The number then.
		}
		const name = String(question?.name).replace(/\s+/g, " ");
		const reason = code === "bogus" && cause.reason !== undefined ? { reason: cause.reason } : {};
		return rejection(code, `${name} ${type} could not be answered (${code})`, { cause, ...reason });
	}

	return async function resolve(question, options) {
		try {
			if (question.class !== wire().constants.class().IN) throw rejection("failed", "only the class IN is answered");
			const { address, signal, deadline, lan, isolated, dnssec } = options;
			const settings = { address, signal, deadline, lan, isolated, minimise, checking: dnssec?.wanted === true };
			return await walk.run(settings, (call) => chain(call, question, options));
		} catch (cause) {
			throw failure(question, cause);
		}
	};
}
