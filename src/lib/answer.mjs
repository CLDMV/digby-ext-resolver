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
 * chain. Here the reply is read link by link, only what lies within the zone of the server that spoke is believed, every target is put to
 * `follow` before anything about it is asked, and what comes out are new, frozen records. Nothing is checked for DNSSEC yet, so nothing is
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

/** A name as `stop` and `hidden` get it: folded as the engine folds its names. */
const fold = (name) => wire().domain.canonical(name).toLowerCase();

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
function unrouted(question, options) {
	if (options.route === null || options.route === undefined) return null;
	throw rejection("failed", "there is no way to a route here");
}

/**
 * May the chain go on to this target? The only code that reads a target, in this order: a name the chain has had or one link too many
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

/** The name a DNAME gives a name below its owner, null when that would be too long. */
const rewritten = (name, dname) => wire().domain.rebase(name, dname.name, dname.data.target);

/**
 * What the records of a reply say about one name, for a question of one type.
 * @returns {{ end?: object[], cname?: object, signatures?: object[], dnames?: object[], long?: true }} `end`: the records that settle the
 *   name, with their signatures. `cname`: the link to the next name, with its signatures and the DNAMEs it came from. `long`: a DNAME
 *   leads to a name that is too long. Nothing at all: the reply has nothing
 */
function step(records, name, type) {
	const { domain, constants } = wire();
	const types = constants.type();
	const own = records.filter((record) => domain.equal(record.name, name));
	const held = sets(own);
	const signaturesOf = (covered) => held.find((set) => set.type === covered)?.signatures ?? [];
	const found = own.filter((record) => record.type === type);
	if (followed(type) && found.length > 0) return { end: [...found, ...signaturesOf(type)] };

	const sent = own.filter((record) => record.type === types.CNAME);
	const link = () => {
		const [set] = sets(sent);
		return { ...set.records[0], ttl: set.ttl };
	};
	const above = records.filter((record) => redirects(record, name));
	if (above.length > 0) {
		// The one nearest the root, as a server meets them on its way down.
		const top = above.reduce((first, record) => (domain.count(record.name) < domain.count(first.name) ? record : first));
		const [dname] = sets(records).filter((set) => set.type === types.DNAME && domain.equal(set.name, top.name));
		const target = rewritten(name, dname.records[0]);
		if (target === null) return { long: true };
		const made = { name, type: types.CNAME, class: constants.class().IN, ttl: dname.ttl, data: { target } };
		return {
			cname: sent.length > 0 ? link() : made,
			signatures: signaturesOf(types.CNAME),
			dnames: [...dname.records, ...dname.signatures]
		};
	}
	if (sent.length > 0 && followed(type)) return { cname: link(), signatures: signaturesOf(types.CNAME), dnames: [] };
	if (followed(type)) return {};
	const end = type === types.ANY ? own : [...sent, ...signaturesOf(types.CNAME)];
	return end.length > 0 ? { end } : {};
}

/**
 * Is a reply one that can be read? Not when a CNAME in it differs from what a DNAME above it gives: then the whole reply is refused.
 * It goes to no target.
 * @returns {boolean} false: the next server is asked
 */
function sound(message) {
	const { domain, constants } = wire();
	const records = spoken(message.answers, ".");
	const agrees = (cname) =>
		records
			.filter((record) => redirects(record, cname.name))
			.map((dname) => rewritten(cname.name, dname))
			.every((target) => target === null || domain.equal(cname.data.target, target));
	return records.filter((record) => record.type === constants.type().CNAME).every(agrees);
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
 * What the client gets of a list of records: each set once, with its lowest TTL and its signatures, and without the records of DNSSEC
 * that it didn't ask for. For both sections.
 * @param {object[]} records
 * @param {{ type: number, wanted: boolean }} question
 * @param {boolean} atName are these the records at the name the chain ended at, where the type asked for counts
 * @returns {object[]}
 */
function seenBy(records, { type, wanted }, atName) {
	const types = wire().constants.type();
	const dnssec = [types.RRSIG, types.NSEC, types.NSEC3];
	const shows = (record) => wanted || !dnssec.includes(record.type) || (atName && record.type === type);
	return sets(records).flatMap((set) =>
		[
			...set.records.map((record) => [record, set.ttl]),
			...set.signatures.map((record) => [record, Math.min(record.ttl, set.ttl)])
		]
			.filter(([record]) => shows(record))
			.map(([record, ttl]) => Object.freeze({ name: record.name, type: record.type, class: record.class, ttl, data: frozen(record.data) }))
	);
}

/** The result in the order of design 3.2: the CNAMEs, the DNAMEs that made one, the signatures of the CNAMEs, the end of the chain. */
function shaped(parts, question) {
	const types = wire().constants.type();
	const links = seenBy([...parts.cnames, ...parts.signatures], question, false);
	const answers = [
		...links.filter((record) => record.type === types.CNAME),
		...seenBy(parts.dnames, question, false),
		...links.filter((record) => record.type !== types.CNAME),
		...seenBy(parts.end, question, true)
	];
	return Object.freeze({
		rcode: parts.rcode,
		answers: Object.freeze(answers),
		authorities: Object.freeze(seenBy(parts.authorities, question, false)),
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
 * @param {object} options `walk` from iterate.mjs. `start(question, options)` gives `null` or `walk.find`'s start for each name of a chain;
 *   without it a question with a route fails. `hidden(name, options)`: may this target not go out? Without it nothing is hidden.
 *   `minimise` is the setting
 * @returns {(question: { name: string, type: number, class: number }, options: object) => Promise<object>}
 */
export function createResolve({ walk, start = unrouted, hidden = () => false, minimise = true }) {
	/** The chain of one call, from the question's name to where it ends. */
	async function chain(call, question, options) {
		const { domain, constants } = wire();
		const types = constants.type();
		const IN = constants.class().IN;
		const { type } = question;
		const asks = { type, wanted: options.dnssec?.wanted === true };
		const parts = { rcode: constants.rcode().NOERROR, cnames: [], signatures: [], dnames: [], end: [], authorities: [], next: null };
		let name = domain.canonical(question.name);
		const way = { seen: new Set([fold(name)]), stop: (each) => options.stop(each), hidden: (each) => hidden(each, options) };

		for (;;) {
			// One `find` for each name the replies before didn't settle.
			const asked = name;
			const begin = start({ name: asked, type, class: IN }, options);
			const { reply, zone } = await walk.find(call, {
				name: asked,
				type,
				start: begin,
				accept: (each) => sound(each.message)
			});
			// The walk also hands back the reply to a shortened name, for the DNAME in it. That reply says nothing else about the whole name.
			const whole = domain.equal(reply.message.questions[0].name, asked);
			const about = (record) =>
				whole || record.type === types.DNAME || (record.type === types.RRSIG && record.data.typeCovered === types.DNAME);
			const answers = spoken(reply.message.answers, zone).filter(about);

			for (let linked = false; ; linked = true) {
				const found = step(answers, name, type);
				if (found.long) throw rejection("failed", "a DNAME leads to a name that is too long");
				if (found.end !== undefined) {
					parts.end = found.end;
					return shaped(parts, asks);
				}
				if (found.cname === undefined) {
					if (!whole) throw rejection("failed", "the reply to a shortened name has no DNAME that can be read");
					const denial = denialOf(reply.message, name, zone);
					// A target the reply says nothing about is asked for by itself.
					if (linked && reply.kind !== "negative" && denial.soa === undefined) break;
					if (reply.rcode === constants.rcode().NXDOMAIN) parts.rcode = reply.rcode;
					parts.authorities = denial.records;
					return shaped(parts, asks);
				}
				parts.cnames.push(found.cname);
				parts.signatures.push(...found.signatures);
				parts.dnames.push(...found.dnames);
				if (!followed(type)) return shaped(parts, asks);
				const { target } = found.cname.data;
				const went = follow(target, way);
				if (went.stopped) {
					parts.next = went.name;
					return shaped(parts, asks);
				}
				name = target;
				// What this server says about a name outside its zone doesn't count, not even that it is missing.
				if (!whole || !domain.within(name, zone)) break;
			}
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
