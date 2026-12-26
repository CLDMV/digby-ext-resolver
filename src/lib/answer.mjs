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
 * about it is asked or handed out, and what comes out are new, frozen records.
 *
 * With `trust` nothing goes out unchecked: each link before its target is looked at, the records at the chain's end, a denial and the
 * SOA beside it. What is genuine is `trust`'s to say, and no signature is compared here. A reply that doesn't hold is asked for once
 * more (`settled`), and `authenticated` comes from one list of what was checked (`authenticated`).
 *
 * A call keeps nothing of its `options` once it has ended, and hangs no listener of its own.
 */

import { redirects, rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { limits } from "./limits.mjs";
import { sets } from "./sets.mjs";

/** The codes of design 3.4. Anything else is `failed`. */
export const CODES = new Set(["timeout", "unreachable", "bogus", "read-only", "limit", "busy", "unready", "address", "failed", "loop"]);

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

/** The codes of a check that couldn't be finished. */
const UNFINISHED = new Set(["limit", "timeout", "unreachable", "failed", "unready"]);
const unfinished = (error) => error.aborted !== true && UNFINISHED.has(error.code);
const tooLong = () => rejection("failed", "a DNAME leads to a name that is too long");

/** What a check of `trust` says, when it is a proof and not merely that somebody said so: secure, and nothing passed over by opt-out. */
const proven = (out) => out.state === "secure" && out.optout !== true;
/** What stands in the list for something that was not checked. */
const UNCHECKED = Object.freeze({ state: "unchecked" });

/** A part of a chain that goes on may not rest on a wildcard or a DNAME: their proofs are not sent with it. */
const authenticated = (checks, next) =>
	checks.length > 0 && checks.every(proven) && (next === null || !checks.some((check) => check.expanded));

/** The rcode of a negative reply. Nobody signs what a server wrote, so a proof decides where there is one. */
function rcodeOf(denial, reply) {
	const { NOERROR, NXDOMAIN } = wire().constants.rcode();
	if (denial !== null && proven(denial) && denial.verdict !== null) return denial.verdict === "nxdomain" ? NXDOMAIN : NOERROR;
	return reply.rcode === NXDOMAIN ? NXDOMAIN : NOERROR;
}

/** Records with the time their check left them. */
const timed = (records, ttl) => records.map((record) => ({ ...record, ttl }));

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
 * @returns {{ end?: object[], cname?: object, signatures?: object[], dnames?: object[], alias?: object, dname?: object, made?: object,
 *   long?: true } | null} `end`: the records that settle the name, with their signatures. `cname`: the link to the next name, with its
 *   signatures and the DNAMEs it came from. The set that is checked for it is `dname`, with `made` the CNAME that one gives, or
 *   else `alias`.
 *   `long`: the DNAME, in `dname`, leads to a name that is too long. Nothing at all: the reply has nothing. null: what it has
 *   contradicts itself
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
		if (target === null) return { long: true, dname: above };
		if (sent !== undefined && !sent.records.every((record) => domain.equal(record.data.target, target))) return null;
		const made = { name, type: types.CNAME, class: constants.class().IN, ttl: above.ttl, data: { target } };
		const cname = sent === undefined ? made : link();
		return { cname, signatures: sent?.signatures ?? [], dnames: all(above), dname: above, made };
	}

	// A signature that covers nothing here is a set of its own (sets.mjs), and under ANY it is no record of the name.
	const asked = type === types.ANY ? held.filter((set) => set.type !== types.RRSIG) : held.filter((set) => set.type === type);
	if (!asked.every(single)) return null;
	// A signature lies with the set it covers, so those that are asked for are in several places.
	const end =
		type === types.RRSIG ? held.flatMap((set) => (set.type === types.RRSIG ? set.records : set.signatures)) : asked.flatMap(all);
	if (end.length > 0) return { end };

	if (sent === undefined) return {};
	return single(sent) ? { cname: link(), signatures: sent.signatures, dnames: [], alias: sent } : null;
}

/**
 * The one reading of a reply: from the name asked, link by link, as far as the reply goes. It asks nobody and hands nothing out: that is
 * for the caller, which puts each target to `follow` first.
 * @param {object} message the decoded reply to the whole name
 * @param {{ name: string, type: number }} question
 * @param {string} area how far the server is believed: the zone it was asked for, `area` of the walk's result
 * @returns {{ links: object[], found: object | null } | null} `links` are steps with a `cname`; `found` is the step at the name after
 *   the last of them, null when that name has to be asked by itself: it lies outside the zone, or what is said about it contradicts
 *   itself. null in place of all: the reply is of no use for the name asked, and the next server is asked
 */
function read(message, { name, type }, area) {
	const index = indexOf(message, area);
	if (index === null) return null;
	const links = [];
	for (let at = name; ; at = links.at(-1).cname.data.target) {
		const found = step(index, at, type);
		if (found === null) return links.length === 0 ? null : { links, found: null };
		if (found.cname === undefined) return { links, found };
		links.push(found);
		// One link more than `follow` lets through is enough, for a chain that goes in a circle too.
		const over = !followed(type) || links.length > limits.call.links;
		if (over || !wire().domain.within(found.cname.data.target, area)) return { links, found: null };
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
		authenticated: parts.authenticated,
		next: parts.next
	});
}

/**
 * A result that is only good for a short time: no TTL in it is above `most` seconds, and `extend: false` says that nothing may keep it
 * or serve it beyond its TTLs (CLDMV/digby#165). No other result has that field. The records are new ones, and nothing given is changed.
 * @param {object} result
 * @param {number} most
 * @returns {Readonly<object>}
 */
export function brief(result, most) {
	const cut = (records) => Object.freeze(records.map((record) => Object.freeze({ ...record, ttl: Math.min(record.ttl, most) })));
	return Object.freeze({ ...result, answers: cut(result.answers), authorities: cut(result.authorities), extend: false });
}

/**
 * The result of a call for which checks were left out: the names of the entries, and no TTL above what the entry that ends first has
 * left, so that nobody keeps the answer longer than the check is off.
 */
function left(result, names, exceptions) {
	const most = Math.min(...names.map((name) => exceptions.left(name)));
	// One of them ended while the call ran: what wasn't checked doesn't go out any more.
	if (most === 0) throw rejection("unready", "a check that was switched off is on again");
	return Object.freeze({ ...brief(result, most), unchecked: Object.freeze([...names].sort()) });
}

/**
 * What a reply says in its authority section about a name it denies: the SOA at or above it and within the zone of the server, and the
 * NSEC and NSEC3 records of that zone. `area` as for {@link read}.
 * @returns {{ soa: object | undefined, records: object[] }}
 */
function denialOf(message, name, area) {
	const { domain, constants } = wire();
	const types = constants.type();
	const within = spoken(message.authorities, area);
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
 * The names whose checks failed: `{ name, zone, reason, at }`, the newest first, one list for each side, so that a client outside can't
 * push out what failed inside. Nothing reads them to decide anything.
 * @param {{ clock: { wall: () => number } }} options `clock` dates them
 */
export function createFailures({ clock }) {
	const lists = { inside: [], outside: [] };
	const listOf = (lan) => (lan === true ? lists.inside : lists.outside);
	return Object.freeze({
		note(lan, name, { zone, reason }) {
			const failed = listOf(lan);
			const at = failed.findIndex((each) => each.name === name && each.reason === reason);
			if (at !== -1) failed.splice(at, 1);
			failed.unshift(Object.freeze({ name, zone, reason, at: clock.wall() }));
			if (failed.length > limits.bogus.list) failed.pop();
		},
		list: (lan) => Object.freeze([...listOf(lan)])
	});
}

/**
 * @param {object} options `walk` from iterate.mjs. `start(name, options, from)` gives `walk.find`'s `start` and `apart` for each name of
 *   a chain (where.mjs); without it a question with a route fails. `hidden(name, options)`: may this name not go out, nor be given to
 *   this client? Without it nothing is hidden. `minimise` is the setting.
 *   `trust` from trust.mjs; without it nothing is checked. `validation`: "on" (with `trust`), "permissive",
 *   "off". `clock` dates the lists of names that failed. `proofs` from proof.mjs; without it no proof is kept or used. `timeout` and
 *   `ipv6` are the settings, handed to `walk.run`; left out, its own defaults count. `exceptions` from exceptions.mjs, the one `trust`
 *   was made with: left out, none. A result for which a check was left out has `unchecked`, the names of the entries.
 *   `failures` from `createFailures`: two resolves that are given the same one share its lists
 * @returns {((question: { name: string, type: number, class: number }, options: object) => Promise<object>) &
 *   { bogus: (side?: { lan?: boolean }) => object[] }}
 */
export function createResolve({
	walk,
	clock,
	start = unrouted,
	hidden = () => false,
	minimise = true,
	trust,
	validation = "on",
	proofs,
	timeout,
	ipv6,
	exceptions,
	failures = createFailures({ clock })
}) {
	const mode = trust === undefined ? "off" : validation;
	/**
	 * Is this walk open for proofs, to keep them and to answer from them? Only a checked one that has no route and leaves none, and
	 * never one of an isolated call (design 9.11). Nor for a name an administrator has an entry for: what was proven by the rules of
	 * before says nothing about it, and what it says now isn't a proof.
	 */
	const open = (call, work, begin, name) =>
		proofs !== undefined &&
		work !== null &&
		!call.isolated &&
		begin.start === null &&
		begin.apart !== true &&
		(exceptions === undefined || exceptions.closest(name, { strict: work.strict }) === null);

	/** The chain of one call, from the question's name to where it ends. `work` is `trust`'s for the call, null when nothing is checked. */
	async function chain(call, question, options, work) {
		const { domain, constants } = wire();
		const types = constants.type();
		const { type } = question;
		// With the call's own `address`, so that `hidden` asks it once for each name, here and before every packet.
		const reach = { ...options, address: walk.question?.(call) ?? options.address };
		const unseen = options.lan === true ? null : (name) => hidden(fold(name), reach) !== false;
		const asks = { type, wanted: options.dnssec?.wanted === true, unseen };
		// A strict call is checked in full: what fails isn't handed out, whatever the setting says.
		const held = options.strict === true && mode === "permissive" ? "on" : mode;

		/** Which names of an entry may be asked without a route is learnt from where the clients' questions went, and how. */
		const went = (name, how) => {
			if (!options.isolated) exceptions?.asked(name, how.start !== null);
		};

		/** The `from` of the reply that named the next target; left out for the question's own name. */
		let from;
		/** The reply for one name and what `read` makes of it: `at` is the walk's result, `how` what `trust` is told about the way. */
		async function fetch(name, again) {
			const begin = start(name, reach, from);
			const how = { start: begin.start, apart: begin.apart };
			went(name, how);
			/** Of the reply the walk took: the last one it put to `accept`. */
			let reading = null;
			/** The verdict `denied` ended the walk with: it is not asked for again. */
			let proof = null;
			const accept = (each, server, area) => {
				reading = read(each.message, { name, type }, area);
				return reading !== null;
			};
			// A walk that ends this way never put its reply to `accept`: it has no records for the name, only the denial.
			const denied =
				work === null
					? undefined
					: async (found) => {
							const out = await trust.denies(work, { name, type, found, how });
							const gone = proven(out) && out.verdict === "nxdomain";
							if (gone) {
								reading = { links: [], found: {} };
								proof = out;
							}
							return gone;
						};
			const proving = open(call, work, begin, name);
			// Not for DS, which decides about trust, not for the second try after a failed check, and not where servers have to answer.
			// Nor in "permissive", which hands out what comes even where the signatures say it can't be so: it only keeps.
			const known =
				proving && mode !== "permissive" && !again && options.fresh !== true && type !== types.DS
					? (zone) => proofs.known(call, { zone, name, type, address: reach.address })
					: undefined;
			const at = await walk.find(call, { name, type, start: begin.start, apart: begin.apart, accept, again, denied, known });
			// Answered from a kept proof: there is no reply.
			if (at.kept !== undefined) return { at, how, links: [], last: {}, proof: null };
			return { at, how, links: reading.links, last: reading.found, proof, proving };
		}

		/** What a reply has at its `place`th step: a link, or what settles the name. */
		const itemOf = (got, place) => got.links[place] ?? got.last;

		/* What goes into the answer for one step: as it came, or with what `trust` says of it. */

		/** The step as the reply has it. */
		function asCame(got, place, name) {
			const item = itemOf(got, place);
			if (item.long) throw tooLong();
			const { reply, area } = got.at;
			if (item.cname !== undefined) return { cname: item.cname, signatures: item.signatures, dnames: item.dnames, checks: [UNCHECKED] };
			if (item.end !== undefined) return { end: item.end, checks: [UNCHECKED] };
			return { authorities: denialOf(reply.message, name, area).records, rcode: rcodeOf(null, reply), checks: [UNCHECKED] };
		}

		/** The reply's proof sets that `trust` says it used, with every signature over them. */
		function used(got, list) {
			const sent = sets(spoken(got.at.reply.message.authorities, got.at.area));
			return list.flatMap(({ name, type: covered, ttl }) =>
				sent
					.filter((set) => set.type === covered && domain.equal(set.name, name))
					.flatMap((set) => timed([...set.records, ...set.signatures], ttl))
			);
		}

		/** One set: `{ ttl, proofs, checks, expanded }`, or `{ bogus }`. */
		async function judgedSet(got, set) {
			const out = await trust.set(work, set, { found: got.at, how: got.how });
			if (out.state === "bogus") return { bogus: out };
			if (!out.wildcard) return { ttl: out.ttl, proofs: [], checks: [out], expanded: false };
			const question = { name: set.name, labels: out.labels, zone: out.zone, found: got.at, how: got.how };
			const closer = await trust.wildcard(work, question);
			if (closer.state === "bogus") return { bogus: closer };
			return { ttl: out.ttl, proofs: used(got, closer.sets), checks: [out, closer], expanded: true };
		}

		async function judgedLink(got, link) {
			const marked = (checks) => checks.map((check) => ({ ...check, expanded: true }));
			if (link.dname === undefined) {
				const own = await judgedSet(got, link.alias);
				if (own.bogus !== undefined) return own;
				const checks = own.expanded ? marked(own.checks) : own.checks;
				const signatures = timed(link.signatures, own.ttl);
				return { cname: { ...link.cname, ttl: own.ttl }, signatures, dnames: [], proofs: own.proofs, checks };
			}
			const above = await judgedSet(got, link.dname);
			if (above.bogus !== undefined) return above;
			// The DNAME is what is checked (RFC 6672 5.3.1). A CNAME sent beside it is neither looked at nor handed out: the made one is.
			const cname = { ...link.made, ttl: above.ttl };
			return { cname, signatures: [], dnames: timed(link.dnames, above.ttl), proofs: above.proofs, checks: marked(above.checks) };
		}

		async function judgedEnd(got, records) {
			const found = sets(records);
			if (type === types.ANY && found.length > limits.check.set) throw rejection("limit", "too many types to check");
			const part = { end: [], proofs: [], checks: [] };
			for (const set of found) {
				// Signatures aren't signed: there is nothing to check.
				if (set.type === types.RRSIG) {
					part.end.push(...set.records);
					part.checks.push(UNCHECKED);
					continue;
				}
				const own = await judgedSet(got, set);
				if (own.bogus !== undefined) return own;
				part.end.push(...timed([...set.records, ...set.signatures], own.ttl));
				part.proofs.push(...own.proofs);
				part.checks.push(...own.checks);
			}
			return part;
		}

		async function judgedDenial(got, name) {
			const { reply, area } = got.at;
			const denial = denialOf(reply.message, name, area);
			const out = got.proof ?? (await trust.denies(work, { name, type, found: got.at, how: got.how }));
			if (out.state === "bogus") return { bogus: out };
			let soa = { ttl: 0, proofs: [], checks: [] };
			let held = [];
			/** The SOA as it may be kept: checked, of the zone that proved, signed by it and not made from a wildcard. */
			let kept = null;
			if (denial.soa !== undefined) {
				const authority = sets(spoken(reply.message.authorities, area));
				const set = authority.find((each) => each.type === types.SOA && domain.equal(each.name, denial.soa.name));
				// Where an entry left the check of the denial out, its SOA goes out as it came too, though it belongs to a zone above.
				soa = out.left === true ? { ttl: set.ttl, proofs: [], checks: [UNCHECKED] } : await judgedSet(got, set);
				if (soa.bogus !== undefined) return soa;
				held = timed([...set.records, ...set.signatures], soa.ttl);
				const [check] = soa.checks;
				if (!soa.expanded && proven(check) && domain.equal(check.zone, out.zone) && domain.equal(set.name, out.zone)) {
					const { signature, labels } = check;
					kept = { name: set.name, records: set.records, ttl: soa.ttl, signature, labels };
				}
			}
			// No proof set was used in a zone that isn't signed: the reply as it is. Else only what was looked at.
			const authorities = [...held, ...(out.verdict === null && out.sets.length === 0 ? denial.records : used(got, out.sets))];
			// The one place a proof is kept: it and its SOA have both been checked here and come from this one reply.
			if (got.proving && kept !== null && proven(out) && out.verdict !== null && out.origin === "public") {
				const { origin, said: questions, entry } = got.at;
				proofs.keep(call, { zone: out.zone, sets: out.sets, soa: kept, origin, said: questions, entry, address: reach.address });
			}
			return { authorities, proofs: soa.proofs, rcode: rcodeOf(out, reply), checks: [out, ...soa.checks] };
		}

		/** The step with its check: a part, or `{ bogus }`. What can't be finished is thrown. */
		async function genuine(got, place, name) {
			const item = itemOf(got, place);
			if (item.long) {
				// Only a genuine DNAME ends the call: a forged one is worth a second try like any other set.
				const above = await judgedSet(got, item.dname);
				if (above.bogus !== undefined) return above;
				throw tooLong();
			}
			if (item.cname !== undefined) return judgedLink(got, item);
			return item.end !== undefined ? judgedEnd(got, item.end) : judgedDenial(got, name);
		}

		/** The step as far as it can be judged. "permissive" lets through what it couldn't finish checking. */
		async function judged(got, place, name) {
			const proof = got.at.kept;
			// From a kept proof: it was checked when it was kept, and there is nothing else to read.
			if (proof !== undefined) {
				const rcode = rcodeOf({ state: "secure", verdict: proof.verdict }, null);
				return { authorities: proof.records, rcode, checks: [{ state: "secure" }] };
			}
			if (work === null) return asCame(got, place, name);
			try {
				return await genuine(got, place, name);
			} catch (error) {
				if (held !== "permissive" || !unfinished(error)) throw error;
				return asCame(got, place, name);
			}
		}

		/**
		 * The one place that decides whether a name is looked at once more, and what stands. Once for each name: the chain comes to a
		 * name once.
		 * @returns {Promise<{ got: object, place: number, part: object }>}
		 */
		async function settled(name, got, place) {
			let part = await judged(got, place, name);
			if (part.bogus === undefined) return { got, place, part };
			if (!part.bogus.final) {
				try {
					const other = await fetch(name, { server: got.at.server });
					const second = await genuine(other, 0, name);
					if (second.bogus === undefined) return { got: other, place: 0, part: second };
				} catch (error) {
					// The first verdict stands, whatever went wrong with the second try; only the call's own end and limit don't.
					if (error.aborted || (error.code === "limit" && held !== "permissive")) throw error;
				}
			}
			if (!options.isolated) failures.note(options.lan, fold(question.name), part.bogus);
			const { reason, zone } = part.bogus;
			if (held !== "permissive") throw rejection("bogus", "a check failed", { reason, zone });
			// The first reply: what the client would have got without checking, and the second may have come from a worse server.
			part = asCame(got, place, name);
			return { got, place, part };
		}

		const parts = {
			rcode: constants.rcode().NOERROR,
			cnames: [],
			signatures: [],
			dnames: [],
			end: [],
			at: null,
			authorities: [],
			proofs: [],
			checks: [],
			next: null
		};
		const done = () => {
			const authorities = parts.next === null ? [...parts.authorities, ...parts.proofs] : [];
			const result = shaped({ ...parts, authorities, authenticated: work !== null && authenticated(parts.checks, parts.next) }, asks);
			return work === null || work.unchecked.size === 0 ? result : left(result, [...work.unchecked], exceptions);
		};
		let name = domain.canonical(question.name);
		const way = { seen: new Set([fold(name)]), stop: (each) => options.stop(each), hidden: (each) => hidden(each, reach) };

		let got = null;
		let place = 0;
		for (;;) {
			// One `find` for each name the replies before didn't settle.
			if (got === null) {
				got = await fetch(name);
				place = 0;
			}
			if (got.links[place] === undefined && got.at.kept === undefined) {
				if (got.last === null) {
					got = null;
					continue;
				}
				const { reply, area } = got.at;
				// A target the reply says nothing about is asked for by itself.
				const said = reply.kind === "negative" || denialOf(reply.message, name, area).soa !== undefined;
				if (place > 0 && got.last.end === undefined && !got.last.long && !said) {
					got = null;
					continue;
				}
			}
			const step = await settled(name, got, place);
			got = step.got;
			place = step.place;
			const { part } = step;
			parts.checks.push(...part.checks);
			parts.proofs.push(...(part.proofs ?? []));

			if (part.cname !== undefined) {
				parts.cnames.push(part.cname);
				parts.signatures.push(...part.signatures);
				parts.dnames.push(...part.dnames);
				if (!followed(type)) return done();
				from = got.at.from;
				const { target } = part.cname.data;
				const link = follow(target, way);
				if (link.stopped) {
					parts.next = link.name;
					return done();
				}
				name = target;
				// Where the same reply answers for it too, nothing is fetched for it.
				went(name, got.how);
				place++;
				continue;
			}
			if (part.end !== undefined) {
				parts.end = part.end;
				parts.at = name;
			} else {
				parts.rcode = part.rcode;
				parts.authorities = part.authorities;
			}
			return done();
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
		const reason = code === "bogus" && cause.reason !== undefined ? { reason: cause.reason, zone: cause.zone } : {};
		return rejection(code, `${name} ${type} could not be answered (${code})`, { cause, ...reason });
	}

	async function resolve(question, options) {
		try {
			if (question.class !== wire().constants.class().IN) throw rejection("failed", "only the class IN is answered");
			const { address, signal, deadline, lan, isolated, blank, dnssec } = options;
			// The two switches, made once: is anything checked, and does DO go out.
			const judging = mode !== "off" && dnssec?.unchecked !== true;
			// A client's CD goes on to a forwarder as it came, whether anything is checked here or not.
			const unchecked = dnssec?.unchecked === true;
			const checking = judging || dnssec?.wanted === true;
			const settings = { address, signal, deadline, lan, isolated, blank, minimise, unchecked, checking, timeout, ipv6 };
			return await walk.run(settings, async (call) => {
				const work = judging ? trust.begin(call, { strict: options.strict === true }) : null;
				try {
					return await chain(call, question, options, work);
				} finally {
					if (work !== null) trust.end(work);
				}
			});
		} catch (cause) {
			throw failure(question, cause);
		}
	}
	/** The names whose checks failed for one side, the newest first: inside unless `lan: false` asks for outside. */
	resolve.bogus = ({ lan = true } = {}) => failures.list(lan);
	return resolve;
}
