/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/iterate.mjs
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
 * @fileoverview From a name to the reply of the server that has it: from the root, or from the deepest cut that is kept, down the
 * referrals (design 5.2, 5.3, 5.5). Most servers are shown only a part of the name (RFC 9156). It reads no answer and follows no
 * chain.
 *
 * Every walk ends: a referral goes at least one label down, the steps of a `find` are counted, lookups of name servers are limited in
 * depth and number, and ask.mjs limits the exchanges and the time.
 *
 * Each walk has a node: the one `find` started, or a lookup of a name server's address. `needs` are the lookups it waits for, `ours`
 * says that `address` said something on its way.
 *
 * A lookup of a name server ends in one of three ways: with addresses, with "it has none", or stopped, before it knew. Only what it
 * ended with counts for the cut that needs it, not what happened on its way. A stop is `{ why, at }`: the error when the code is one to
 * hand on (`busy`, `timeout`, and `unready` for a walk with a start of its own), and the key of the cut whose servers stayed silent,
 * null when it was anything else.
 *
 * A call with a route has walks of two kinds. One begins at the route's servers (`start`, where.mjs). One leaves the route (`apart`):
 * it reads what is public and leaves nothing, and ask.mjs gets its servers as of origin `none`, so that nothing is noted about them.
 */

import { redirects, rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { negative } from "./life.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";
import { sets } from "./sets.mjs";
import { familyOf, isForwarder, isGlobal, LAST } from "./servers.mjs";

/** The failures that say something about the servers asked, not about this call or this host. */
const NO_ANSWER = ["timeout", "unreachable", "address", "failed", "loop"];
const unanswered = (err) => NO_ANSWER.includes(err?.code) && err.aborted !== true;
/** What ends a lookup and not the call: no answer, no room for an exchange, or its own steps used up. */
const passed = (err) => unanswered(err) || err?.code === "busy" || err?.steps === true;

/** Throws once the call is over, so that a step that is just waking up sends and asks nothing more. */
function alive(state) {
	if (state.ended) throw rejection("timeout", "the call was aborted", { aborted: true });
}

/** The stop of a host that was never asked for: a limit, or a circle. */
const UNASKED = Object.freeze({ why: null, at: null });
/** Several stops as one, null for none. A cut is named only when it is the same for all. */
const joined = (stops) =>
	stops.length === 0
		? null
		: { why: stops.find((stop) => stop.why !== null)?.why ?? null, at: stops.every((stop) => stop.at === stops[0].at) ? stops[0].at : null };

const node = () => ({ needs: new Set(), ours: false, result: null });
/** Is `wanted` the lookup `from`, or one it waits for? Waiting for `from` would then never end. Nothing ever closes such a circle. */
const waitsFor = (from, wanted) => from === wanted || [...from.needs].some((next) => waitsFor(next, wanted));

/**
 * The next name to show (RFC 9156 2.3): one label more for each of the first `minimise.single` steps, then what is left spread over
 * the rest up to `minimise.most`, the larger portions last. A run of labels that begin with `_` is never split.
 * @param {string} name the full name
 * @param {number} known how many labels are done with
 * @param {number} step how many shortened names this walk has shown
 * @returns {string} the end of `name`, or `name` itself
 */
export function shown(name, known, step) {
	const { domain } = wire();
	const count = domain.count(name);
	const { single, most } = limits.minimise;
	let labels = count;
	if (step < single) labels = known + 1;
	else if (step < most) labels = known + Math.max(1, Math.floor((count - known) / (most - step)));
	const underscore = (n) => domain.last(name, n).startsWith("_");
	while (labels < count && underscore(labels) && underscore(labels + 1)) labels++;
	return domain.last(name, Math.min(labels, count));
}

/** What a fact from one cut rests on: the cut and every server it has, silent ones included. */
const originOf = (visit) => origins.fact(visit.origin, ...visit.servers.map((server) => server.origin));

/** `address` said something: what this cut's servers do counts for this call only, and so does what the walk finds. */
function claimed(visit, self) {
	visit.origin = "none";
	self.ours = true;
}

/** A server as a walk apart hands it to ask.mjs: of origin none. `learnt` is its true one, which `may` reads and the walk takes back. */
const unnoted = (server) => ({ ...server, origin: "none", learnt: server.origin });

/** The cut a visit is about, in a call. */
const keyOf = (cut) => JSON.stringify([cut.origin, wire().domain.key(cut.zone)]);

const serverOf = (address, origin, from) => ({ address, port: 53, origin, route: null, from });
/** A server whose address came from a server of origin none is what names its own names (design 7.1). */
const named = (address, above, found, host, from) =>
	serverOf(address, origins.server(above, null, found), found === "none" ? { kind: "server", name: host } : from);

/**
 * @param {object} options `ask` from ask.mjs, `cuts` from cut.mjs, `ranges` from ranges.mjs, `root` with `ready(call)` and
 *   `status()`, `store` from store.mjs, `where` from where.mjs: without it a server whose way is a route is left out
 */
export function createWalk({ ask, cuts, ranges, root, store, where }) {
	/** What a call holds beside what ask.mjs keeps on it. */
	const states = new WeakMap();

	/** Can this call count on the address? Not where it may not ask it, or its family is absent or rests: then the other one is needed. */
	const counts = (call, address) => !ask.barred(call, { address, route: null }) && call.ranks[familyOf(address)] < LAST;

	/**
	 * A host as `seek` follows it: `known` are the addresses that came with the cut, `route` another route that has the others.
	 */
	const hostOf = (call, { host, from, route }, known) => ({
		host,
		from,
		route,
		addresses: known.map(({ address }) => address),
		left: [4, 6]
			.filter((family) => !known.some(({ address }) => familyOf(address) === family))
			.sort((a, b) => call.ranks[a] - call.ranks[b])
	});

	/**
	 * Which addresses does a host of a cut have, as far as that is known without asking a server? `address` is asked first, then the
	 * glue, then `seek` for the rest.
	 */
	function hostAddresses(state, half, cut, start, visit, { host, from, given }, self) {
		const { call } = state;
		const { domain } = wire();
		const glue = cut.glue.filter((each) => domain.equal(each.host, host));
		const follow = (way, came) => {
			const each = hostOf(call, way, came);
			visit.hosts.push(each);
			visit.servers.push(...seek(state, half, cut, start, visit, each));
		};
		// The root's own names aren't asked about. A route's are.
		if (cut.zone !== "." || start !== null) {
			alive(state);
			try {
				given ??= state.address(host, from);
			} catch {
				given = { addresses: [] };
			}
			if (given !== null) {
				// It depends on one of our own entries: a failure counts only where it would count for everybody.
				claimed(visit, self);
				const origin = origins.server(cut.origin, given, cut.origin);
				const known = (address) => visit.servers.push(serverOf(address, origin, { kind: "server", name: host }));
				for (const address of given?.addresses ?? []) known(address);
				if (given?.route !== undefined && where !== undefined) {
					// The route this walk is on already: what its servers sent along is their word about the host. Without it a server whose name
					// lies in its own zone would wait for itself.
					const sent = start?.from?.id !== undefined && given.route?.id === start.from.id ? glue : [];
					for (const each of sent) known(each.address);
					// Else a lookup like any other, over the route that has the addresses.
					follow({ host, from, route: given.route }, sent);
				}
				return;
			}
			visit.said.push({ host, from });
		}
		for (const each of glue) visit.servers.push(named(each.address, cut.origin, each.origin, host, from));
		follow({ host, from }, glue);
	}

	/**
	 * What does this call need of a host beside the addresses it has? Nothing while it can count on one of them, else the families
	 * that are left: from the memory, or by a lookup, which goes to `visit.pending`. This is the one place that decides it. It is
	 * asked when the visit begins, and again before the visit ends, since a family may have been shut in between.
	 * @param {{ host: string, from: object | null, route?: object, addresses: string[], left: number[] }} each `left` are the families
	 *   that neither the glue, the memory nor a lookup was asked for
	 * @returns {object[]} the servers that the memory gave
	 */
	function seek(state, half, cut, start, visit, each) {
		const { call } = state;
		const { domain } = wire();
		const { host, from, route } = each;
		if (each.addresses.some((address) => counts(call, address))) return [];

		// For a name at or below a route's zone only what that route said counts.
		let wanted = ["public"];
		if (start !== null) wanted = domain.within(host, start.zone) ? [start.origin] : [start.origin, "public"];
		const servers = [];
		const unknown = [];
		const left = [];
		for (const family of each.left) {
			// No lookup for an address that can't be asked. A family that is shut may hide a server; one the setting leaves out doesn't.
			if (ask.bars(call, family)) {
				if (ask.shuts(call, family)) visit.missing = true;
				left.push(family);
				continue;
			}
			// What another route's servers say of a host is kept nowhere.
			const kept = route !== undefined ? null : cuts.address.find(half, host, family, { address: state.question, origins: wanted });
			if (kept === null) {
				unknown.push(family);
				continue;
			}
			for (const address of kept.addresses) servers.push(named(address, cut.origin, kept.origin, host, from));
			each.addresses.push(...kept.addresses);
			visit.said.push(...kept.entry.said);
		}
		if (unknown.length > 0 && !each.addresses.some((address) => counts(call, address))) {
			visit.pending.push({ host, from, route, families: unknown, each });
		} else left.push(...unknown);
		each.left = left;
		// What the memory gave obeys the route's rule too: `again` asks after `open` has applied it.
		return cut.takes ? servers.filter(cut.takes) : servers;
	}

	/** One cut as this walk sees it now: the servers that are known, the hosts still to look up and `more` for ask.cut. */
	function open(state, half, cut, start, apart, depth, self) {
		const visit = {
			servers: [],
			hosts: [],
			pending: [],
			said: [...(cut.entry?.said ?? [])],
			origin: cut.origin,
			full: cut.whole,
			failed: false,
			missing: false
		};
		// A route's start has both: the servers with an address and the names of the others.
		if (cut.list !== undefined) visit.servers = cut.list.map((server) => ({ ...server, from: server.from ?? cut.from ?? null }));
		for (const name of cut.names ?? []) hostAddresses(state, half, cut, start, visit, name, self);
		// A route's own zone, for a client outside: where.mjs chose which of its servers may be asked.
		if (cut.takes) visit.servers = visit.servers.filter(cut.takes);
		visit.more = further(state, half, cut, start, apart, visit, depth, self);
		return visit;
	}

	/**
	 * The lookups of one cut: a few at once, each only when asked for. The first host that yields an address goes back at once, the
	 * others go on and are there for the next time. A host that is being looked up already isn't looked up again: it is waited for,
	 * unless that would be waiting for this walk itself. At the end `ended` says what it came to.
	 *
	 * The caller may be told before a lookup is waited for (`waits`), and may give up while it waits (`closed`): then nothing is taken
	 * from the lookups, and what they found is there for the next call.
	 * @returns {(caller?: { waits?: () => void, closed?: () => boolean }) => Promise<object[] | null | false>}
	 */
	function further(state, half, cut, start, apart, visit, depth, self) {
		const running = new Set();
		const found = [];
		// The hosts of this cut that the call has looked up, however often it comes to it, and what stopped the last lookup of each.
		// One of them may be looked up again.
		const key = keyOf(cut);
		const tally = state.cuts.get(key) ?? { hosts: new Set(), stops: new Map() };
		state.cuts.set(key, tally);
		/** The hosts this visit has no address for by itself. */
		const wanted = new Set(visit.pending.map((each) => each.host));
		let broken = null;
		const room = (host) =>
			depth < limits.lookup.depth &&
			running.size < limits.lookup.together &&
			(tally.hosts.has(host) || tally.hosts.size < limits.lookup.cut) &&
			state.lookups < limits.lookup.call;

		/**
		 * The way the lookup of a host goes: over the route another `address` gave, over the walk's own for a name at or below its zone,
		 * else through the public DNS, apart when this walk is or when a cut that isn't public named the host.
		 */
		function way(next) {
			if (next.route !== undefined) return { start: null, apart: true };
			if (start !== null && wire().domain.within(next.host, start.zone)) return { start, apart };
			return { start: null, apart: apart || cut.origin !== "public" };
		}

		/**
		 * A running lookup is known by its way as well as its host: a public answer is never taken for a route's, or the other way round. One
		 * that leaves out what `takes` doesn't take isn't shared with a cut that has no such rule.
		 */
		function known(next) {
			const over = next.route !== undefined ? `given ${next.route.id}` : (way(next).start?.origin ?? "public");
			return JSON.stringify([over, way(next).apart, Boolean(cut.takes), next.host]);
		}

		/** A new lookup of one host, for whoever needs it. */
		function begin(next) {
			const child = node();
			const key = known(next);
			child.depth = depth + 1;
			tally.hosts.add(next.host);
			state.lookups++;
			state.looking.set(key, child);
			// Before it runs: a lookup that it begins at once must see that this walk waits for it.
			self.needs.add(child);
			child.result = lookup(state, half, cut, next, way(next), child, child.depth).finally(() => {
				if (state.looking.get(key) === child) state.looking.delete(key);
			});
			return child;
		}

		/** Take what a lookup gives, as this cut's servers. */
		function wait(child, { host, from, families, each }) {
			self.needs.add(child);
			const learn = () => {
				if (child.ours) claimed(visit, self);
			};
			const job = child.result
				.then(
					(out) => {
						learn();
						tally.stops.set(host, out.stop);
						if (out.addresses.length > 0) {
							visit.said.push(...out.said);
							// A lookup ends at the first family that gives something: those after it are left.
							each.addresses.push(...out.addresses);
							each.left.push(...families.slice(families.indexOf(familyOf(out.addresses[0])) + 1));
						}
						for (const address of out.addresses) found.push(named(address, cut.origin, out.found, host, from));
					},
					// What ends the call: every other end is a result. That the public DNS can't be asked ends only a walk that goes there: a
					// route's servers are still asked.
					(err) => {
						learn();
						if (start !== null && err.code === "unready") tally.stops.set(host, { why: err, at: null });
						else broken ??= err;
					}
				)
				.finally(() => {
					self.needs.delete(child);
					running.delete(job);
				});
			running.add(job);
		}

		/** The lookup of a host that runs already. One that runs deeper than our own would has less room, and isn't taken. */
		const shared = (next) => {
			const other = state.looking.get(known(next));
			return other !== undefined && other.depth <= depth + 1 ? other : undefined;
		};

		/**
		 * May none of a host's addresses be asked any more, though it had some? Then a family was shut since, and what the host has
		 * of the other one is needed now.
		 * @returns {boolean} is there anything new to ask or to look up?
		 */
		function again() {
			const before = visit.pending.length;
			for (const each of visit.hosts) {
				const gone = each.addresses.length > 0 && each.addresses.every((address) => ask.barred(state.call, { address, route: null }));
				if (gone) found.push(...seek(state, half, cut, start, visit, each));
			}
			for (const { host } of visit.pending) wanted.add(host);
			return found.length > 0 || visit.pending.length > before;
		}

		/**
		 * Every lookup is over and there is no further server. May one be missing, and through whose fault? Decided here only.
		 * @returns {null | false} null: the cut has no other server that could be found, or only through its own silent ones, so the
		 *   question can count against it. false: one may be missing. Without any server to ask it throws what stopped the lookups:
		 *   that isn't a zone without an address
		 */
		function ended() {
			if (broken !== null) throw broken;
			for (const { host } of visit.pending) if (!tally.stops.get(host)) tally.stops.set(host, UNASKED);
			const stop = joined([...tally.stops].filter(([host, each]) => wanted.has(host) && each !== null).map(([, each]) => each));
			if (stop !== null && stop.why !== null && visit.servers.every((server) => ask.barred(state.call, server))) {
				throw rejection(stop.why.code, `the name servers of ${cut.zone} could not be looked up`, { at: stop.at });
			}
			// ask.mjs sees an origin of none by itself only when it had it from the start: `address` may have spoken since.
			return (stop !== null && stop.at !== key) || visit.origin === "none" || visit.missing ? false : null;
		}

		return async function more({ waits, closed } = {}) {
			for (;;) {
				alive(state);
				if (closed?.()) return [];
				if (found.length > 0) {
					const batch = found.splice(0);
					visit.servers.push(...batch);
					return batch;
				}
				for (;;) {
					// Waiting for a lookup that runs already starts none, so no limit counts for it.
					const at = visit.pending.findIndex((each) => shared(each) !== undefined || room(each.host));
					if (at < 0) break;
					const [next] = visit.pending.splice(at, 1);
					const other = shared(next);
					// Two cuts that need each other's hosts end here.
					if (other !== undefined && waitsFor(other, self)) tally.stops.set(next.host, UNASKED);
					else wait(other ?? begin(next), next);
				}
				if (running.size > 0) {
					waits?.();
					await Promise.race(running);
				} else if (found.length === 0 && !again()) return ended();
			}
		};
	}

	/**
	 * The addresses of one host, asked of the servers that have them: one family first, the other only when that gave nothing.
	 * @returns {Promise<{ addresses: string[], found?: string, said?: object[], stop: object | null }>} no address and no stop: it has
	 *   none that this cut may use. An address and a stop: the other family got no answer
	 */
	async function lookup(state, half, cut, { host, from, families, route }, down, self, depth) {
		const { domain, constants } = wire();
		const types = constants.type();
		const IN = constants.class().IN;
		let over = down.start;
		if (route !== undefined) {
			// That route is asked and nobody else. One that may not be asked leaves the host without addresses.
			self.ours = true;
			try {
				const options = { route, address: state.question, lan: state.call.lan, isolated: state.call.isolated };
				over = where.start(host, options, from).start;
			} catch {
				return { addresses: [], stop: null };
			}
			if (over === null) return { addresses: [], stop: null };
		}
		/** What stopped a family. It says nothing about the host: it may well have that address. */
		const stops = [];
		for (const family of families) {
			const type = family === 4 ? types.A : types.AAAA;
			let out;
			try {
				out = await walk(state, { name: host, type, start: over, apart: down.apart }, depth, self);
			} catch (err) {
				if (!passed(err)) throw err;
				stops.push({ why: err.code === "busy" || err.code === "timeout" ? err : null, at: err.at ?? null });
				continue;
			}
			const { answers, authorities } = out.reply.message;
			const own = answers.filter((record) => record.class === IN && domain.equal(record.name, host));
			// A name server's name is never an alias (RFC 2181 10.3).
			if (own.some((record) => record.type === types.CNAME) || answers.some((record) => redirects(record, host))) {
				return { addresses: [], stop: null };
			}

			const said = [{ host, from }, ...out.said];
			// Whatever the last server was: with `address` on the way it holds for this call only.
			const found = self.ours ? "none" : out.origin;
			// What the forwarders for every name say of a host is kept nowhere: only what is proven is, and trust.mjs keeps that.
			const keep = (addresses, ttl) => {
				if (isGlobal(out.server)) return;
				cuts.address.keep(half, host, family, { addresses, origin: cut.origin, found, ttl, said, under: cut.entry });
			};
			const records = own.filter((record) => record.type === type);
			if (records.length === 0) {
				const soa = authorities.find(
					(record) => record.class === IN && record.type === types.SOA && domain.within(host, record.name) && domain.within(record.name, out.zone)
				);
				if (soa !== undefined) keep([], negative(soa));
				continue;
			}
			const [set] = sets(records);
			const addresses = set.records
				.map((record) => record.data.address)
				.filter((address) => ranges.follow(address, { by: out.server.address, lan: state.call.lan }))
				.filter((address) => !cut.takes || cut.takes({ address }))
				.slice(0, limits.lookup.addresses);
			if (addresses.length === 0) continue;
			// Not kept when the other family got no answer, or that one would never be asked for again.
			if (stops.length === 0) keep(addresses, set.ttl);
			return { addresses, found, said, stop: joined(stops) };
		}
		return { addresses: [], stop: joined(stops) };
	}

	/** The cut a referral leads to, kept when it may be. */
	function referred(state, half, cut, visit, name, { reply, server }) {
		const value = cuts.read(reply.message, { name, zone: cut.zone, server, lan: state.call.lan });
		if (value === null) throw rejection("failed", "a referral could not be read");
		const origin = originOf(visit);
		const entry = cuts.keep(half, value, { origin, said: visit.said, under: cut.entry });
		return { zone: value.zone, names: value.names, glue: value.glue, ds: value.ds, origin, entry, whole: false };
	}

	/**
	 * The walk for one name. `said` is every `address` question asked on the way, `cuts` the cuts it stood at, from the first to the
	 * last. In a walk that is `apart` their origins say none: what is read there mustn't be filed as public.
	 */
	async function walk(state, { name, type, start: given = null, apart = false, accept, again, denied, known: kept }, depth, self) {
		alive(state);
		const { call } = state;
		// A walk without a start goes to the public DNS. Where that begins is asked here only, once for the call: a change of the
		// forwarders doesn't reach a call that runs.
		if (given === null && state.world === undefined) {
			try {
				state.world = where?.world?.({ name, address: state.question, lan: call.lan, isolated: call.isolated }) ?? null;
			} catch (error) {
				state.world = { error };
			}
		}
		if (given === null && state.world?.error) throw state.world.error;
		const start = given ?? state.world;
		const { domain, constants } = wire();
		const types = constants.type();
		const half = store.for(call.lan, { isolated: call.isolated || apart, blank: call.blank });
		const full = domain.canonical(name);
		const count = domain.count(full);

		/**
		 * How far a reply of this server is believed: the zone, but for a client inside everything that a zone's forwarder says, since the
		 * administrator chose who answers. trust.mjs goes by the zone all the same.
		 */
		const areaOf = (server, zone) => (call.lan === true && isForwarder(server) && !isGlobal(server) ? "." : zone);

		/** One question to the servers of a visit. What `ask.mjs` learns of a walk apart counts for nobody. */
		async function put(visit, asked) {
			const { accept } = asked;
			const request = { ...asked, accept: accept && ((reply, server, zone) => accept(reply, server, areaOf(server, zone))) };
			if (!apart) return ask.cut(call, { ...request, list: [...visit.servers], origin: visit.origin, more: visit.more });
			const more = async (caller) => {
				const found = await visit.more(caller);
				return Array.isArray(found) ? found.map(unnoted) : found;
			};
			const out = await ask.cut(call, { ...request, list: visit.servers.map(unnoted), origin: "none", more });
			return { reply: out.reply, server: { ...out.server, origin: out.server.learnt } };
		}

		/** A route's zone as the cut a walk begins at. */
		const begun = start && {
			zone: start.zone,
			list: start.list,
			names: start.names ?? [],
			takes: start.takes ?? null,
			glue: [],
			from: start.from,
			origin: start.origin,
			entry: undefined,
			whole: false
		};

		// The one question that goes to the route's zone about itself (design 5.2).
		if (start !== null && type === types.DS && domain.equal(full, start.zone)) {
			const visit = open(state, half, begun, start, apart, depth, self);
			const { reply, server } = await put(visit, { name: full, type, cut: start.zone, accept });
			const { said } = visit;
			const { from } = server;
			const area = areaOf(server, start.zone);
			return { reply, server, zone: start.zone, area, origin: originOf(visit), entry: undefined, from, said, cuts: [], itself: true };
		}

		let cut;
		// A forwarder is asked for every name below its zone: a cut that is kept would send it past the forwarder.
		const forwarded = start?.list.some(isForwarder) === true;
		const entry = forwarded
			? null
			: cuts.find(half, full, type, {
					address: state.question,
					origins: start === null ? ["public"] : [start.origin],
					floor: start?.zone ?? null
				});
		if (entry !== null) cut = { ...entry.value, origin: entry.origin, entry };
		else if (start !== null) cut = begun;
		else cut = { ...(await root.ready(call)), origin: "public", entry: undefined };

		/**
		 * While somebody else answers in place of the root servers no name goes out to the public DNS (design 5.1): it would be shown to
		 * whoever that is. Asked before every question, so also for a kept cut and before the whole name follows a shortened one.
		 */
		const genuine = () => {
			if (start === null && root.status().intercepted) throw rejection("unready", "somebody else answers in place of the root servers");
		};

		// A forwarder is asked for the whole name.
		const plain = !state.minimise || forwarded;
		const allowed = limits.call.steps + count;
		const visits = [];
		const stood = [cut];
		let known = domain.count(cut.zone);
		let step = 0;
		let visit = null;

		for (let steps = 1; ; steps++) {
			alive(state);
			genuine();
			if (steps > allowed) throw rejection("limit", `${full} needs too many steps`, { steps: true });
			if (visit === null) {
				// A kept proof may settle the whole name here, before anything is asked at this cut or looked up for it.
				if (kept !== undefined) {
					const proof = await kept(cut.zone);
					alive(state);
					genuine();
					if (proof !== null) {
						const { zone, origin, entry } = cut;
						return { kept: proof, reply: null, server: null, zone, area: zone, origin, entry, from: null, said: [], cuts: [] };
					}
				}
				visit = open(state, half, cut, start, apart, depth, self);
				visits.push(visit);
			}
			const next = plain || visit.full ? full : shown(full, known, step);
			const short = domain.count(next) < count;
			const asked = short ? next : full;
			if (short) step++;

			let out;
			try {
				out = await put(visit, {
					name: asked,
					type: short ? types.A : type,
					cut: cut.zone,
					short,
					signed: cut.ds?.records.some((record) => record.type === types.DS) === true,
					again: short ? undefined : again,
					accept: short ? undefined : accept
				});
			} catch (err) {
				if (!unanswered(err)) throw err;
				genuine();
				// Whose silence it was, for whoever needs this name. One that comes from a lookup has it already.
				if (err.at === undefined) err.at = err.code === "timeout" ? keyOf(cut) : null;
				// A shortened name that fails: the whole name, at the same cut, at once.
				if (short) {
					visit.full = true;
					// One that never left says nothing about the servers.
					visit.failed = err.unsent !== true;
					continue;
				}
				throw err;
			}
			// The whole name worked where a shortened one had failed. Noted only when this walk saw the cut as its entry holds it: with
			// servers that `address` gave, others would inherit what only these did.
			if (!short && visit.failed && cut.entry && originOf(visit) === cut.entry.origin) cut.entry = cuts.whole(half, cut.entry);

			const { reply, server } = out;
			/** What this walk comes back with, when this reply ends it. */
			const settled = () => ({
				reply,
				server,
				zone: cut.zone,
				area: areaOf(server, cut.zone),
				origin: origins.fact(cut.origin, ...visits.map(originOf)),
				entry: cut.entry,
				from: server.from ?? null,
				said: visits.flatMap((each) => each.said),
				cuts: stood.map(({ zone, ds, origin, entry }) => ({ zone, ds: ds ?? null, origin: apart === true ? "none" : origin, entry }))
			});
			if (reply.kind === "referral") {
				cut = referred(state, half, cut, visit, asked, out);
				stood.push(cut);
				known = domain.count(cut.zone);
				visit = null;
				continue;
			}
			if (short) {
				// Unsigned, so not believed: some servers say this of a name that only has names below it.
				if (reply.rcode === constants.rcode().NXDOMAIN) {
					// Unless the caller has proof that the whole name isn't there either. A lookup of a server's address is given no `denied`.
					if (denied !== undefined) {
						alive(state);
						const result = settled();
						if (await denied(result)) return result;
					}
					visit.full = true;
					continue;
				}
				// A DNAME above the name moves it. The reply to the whole name has that DNAME too, and only that one is put to `accept`.
				if (reply.message.answers.some((record) => redirects(record, full) && domain.within(record.name, cut.zone))) visit.full = true;
				else known = domain.count(asked);
				continue;
			}
			return settled();
		}
	}

	return Object.freeze({
		/**
		 * The only way to get a call. It ends when `fn` has settled, or at once when the caller's signal fires: what still runs is
		 * aborted and `address` is let go.
		 * @param {object} options what ask.begin takes, plus `address(host, from)` and `minimise` (the setting)
		 * @param {(call: object) => Promise<unknown>} fn
		 */
		async run({ address, minimise = true, signal = null, ...options }, fn) {
			if (typeof address !== "function") throw new TypeError("walk.run: address is needed");
			if (signal?.aborted) throw rejection("timeout", "the call was aborted", { aborted: true });
			const controller = new AbortController();
			const call = ask.begin({ ...options, signal: controller.signal });
			const state = { call, address, minimise: minimise !== false, ended: false, lookups: 0, looking: new Map(), cuts: new Map() };
			state.question = (host, from) => {
				alive(state);
				return state.address(host, from);
			};
			states.set(call, state);
			const end = () => {
				if (state.ended) return;
				state.ended = true;
				ask.end(call);
				controller.abort();
				signal?.removeEventListener("abort", end);
				state.address = null;
			};
			signal?.addEventListener("abort", end, { once: true });
			try {
				return await fn(call);
			} finally {
				end();
			}
		},

		/**
		 * The first reply that settles a name: an answer, a CNAME or DNAME on the way, NODATA or NXDOMAIN. It is always a reply to the
		 * whole name, and one that `accept` took.
		 * @param {object} call from `run`
		 * @param {{ name: string, type: number, start?: object | null, accept?: (reply: object, server: object, zone: string) => boolean,
		 *   apart?: boolean, again?: { server: object }, denied?: (found: object) => Promise<boolean>,
		 *   known?: (zone: string) => Promise<object | null> }} request
		 *   `start` is `{ zone, list, names, origin, from, takes }`: the servers to begin with, and the zone the walk never leaves upwards.
		 *   `takes`, null for a client inside, says of a server that is found later whether it may be asked. A name may have `given`,
		 *   what `address` said of it.
		 *   `apart`: the call has a route and this walk leaves it; its origin is given as `none`. `again`: the reply of this server was
		 *   of no use (ask.cut). `denied`: a shortened name got NXDOMAIN; true says the whole name is proven not to exist, and the walk
		 *   ends with that reply, which `accept` has not seen. `known`: asked at each cut the walk comes to, before anything goes to its
		 *   servers; what it gives ends the walk, as `kept`, with `reply` and `server` null
		 * @returns {Promise<{ reply: object, server: object, zone: string, area: string, origin: string, entry: object | null | undefined,
		 *   from: object | null, said: object[], cuts: { zone: string, ds: object | null, origin: string, entry: object | null | undefined }[]
		 *   }>} `entry` is the cut's: undefined where there is none, null when it wasn't kept. `itself: true` beside them: a route's zone
		 *   was asked about its own DS
		 */
		async find(call, request) {
			const found = await walk(states.get(call), request, 0, node());
			return request.apart === true ? { ...found, origin: "none" } : found;
		},

		/** The guarded `address` of a call, undefined for a call this walk doesn't know. For `may` in where.mjs. */
		question: (call) => states.get(call)?.question
	});
}
