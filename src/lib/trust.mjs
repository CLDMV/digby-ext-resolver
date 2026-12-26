/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/trust.mjs
 *	@Date: 2026-12-25T09:00:00-08:00 (1798218000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T09:00:00-08:00 (1798218000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is it genuine? From the root's keys down to a zone, and from the zone to one record set or one denial (DNSSEC,
 * design 9.3, 9.5, 5.4). `zone`, `set`, `denies` and `wildcard` are the questions; docs/trust.md says what they answer.
 *
 * Three things hold everywhere. A zone is "insecure" only when a zone above it has proven it, never because something is missing,
 * late or unreadable. What is taken from the memory is not enough to call anything "bogus": it is asked for once more. And every
 * question waits only for zones above its own name, so nothing waits for itself.
 *
 * A zone of our own behind a route is checked too. Where its DS and its keys are asked, and under which origin they are read and
 * kept, is `way`'s to say. The administrator made such a zone, so it exists, whatever the public tree says.
 *
 * Whose fault a "bogus" is, is decided where it is found and goes along with it (`FAULTS`). Whoever gets one from another zone hands
 * it on as it is.
 *
 * An administrator's entry for one domain (exceptions.mjs) changes this for that domain and what is below it, and for nothing else:
 * either nothing there is checked for a while, or its own keys are the top of its chain.
 */

import { rejection } from "./ask.mjs";
import { fold } from "./cut.mjs";
import { wire } from "./codec.mjs";
import { signed } from "./life.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";
import { sets } from "./sets.mjs";
import { doubled, isGlobal } from "./servers.mjs";
import { usable } from "./store.mjs";

/** The most that one call may use of each thing that is counted. */
const MOST = { checks: limits.check.signatures, records: limits.check.prepared, failed: limits.check.failed };
/** Of several reasons, the most telling one has the highest rank. */
const TELLS = { key: 1, signature: 2, early: 3, expired: 3 };

/**
 * Whose fault is it that something is bogus, and what follows? The only place that says so.
 * - `reply`: these records don't hold. In a zone's own DS or DNSKEY reply that makes it `zone` (`ofZone`).
 * - `zone`: the zone's own DS or keys fail.
 * - `absent`: its parent proves that there is no zone of this name. Another server's reply may not name it.
 * - `limit`: the call has used up what it may. The zones that used most of it rest, which `heavy` sees to.
 * - `resting`: it failed a moment ago.
 *
 * `final`: another server can't help. `own`: said about the zone itself, so what it rests on in the memory is asked for once more,
 * and its cut goes. `bad`: it rests.
 */
const FAULTS = Object.freeze({
	reply: { final: false, own: false, bad: false },
	zone: { final: true, own: true, bad: true },
	absent: { final: false, own: true, bad: false },
	limit: { final: true, own: false, bad: false },
	resting: { final: true, own: false, bad: false }
});

const same = (a, b) => wire().domain.equal(a, b);
const within = (name, zone) => wire().domain.within(name, zone);
const count = (name) => wire().domain.count(name);
const last = (name, labels) => wire().domain.last(name, labels);
const types = () => wire().constants.type();
const noop = () => {};

/**
 * May this be filed here? What is learnt has the origin of its own reply, and is filed only if that may hang below the origin of
 * everything it rests on.
 */
const mayFile = (origin, rests) => rests.every((above) => above === undefined || origins.below(origin, above));

/** The records of class IN. */
const inClass = (records) => records.filter((record) => record.class === wire().constants.class().IN);
/** The NSEC and NSEC3 sets of one reply. */
const proofSets = (reply) => sets(inClass(reply.message.authorities)).filter((set) => set.type === types().NSEC || set.type === types().NSEC3);

/**
 * Which zone signed? Of the signatures' names, the longest that is at or above `name` (strictly: not at it) and at or below
 * `floor`, the zone whose server answered. null: none fits. All signatures count, those of unknown algorithms too.
 */
function signer(signatures, name, floor, strictly) {
	let found = null;
	for (const { data } of signatures) {
		const zone = data.signerName;
		if (!within(name, zone) || !within(zone, floor) || (strictly && same(zone, name))) continue;
		if (found === null || count(zone) > count(found)) found = zone;
	}
	return found;
}
const signedBy = (set, zone) => set.signatures.filter((signature) => same(signature.data.signerName, zone));

/** Does a reply carry a signature of `zone` or of a zone below it that fits what it signs? */
const signedFrom = (reply, zone) =>
	sets(inClass([...reply.message.answers, ...reply.message.authorities])).some(
		(set) => signer(set.signatures, set.name, zone, set.type === types().DS) !== null
	);

/**
 * How the DS and the DNSKEY of the zone `name` are had under a `start`: the one place that reads `above`, and the one that decides
 * under which origins anything is read and kept. Without a `name` only `gate` is of use.
 *
 * `gate`: "all", every reply is checked; "signed", only one the zone signed, since asking the public parent gives the name away;
 * "none", nothing is. For `ds` (what the parent says at the name) and `own` (what the zone says itself): `ask`, the options of
 * `walk.find`; `from`, the origins read; `drop`, the origins dropped from; `aside`, the origin the DS verdict is kept under when the
 * replies it rests on may not be. `verdict`, only for the zone of the route: the origin that what is said of the zone is kept under.
 * `how` is what goes on with the zone: a zone above the route's is one of the public tree. `outer` marks one that is looked at only
 * for a private zone: nothing is written for it, and what was asked for it is noted with the verdict.
 */
function way(how, name) {
	const { start } = how;
	const side = (ask, from, more) => ({ ask, from, drop: from, aside: null, ...more });
	if (!start) {
		const open = side({ start: null, apart: how.apart }, ["public"]);
		return { gate: "all", how, ds: open, own: open, verdict: null };
	}
	const gate = start.above === "public" || start.above === "signed" ? start.above : "none";
	const shown = gate === "public" ? "all" : gate;
	const routed = side({ start, apart: false }, [start.origin]);
	// Own keys for a name the route serves (`judged`): everything is the route's to say, and no parent is asked about it.
	if (how.keys !== undefined && name !== undefined && within(name, how.keys)) {
		return { gate: "all", how, ds: routed, own: routed, verdict: same(name, start.zone) ? start.origin : null };
	}
	if (shown === "none" || name === undefined) return { gate: shown };
	const quietly = shown === "signed";
	if (!within(name, start.zone)) {
		return way(quietly ? { start: null, apart: true, outer: true } : { start: null, apart: false }, name);
	}
	if (!same(name, start.zone)) return { gate: shown, how, ds: routed, own: routed, verdict: null };
	const parent = side({ start: null, apart: quietly }, ["public", start.origin], {
		drop: quietly ? [start.origin] : ["public", start.origin],
		aside: quietly ? start.origin : null
	});
	return { gate: shown, how, ds: parent, own: routed, verdict: start.origin };
}

/**
 * @param {object} options `walk` from iterate.mjs; `verify`, `keys`, `denial`, `store`, `anchors` as their files make them; `clock`
 *   the one `verify` was made with: `{ now, wall }`. `hidden` from where.mjs; without it no zone of ours is checked for a client
 *   outside. `proofs` from proof.mjs: a zone's kept proofs go when its keys do. `exceptions` from exceptions.mjs: left out, none
 * @returns {Readonly<object>}
 */
export function createTrust({ walk, verify, keys, denial, store, clock, anchors, hidden, proofs, exceptions }) {
	/** Does it write nothing to the memory, and drop nothing there? */
	const alone = (work, how) => Boolean(work.call.isolated) || how.apart === true;
	/** The memory a call has here. A `blank` one has none; the one thing it is told is in `knownSigned`. */
	const handle = (work, how) => {
		live(work);
		return store.for(work.call.lan, { isolated: alone(work, how), blank: work.call.blank === true });
	};
	const read = (work, how, kind, name) => {
		const at = way(how, name);
		const parents = kind === "ds" || kind === "whole";
		const { from } = parents ? at.ds : at.own;
		const entry = usable(handle(work, at.how), kind, name, { address: walk.question(work.call), origins: from });
		// Also what a private zone's verdict is read from, in public or kept for the route: what is filed next depends on it too.
		const outward = at.how.outer || (parents && at.ds.aside !== null);
		if (outward && entry !== null) work.rests.push(...entry.said);
		return entry;
	};
	/** What a call remembers of a zone is remembered for the way it was had. */
	const idOf = (name, how) => {
		const { apart, outer, start } = way(how, name).how;
		return `${apart === true ? 1 : 0}${outer === true ? 1 : 0} ${start ? start.origin : ""} ${fold(name)}`;
	};
	const young = (at) => clock.now() - at < limits.check.young;
	const leftOf = (end) => Math.max(0, Math.floor((end - clock.now()) / 1000));

	/** Throws once the call is over, so that nothing more is asked or checked. */
	function live(work) {
		if (work.over || work.call.signal?.aborted) throw rejection("timeout", "the call was aborted", { aborted: true });
	}

	/**
	 * The one place that says which entry of the administrator counts for a record of a name. A DS record of a name belongs to the zone
	 * above it, so there that name is looked up. A check that is left out for it is noted in the call. `keys`: the closest entry with
	 * keys, as if no check were switched off.
	 */
	function exceptionAt(work, name, type, keys = false) {
		if (exceptions === undefined) return null;
		const of = type === types().DS && count(name) > 0 ? (count(name) === 1 ? "." : last(name, count(name) - 1)) : name;
		const entry = exceptions.closest(of, { strict: keys || work.strict });
		if (entry?.kind === "unchecked") work.unchecked.add(entry.name);
		return entry;
	}

	/** Below a name with own keys nothing above it counts: a signer is looked for from there down, and so is what isn't signed. */
	const floorOf = (entry, floor) => (entry?.kind === "keys" && within(entry.name, floor) ? entry.name : floor);

	/** One at a time, in the order asked: a call has one check outstanding, and one count of hashing rounds. */
	function turn(work, fn) {
		const run = work.turn.then(() => {
			live(work);
			return fn();
		});
		work.turn = run.then(noop, noop);
		return run;
	}

	/**
	 * File what was learnt from a server, under that server's origin. `above` is the origin of what it rests on, `checked` of the
	 * replies whose records the call checked for it. Times are seconds.
	 */
	function note(work, how, kind, name, { origin, above, checked, value, ttl, said, under }) {
		if (!mayFile(origin, [above, under?.origin, checked])) return;
		handle(work, way(how, name).how).put(kind, fold(name), { origin, value, ttl, said, under });
	}

	/** Is the pause of this `bad` entry still running? */
	const resting = (entry) => entry !== null && clock.now() < entry.value.until;

	/** A zone rests as bad: 5 s, doubling each time it fails again, while the entry outlives its pause. */
	function noteBad(work, how, zone, checked) {
		const filing = work.filing.get(fold(zone));
		if (filing === undefined || same(zone, ".")) return;
		const prior = read(work, how, "bad", fold(zone));
		if (resting(prior)) return;
		const pause = doubled(prior?.value.pause, { first: limits.rest.keys.first, most: limits.rest.keys.most / 2 });
		note(work, how, "bad", zone, { ...filing, checked, value: { until: clock.now() + pause, pause }, ttl: limits.rest.keys.most / 1000 });
	}

	/** A limit of the call is reached: every zone that alone used at least half of it rests. */
	function heavy(work, kind) {
		for (const { zone, how, used, origin } of work.by.values()) if (used[kind] * 2 >= MOST[kind]) noteBad(work, how, zone, origin);
	}

	/**
	 * The one place that counts what a call uses, and who used it. Asked before each check. `origin` is that of the reply whose
	 * records are checked: what a limit notes rests on it too.
	 * @returns {boolean} false when too many checks have failed: this one isn't made, and what it was for is bogus
	 */
	function spend(work, how, zone, { origin, checks = 0, records = 0, failed = 0 }) {
		if (checks > 0) {
			if (work.total.failed >= MOST.failed) {
				heavy(work, "failed");
				return false;
			}
			const over = work.total.checks + checks > MOST.checks ? "checks" : work.total.records + records > MOST.records ? "records" : null;
			if (over !== null) {
				heavy(work, over);
				throw rejection("limit", `checking ${zone} needs too much work`);
			}
		}
		const id = idOf(zone, how);
		let entry = work.by.get(id);
		if (entry === undefined) {
			entry = { zone, how, origin: origins.strictest(origin), used: { checks: 0, records: 0, failed: 0 } };
			work.by.set(id, entry);
		} else entry.origin = origins.strictest(entry.origin, origin);
		for (const [kind, much] of Object.entries({ checks, records, failed })) {
			entry.used[kind] += much;
			work.total[kind] += much;
		}
		return true;
	}

	/**
	 * Which signatures and keys are tried, and in which order: the signatures of an algorithm we have and a key for, in the order
	 * they came, for each a few keys, one check after the other. The first good one ends it.
	 * @returns {Promise<{ ok: boolean, reason?: string, fault?: string, signature?: object, wildcard?: boolean, until?: number }>}
	 */
	async function tries(work, how, zone, { name, type, records, signatures, origin }, zoneKeys) {
		const fits = (signature) => zoneKeys.filter((key) => key.tag === signature.data.keyTag && key.algorithm === signature.data.algorithm);
		const chosen = keys
			.sift(signatures)
			.filter((signature) => fits(signature).length > 0)
			.slice(0, limits.check.set);
		let reason = "key";
		for (const signature of chosen) {
			for (const key of fits(signature).slice(0, limits.check.tag)) {
				const out = await turn(work, async () => {
					if (!spend(work, how, zone, { origin, checks: 1, records: records.length })) return null;
					const found = await verify.check(work.call, { owner: name, type, records, signature, zone, key });
					if (found.reason === "gone") throw rejection("timeout", "the call was aborted", { aborted: true });
					if (!found.ok) spend(work, how, zone, { origin, failed: 1 });
					return found;
				});
				if (out === null) return { ok: false, reason: "signature", fault: "limit" };
				if (out.ok) return { ok: true, signature, wildcard: out.wildcard, until: out.until };
				if (TELLS[out.reason] > TELLS[reason]) reason = out.reason;
			}
		}
		return { ok: false, reason, fault: "reply" };
	}

	/* The state of a zone. */

	const secure = (zone, more) => ({ state: "secure", reason: null, zone, fault: null, final: false, ...more });
	const insecure = (zone, more) => ({ state: "insecure", reason: null, zone, keys: null, fault: null, final: false, ...more });
	/** Every "bogus" is made here. `zone` is the one that failed, `fault` a line of FAULTS: without one this throws. */
	const bogus = (zone, reason, fault, more) => ({ state: "bogus", reason, zone, keys: null, fault, final: FAULTS[fault].final, ...more });

	/** What fails in a zone's own chain: records that don't hold are its own fault there, anything else is handed on. */
	const ofZone = (name, failed, rest) => (failed.fault === "reply" ? bogus(name, failed.reason, "zone", { rest }) : failed);
	/** Is this about the zone itself, and not about one above it or the call? */
	const isOwn = (state, name) => state.state === "bogus" && FAULTS[state.fault].own && same(state.zone, name);

	/** A zone's state as the verdict on what was asked about: as it is, with the time it has left. */
	const handed = (state, most = limits.keep.most) => ({ ...state, ttl: state.until === undefined ? most : Math.min(most, leftOf(state.until)) });

	async function root(work) {
		live(work);
		const { keys: loaded, end } = await anchors.ready(work.call);
		return secure(".", { keys: loaded, origin: "public", until: clock.now() + (end - clock.wall()) * 1000, rest: false });
	}

	/** The promise of a zone's state, made once in a call. */
	function stateOf(work, how, name) {
		if (same(name, ".")) return root(work);
		// Before anything of the root is waited for: nothing is checked here.
		const entry = exceptionAt(work, name);
		if (entry?.kind === "unchecked") {
			const until = clock.now() + exceptions.left(entry.name) * 1000;
			return Promise.resolve(insecure(entry.name, { origin: "none", until, rest: false }));
		}
		const id = idOf(name, how);
		let state = work.zones.get(id);
		if (state === undefined) {
			state = compute(work, way(how, name).how, fold(name));
			work.zones.set(id, state);
		}
		return state;
	}

	/** For a quiet reply what is kept of the route's zone, and above it, stays: working it out again would ask outside. */
	const sealed = (how, zone) => how.quiet === true && within(how.start.zone, zone);

	/**
	 * A zone's state again without the memory, because something didn't hold against it. Once for each zone in a call.
	 * @param {Promise<object>} old the state that was used
	 * @returns {Promise<object> | null} a newer state, null when there is nothing to try again
	 */
	function renew(work, how, zone, old, state) {
		// An unsigned reply for a private zone gives no leave to ask outside.
		if (same(zone, ".") || sealed(how, zone)) return null;
		const id = idOf(zone, how);
		const now = work.zones.get(id);
		if (now !== old) return now;
		if (!state.rest || work.renewed.has(id)) return null;
		forget(work, how, zone);
		const next = compute(work, way(how, zone).how, fold(zone));
		work.zones.set(id, next);
		return next;
	}

	/** The kept cut of a zone, or null. */
	const keptCut = (work, how, zone) => read(work, how, "cut", zone);

	/** One forged referral that got in must not be asked again: the zone's own cut goes. */
	function dropCut(work, how, zone) {
		for (const entry of [work.cuts.get(zone)?.entry, keptCut(work, how, zone)]) {
			if (entry) handle(work, way(how, zone).how).drop("cut", entry.key, { origin: entry.origin });
		}
		work.cuts.delete(zone);
	}

	/** Is this cut one that was kept from before this call? The root's servers have none. */
	const before = (work, entry) => Boolean(entry) && !work.fresh.has(entry);

	/**
	 * The kept cut that what a walk found rests on, or null: the first one it stood at. Where this call fetched that one itself, it is
	 * the one that walk started at: a forged server sends its own referrals on, with the genuine DS in them.
	 * A route's zones are never walked here, and what a server of ours had a part in is not public: neither is fetched past it. A call
	 * that can't drop a cut has none: asking again would begin at the same one.
	 */
	function startOf(work, how, found) {
		const [first] = found.cuts ?? [];
		if (found.origin !== "public" || !first?.entry || alone(work, how)) return null;
		if (!before(work, first.entry)) return work.fresh.get(first.entry);
		return first.entry.origin === "public" ? { zone: fold(first.zone), entry: first.entry } : null;
	}

	/**
	 * The kept cuts that a zone's DS and keys rest on go, with every cut from there down to the zone: one forged referral higher up
	 * fails the zones below it too, and those in between came from its server.
	 */
	function dropStarts(work, how, zone) {
		const id = idOf(zone, how);
		for (const start of work.starts) {
			if (start.id !== id) continue;
			for (let labels = count(start.zone); labels <= count(zone); labels++) {
				const at = fold(last(zone, labels));
				handle(work, way(how, at).how).drop("cut", at, { origin: start.entry.origin });
				work.cuts.delete(at);
			}
			work.starts.delete(start);
		}
	}

	/** Does what was asked for this zone rest on such a cut? */
	const startedKept = (work, how, zone) => [...work.starts].some((start) => start.id === idOf(zone, how));

	/** Everything the memory and this call hold about a zone's keys. From now on the memory isn't read for it. */
	function forget(work, how, zone) {
		const name = fold(zone);
		const id = idOf(name, how);
		work.renewed.add(id);
		dropCut(work, how, name);
		const at = way(how, name);
		for (const [kind, { drop }] of [
			["ds", at.ds],
			["keys", at.own],
			["whole", at.ds]
		]) {
			for (const origin of drop) handle(work, at.how).drop(kind, name, { origin });
		}
		// Its proofs rest on those keys. Only where public keys go: a question for a route, or one apart, takes nothing away.
		if (!alone(work, at.how) && at.own.drop.includes("public")) proofs?.drop(work.call, name);
		work.parents.delete(id);
		work.dnskeys.delete(id);
	}

	/** The verdict on a zone that rests, or null. */
	const atRest = (work, how, name) => (resting(read(work, how, "bad", name)) ? bogus(name, "signature", "resting", { rest: false }) : null);

	/** What the memory says of a zone, or null. */
	function remembered(work, how, name, entry) {
		const bad = atRest(work, how, name);
		if (bad !== null) return bad;
		const kept = read(work, how, "keys", name);
		if (kept !== null) {
			const cut = keptCut(work, how, name);
			work.filing.set(name, { origin: kept.origin, above: kept.origin, said: kept.said, under: cut ?? undefined });
			return secure(name, { keys: kept.value.keys, origin: kept.origin, until: kept.end, rest: !young(kept.value.at) });
		}
		// Below an unsigned zone nothing is asked about signatures.
		// With own keys at a name, what is kept of it and above it says nothing.
		const top = entry?.kind === "keys" ? count(entry.name) : 0;
		for (let labels = count(name); labels > top; labels--) {
			const above = read(work, how, "ds", fold(last(name, labels)));
			if (above?.value.state === "insecure") return insecure(name, { origin: above.origin, until: above.end, rest: false });
		}
		return null;
	}

	async function compute(work, how, name) {
		const id = idOf(name, how);
		// The root's keys come first: before them `sift` leaves nothing, and every zone would look unsigned. Own keys are the top of
		// their chain: below them only what every check needs is waited for.
		const entry = exceptionAt(work, name);
		await (entry?.kind === "keys" ? anchors.based() : root(work));
		live(work);
		if (!work.renewed.has(id)) {
			const kept = remembered(work, how, name, entry);
			if (kept !== null) return kept;
		}
		let state = await chain(work, how, name);
		/** Would the zone rest for this? Only then does the cut a walk started at go: so at most once in each rest. */
		const blamed = () => isOwn(state, name) && FAULTS[state.fault].bad;
		// Also after `renew`, which has done without the memory but not without the cuts above. Once each time this is worked out.
		const again = (state.rest && !work.renewed.has(id)) || (blamed() && startedKept(work, how, name));
		// What failed may only be old, and a quiet reply can't find out. It is bogus, but a rest would keep signed ones from asking.
		const unsettled = again && sealed(how, name);
		if (isOwn(state, name) && again && !sealed(how, name)) {
			if (blamed()) dropStarts(work, how, name);
			forget(work, how, name);
			state = await chain(work, how, name);
		}
		if (isOwn(state, name)) {
			dropCut(work, how, name);
			if (blamed() && !unsettled) {
				dropStarts(work, how, name);
				noteBad(work, how, name);
			}
		}
		return state;
	}

	/**
	 * A zone from what its parent says about its DS, then its own keys. `rest`: it rests on something that was kept.
	 */
	async function chain(work, how, name) {
		const said = await parentOf(work, how, name);
		// `verdict` is there for the zone of a route. The administrator made it, so it exists, and its verdict is kept for the route.
		const {
			verdict,
			ds: { aside }
		} = way(how, name);
		// What a private zone's verdict depended on: what is kept for the route depends on it too.
		const rested = aside === null ? [] : [...(said.filing?.said ?? []), ...work.rests];
		const none = said.v === "nocut" || said.v === "nxdomain";
		// A private zone's DS that was read from what is kept in public is kept for the route too: there it shows that the zone signs.
		const borrowed = aside !== null && said.v === "ds" && said.origin !== verdict;
		// Not for a quiet reply: what others asked for in public would then hold an unsigned home copy bogus for longer and longer.
		// Own keys are filed nowhere as a DS record: they are the entry's to say.
		if (verdict !== null && said.v !== "bogus" && !said.own && (said.kept ? borrowed && !sealed(how, name) : none || aside !== null)) {
			const state = said.v === "ds" ? "secure" : "insecure";
			// Without a DS there are no records, and the memory takes no field that is undefined.
			const value = { state, at: clock.now(), ...(said.v === "ds" && { records: said.records }) };
			const filed = aside === null ? { said: said.filing?.said, under: said.filing?.under } : { said: rested };
			note(work, how, "ds", name, { origin: verdict, above: verdict, value, ttl: said.ttl, ...filed });
		}
		const unsigned = (origin) => insecure(name, { origin, until: clock.now() + said.ttl * 1000, rest: said.mem });
		if (said.v === "insecure") return unsigned(said.origin);
		if (said.filing !== undefined) work.filing.set(name, said.filing);
		if (said.v === "bogus") return ofZone(name, said.failed, said.mem);
		// We were sent to a zone, or a signature named one, that its parent says isn't there.
		if (said.v !== "ds") return verdict !== null ? unsigned(verdict) : bogus(name, "denial", "absent", { rest: said.mem });

		const came = await dnskey(work, how, name);
		live(work);
		const filed = (reply) => work.filing.set(name, { origin: reply.origin, above: said.origin, said: reply.said, under: reply.entry });
		filed(came);
		const judgeKeys = (reply) => keysOf(work, how, name, reply, said.records);
		const { out, found } = await twice(work, how, name, types().DNSKEY, came, judgeKeys, (each) => each.failed);
		filed(found);
		const [first] = found.cuts ?? [];
		const old = before(work, first?.entry) && same(first.zone, name);
		const mem = said.mem || old;
		const origin = origins.below(found.origin, said.origin) ? found.origin : "none";
		if (out.failed !== undefined) return ofZone(name, out.failed, mem);

		const ttl = Math.min(out.ttl, said.ttl);
		note(work, how, "keys", name, {
			origin: found.origin,
			above: said.origin,
			value: { keys: out.keys, at: clock.now() },
			ttl,
			said: [...found.said, ...rested],
			under: found.entry
		});
		const at = way(how, name);
		for (const each of new Set([...at.own.from, origin])) handle(work, at.how).drop("bad", name, { origin: each });
		return secure(name, { keys: out.keys, origin, until: clock.now() + ttl * 1000, rest: false });
	}

	/** The DNSKEY question for a zone, asked once. It may start before it is known whether the answer can be used. */
	function dnskey(work, how, name) {
		const id = idOf(name, how);
		let asked = work.dnskeys.get(id);
		if (asked === undefined) {
			asked = ask(work, how, name, types().DNSKEY);
			// Nobody waits for it when the DS turns out bad.
			asked.catch(noop);
			work.dnskeys.set(id, asked);
		}
		return asked;
	}

	async function ask(work, how, name, type, again) {
		live(work);
		const at = way(how, name);
		const side = type === types().DS ? at.ds : at.own;
		const found = await walk.find(work.call, { name, type, ...side.ask, again });
		live(work);
		if (at.how.outer) work.rests.push(...found.said);
		absorb(work, at.how, found);
		const start = startOf(work, at.how, found);
		if (start !== null) work.starts.add({ id: idOf(name, at.how), ...start });
		return found;
	}

	/**
	 * What `judgeOf` makes of the reply to a DS or DNSKEY question. A forwarder for every name whose reply doesn't hold may be one that
	 * leaves the signatures out: the next one is asked, once, and what it says counts if that holds. Else the first verdict stands.
	 * `failed` gives the "bogus" of a verdict, if it is one. Only a fault of the reply itself can be another server's to mend.
	 * @returns {Promise<{ out: object, found: object }>} the verdict and the reply it is about
	 */
	async function twice(work, how, name, type, found, judgeOf, failed) {
		const first = await judgeOf(found);
		if (failed(first)?.fault !== "reply" || !isGlobal(found.server)) return { out: first, found };
		try {
			const next = await ask(work, how, name, type, { server: found.server });
			const out = await judgeOf(next);
			if (!failed(out)) return { out, found: next };
		} catch (error) {
			if (error.aborted) throw error;
		}
		live(work);
		return { out: first, found };
	}

	/** The cuts a reply's walk stood at. The first one may come from the memory, the others are referrals of this call. */
	function absorb(work, how, found) {
		const start = startOf(work, how, found);
		for (const [i, cut] of (found.cuts ?? []).entries()) {
			if (i > 0 && cut.entry && !work.fresh.has(cut.entry)) work.fresh.set(cut.entry, start);
			const old = i === 0 && before(work, cut.entry);
			work.cuts.set(fold(cut.zone), { ...cut, limit: i > 0 ? found.cuts[i - 1].zone : ".", old });
		}
	}

	/** A DNSKEY reply: the set has to be signed by a key that a DS names. */
	async function keysOf(work, how, name, found, ds) {
		const fail = (reason, fault = "reply") => ({ failed: bogus(name, reason, fault) });
		const answers = inClass(found.reply.message.answers);
		if (answers.filter((record) => record.type === types().DNSKEY).length > limits.check.keys) return fail("key");
		const set = sets(answers.filter((record) => same(record.name, name))).find((each) => each.type === types().DNSKEY);
		if (set === undefined) return fail("missing");
		const loaded = keys.load(keys.sift(set.records));
		const named = keys.match(name, keys.sift(ds).slice(0, limits.check.parents), loaded);
		if (named.length === 0) return fail("key");
		const signatures = signedBy(set, name);
		if (signatures.length === 0) return fail("missing");
		const out = await tries(work, how, name, { ...set, signatures, origin: found.origin }, named);
		if (!out.ok) return fail(out.reason, out.fault);
		if (out.wildcard) return fail("signature");
		return { keys: loaded, ttl: signed({ ttl: set.ttl, signature: out.signature, until: out.until }, clock.wall()) };
	}

	/* What the parent says about the DS at a name. */

	/**
	 * `v` is "ds" (a signed zone, `records` its DS), "insecure", "nocut" (no zone begins here), "nxdomain" or "bogus" (`failed` is the
	 * verdict). `mem`: it comes from the memory, and not from a moment ago.
	 */
	function parentOf(work, how, name) {
		const entry = exceptionAt(work, name);
		// Nothing is asked and nothing noted about a name whose check is off. Own keys at a name are its DS: no parent is asked.
		if (entry?.kind === "unchecked") return Promise.resolve({ v: "insecure", ttl: exceptions.left(entry.name), origin: "none", mem: false });
		if (entry !== null && same(entry.name, name)) {
			return Promise.resolve({ v: "ds", records: entry.records, ttl: limits.keep.most, origin: "public", mem: false, own: true });
		}
		const id = idOf(name, how);
		let said = work.parents.get(id);
		if (said === undefined) {
			said = askParent(work, way(how, name).how, fold(name), entry);
			work.parents.set(id, said);
		}
		return said;
	}

	/** The closest zone above a name that a walk stood at or that the memory has a cut of; the root when there is none. */
	function nearest(work, how, name, entry) {
		for (let labels = count(name) - 1; labels > 0; labels--) {
			const zone = fold(last(name, labels));
			// What lies below a route's zone never looks above it.
			if (how.start && same(zone, how.start.zone)) return zone;
			// Nor does what lies below own keys.
			if (entry?.kind === "keys" && same(zone, entry.name)) return zone;
			if (work.cuts.has(zone) || keptCut(work, how, zone) !== null) return zone;
		}
		return ".";
	}

	async function askParent(work, how, name, entry) {
		if (!work.renewed.has(idOf(name, how))) {
			const bad = atRest(work, how, name);
			if (bad !== null) return { v: "bogus", failed: bad, mem: false };
			const kept = read(work, how, "ds", name);
			if (kept !== null) {
				const { state, records, at } = kept.value;
				const v = state === "secure" ? "ds" : "insecure";
				return { v, records, ttl: leftOf(kept.end), origin: kept.origin, mem: !young(at), filing: undefined, kept: true };
			}
			const whole = read(work, how, "whole", name);
			if (whole !== null) return { v: "nocut", ttl: leftOf(whole.end), origin: whole.origin, mem: !young(whole.value.at) };
			const cut = work.cuts.get(name) ?? fromEntry(work, keptCut(work, how, name));
			if (cut?.ds && clock.now() < cut.ds.until) {
				const { DS } = types();
				const out = await judge(work, how, name, {
					answers: cut.ds.records.filter((record) => record.type === DS || record.data.typeCovered === DS),
					authorities: cut.ds.records.filter((record) => record.type !== DS && record.data.typeCovered !== DS),
					limit: floorOf(entry, cut.limit),
					origin: cut.origin,
					said: cut.entry?.said,
					under: cut.entry,
					most: leftOf(cut.ds.until),
					raw: true
				});
				// What came along with a referral is never enough to call anything bogus: the DS is asked for.
				if (out.v === "ds" || out.v === "insecure") return { ...out, mem: cut.old };
			}
		}
		// What is said of a route's zone, a rest too, is kept for the route. The DS verdict of a private one rests on public replies that
		// aren't kept: it is the route's as a whole, with what they depended on.
		const {
			verdict,
			ds: { aside }
		} = way(how, name);
		const settled = (out, said = []) => {
			if (aside !== null) return { ...out, origin: aside, filing: { origin: aside, above: aside, said: [...said, ...work.rests] } };
			if (verdict === null || out.filing === undefined) return out;
			return { ...out, filing: { ...out.filing, origin: verdict } };
		};
		// Below an unsigned zone nobody is asked for a DS: its servers needn't know the type, and their silence would fail the name.
		// Only "insecure" counts. Anything else, also no answer, changes nothing: the "zone" above may be one forged referral.
		const up = await stateOf(work, how, nearest(work, how, name, entry)).catch((error) => {
			if (error.code === "limit" || error.aborted) throw error;
			return null;
		});
		if (up?.state === "insecure") return settled({ v: "insecure", ttl: leftOf(up.until), origin: up.origin, mem: false });
		const judgeDs = (got) =>
			judge(work, how, name, {
				answers: got.reply.message.answers,
				authorities: got.reply.message.authorities,
				// Always above the name: a walk for DS starts above it, and a referral to the name itself counts as lame (ask.mjs).
				limit: floorOf(entry, got.zone),
				origin: got.origin,
				said: got.said,
				under: got.entry,
				most: limits.keep.most,
				referral: got.reply.kind === "referral",
				raw: false
			});
		const came = await ask(work, how, name, types().DS);
		const { out, found } = await twice(work, how, name, types().DS, came, judgeDs, (each) => each.failed);
		return settled(out, found.said);
	}

	const fromEntry = (work, entry) =>
		entry === null ? undefined : { ds: entry.value.ds, origin: entry.origin, entry, limit: ".", old: !work.fresh.has(entry) };

	/** What a reply to the DS question, or the records that came with a referral, show. */
	async function judge(work, how, name, from) {
		const { DS, CNAME } = types();
		const own = sets(inClass(from.answers).filter((record) => same(record.name, name)));
		const filing = (above) => ({ origin: from.origin, above, said: from.said, under: from.under });
		/** What was shown, with the note about it. */
		const says = (v, out, { ttl = 0, records, value } = {}) => {
			const above = out.origin ?? "none";
			const origin = origins.below(from.origin, above) ? from.origin : "none";
			const lasts = Math.min(ttl, from.most);
			if (value !== undefined) {
				const [kind, held] = value;
				note(work, how, kind, name, { ...filing(above), value: held, ttl: lasts });
			}
			return { v, records, ttl: lasts, origin, mem: false, filing: filing(above) };
		};
		const unsigned = (out) => says("insecure", out, { ttl: out.ttl, value: ["ds", { state: "insecure", at: clock.now() }] });
		/** Not this zone's DS: a zone above decided, or the records don't hold. Nothing is noted here. */
		const handOn = (out) =>
			out.state === "insecure"
				? { v: "insecure", ttl: out.ttl, origin: out.origin ?? "none", mem: false }
				: { v: "bogus", failed: out, mem: false, filing: filing(out.origin ?? "none") };

		const ds = own.find((set) => set.type === DS);
		if (ds !== undefined) {
			// One wait less for a cold zone: its keys are asked for while its parent is looked at.
			if (keys.sift(ds.records).length > 0) dnskey(work, how, name);
			const out = await check(work, how, ds, from.limit, { origin: from.origin, raw: from.raw });
			if (out.state !== "secure") return handOn(out);
			// Only algorithms or digests we don't have: as if unsigned (RFC 4035 5.2).
			if (keys.sift(ds.records).length === 0) return unsigned(out);
			return says("ds", out, { ttl: out.ttl, records: ds.records, value: ["ds", { state: "secure", records: ds.records, at: clock.now() }] });
		}
		// No cut here, as far as a signed CNAME says so.
		const noCut = (out) => says("nocut", out, { ttl: out.ttl, value: from.raw ? undefined : ["whole", { at: clock.now() }] });
		const reply = { kind: from.raw || from.referral ? "referral" : "negative", message: { authorities: from.authorities } };
		const alias = own.find((set) => set.type === CNAME);
		if (alias !== undefined) {
			const out = await check(work, how, alias, from.limit, { origin: from.origin, raw: from.raw, above: true });
			if (out.state !== "secure") return handOn(out);
			if (!out.wildcard) return noCut(out);
			// Made from a wildcard it says nothing about this name, until it is proven that the name isn't there itself.
			const closer = await expansion(work, how, { name, labels: out.labels, zone: out.zone, found: { origin: from.origin, reply } });
			if (closer.state === "bogus" || (closer.state === "insecure" && !closer.shown)) return handOn(closer);
			const both = { ttl: Math.min(out.ttl, closer.ttl), origin: origins.strictest(out.origin, closer.origin) };
			// Opt-out passes over delegations that aren't signed: one may be here.
			return closer.state === "insecure" || closer.optout ? unsigned(both) : noCut(both);
		}
		if (proofSets(reply).length > 0) {
			const out = await deny(work, how, { name, type: DS, found: { zone: from.limit, origin: from.origin, reply }, raw: from.raw });
			if (out.state === "bogus") return handOn(out);
			if (out.state === "insecure") return out.shown ? unsigned(out) : handOn(out);
			if (out.verdict === "nxdomain") return says("nxdomain", out, { ttl: out.ttl });
			return out.cut === true ? unsigned(out) : noCut(out);
		}
		return handOn(from.raw ? bogus(from.limit, "missing", "reply") : await missing(work, how, name, from.limit, true));
	}

	/**
	 * Something isn't signed that a signed zone's server sent. Is there an unsigned zone on the way down to `name`? Asked one label
	 * at a time from `from`. With `above` the name itself isn't looked at: its own state is what is being worked out. When there is
	 * none, but the memory had a part in that, it is looked at once more without it.
	 * @returns {Promise<object>} the state "insecure", or "bogus"
	 */
	async function missing(work, how, name, from, above) {
		// A record from outside the zone of the server that sent it: nothing that zone says, or doesn't sign, is about it.
		if (!within(name, from)) return bogus(from, "missing", "reply");
		for (;;) {
			const rests = [];
			/** For each thing the memory said: forgets it, and says whether there is something newer to look at. */
			const again = [];
			const look = async (zone) => {
				const used = stateOf(work, how, zone);
				const state = await used;
				if (state.state === "secure") {
					rests.push(state.origin);
					again.push(() => renew(work, how, zone, used, state) !== null);
				}
				return state;
			};
			const zone = await look(from);
			if (zone.state !== "secure") return handed(zone);
			for (let labels = count(from) + 1; within(name, from) && labels <= count(name) - (above ? 1 : 0); labels++) {
				const next = fold(last(name, labels));
				const said = await parentOf(work, how, next);
				if (said.v === "insecure") return insecure(next, { ttl: said.ttl, origin: said.origin });
				if (said.v === "nocut" || said.v === "nxdomain") {
					rests.push(said.origin);
					if (said.v === "nxdomain") break;
					if (said.mem) again.push(() => (work.renewed.has(idOf(next, how)) || forget(work, how, next), true));
					continue;
				}
				const below = await look(next);
				if (below.state !== "secure") return handed(below);
			}
			// Every one of them, not only the first.
			if (!again.map((each) => each()).includes(true)) return bogus(from, "missing", "reply", { origin: origins.strictest(...rests) });
		}
	}

	/* One record set, and denials. */

	/**
	 * Is this set signed by its zone? `floor` is the zone whose server sent it. `raw`: it came along with a referral, so nothing is
	 * asked about a missing signature. `above`: the signer lies strictly above the owner, as it always does for DS.
	 * `origin` is that of the reply the set came in. `of`: the name whose entry counts, where that isn't the set's own.
	 * @returns {Promise<object>} with `origin` (the zone's) and `fault` beside what `set` gives
	 */
	async function check(work, how, set, floor, { origin, raw = false, above = false, of }) {
		const { name, type } = set;
		const none = { ttl: set.ttl, signature: null, labels: null, wildcard: false };
		const failed = (zone, reason, fault, from) => ({ ...none, ...bogus(zone, reason, fault, { origin: from }) });
		const entry = of === undefined ? exceptionAt(work, name, type) : exceptionAt(work, of);
		if (entry?.kind === "unchecked") return { ...none, ...insecure(entry.name) };
		if (set.records.length > limits.check.records) return failed(floor, "signature", "reply", "public");
		const { DS, DNSKEY } = types();
		const strictly = above || type === DS;
		const top = floorOf(entry, floor);
		const zone = signer(set.signatures, name, top, strictly);
		if (zone === null) {
			if (raw) return failed(floor, "missing", "reply");
			const out = await missing(work, how, name, top, strictly);
			return { ...none, ...out, ttl: Math.min(set.ttl, out.ttl ?? set.ttl) };
		}
		let used = stateOf(work, how, zone);
		let state = await used;
		for (;;) {
			if (state.state !== "secure") return { ...none, ...handed(state, set.ttl) };
			const out = await tries(work, how, zone, { ...set, signatures: signedBy(set, zone), origin }, state.keys);
			// Nothing that says who is who may come from a wildcard.
			const expanded = out.ok && out.wildcard && (type === DS || type === DNSKEY);
			if (out.ok && !expanded) {
				const ttl = signed({ ttl: set.ttl, signature: out.signature, until: out.until }, clock.wall());
				const { signature, wildcard } = out;
				return { ...none, ...secure(zone, { origin: state.origin }), ttl, signature, labels: signature.data.labels, wildcard };
			}
			if (out.fault === "limit") return failed(zone, out.reason, out.fault, state.origin);
			const next = expanded ? null : renew(work, how, zone, used, state);
			if (next === null) return failed(zone, expanded ? "signature" : out.reason, "reply", state.origin);
			used = next;
			state = await used;
		}
	}

	/**
	 * A set of a denial: checked once in a call. It is the signing zone's word about the name that is denied, so an entry for the set's
	 * own name says nothing about it.
	 */
	function proof(work, how, set, zone, origin) {
		const held = work.proofs.get(set.records[0]);
		if (held !== undefined && same(held.zone, zone)) return held.out;
		const out = check(work, how, { ...set, signatures: signedBy(set, zone) }, zone, { origin, of: zone });
		work.proofs.set(set.records[0], { zone, out });
		return out;
	}

	/** The sets of a denial that `zone` signed, checked, in the form denial.mjs takes. `origin`: of the keys they were good with. */
	async function proven(work, how, list, zone, origin) {
		const chosen = list.filter((set) => within(set.name, zone) && signedBy(set, zone).length > 0).slice(0, limits.check.proofs);
		const good = [];
		// A set left unchecked by a limit says nothing about the zone that signed it.
		let limited = false;
		const rests = [];
		for (const set of chosen) {
			const out = await proof(work, how, set, zone, origin);
			limited ||= out.fault === "limit";
			if (out.state !== "secure") continue;
			rests.push(out.origin);
			good.push({ name: set.name, type: set.type, records: set.records, labels: out.labels, ttl: out.ttl, signature: out.signature });
		}
		return { any: chosen.length > 0, good, limited, origin: rests.length > 0 ? origins.strictest(...rests) : null };
	}

	/** A proof doesn't hold. The zone is looked at again: checking the sets may have fetched its keys anew, and then it decides. */
	async function unproven(work, how, zone, limited) {
		const now = await stateOf(work, how, zone);
		return now.state === "secure" ? bogus(zone, "denial", limited ? "limit" : "reply", { origin: now.origin }) : handed(now);
	}

	/**
	 * One question to denial.mjs, which counts its rounds of hashing itself and rejects with `limit`. No zone rests for them: how many
	 * it takes depends on how many labels the name has that a client asked for, and a sound zone would rest for a long one.
	 */
	const reckon = (work, fn) => turn(work, () => fn(work.denial));

	const lowest = (list) => list.reduce((least, set) => Math.min(least, set.ttl), limits.keep.most);

	/** Is it proven that `name` has no `type`? `shown` with "insecure": these records show it, and no zone above does. */
	async function deny(work, how, { name, type, found, raw = false }) {
		const none = { verdict: null, optout: false, cut: null, sets: [] };
		const entry = exceptionAt(work, name, type);
		// Without `shown` and without sets, but with `left`: the reply goes out as it came.
		if (entry?.kind === "unchecked") return { ...none, ...insecure(entry.name, { ttl: limits.keep.most }), left: true };
		const strictly = type === types().DS;
		const list = proofSets(found.reply);
		const top = floorOf(entry, found.zone);
		// First by signer, before anything is counted or checked: a proof of a zone that isn't above the name says nothing.
		const zone = signer(list.flatMap((set) => set.signatures), name, top, strictly);
		if (zone === null) {
			return { ...none, ...(raw ? bogus(found.zone, "missing", "reply") : await missing(work, how, name, top, strictly)) };
		}
		const state = await stateOf(work, how, zone);
		if (state.state !== "secure") return { ...none, ...handed(state) };
		const { good, limited, origin } = await proven(work, how, list, zone, found.origin);
		const referral = found.reply.kind === "referral";
		const out = await reckon(work, (hashes) => denial.judge(hashes, { zone, name, type, sets: good, referral }));
		if (out.verdict === "bogus") return { ...none, ...(await unproven(work, how, zone, limited)) };
		const rest = { optout: out.optout, sets: out.used, ttl: lowest(out.used), origin };
		if (out.verdict === "insecure") return { ...none, ...insecure(zone, rest), shown: true };
		return { ...secure(zone, rest), verdict: out.verdict, cut: out.cut };
	}

	/** Is it proven that nothing closer to `name` exists than the wildcard an answer was made from? */
	async function expansion(work, how, { name, labels, zone, found }) {
		const none = { optout: false, sets: [] };
		const entry = exceptionAt(work, name);
		if (entry?.kind === "unchecked") return { ...none, ...insecure(entry.name, { ttl: limits.keep.most }) };
		const state = await stateOf(work, how, zone);
		if (state.state !== "secure") return { ...none, ...handed(state) };
		const { any, good, limited, origin } = await proven(work, how, proofSets(found.reply), zone, found.origin);
		if (!any) return { ...none, ...(await unproven(work, how, zone, limited)) };
		const out = await reckon(work, (hashes) => denial.wildcard(hashes, { zone, name, labels, sets: good }));
		if (out.verdict === "bogus") return { ...none, ...(await unproven(work, how, zone, limited)) };
		const rest = { optout: out.optout, sets: out.used, ttl: lowest(out.used), origin };
		return out.verdict === "proven" ? secure(zone, rest) : { ...insecure(zone, rest), shown: true };
	}

	/* The interface. */

	const off = { state: "insecure", reason: null, final: false };

	/** For a client outside, a zone of ours below a hidden one stays unchecked: the way to its proof leads through hidden names. */
	function shielded(work, zone) {
		if (work.call.lan === true || count(zone) === 0) return false;
		if (hidden === undefined) return true;
		const above = count(zone) === 1 ? "." : last(zone, count(zone) - 1);
		return hidden(above, { lan: work.call.lan, address: walk.question(work.call), isolated: work.call.isolated });
	}

	/**
	 * Do we know the zone of a route to be signed? Its keys are kept, or it rests and the pause runs, or its DS is kept for the route.
	 * What is kept of its DS in public counts for nothing here: an unsigned copy of a signed public name must not fail because somebody
	 * asked for that name before.
	 *
	 * The one place that reads the memory for a `blank` call too, or leaving the signatures out would get past it. Only this yes or no
	 * comes out: that a zone signs doesn't depend on the clock. Whether its signatures are good does, a rest included, and that such a
	 * call works out for itself.
	 */
	function knownSigned(work, how) {
		const { zone } = how.start;
		const memory = store.for(work.call.lan, { isolated: alone(work, how) });
		const held = (kind) => usable(memory, kind, zone, { address: walk.question(work.call), origins: way(how, zone).own.from });
		return held("keys") !== null || resting(held("bad")) || held("ds")?.value.state === "secure";
	}

	/** The name a record set speaks about. A DNAME above the zone of a zone's forwarder rewrites names of the zone: it speaks about it. */
	function spokenOf(how, { name, type }) {
		const zone = how.start?.from?.kind === "forward" ? how.start.zone : null;
		return zone !== null && type === types().DNAME && !same(name, zone) && within(zone, name) ? zone : name;
	}

	/**
	 * Is a reply to be checked, and how? null: it is taken as unsigned, and nothing is asked. For a private zone only a reply it
	 * signed is, unless we know that it signs: then every one is, `quiet`: what is kept of the zone stays, since asking anew goes outside.
	 * A `blank` call has nothing kept and asks: the zone's name was asked outside before, or we wouldn't know.
	 * @param {object} [found] what the walk came back with, its reply being judged
	 * @param {string} [name] what the reply says something about
	 * @param {number} [type] its type, for a DS record
	 * @param {string} [of] the name whose own keys count: `name`, or a zone that is asked about
	 */
	function judged(work, how, found, name, type, of = name) {
		if (!how.start) return how;
		// A zone's forwarder says what it likes of names outside its zone: that is unsigned, and nothing is asked about it.
		if (name !== undefined && how.start.from?.kind === "forward" && !within(name, how.start.zone)) return null;
		// What a zone's own servers say of its DS is not theirs to say. It is handed on as it came and never bogus (design 5.2).
		if (found?.itself) return null;
		// Own keys at or below the route's zone: a name they hold is checked whatever the route says, for every client. That holds
		// below them too where the check is switched off: it is left out, and noted, where it would be made.
		const entry = of === undefined ? null : exceptionAt(work, of, type, true);
		if (entry?.kind === "keys" && within(entry.name, how.start.zone)) return { ...how, keys: entry.name };
		const { gate } = way(how);
		if (gate === "none" || shielded(work, how.start.zone)) return null;
		if (gate === "all" || (found !== undefined && signedFrom(found.reply, how.start.zone))) return how;
		return knownSigned(work, how) ? { ...how, quiet: true } : null;
	}

	return Object.freeze({
		/** Everything one call remembers. One for each walk.run. `strict`: no check is left out for this call. */
		begin(call, { strict = false } = {}) {
			const work = {
				over: false,
				call,
				strict,
				// The names of the entries a check was left out for.
				unchecked: new Set(),
				zones: new Map(),
				parents: new Map(),
				dnskeys: new Map(),
				renewed: new Set(),
				cuts: new Map(),
				starts: new Set(),
				// The cuts this call fetched, each with the kept one it rests on, or null.
				fresh: new WeakMap(),
				proofs: new WeakMap(),
				filing: new Map(),
				// The `said` of everything that was looked at only for a private zone.
				rests: [],
				by: new Map(),
				total: { checks: 0, records: 0, failed: 0 },
				denial: denial.begin(),
				turn: Promise.resolve(),
				leave: () => verify.leave(call)
			};
			call.signal?.addEventListener("abort", work.leave, { once: true });
			return work;
		},

		/** The call is over: its checks are let go and nothing is referred to any more. Twice: nothing. */
		end(work) {
			if (work.over) return;
			work.over = true;
			work.call.signal?.removeEventListener("abort", work.leave);
			work.leave();
			for (const map of [work.zones, work.parents, work.dnskeys, work.cuts, work.filing, work.by]) map.clear();
			work.starts.clear();
			work.rests.length = 0;
			work.call = work.denial = work.leave = null;
		},

		/**
		 * In all four: with "bogus", `zone` is the one that failed, which may lie above the one asked about.
		 * @returns {Promise<{ state: "secure"|"insecure"|"bogus", reason: string|null, zone: string, keys: object[]|null,
		 *   origin: string, left: number, final: boolean }>} `left` in seconds
		 */
		async zone(work, name, how = {}) {
			live(work);
			const to = judged(work, how, undefined, undefined, undefined, name);
			if (to === null) return { ...off, zone: fold(name), keys: null, origin: "none", left: 0 };
			const { state, reason, zone, keys: held, origin = "none", until, final } = await stateOf(work, to, name);
			return { state, reason, zone, keys: held, origin, left: until === undefined ? 0 : leftOf(until), final };
		},

		/**
		 * @param {object} rrset one of sets()
		 * @returns {Promise<{ state: string, reason: string|null, zone: string, ttl: number, signature: object|null,
		 *   labels: number|null, wildcard: boolean, final: boolean }>} `ttl` in seconds
		 */
		async set(work, rrset, { found, how = {} }) {
			live(work);
			const name = spokenOf(how, rrset);
			const to = judged(work, how, found, name, rrset.type);
			if (to === null) return { ...off, zone: found.zone, ttl: rrset.ttl, signature: null, labels: null, wildcard: false };
			absorb(work, to, found);
			const { state, reason, zone, ttl, signature, labels, wildcard, final } = await check(work, to, { ...rrset, name }, found.zone, { origin: found.origin });
			return { state, reason, zone, ttl, signature, labels, wildcard, final };
		},

		/**
		 * @returns {Promise<{ state: string, reason: string|null, zone: string, verdict: "nxdomain"|"nodata"|null, optout: boolean,
		 *   cut: boolean|null, sets: object[], final: boolean, origin: string, left?: true }>} `origin`: of the keys the proof was good
		 *   with; `left`: the check was left out by an entry of the administrator, and so is that of the reply's SOA
		 */
		async denies(work, { name, type, found, how = {} }) {
			live(work);
			const to = judged(work, how, found, name, type);
			if (to === null) return { ...off, zone: found.zone, verdict: null, optout: false, cut: null, sets: [], origin: "none" };
			absorb(work, to, found);
			const { state, reason, zone, verdict, optout, cut, sets: used, final, origin, left } = await deny(work, to, { name, type, found });
			return { state, reason, zone, verdict, optout, cut, sets: used, final, origin: origin ?? "none", ...(left && { left }) };
		},

		/** @returns {Promise<{ state: string, reason: string|null, zone: string, optout: boolean, sets: object[], final: boolean }>} */
		async wildcard(work, { name, labels, zone, found, how = {} }) {
			live(work);
			const to = judged(work, how, found, name);
			if (to === null) return { ...off, zone, optout: false, sets: [] };
			absorb(work, to, found);
			const { state, reason, zone: whose, optout, sets: used, final } = await expansion(work, to, { name, labels, zone, found });
			return { state, reason, zone: whose, optout, sets: used, final };
		}
	});
}
