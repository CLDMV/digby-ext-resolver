/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/resolver.mjs
 *	@Date: 2026-12-25T17:49:15-08:00 (1798249755)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T17:49:15-08:00 (1798249755)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Which set of parts (graph.mjs) is in use. It is told what is wanted, the policy, the private ranges, the machine's
 * addresses and the server's listeners, in whatever order, and makes a new set when that differs from what the current one was made
 * with. The old one finishes its calls. While anything is missing there is no set and nothing is sent.
 */

import { builtIn } from "./anchors.mjs";
import { CODES } from "./answer.mjs";
import { rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { createExceptions, readEntry } from "./exceptions.mjs";
import { createFallback } from "./fallback.mjs";
import { createFollow } from "./follow.mjs";
import { createGraph } from "./graph.mjs";
import { createHomes } from "./homes.mjs";
import { createKeys } from "./keys.mjs";
import { limits } from "./limits.mjs";
import { within } from "./memory.mjs";
import { near } from "./ranges.mjs";
import { createTakeover } from "./takeover.mjs";
import { createTime } from "./time.mjs";
import { createVerify } from "./verify.mjs";
import { unzoned } from "./where.mjs";

/** How often a mistake of ours is written to the log at most, in milliseconds. */
const ONCE = 60_000;

/** For a follower that is only told what the answers rest on. */
const NOTHING = Object.freeze({ names: Object.freeze([]) });

/** The same text for the same value, however its keys are ordered. */
const written = (value) =>
	JSON.stringify(value, (key, each) =>
		each !== null && typeof each === "object" && !Array.isArray(each)
			? Object.fromEntries(Object.entries(each).sort(([a], [b]) => (a < b ? -1 : 1)))
			: each
	);

/** The networks the machine is in: each address cut to its prefix, each once, sorted, without loopback and link-local. */
function networksOf(interfaces) {
	const found = new Set();
	for (const { address, prefix } of interfaces) {
		const text = unzoned(address);
		const octets = wire().address.octets(text);
		if (octets === null || near(text)) continue;
		const bits = [...octets].map((octet, i) => octet & (0xff00 >> Math.min(8, Math.max(0, prefix - 8 * i))));
		found.add(`${bits.join(".")}/${prefix}`);
	}
	return [...found].sort();
}

/**
 * @param {object} options `exchange` rummage's upstream exchange, null while there is no way to send; `clock` the machine's
 *   `{ now, wall, timers }`; `random`; `memory` is `{ clock: { read, write, uptime, boot }, anchors: { read, write, uptime, boot } }`; `later` as
 *   anchors.mjs takes it; `warn(line)` the log; `apart(fn)` runs what starts something, so that it runs as nobody's request but the
 *   package's own. `web(url, { signal, redirect })` answers as `fetch` does; without it IANA's file isn't asked for. `ds`, `hints`
 *   and `run` are for tests, see graph.mjs
 * @returns {Readonly<object>}
 */
export function createResolver({ exchange, clock, random, memory = {}, later, warn = () => {}, apart = (fn) => fn(), ds, hints, run, web }) {
	/** A stored value whose read ends: the clock's and the root keys' starts wait for it. */
	const bounded = (part) => (part?.read === undefined ? part : { ...part, read: within(part.read, clock.timers) });
	const time = createTime({ clock, memory: bounded(memory.clock), say: warn });
	const keys = createKeys({ run });
	/** One for all sets, with checks of its own: a set that was replaced must not write its older states over a revocation. */
	const follow = createFollow({
		keys,
		verify: createVerify({ clock: time, keys, run }),
		time,
		memory: bounded(memory.anchors),
		ds: ds ?? builtIn(),
		wall: () => clock.wall()
	});
	/** IANA's file, one for all sets: its pause goes on when a set is replaced. */
	const fetching = createTakeover({
		web,
		follow,
		clock: time,
		warn,
		offer: (records, by) => on((graph) => graph.offer(records, by)),
		state: () => current?.graph.status().anchors.state
	});
	/** The time servers as rummage named them last, and the names that were answered the late way, the newest first. */
	let servers = [];
	const rescued = [];
	/** Is this the name of one of the time servers? Their addresses aren't names. */
	function listed(name) {
		const { address, domain } = wire();
		// A question's name is absolute, or answer.mjs refuses it. What is listed comes without the last dot.
		if (!String(name).endsWith(".")) return false;
		return servers.some((each) => {
			if (typeof each !== "string" || address.octets(each) !== null) return false;
			try {
				return domain.equal(domain.canonical(each, "."), name);
			} catch {
				// What isn't a name is no time server's name.
				return false;
			}
		});
	}
	function note(name) {
		const folded = fold(name);
		const at = rescued.findIndex((each) => each.name === folded);
		if (at !== -1) rescued.splice(at, 1);
		rescued.unshift(Object.freeze({ name: folded, at: time.wall() }));
		if (rescued.length > limits.time.rescued) rescued.pop();
	}
	/** What the tests of forwarders found: a result counts for its ten minutes, whatever made a new set meanwhile. */
	const tested = new Map();
	/** The names only a forwarder in the home knows: every set of forwarders notes them, a set that walks without them keeps to them. */
	const homes = createHomes();

	/** The way to send, or null: `use` changes it. */
	let sending = exchange;
	const nothing = { policy: null, ranges: undefined, interfaces: null, listeners: null, exceptions: [] };
	let wanted = nothing;
	let stopped = false;
	/** The set that gets the calls, and the one that only finishes its own; `{ graph, made, mark, moved, ended, timer }`. */
	let current = null;
	let old = null;
	let faults = 0;
	let warned = -Infinity;
	/** Who is told when the entries for single domains change, each `{ fn, since }` (`follow`), and the entries they were told of last. */
	const followers = new Set();
	let announced = new Map();
	/** The names that had own keys when they were told of. */
	let keyed = new Set();
	/** Was checking off or permissive, and the followers not told everything since? */
	let loose = false;
	/** What every answer rests on but for entries that switch a check off, as one text (`basisOf`); null until a policy is known. */
	let basis = null;

	/** Why there is no set, the first that fits, or null: there can be one. */
	function missing() {
		if (stopped) return "stopped";
		if (!sending) return "network";
		if (!wanted.listeners?.length) return "listeners";
		if (wanted.interfaces === null) return "addresses";
		return wanted.policy === null || wanted.exceptions === null ? "policy" : null;
	}

	/** What a set is made of that it can't be told later: a set is replaced when this differs. */
	const madeOf = ({ policy, ranges, interfaces }, rules) =>
		written([policy, Array.isArray(ranges) ? [...ranges].sort() : ranges, networksOf(interfaces), rules]);

	function end(set) {
		if (set.ended) return;
		set.ended = true;
		if (set.timer !== null) clock.timers.clear(set.timer);
		if (old === set) old = null;
		set.graph.stop();
	}

	/** The set gets no new call. At most one is kept until its calls have ended. */
	function retire(set) {
		if (set.graph.running() === 0) return end(set);
		if (old !== null) end(old);
		old = set;
		set.timer = clock.timers.set(() => end(set), limits.drain);
	}

	/** Make the set that fits what is wanted now, if the current one doesn't. `anew`: even then. */
	const update = (anew = false) => apart(() => remake(anew));

	/**
	 * What was checked before Digby's time jumped was checked against another date: a new set then, as `flush` makes it. A root
	 * signature can move the time, and so can setting the machine's clock. A slow drift that adds up over months, or a machine that
	 * slept, costs one flush too.
	 */
	function look() {
		judge();
		// Are the forwarders down, or back? Also in the set that was just made.
		current?.graph.look?.();
	}

	/** Has Digby's time jumped, or has a check that was off come back on? */
	function judge() {
		if (current === null) return;
		const mark = time.mark();
		current.moved += time.moved(current.mark, mark);
		current.mark = mark;
		if (Math.abs(current.moved) > limits.check.tolerance) update(true);
		// A check that was switched off is on again.
		else if (time.wall() >= current.ends) update();
	}

	/**
	 * Tells the followers the names of the entries that came, went or changed. After the calls under the old rule, `calls`, have ended,
	 * so that nothing of theirs can still be kept.
	 *
	 * `all`: the names don't say enough, so nothing that was kept may be used. That is so after checking was off or permissive
	 * (`again`), and when own keys came, changed or went: an answer for an alias elsewhere was checked with or without them.
	 * `first`: this resolver has answered nothing yet, so no answer of its own rests on other entries. What a follower kept of the one
	 * before is judged by its `since`.
	 * @returns {boolean} was anything told?
	 */
	function announce(entries, calls, again, first) {
		const { each } = entries;
		const names = [...new Set([...announced.keys(), ...each.keys()])].filter((name) => announced.get(name) !== each.get(name)).sort();
		const keys = new Set(entries.listed.filter((entry) => entry.kind === "keys").map((entry) => entry.name));
		const all = again || names.some((name) => keys.has(name) || keyed.has(name));
		if (names.length === 0 && !all) return false;
		announced = each;
		keyed = keys;
		if (first) return false;
		tell(Object.freeze({ names: Object.freeze(names), ...(all && { all: true }) }), calls);
		return true;
	}

	/** The level of checking and the own keys. An answer for which a check was left out says so itself, so those entries aren't in it. */
	function basisOf(level, { listed, each }) {
		if (level === "off") return level;
		const keys = listed.filter((entry) => entry.kind === "keys").map((entry) => each.get(entry.name));
		return written([level, keys.sort()]);
	}

	/** Tells every follower, once the calls `calls` have ended. */
	function tell(change, calls) {
		Promise.allSettled(calls).then(() => clock.timers.set(() => followers.forEach((one) => hear(one, change)), 0));
	}

	/**
	 * Tells one follower. One that said what its kept answers rest on (`since`) gets the basis of now with everything it is told, and
	 * `all` with the first when that is another one: then it kept them of a resolver before this one, under other rules.
	 */
	async function hear(one, change) {
		const { fn, since } = one;
		if (since === undefined && change === NOTHING) return;
		let said = change;
		if (typeof since === "string" && basis !== null) {
			one.since = null;
			if (since !== basis) said = Object.freeze({ ...change, all: true });
		}
		try {
			await apart(() => (since === undefined || basis === null ? fn(said) : fn(said, basis)));
		} catch {
			warn("resolver: a follower of the entries failed");
		}
	}

	function remake(anew) {
		const entries = wanted.exceptions === null ? null : createExceptions({ rows: wanted.exceptions, time });
		// A set that answers by entries that aren't so any more gives no answer more: it is ended, not left to finish.
		const outdated = [old, current].filter((set) => set !== null && set.rules !== null && set.rules !== entries?.text);
		const calls = outdated.flatMap((set) => [...set.calls]);
		outdated.forEach(end);
		if (current?.ended) current = null;
		// With checking off the entries say nothing about any answer.
		const level = wanted.policy?.validation;
		const rules = entries === null || level === "off" ? null : entries.text;
		if (level === "off" || level === "permissive") loose = true;
		const before = basis;
		if (entries !== null && level !== undefined) basis = basisOf(level, entries);
		const said = rules !== null && announce(entries, calls, loose && level === "on", before === null);
		if (level === "on" && rules !== null) loose = false;
		if (!said && basis !== before) tell(NOTHING, calls);
		const made = missing() === null ? madeOf(wanted, rules) : null;
		if (made !== null && !anew && current?.made === made) return;
		if (current !== null) retire(current);
		current = null;
		if (made === null) return;
		const { policy, ranges, interfaces, listeners } = wanted;
		const options = {
			exchange: sending,
			clock,
			random,
			time,
			keys,
			policy,
			ranges,
			interfaces,
			listeners,
			later,
			tested,
			follow,
			ds,
			hints,
			run,
			exceptions: entries,
			homes,
			listed,
			note,
			apart,
			stuck: fetching.look,
			opens: fetching.open
		};
		const rows = wanted.exceptions;
		const graph =
			policy.mode === "forward"
				? // A set that walks from the root has entries of its own: what they remember of names asked without a route mustn't be shared.
					createFallback({ options, create: createGraph, entries: () => createExceptions({ rows, time }), homes, apart, clock, time, warn })
				: createGraph(options);
		const ends = rules === null ? Infinity : entries.ends;
		const kept = rules === null ? null : entries;
		current = { graph, made, rules, entries: kept, calls: new Set(), ends, mark: time.mark(), moved: 0, ended: false, timer: null };
		graph.start();
	}

	/** New listeners or addresses go to every set that runs, at once. */
	function told(next) {
		const before = written([wanted.listeners, wanted.interfaces]);
		wanted = { ...wanted, ...next };
		if (written([wanted.listeners, wanted.interfaces]) === before) return;
		const { listeners, interfaces } = wanted;
		if (listeners === null || interfaces === null) return;
		apart(() => {
			for (const set of [current, old]) set?.graph.own({ listeners, interfaces });
		});
	}

	/** Did the call fail through a mistake of ours? Counted, and written down without the name that was asked. */
	function noted(error) {
		if (error?.code !== "failed") return;
		// answer.mjs wraps what the caller's `stop` threw once more.
		const thrown = error.cause?.cause ?? error.cause;
		if (CODES.has(thrown?.code)) return;
		faults++;
		if (clock.now() - warned < ONCE) return;
		warned = clock.now();
		const where = String(thrown?.stack)
			.split("\n")
			.filter((line) => /^\s+at /.test(line));
		warn(`resolver: a mistake in the code (${thrown?.name})\n${where.join("\n")}`);
	}

	const unready = (why) => rejection("unready", `no resolver: ${why}`);

	/** Run one call on the current set. When that set was stopped under it, the rejection is `unready`, whatever came out. */
	async function on(call) {
		look();
		const why = missing();
		if (why !== null || current === null) throw unready(why);
		const set = current;
		const running = onSet(set, call);
		set.calls.add(running);
		const done = () => set.calls.delete(running);
		running.then(done, done);
		return running;
	}

	async function onSet(set, call) {
		try {
			return await call(set.graph);
		} catch (error) {
			if (set.ended) throw unready("it was stopped");
			noted(error);
			throw error;
		} finally {
			if (old === set && set.graph.running() === 0) end(set);
		}
	}

	return Object.freeze({
		/** The way to send, when it comes after the start or goes. */
		use(next) {
			if (next === sending) return;
			sending = next;
			update(true);
		},

		/** What is wanted now. `policy: null`: none can be used. Interfaces that are no list, or an empty one, leave the last. */
		apply({ policy, ranges, interfaces, exceptions = [] }) {
			stopped = false;
			told({ interfaces: Array.isArray(interfaces) && interfaces.length > 0 ? interfaces : wanted.interfaces });
			wanted = { ...wanted, policy, ranges, exceptions };
			update();
		},

		listeners({ listeners }) {
			told({ listeners });
			update();
		},

		resolve: (question, options) => on((graph) => graph.resolve(question, { ...options, lan: options.lan === true })),

		/** Is this query, which arrived at the server, one of ours? Every set that runs is asked, the current one first. */
		own(bytes, from) {
			for (const set of [current, old]) {
				const answer = set === null ? false : set.graph.arrived(bytes, from);
				if (answer !== false) return answer;
			}
			return false;
		},

		look,

		/**
		 * The test of own keys, see graph.mjs. `route` and `address` as for `resolve`: a zone that has a route is asked by it alone.
		 * @returns {Promise<{ ok: boolean, reason: string|null } | { field: string, reason: string }>} the second: an entry with these
		 *   lines would be refused
		 */
		check({ name, keys: lines, route = null, address }) {
			const record = { name, kind: "keys", keys: lines };
			const read = readEntry(record, time.wall());
			if (read.entry === undefined) return Promise.resolve(read);
			const alone = createExceptions({ rows: [record], time });
			return on((graph) => graph.check(alone, read.entry.name, { route, address }));
		},

		/** May the repair check ask the names of the entry at `name` without a route? See exceptions.mjs. */
		direct: (name, sample) => (current?.graph.direct?.(name, sample) ?? current?.entries?.direct(name, sample)) === true,

		/** One round of the repair check, see repair.mjs: true, or it rejects. */
		repaired: (entry) => on((graph) => graph.repaired(entry)),

		/**
		 * `fn({ names, all }, basis)` at each change of what is kept answers by, see `announce`. `basis` says what they rest on: the
		 * follower only stores it, and gives the last it was told as `since` when it follows again, null when it has kept nothing. Then it
		 * is told at once, with `all` when that isn't so any more. Without `since` there is no `basis`.
		 * @param {(change: { names: string[], all?: true }, basis?: string) => unknown} fn
		 * @param {string|null} [since]
		 * @returns {() => void} ends it
		 */
		follow(fn, since) {
			const one = { fn, since };
			followers.add(one);
			if (since !== undefined && basis !== null) clock.timers.set(() => followers.has(one) && hear(one, NOTHING), 0);
			return () => followers.delete(one);
		},

		/** Digby's time, seconds. */
		now: () => time.wall(),

		/** A time that has certainly passed, seconds: a day behind Digby's at most while the root answers. */
		passed: () => time.passed(),

		/** A new set: the memory is empty, the time and what is stored stay. A call that runs stores into the old one. */
		flush() {
			if (current !== null) update(true);
		},

		/** Everything ends at once and what was wanted is forgotten, until the next `apply`. */
		stop() {
			stopped = true;
			wanted = nothing;
			fetching.stop();
			tested.clear();
			homes.clear();
			servers = [];
			rescued.length = 0;
			for (const set of [old, current]) if (set !== null) end(set);
			current = null;
		},

		/**
		 * What rummage's time service says; at each turn. The next `look` sees what it changed, the next question the list of servers.
		 * @param {{ reading: object|null, servers?: string[] }} got
		 */
		measured({ reading, servers: told }) {
			servers = Array.isArray(told) ? told : [];
			time.measured(reading);
		},

		/** The administrator's word on the difference shown (time.mjs): a change of the time makes a new set at once. */
		async decide(request) {
			await time.decide(request);
			look();
		},

		async clear(request) {
			await time.clear(request);
			look();
		},

		/** A key for the root while Digby knows none that fits, see anchors.mjs. */
		offer: (records, by) => on((graph) => graph.offer(records, by)),

		/** Ask IANA for the root's new key now, see takeover.mjs. */
		fetch: () => fetching.now(),

		/** An administrator has read the note on a key that was taken over. @returns {Promise<null | "unread">} as follow.mjs's `noted` */
		async noted() {
			await follow.load();
			return follow.noted();
		},

		test: ({ to }) => on((graph) => graph.test({ to })),

		/** Why this list can't be asked at all, or null, also where no set could say. */
		wrong: (to) => current?.graph.wrong(to) ?? null,

		/**
		 * May a list of forwarders be saved? Null, or why not. `tested`: it has to have passed `test`, since the list, the mode or the
		 * checking changes.
		 * @returns {{ reason: string, address?: string, port?: number } | null}
		 */
		refusal({ to, tested, validation }) {
			const why = missing();
			if (why !== null) return { reason: why };
			const reason = current.graph.wrong(to);
			if (reason !== null) return { reason };
			return tested ? current.graph.passes({ to, validation }) : null;
		},

		status() {
			const reason = missing();
			const parts = current?.graph.status();
			const fallback = parts?.forward.fallback;
			// All the forwarders are down and Digby doesn't look names up itself, or can't.
			const down = fallback != null && fallback.state !== "on";
			const house = homes.list();
			const { policy } = wanted;
			const way = policy?.mode === "forward" ? parts?.forward.mode === "forward" : parts?.root.ready === true;
			const keyed = policy?.validation === "off" || parts?.anchors.state === "known";
			const { listed } = createExceptions({ rows: wanted.exceptions ?? [], time });
			const takeover = fetching.status();
			return {
				...parts,
				...((takeover.running || takeover.reason !== null || takeover.at !== null) && { takeover }),
				...(listed.length > 0 && { trust: listed }),
				...(house.length > 0 && { homes: house }),
				mode: policy?.mode ?? null,
				ready: reason === null && !down && way && keyed,
				reason: reason ?? (parts?.forward.mode === "unusable" ? "forward" : down ? "down" : null),
				clock: { ...time.status(), ...time.difference(), rescued: [...rescued] },
				validation: policy?.validation ?? null,
				ipv6: policy?.ipv6 ?? null,
				algorithms: { unsupported: keys.unsupported() },
				running: (current?.graph.running() ?? 0) + (old?.graph.running() ?? 0),
				fault: faults
			};
		}
	});
}
