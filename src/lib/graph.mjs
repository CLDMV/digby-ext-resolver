/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/graph.mjs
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
 * @fileoverview One set of every part of the resolver, made once and connected. It decides nothing: which set there is, and when, is
 * resolver.mjs's. A set whose policy, private ranges or networks have changed is not changed in place, another one is made.
 *
 * The parts need one another in a circle, so some are handed a small function that looks the other up when it is called.
 */

import { createAnchors } from "./anchors.mjs";
import { createFailures, createResolve } from "./answer.mjs";
import { createAsk, rejection } from "./ask.mjs";
import { createBack } from "./back.mjs";
import { createCuts } from "./cut.mjs";
import { createDenial } from "./denial.mjs";
import { createForward, createForwardStatus, createTrial } from "./forward.mjs";
import { createRoot } from "./hints.mjs";
import { createWalk } from "./iterate.mjs";
import { createProofs, split } from "./proof.mjs";
import { limits } from "./limits.mjs";
import { createRanges, standard } from "./ranges.mjs";
import { repaired } from "./repair.mjs";
import { createOpening, createRescue } from "./rescue.mjs";
import { createServers, globalAt } from "./servers.mjs";
import { createStore } from "./store.mjs";
import { createTrust } from "./trust.mjs";
import { createVerify } from "./verify.mjs";
import { createWatch } from "./watch.mjs";
import { createWhere, unzoned } from "./where.mjs";

/**
 * @param {object} options `exchange` rummage's upstream exchange; `clock` the machine's `{ now, wall, timers }`; `random`; `time`
 *   createTime's and `keys` createKeys's, both shared by every set; `policy` as policy.mjs gives it; `ranges` the setting's list;
 *   `interfaces` `{ address, prefix }` of this machine; `listeners` `{ address, port }` of the server; `later(ms, fn)` as anchors.mjs
 *   takes it; `tested` the results of forwarders' tests and `follow` follow.mjs's, both shared by every set; `apart` as back.mjs takes it. `ds`, `hints` and `run` stand in for the built-in keys, the
 *   built-in root servers and crypto.verify in tests. `listed(name)`: is this the name of a time server? `note(name)` is told of each one
 *   that was answered the late way (rescue.mjs); without `listed` there is no late way. `homes` (homes.mjs) is told
 *   what forwarders say; with `held` its names go to no server without a route. `stuck(reason)` is told after each round for the
 *   root's keys that ended in `lost`, and `opens(name)` says which name is answered without a check meanwhile, see takeover.mjs
 * @returns {Readonly<object>}
 */
export function createGraph({
	exchange,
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
	exceptions,
	listed,
	note,
	homes,
	held,
	apart,
	stuck,
	opens
}) {
	const forwarding = policy.mode === "forward";
	const sizes = split(policy.limit.memory);
	const store = createStore({ clock, size: sizes.store });
	const denial = createDenial();
	const proofs = createProofs({ clock, size: sizes.proofs, denial });
	const limited = createRanges({ list: ranges, own: interfaces });
	/** What this machine listens on and where it is, as `own` gave it last. */
	let mine = { listeners, interfaces };
	let started = false;
	let stopped = false;
	/** Aborted by `stop`: every call hangs on it. */
	const life = new AbortController();
	let running = 0;

	let root;
	let walk;
	let watch;
	let back;
	const servers = createServers({
		clock,
		random,
		store,
		total: policy.limit.total,
		marked: (server) => back.has(server.address, server.port),
		// Forwarders are no sign of an address family, and nothing goes to the root then: no family rests.
		...(!forwarding && { probe: (family) => root.probe(family) })
	});
	const forward = createForward({ ranges: limited, own: { has: (server) => where.own.has(server) } });
	const where = createWhere({
		ranges: limited,
		forward,
		...(held === true && homes !== undefined && { kept: homes.holds }),
		question: (call) => walk.question(call),
		asks: (server, address) => back.asks(server, address)
	});
	const ask = createAsk({
		exchange,
		clock,
		random,
		servers,
		may: where.may,
		...(forwarding && homes !== undefined && { told: homes.told }),
		// The root's hooks look for a network that answers in its place, and ask it again. With forwarders nothing is asked of it.
		...(!forwarding && {
			notice: (info, call) => root.notice(info, call),
			gate: {
				shut: (family) => root.family.shut(family),
				held: (family) => root.family.held(family),
				settled: (family, options) => root.family.settled(family, options),
				unsent: (family) => root.family.unsent(family)
			}
		}),
		watch: {
			asked: (...args) => watch.asked(...args),
			silent: (...args) => watch.silent(...args),
			spoke: (...args) => watch.spoke(...args),
			passed: (...args) => watch.passed(...args)
		},
		back: { sent: (...args) => back.sent(...args) }
	});
	watch = createWatch({ ask, clock, servers, own: where.own, random, listed: forward.has });
	back = createBack({ clock, random, ask, own: where.own, ipv6: policy.ipv6, apart });
	const cuts = createCuts({ ranges: limited, clock, random });
	root = createRoot({ ask, clock, random, store, cuts, hints, ipv6: policy.ipv6 });
	walk = createWalk({ ask, cuts, ranges: limited, root, store, where });
	const verify = createVerify({ clock: time, keys, run });
	const anchors = createAnchors({
		follow,
		ask,
		root,
		keys,
		verify,
		time,
		store,
		random,
		later,
		ds,
		ipv6: policy.ipv6,
		world: () => where.world({ lan: true }),
		lost: stuck
	});
	const trust =
		policy.validation === "off"
			? undefined
			: createTrust({ walk, verify, keys, denial, store, clock: time, anchors, hidden: where.hidden, proofs, exceptions });
	/** What the strict and the late way have in common. */
	const answering = {
		walk,
		clock,
		start: where.start,
		hidden: where.hidden,
		minimise: policy.minimise,
		validation: policy.validation,
		timeout: policy.timeout,
		ipv6: policy.ipv6,
		exceptions: trust === undefined ? undefined : exceptions
	};
	const failures = createFailures({ clock });
	const resolve = createResolve({ ...answering, trust, proofs, failures });

	/** The same resolve, with the time servers' names answered the late way where the strict one can't (rescue.mjs). */
	function rescuing() {
		/** A chain of checks like `trust`'s, with what differs. */
		const trusting = (more) => createTrust({ walk, keys, denial, store, hidden: where.hidden, exceptions, ...more });
		const from = (ready) => ({ ready, based: anchors.based });
		// The same once more, but for the root's keys: it doesn't wait on where only a set is there that has ended.
		const strict = createResolve({
			...answering,
			trust: trusting({ verify, clock: time, anchors: from(anchors.strict), proofs }),
			proofs,
			failures
		});
		// A clock of its own for the dates: what is in date at some moment of the span. Nothing else has it.
		const between = { now: time.now, wall: () => time.span()?.from ?? time.wall(), between: time.span };
		const late = createResolve({
			...answering,
			trust: trusting({ verify: createVerify({ clock: between, keys, run }), clock: between, anchors: from(anchors.late) })
		});
		return createRescue({ resolve, strict, late, listed, span: time.span, note, clock: time });
	}
	const checked = policy.validation === "on" && listed !== undefined ? rescuing() : resolve;
	const answer = policy.validation === "off" || opens === undefined ? checked : createOpening({ resolve, checked, open: opens });
	const trial = createTrial({ clock, back, own: where.own, anchors, tested });
	const forwarders = createForwardStatus({ forward, servers, watch, back, anchors });

	/**
	 * Does the zone at `name` hold with the keys of `entries` alone (exceptions.mjs, made of that one)? It has a check of its own, and
	 * the call has no memory (`blank`): nothing that was learnt counts, and nothing is kept.
	 */
	async function tried(entries, name, { route, address = () => null }) {
		const own = createTrust({
			walk,
			verify,
			keys,
			denial,
			store,
			clock: time,
			anchors,
			hidden: where.hidden,
			exceptions: entries
		});
		const options = { address, signal: life.signal, lan: true, isolated: true, blank: true, unchecked: false, checking: true };
		const { minimise, timeout, ipv6 } = policy;
		try {
			const state = await walk.run({ ...options, minimise, timeout, ipv6 }, async (call) => {
				const begin = where.start(name, { route, address: walk.question(call), lan: true, isolated: true });
				const work = own.begin(call, { strict: true });
				try {
					return await own.zone(work, name, { start: begin.start, apart: begin.apart });
				} finally {
					own.end(work);
				}
			});
			return state.state === "secure" ? { ok: true, reason: null } : { ok: false, reason: state.reason };
		} catch (error) {
			// "address": nobody may be asked, as for a name of the house while there is no forwarder (homes.mjs).
			if (life.signal.aborted || !["timeout", "unreachable", "address"].includes(error.code)) throw error;
			return { ok: false, reason: "silent" };
		}
	}

	const addresses = () => mine.interfaces.map((each) => each.address);

	/** A call that a set which is replaced still waits for. */
	async function counted(call) {
		running++;
		try {
			return await call();
		} finally {
			running--;
		}
	}

	/** Are all the forwarders down or away, of a list that can be used? */
	function lost() {
		const list = forward.current().servers ?? [];
		return list.length > 0 && list.every((each) => servers.down(globalAt(each)) || servers.away(globalAt(each)));
	}

	/**
	 * Is there a forwarder this client may be sent to for a name without a route? Where there is none, such a name is refused, whatever
	 * the forwarders' state. Nothing is counted: the call itself is still to come.
	 */
	function open({ name }, { address, lan, asker }) {
		try {
			where.world({ name, address, lan, isolated: true, asker });
			return true;
		} catch {
			return false;
		}
	}

	/**
	 * The first question of a call while the forwarders are lost: does one of them say something after all? Each is asked once, with the
	 * shortest wait: those that aren't down, and those in the home even when they are.
	 * @throws what `where` says of the name (it may not be asked, or the question is a loop), `timeout` when the caller's signal fires
	 */
	async function said({ name, type }, { address, signal: outer, deadline, lan, isolated, dnssec, asker }) {
		const signal = outer ? AbortSignal.any([outer, life.signal]) : life.signal;
		const until = Math.min(deadline ?? Infinity, clock.now() + limits.wait.least);
		const unchecked = dnssec?.unchecked === true;
		const checking = policy.validation !== "off" || dnssec?.wanted === true;
		const settings = { address, signal, deadline: until, lan, isolated, unchecked, checking, wait: limits.wait.least };
		try {
			return await walk.run({ ...settings, timeout: policy.timeout, ipv6: policy.ipv6 }, async (call) => {
				const guarded = walk.question(call);
				// Both say what may be asked and by whom, as for any call.
				where.start(name, { route: null, address: guarded, lan, isolated, asker });
				const { list } = where.world({ name, address: guarded, lan, isolated });
				const asked = list.filter((server) => !servers.down(server) || standard(unzoned(server.address)));
				// The others are still in use: without this their checks would end.
				for (const server of list) if (!asked.includes(server)) watch.passed(call, server, { name, type });
				return new Promise((resolve, reject) => {
					let left = asked.length;
					const none = () => {
						if (--left === 0) resolve(false);
					};
					if (left === 0) resolve(false);
					for (const server of asked) {
						ask.one(call, { name, type, server, cut: "." }).then(
							(out) => (out.reply ? resolve(true) : none()),
							(error) => (["busy", "limit", "timeout"].includes(error?.code) && !signal.aborted ? none() : reject(error))
						);
					}
				});
			});
		} catch (error) {
			if (signal.aborted) throw rejection("timeout", "the call was aborted", { aborted: true });
			if (["busy", "limit", "timeout"].includes(error?.code)) return false;
			throw error;
		}
	}

	/** One that asks us back is then known before the first question goes round in a circle. Nobody waits for it. */
	function checkForwarders() {
		for (const each of forward.current().servers ?? []) back.check(globalAt(each));
	}

	/** The listeners and the machine's addresses, whole. The list of forwarders is judged again: one may have become ours. */
	function own(next) {
		const unusable = forward.current().mode === "unusable";
		mine = { ...mine, ...next };
		where.own.set({ listeners: mine.listeners, outside: policy.reachable, interfaces: addresses() });
		forward.set({ mode: policy.mode, to: policy.forward.to });
		if (started && !forwarding) servers.families.addresses(addresses());
		// A list that can be used again is checked like one at the start.
		if (started && unusable) checkForwarders();
	}

	return Object.freeze({
		/** Once; nothing after `stop`. */
		start() {
			if (started || stopped) return;
			own();
			started = true;
			if (!forwarding) {
				root.start();
				servers.families.addresses(addresses());
			}
			if (trust !== undefined) anchors.start();
			checkForwarders();
		},

		/** The end: the running calls first, then what works by itself. Nothing is sent and no timer is left afterwards. */
		stop() {
			if (stopped) return;
			stopped = true;
			life.abort();
			anchors.stop();
			root.stop();
			watch.stop();
			back.stop();
		},

		own,

		resolve(question, options) {
			const signal = options.signal ? AbortSignal.any([options.signal, life.signal]) : life.signal;
			return counted(() => answer(question, { ...options, signal }));
		},

		/** The test of own keys, see `tried`. */
		check: (entries, name, way) => counted(() => tried(entries, name, way)),

		/** Is the domain of this entry repaired? All of it on this set alone, so nothing changes under it: when it is stopped, it fails. */
		repaired(entry) {
			const alone = (question, options) => resolve(question, { ...options, signal: life.signal });
			return counted(() => repaired(entry, { resolve: alone, direct: exceptions.direct }));
		},

		/** How many calls run, a test of forwarders among them. */
		running: () => running,

		/** A query that arrived: is it one of ours? See back.mjs. */
		arrived: (bytes, from) => back.arrived(bytes, from),

		/** A key for the root, see anchors.mjs. */
		offer: (records, by) => counted(() => anchors.offer(records, by)),
		again: () => anchors.again(),

		lost,
		open,

		/** Has the root been found? Only of a set that walks from it. */
		rooted: () => root.status().ready === true,

		/** Did a forwarder say something: records, NODATA or NXDOMAIN? See `said`. */
		first: (question, options) => counted(() => said(question, options)),

		wrong: (to) => forward.wrong(to),
		test: ({ to }) => counted(() => trial.test({ to })),
		passes: ({ to, validation }) => trial.passes({ to, validation }),

		/** What the parts say, each in its own words. */
		status: () => ({
			root: root.status(),
			anchors: anchors.status(),
			forward: { mode: forward.current().mode, ...forwarders() },
			ranges: limited.status(),
			where: where.status(),
			families: servers.families.state(),
			servers: servers.status(),
			memory: { store: store.status(), proofs: proofs.status() },
			bogus: { inside: resolve.bogus(), outside: resolve.bogus({ lan: false }) }
		})
	});
}
