/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/hints.mjs
 *	@Date: 2026-12-25T08:50:31-08:00 (1798217431)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T08:50:31-08:00 (1798217431)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Where the root's servers are, and whether it is really the root that answers.
 *
 * The built-in list is only for priming: the set that the root itself answers with replaces it whole. A network that redirects
 * DNS questions to a resolver of its own is noticed by its replies, for each address family by itself. A family is in one state:
 *
 *   open     its servers of the internet are asked
 *   held     two root addresses showed a sign, or the other family turned out shut: a check runs and they wait
 *   foreign  somebody else answers in place of the root: they are asked nothing but `. NS`
 *   silent   the check got no answer: the same
 *
 * While no family is open or held, the network is intercepted and the root's set is handed to nobody.
 *
 * `servers`, `ask` and the root need one another: `createServers({ probe: (family) => root.probe(family) })` and
 * `createAsk({ notice: (info, call) => root.notice(info, call), gate: { shut: (family) => root.family.shut(family),
 * held: (family) => root.family.held(family), settled: (family, options) => root.family.settled(family, options),
 * unsent: (family) => root.family.unsent(family) } })`.
 */

import { setMaxListeners } from "node:events";
import { lastsUntil, rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { doubled, familyOf } from "./servers.mjs";

const { prime } = limits;

/* Why the set is not handed out. */
const STOPPED = "the resolver is stopped";
const REDIRECTED = "this network redirects DNS questions";

/*
 * The root's servers, from https://www.internic.net/domain/named.root, "last update December 22, 2026", zone 2026122201.
 * These public addresses are what the file is about, the one place in the package that holds real ones.
 */
export const HINTS = Object.freeze(
	[
		["a", "198.41.0.4", "2001:503:ba3e::2:30"],
		["b", "170.247.170.2", "2801:1b8:10::b"],
		["c", "192.33.4.12", "2001:500:2::c"],
		["d", "199.7.91.13", "2001:500:2d::d"],
		["e", "192.203.230.10", "2001:500:a8::e"],
		["f", "192.5.5.241", "2001:500:2f::f"],
		["g", "192.112.36.4", "2001:500:12::d0d"],
		["h", "198.97.190.53", "2001:500:1::53"],
		["i", "192.36.148.17", "2001:7fe::53"],
		["j", "192.58.128.30", "2001:503:c27::2:30"],
		["k", "193.0.14.129", "2001:7fd::1"],
		["l", "199.7.83.42", "2001:500:9f::42"],
		["m", "202.12.27.33", "2001:dc3::35"]
	].map(([letter, ...addresses]) => Object.freeze({ host: `${letter}.root-servers.net.`, addresses: Object.freeze(addresses) }))
);

/** DS and NSEC, and the signatures over them, are what the root says of its own about a name below it. */
function isProof(record, types) {
	if (record.type === types.DS || record.type === types.NSEC) return true;
	return record.type === types.RRSIG && (record.data.typeCovered === types.DS || record.data.typeCovered === types.NSEC);
}

/** Is this one of the root's own name server records? */
const isRootServer = (record, types) => record.type === types.NS && wire().domain.key(record.name) === "";

/**
 * Is this reply really the root's? For a cut of a top-level domain only the first sign counts.
 * @param {{ name: string, type?: number, cut: string, rcode: number, aa: boolean, ra: boolean, message: object }} reply what was
 *   asked, the zone whose server was asked, and what came back
 * @returns {"yes"|"no"|"useless"} "no": a resolver in between answered. "useless": says nothing about the root's servers
 */
export function genuine({ name, type, cut, rcode, aa, ra, message }) {
	const { key, within } = wire().domain;
	const rcodes = wire().constants.rcode();
	const types = wire().constants.type();
	// A server of a zone is no resolver: it never offers recursion without being the authority.
	if (ra && !aa) return "no";
	// The root has data of its own only for itself, arpa and its servers' names.
	const foreign = key(cut) === "" && aa && key(name) !== "" && !within(name, "arpa.") && !within(name, "root-servers.net.");
	if (foreign && message.answers.some((record) => !isProof(record, types))) return "no";
	// The root always has name servers of its own to name. A reply that was cut short may just not carry them.
	if (key(cut) === "" && key(name) === "" && type === types.NS && aa && !message.flags.tc) {
		if (rcode === rcodes.NXDOMAIN) return "no";
		if (rcode === rcodes.NOERROR && !message.answers.some((record) => isRootServer(record, types))) return "no";
	}
	if (rcode !== rcodes.NOERROR && rcode !== rcodes.NXDOMAIN) return "useless";
	if (!aa && key(name) === "") return "useless";
	return "yes";
}

/** Is this reply, to `. NS`, the root's? */
const fromRoot = ({ rcode, aa, ra, message }) =>
	genuine({ name: ".", type: wire().constants.type().NS, cut: ".", rcode, aa, ra, message }) === "yes";

/**
 * Callers that wait for a value that a background job will bring. Each wait ends: with the value, at its deadline, at its signal
 * or when the job refuses them all. An ended wait leaves no timer and no listener.
 * @param {{ clock: { now: () => number, timers: { set: Function, clear: Function } } }} options
 */
export function createWaiting({ clock }) {
	const waiting = new Set();
	const unready = (message) => rejection("unready", message);
	return Object.freeze({
		/** @returns {Promise<unknown>} rejects with code "unready" */
		wait({ deadline = lastsUntil(clock), signal } = {}) {
			return new Promise((resolve, reject) => {
				if (signal?.aborted) return reject(unready("the wait was aborted"));
				const left = deadline - clock.now();
				if (left <= 0) return reject(unready("the deadline came"));
				const each = {};
				let timer = null;
				const end = (settle, value) => {
					waiting.delete(each);
					clock.timers.clear(timer);
					signal?.removeEventListener("abort", onAbort);
					settle(value);
				};
				each.give = (value) => end(resolve, value);
				each.refuse = (message) => end(reject, unready(message));
				const onAbort = () => each.refuse("the wait was aborted");
				signal?.addEventListener("abort", onAbort, { once: true });
				timer = clock.timers.set(() => each.refuse("the deadline came"), left);
				waiting.add(each);
			});
		},
		give(value) {
			for (const each of [...waiting]) each.give(value);
		},
		refuse(message) {
			for (const each of [...waiting]) each.refuse(message);
		}
	});
}

/** A copy of a list in random order. */
function shuffled(list, random) {
	const out = [...list];
	for (let i = out.length - 1; i > 0; i--) {
		const j = random.int(i + 1);
		[out[i], out[j]] = [out[j], out[i]];
	}
	return out;
}

/** A root server as `ask.one` takes it. */
export const rootServer = (address) => ({ address, port: 53, origin: "public", route: null });

/**
 * The order in which the root's addresses are asked: random, the better family of the call first.
 * @param {string[]} addresses
 * @param {{ ranks: Record<4|6, number> }} call - from `ask.begin`
 * @param {{ int: (max: number) => number }} random
 */
export const inOrder = (addresses, call, random) => shuffled(addresses, random).sort((a, b) => call.ranks[familyOf(a)] - call.ranks[familyOf(b)]);

/** Is the family in this state asked nothing but `. NS`? */
const isShut = ({ state }) => state === "foreign" || state === "silent";

/** What is raised when a family is shut. Every exchange of the family may listen, so no count of listeners is a fault. */
function unsentSignal() {
	const controller = new AbortController();
	setMaxListeners(0, controller.signal);
	return controller;
}

/**
 * @param {object} options `ask` is `createAsk`'s, `store` the resolver's memory, `cuts` is `createCuts`', `hints` the built-in list
 *   unless a test passes its own, `ipv6` the setting.
 */
export function createRoot({ ask, clock, random, store, cuts, hints = HINTS, ipv6 = "auto" }) {
	const waiting = createWaiting({ clock });
	/** Aborted by `stop`: what runs hangs on it. `start` makes a new one. */
	let life = new AbortController();
	let started = false;
	let stopped = false;
	/** The life whose round is running, so that one round runs at a time. */
	let running = null;
	let timer = null;
	/** The pause after the last failed round with a set in hand, 0 after a good one. */
	let pause = 0;
	/** Did the last round fail? */
	let failed = false;
	/**
	 * For each address family: its state, whether it was held for signs of its own (`accused`), the root addresses that last
	 * answered with a sign, who waits for a check, the check that runs, when the last one ended, the timer of the next and when a
	 * reply of a top-level domain's server last started one. With the setting "off" there is no IPv6 to judge.
	 */
	const families = new Map(
		(ipv6 === "off" ? [4] : [4, 6]).map((number) => [
			number,
			{
				number,
				state: "open",
				unsent: unsentSignal(),
				accused: false,
				signs: new Set(),
				waiting: createWaiting({ clock }),
				check: null,
				ended: 0,
				timer: null,
				extra: -Infinity
			}
		])
	);
	/** The calls of the checks: a foreign reply to one counts for that check and is no sign. */
	const checks = new WeakSet();
	/** The wall clock when the last family was shut, while all are. */
	let since = null;

	/** The set the resolver has, whether or not it may be handed out. */
	const held = () => store.root.get()?.cut ?? null;
	/** Is the network intercepted: is no family left that is open or being checked? */
	const intercepted = () => [...families.values()].every(isShut);
	/** Why no set may be handed out, or null: not after `stop`, and not while the network is intercepted. */
	const refusal = () => (stopped ? STOPPED : intercepted() ? REDIRECTED : null);
	/** The set, if it may be handed out. */
	const handed = () => (refusal() === null ? held() : null);

	const hinted = hints.flatMap((hint) => hint.addresses);
	/** The set's addresses, undefined without a set. */
	const known = () => held()?.glue.map((each) => each.address);
	/** Every address of the root that is known: the hints' and the present set's. */
	const everyone = () => [...new Set([...hinted, ...(known() ?? [])])];
	/** The addresses to ask: those of the set, else the hints'. After a failed round both: the set's servers may be gone for good. */
	const targets = () => (failed ? everyone() : (known() ?? hinted));

	/** Is this one of the root's addresses, of the hints or of the present set? */
	const isRoot = (address) => everyone().some((each) => each.toLowerCase() === address.toLowerCase());

	function clearTimer() {
		if (timer === null) return;
		clock.timers.clear(timer);
		timer = null;
	}

	/** The next round, `ms` from now, in place of any that was set. */
	function schedule(ms) {
		clearTimer();
		if (!started) return;
		timer = clock.timers.set(() => {
			timer = null;
			round();
		}, ms);
	}

	/** The one question the root is asked: its own name servers. */
	const askRoot = (call, address) =>
		ask.one(call, { name: ".", type: wire().constants.type().NS, server: rootServer(address), cut: "." });

	/**
	 * The root's set from a reply to `. NS` of this server, or null when there is no set to use: it needs the root's own NOERROR with
	 * the authority's flag, at least one NS at the root and, of at most `lookup.names` of those names, the address of at least one that
	 * may be followed. That last part is `glueOf`'s to say, as for any referral. null doesn't mean that somebody else answered: that is
	 * `genuine`'s to say, and it doesn't look at the addresses.
	 * @returns {{ cut: object, ttl: number } | null} `ttl` is the NS set's, in seconds
	 */
	function rootSet(reply, server) {
		const { rcode, message } = reply;
		const { key, canonical } = wire().domain;
		const types = wire().constants.type();
		if (rcode !== wire().constants.rcode().NOERROR || !fromRoot(reply)) return null;

		const hosts = new Map();
		let ttl = Infinity;
		for (const record of message.answers) {
			if (!isRootServer(record, types)) continue;
			const host = canonical(record.data.target).toLowerCase();
			hosts.set(key(host), host);
			ttl = Math.min(ttl, record.ttl);
		}
		const names = [...hosts.values()].slice(0, limits.lookup.names);
		const glue = cuts.glueOf(message, names, { zone: ".", server, lan: true });
		if (glue.length === 0) return null;

		return { cut: { zone: ".", names: names.map((host) => ({ host, from: null })), glue, ds: null, whole: false }, ttl };
	}

	/**
	 * Does the root answer at these addresses? `together` of them are asked at once, then the next. It ends with the first set the
	 * root's reply makes, with foreign replies from `prime.signs` addresses, or with no address left to ask. A reply is foreign when
	 * the hook dropped it (`genuine`). One that is the root's and gives no set settles nothing.
	 * @returns {Promise<"open"|"foreign"|"silent">}
	 */
	async function reaches(call, addresses, together) {
		const foreign = new Set();
		let thrown = false;
		for (let at = 0; at < addresses.length && !thrown; at += together) {
			const batch = addresses.slice(at, at + together);
			// The first reply that settles it is not waited for any longer than it takes.
			const verdict = await new Promise((resolve) => {
				let left = batch.length;
				for (const address of batch) {
					askRoot(call, address)
						.then(({ reply, next }) => {
							if (reply !== undefined && rootSet(reply, rootServer(address)) !== null) return resolve("open");
							if (next === "foreign") foreign.add(address);
							if (foreign.size >= prime.signs) resolve("foreign");
						})
						.catch(() => {
							// No time, no exchange or a fault here: no further address is asked.
							thrown = true;
						})
						.finally(() => {
							if (--left === 0) resolve(null);
						});
				}
			});
			if (verdict !== null) return verdict;
		}
		return "silent";
	}

	/** Ask the root's addresses one after another until one answers with a good set, or null. Those of a shut family are left out. */
	async function priming(call) {
		const order = inOrder(targets(), call, random);
		for (const address of order) {
			if (shut(familyOf(address))) continue;
			const out = await askRoot(call, address);
			if (out.reply === undefined) continue;
			const found = rootSet(out.reply, rootServer(address));
			if (found !== null) return { ...found, family: familyOf(address) };
		}
		return null;
	}

	/** Is the family with this number shut? One that doesn't exist here is not: the setting leaves it out by itself. */
	function shut(number) {
		const family = families.get(number);
		return family !== undefined && isShut(family);
	}

	/** Does a check hold the family with this number? */
	const checking = (number) => families.get(number)?.state === "held";

	function clearCheckTimer(family) {
		if (family.timer === null) return;
		clock.timers.clear(family.timer);
		family.timer = null;
	}

	/**
	 * While a family is shut it is checked again: a minute after its last check ended, and sooner while no family is seen to be
	 * redirected, since then the line is probably down. Called at every change.
	 */
	function plan() {
		const seen = [...families.values()].some((family) => family.state === "foreign");
		for (const family of families.values()) {
			clearCheckTimer(family);
			if (!started || !isShut(family) || family.check !== null) continue;
			const due = family.ended + (seen ? prime.pause.first : prime.empty);
			family.timer = clock.timers.set(
				() => {
					family.timer = null;
					check(family);
				},
				Math.max(0, due - clock.now())
			);
		}
	}

	/** The one place a family's state changes. The signs are kept only while it is open, so none outlives a change. */
	function become(family, state) {
		const before = intercepted();
		family.state = state;
		// What isn't written yet isn't to be written now. A family that opens again gets a new signal.
		if (isShut(family)) family.unsent.abort();
		else if (family.unsent.signal.aborted) family.unsent = unsentSignal();
		family.signs.clear();
		if (state !== "held") family.waiting.give();
		if (before !== intercepted()) {
			if (before) {
				since = null;
				// No round ran meanwhile. A round that is still running sets the next one itself.
				if (running !== life) schedule(0);
			} else {
				since = clock.wall();
				clearTimer();
				waiting.refuse(REDIRECTED);
			}
		}
		plan();
	}

	/** The root answered over this family. */
	function open(number) {
		const family = families.get(number);
		if (family === undefined) return;
		// A check that still runs for it has nothing to say any more.
		family.check?.abort();
		family.check = null;
		family.accused = false;
		become(family, "open");
		// Nothing speaks against a family that was only checked because of another one and heard nothing.
		for (const other of families.values()) if (other.state === "silent" && !other.accused) open(other.number);
	}

	/** Make a family wait for a check. One that runs already decides for it. */
	function hold(family) {
		become(family, "held");
		check(family);
	}

	/** `. NS` to every root address of the family that is known, two at a time, in a call of its own. One check at a time. */
	async function check(family) {
		if (stopped || family.check !== null) return;
		const mine = new AbortController();
		family.check = mine;
		clearCheckTimer(family);
		let verdict = "silent";
		try {
			const call = ask.begin({ lan: true, checking: true, ipv6, through: true, deadline: clock.now() + prime.check, signal: mine.signal });
			checks.add(call);
			try {
				const addresses = everyone().filter((address) => familyOf(address) === family.number);
				verdict = await reaches(call, shuffled(addresses, random), prime.signs);
			} finally {
				// The other question of the last two is not needed any more.
				mine.abort();
				ask.end(call);
			}
		} catch {
			// The call couldn't be made: nothing was heard.
		}
		checked(family, mine, verdict);
	}

	/** What the end of a check means. */
	function checked(family, mine, verdict) {
		// Opened or stopped meanwhile.
		if (family.check !== mine) return;
		family.check = null;
		family.ended = clock.now();
		if (verdict === "open") return open(family.number);
		const before = family.state;
		// Silence changes nothing about a family that was open or shut.
		if (verdict === "foreign") become(family, "foreign");
		else if (before === "held") become(family, "silent");
		else plan();
		// A network that redirects one family may redirect the other: it has shown nothing until its own check. That holds however this
		// one came to be shut: held, found by a check nobody waited for, or silent since a `stop` and only now seen to be redirected.
		if (family.state !== before) for (const other of families.values()) if (other.state === "open") hold(other);
	}

	/** A good set ends everything that went wrong before it, and goes to whoever waited. */
	function took({ cut, ttl, family }) {
		store.root.set({ ...store.root.get(), cut });
		open(family);
		failed = false;
		pause = 0;
		const lasts = Math.min(Math.max(ttl, prime.life.least), prime.life.most);
		// Seconds of TTL, a percentage of them, in milliseconds.
		schedule(lasts * prime.renew * 10);
		waiting.give(handed());
	}

	function missed() {
		failed = true;
		// No round runs while the network is intercepted: the checks do.
		if (intercepted()) return;
		if (held() === null) return schedule(prime.empty);
		pause = doubled(pause, prime.pause);
		schedule(pause);
	}

	async function round() {
		const mine = life;
		if (stopped || running === mine || intercepted()) return;
		running = mine;
		clearTimer();
		let found = null;
		try {
			const call = ask.begin({ lan: true, checking: true, ipv6, through: true, signal: mine.signal });
			try {
				found = await priming(call);
			} finally {
				ask.end(call);
			}
		} catch {
			// The time or the exchanges of the round are used up, or it was stopped: it failed.
		}
		if (running === mine) running = null;
		if (mine !== life || stopped) return;
		if (found === null) missed();
		else took(found);
	}

	/** A sign from a root address. A second address of the same family holds it and starts its check. */
	function sign(address) {
		const family = families.get(familyOf(address));
		if (stopped || family === undefined || family.state !== "open") return;
		family.signs.add(address);
		if (family.signs.size < prime.signs) return;
		family.accused = true;
		hold(family);
	}

	/**
	 * RA without AA from a top-level domain's server: the network may have begun to redirect its family. It is checked, at most once
	 * a minute, and nobody waits: one odd server is no sign.
	 */
	function extra(address) {
		const family = families.get(familyOf(address));
		if (stopped || family === undefined || family.state !== "open" || family.check !== null) return;
		if (clock.now() - family.extra < prime.pause.first) return;
		family.extra = clock.now();
		check(family);
	}

	return Object.freeze({
		/** Primes at once, then by the clock. A second start does nothing. Whoever starts it again after `stop` (R17) also has to
		 * call `servers.families.addresses(…)`, since the probes said `false` meanwhile, and not in the same tick as the `stop`: a
		 * probe that was stopped has to have ended, or no new one is sent for its family. */
		start() {
			if (started) return;
			started = true;
			stopped = false;
			if (life.signal.aborted) life = new AbortController();
			for (const family of families.values()) if (isShut(family)) check(family);
			round();
		},

		/** Ends what runs and clears every timer. The set stays. A family that was being checked is silent: nothing gets better here. */
		stop() {
			if (stopped) return;
			stopped = true;
			started = false;
			life.abort();
			clearTimer();
			waiting.refuse(STOPPED);
			// A later start begins its retries anew.
			pause = 0;
			for (const family of families.values()) {
				family.check?.abort();
				family.check = null;
				family.ended = clock.now();
				clearCheckTimer(family);
				if (family.state === "held") become(family, "silent");
			}
		},

		/**
		 * The root's cut, at once if it may be handed out, otherwise when a round brings it.
		 * @param {{ deadline?: number, signal?: AbortSignal }} [options] `deadline` on clock.now()
		 * @returns {Promise<object>} rejects with code "unready"
		 */
		ready(options) {
			const set = handed();
			if (set !== null) return Promise.resolve(set);
			const why = refusal();
			return why === null ? waiting.wait(options) : Promise.reject(rejection("unready", why));
		},

		cut: handed,

		/**
		 * Does the family reach the root? Asks one address of it and, if no genuine reply comes, a second one. A family that the setting
		 * leaves out is asked nothing.
		 * @param {4|6} family
		 * @returns {Promise<boolean>}
		 */
		async probe(family) {
			if (stopped || !families.has(family)) return false;
			const list = shuffled(targets().filter((address) => familyOf(address) === family), random).slice(0, prime.probes);
			if (list.length === 0) return false;
			const call = ask.begin({ lan: true, checking: true, ipv6: "on", through: true, signal: life.signal });
			try {
				if ((await reaches(call, list, 1)) !== "open" || stopped) return false;
				open(family);
				return true;
			} catch {
				return false;
			} finally {
				ask.end(call);
			}
		},

		/** What `createAsk`'s `gate` asks. */
		family: Object.freeze({
			/** @param {4|6} number is the family asked nothing on the internet but `. NS`? */
			shut,
			/**
			 * The signal that is raised when the family is shut: for what is on its way and has written nothing yet. After the family has
			 * opened again it is another one.
			 * @param {4|6} number
			 * @returns {AbortSignal | undefined}
			 */
			unsent: (number) => families.get(number)?.unsent.signal,
			/** @param {4|6} number does a check hold the family? */
			held: checking,
			/**
			 * Resolves when no check holds the family, or at the deadline, or at the signal. It never rejects.
			 * @param {4|6} number
			 * @param {{ deadline?: number, signal?: AbortSignal }} [options] `deadline` on clock.now()
			 * @returns {Promise<void>}
			 */
			async settled(number, options) {
				// It may be held again by the time a waiter wakes up.
				while (checking(number)) {
					try {
						await families.get(number).waiting.wait(options);
					} catch {
						return;
					}
				}
			}
		}),

		/**
		 * `createAsk`'s `notice`: is the reply taken? A reply with a sign from a root address is dropped, and signs from two addresses
		 * of one family start its check. An isolated call drops the reply and changes nothing.
		 * @returns {boolean} false: drop the reply
		 */
		notice({ server, name, type, cut, rcode, aa, ra, message }, call) {
			const verdict = genuine({ name, type, cut, rcode, aa, ra, message });
			const key = wire().domain.key(cut);
			if (key === "" && isRoot(server.address)) {
				const address = server.address.toLowerCase();
				if (verdict !== "no") {
					if (!call.isolated) families.get(familyOf(address))?.signs.delete(address);
					return true;
				}
				if (!call.isolated && !checks.has(call)) sign(address);
				return false;
			}
			if (verdict === "no" && wire().domain.count(cut) === 1 && !call.isolated) extra(server.address);
			return true;
		},

		status: () => ({
			ready: handed() !== null,
			intercepted: intercepted(),
			since,
			redirected: [...families.values()].filter((family) => family.state === "foreign").map((family) => family.number)
		})
	});
}
