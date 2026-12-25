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
 * every DNS question to a resolver of its own is noticed by its replies, and while it is, the root's set is handed to nobody.
 *
 * `servers`, `ask` and the root need one another: `createServers({ probe: (family) => root.probe(family) })` and
 * `createAsk({ notice: (info, call) => root.notice(info, call) })`.
 */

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

/**
 * Is this reply really the root's? For a cut of a top-level domain only the first sign counts.
 * @param {{ name: string, cut: string, rcode: number, aa: boolean, ra: boolean, message: object }} reply what was asked, the zone
 *   whose server was asked, and what came back
 * @returns {"yes"|"no"|"useless"} "no": a resolver in between answered. "useless": says nothing about the root's servers
 */
export function genuine({ name, cut, rcode, aa, ra, message }) {
	const { key, within } = wire().domain;
	const rcodes = wire().constants.rcode();
	const types = wire().constants.type();
	// A server of a zone is no resolver: it never offers recursion without being the authority.
	if (ra && !aa) return "no";
	// The root has data of its own only for itself, arpa and its servers' names.
	const foreign = key(cut) === "" && aa && key(name) !== "" && !within(name, "arpa.") && !within(name, "root-servers.net.");
	if (foreign && message.answers.some((record) => !isProof(record, types))) return "no";
	if (rcode !== rcodes.NOERROR && rcode !== rcodes.NXDOMAIN) return "useless";
	if (!aa && key(name) === "") return "useless";
	return "yes";
}

/** Is this reply, to a question about the root itself, the root's? */
const fromRoot = ({ rcode, aa, ra, message }) => genuine({ name: ".", cut: ".", rcode, aa, ra, message }) === "yes";

/**
 * The root's set from a priming reply, or null when the reply isn't good: the root's own NOERROR with the authority's flag, at
 * least one NS at the root and the address of at least one of them.
 * @returns {{ cut: object, ttl: number } | null} `ttl` is the NS set's, in seconds
 */
function rootSet(reply) {
	const { rcode, message } = reply;
	const { key, canonical } = wire().domain;
	const types = wire().constants.type();
	if (rcode !== wire().constants.rcode().NOERROR || !fromRoot(reply)) return null;

	const hosts = new Map();
	let ttl = Infinity;
	for (const record of message.answers) {
		if (record.type !== types.NS || key(record.name) !== "") continue;
		const host = canonical(record.data.target);
		hosts.set(key(host), host);
		ttl = Math.min(ttl, record.ttl);
	}

	const glue = new Map();
	for (const record of message.additionals) {
		if (record.type !== types.A && record.type !== types.AAAA) continue;
		const host = hosts.get(key(record.name));
		if (host === undefined) continue;
		const { address } = record.data;
		glue.set(`${key(host)} ${address}`, { host, address, origin: "public" });
	}
	if (glue.size === 0) return null;

	const names = [...hosts.values()].map((host) => ({ host, from: null }));
	return { cut: { zone: ".", names, glue: [...glue.values()], ds: null, whole: false }, ttl };
}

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
const rootServer = (address) => ({ address, port: 53, origin: "public", route: null });

/**
 * @param {object} options `ask` is `createAsk`'s, `store` the resolver's memory, `hints` the built-in list unless a test passes its
 *   own, `ipv6` the setting.
 */
export function createRoot({ ask, clock, random, store, hints = HINTS, ipv6 = "auto" }) {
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
	let lastExtra = -Infinity;
	/** The root addresses that last answered with a sign of an intercepting network. */
	const signs = new Set();
	let intercepted = false;
	let since = null;

	/** The set the resolver has, whether or not it may be handed out. */
	const held = () => store.root.get()?.cut ?? null;
	/** Why no set may be handed out, or null: not after `stop`, and not while the network is intercepted. */
	const refusal = () => (stopped ? STOPPED : intercepted ? REDIRECTED : null);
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

	/** Ask the root's addresses one after another until one answers with a good set, or null. */
	async function priming(call) {
		const order = shuffled(targets(), random).sort((a, b) => call.ranks[familyOf(a)] - call.ranks[familyOf(b)]);
		for (const address of order) {
			const out = await askRoot(call, address);
			if (out.reply === undefined) continue;
			const found = rootSet(out.reply);
			if (found !== null) return found;
		}
		return null;
	}

	/** A good set ends everything that went wrong before it, and goes to whoever waited. */
	function took({ cut, ttl }) {
		store.root.set({ ...store.root.get(), cut });
		// The end of the state forgets the signs; otherwise only its own clean reply takes an address out.
		if (intercepted) signs.clear();
		intercepted = false;
		since = null;
		failed = false;
		pause = 0;
		const lasts = Math.min(Math.max(ttl, prime.life.least), prime.life.most);
		// Seconds of TTL, a percentage of them, in milliseconds.
		schedule(lasts * prime.renew * 10);
		waiting.give(handed());
	}

	function missed() {
		failed = true;
		if (intercepted) return schedule(prime.pause.first);
		if (held() === null) return schedule(prime.empty);
		pause = doubled(pause, prime.pause);
		schedule(pause);
	}

	async function round() {
		const mine = life;
		if (stopped || running === mine) return;
		running = mine;
		clearTimer();
		let found = null;
		try {
			const call = ask.begin({ lan: true, checking: true, ipv6, signal: mine.signal });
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

	/** A sign from a root address. A second address makes the network an intercepting one. */
	function sign(address) {
		signs.add(address);
		if (intercepted || signs.size < prime.signs) return;
		intercepted = true;
		since = clock.wall();
		waiting.refuse(REDIRECTED);
		// A round at once: a router that answers only for names of its own, or that redirects IPv4 alone, leaves the root within reach,
		// and then the state is over with it. A round that is running sets the next one itself.
		if (running !== life) schedule(0);
	}

	/** A round at once, at most one a minute: the network may have begun to intercept since the last. */
	function extra() {
		if (!started || running === life || clock.now() - lastExtra < prime.pause.first) return;
		lastExtra = clock.now();
		schedule(0);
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
			round();
		},

		/** Ends what runs and clears every timer. The set stays. */
		stop() {
			if (stopped) return;
			stopped = true;
			started = false;
			life.abort();
			clearTimer();
			waiting.refuse(STOPPED);
			// A later start begins its retries anew.
			pause = 0;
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
		 * Does the family reach the root? Asks one address of it and, if no genuine reply comes, a second one.
		 * @param {4|6} family
		 * @returns {Promise<boolean>}
		 */
		async probe(family) {
			if (stopped) return false;
			const list = shuffled(targets().filter((address) => familyOf(address) === family), random).slice(0, prime.probes);
			if (list.length === 0) return false;
			const call = ask.begin({ lan: true, checking: true, ipv6: "on", signal: life.signal });
			try {
				for (const address of list) {
					const out = await askRoot(call, address);
					if (out.reply !== undefined && fromRoot(out.reply)) return true;
				}
				return false;
			} catch {
				return false;
			} finally {
				ask.end(call);
			}
		},

		/**
		 * `createAsk`'s `notice`: is the reply taken? A reply with a sign from a root address is dropped, and signs from two addresses
		 * make the network an intercepting one. An isolated call drops the reply and changes nothing.
		 * @returns {boolean} false: drop the reply
		 */
		notice({ server, name, cut, rcode, aa, ra, message }, call) {
			const verdict = genuine({ name, cut, rcode, aa, ra, message });
			const key = wire().domain.key(cut);
			if (key === "" && isRoot(server.address)) {
				const address = server.address.toLowerCase();
				if (verdict !== "no") {
					if (!call.isolated) signs.delete(address);
					return true;
				}
				if (!call.isolated) sign(address);
				return false;
			}
			if (verdict === "no" && wire().domain.count(cut) === 1 && !call.isolated) extra();
			return true;
		},

		status: () => ({ ready: handed() !== null, intercepted, since })
	});
}
