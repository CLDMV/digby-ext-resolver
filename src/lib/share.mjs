/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/share.mjs
 *	@Date: 2026-12-25T15:00:00-08:00 (1798239600)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T15:00:00-08:00 (1798239600)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Calls that want the same exchange at the same moment share it (design 5.6): one packet, one reply. Never a walk. Here
 * is who may share with whom, who waits for how long, and when the exchange ends. What goes out and what a reply means is ask.mjs's.
 */

import { wire } from "./codec.mjs";
import { idOf } from "./servers.mjs";

/** Milliseconds. A timer is no more exact than this: waits that differ by less are the same. */
const TICK = 1;

/**
 * May this question be shared, and with what? The one place that says it.
 * @param {object} call
 * @param {object} server
 * @param {object} sent what would go out. `edns` is null or has `udpSize` and `dnssecOk`; `letters` is "mixed", "lower" or "given". `cut` is the zone that was asked
 * @returns {string | null} equal for two questions whose packets may be one; null: this one goes alone
 */
export function shareKey(call, server, { entry, transport, name, type, rd, cd, edns, letters, cut, copy }) {
	// A check or a test name of ours, and a copy, have to know that their own packet was answered, and live their own time.
	// The root's own check too: one that joined late would be cut short, isn't repeated and would read as silent.
	if (call.isolated || call.ours === true || call.through === true || copy || server.origin === "none") return null;
	return JSON.stringify([
		call.lan,
		server.origin,
		idOf(server),
		// The way out of this host: a server of a stub zone and one a referral names may share an address and differ in this alone.
		entry,
		transport,
		wire().domain.key(name),
		type,
		rd,
		cd,
		edns !== null && edns.dnssecOk,
		edns === null ? 0 : edns.udpSize,
		// Three values: the lower-case try confirms nothing when it joins a question that went with its capitals as given.
		letters,
		// What `notice` says of the reply depends on the zone that was asked.
		cut === undefined ? null : wire().domain.key(cut)
	]);
}

/**
 * @param {{ clock: { now: () => number, timers: { set: Function, clear: Function } } }} options
 */
export function createShare({ clock }) {
	/** The exchanges that may be joined, by key. */
	const running = new Map();

	/** Its key is free again. */
	function forget(entry) {
		if (running.get(entry.key) === entry) running.delete(entry.key);
	}

	/** The exchange has settled. What it says is learnt once, by the first call still there, before any call wakes up or can leave. */
	function settled(entry, outcome) {
		// Before any call wakes up: a repeat must not join what is over.
		forget(entry);
		let given = outcome;
		const [first] = entry.users;
		if (first !== undefined && outcome.value !== undefined) {
			try {
				first.learn(outcome.value);
			} catch (error) {
				// Nobody may be left waiting.
				given = { error };
			}
		}
		for (const user of entry.users) user.done({ ...given, heard: { ...entry.heard } });
		entry.users.clear();
	}

	function begin(key, ends, release, start) {
		const controller = new AbortController();
		// `heard` is for `start` to write into what has come in so far: a call that leaves before the end reads it.
		const entry = { key, controller, ends, heard: {}, users: new Set() };
		if (key !== null) running.set(key, entry);
		// No closure here may name `start`: it holds the first call, and these two live as long as the exchange.
		let pending;
		try {
			pending = Promise.resolve(start(controller.signal, release, entry.heard));
		} catch (err) {
			pending = Promise.reject(err);
		}
		pending.then(
			(value) => settled(entry, { value }),
			(error) => settled(entry, { error })
		);
		return entry;
	}

	/** One call's wait for an exchange. It ends with the exchange, with the call's signal or, at `until`, with the call's time. */
	function join(entry, { signal, time, learn }, until) {
		return new Promise((resolve) => {
			let timer = null;
			const leave = (code) => {
				entry.users.delete(user);
				user.done({ error: { code }, heard: { ...entry.heard } });
				if (entry.users.size > 0) return;
				// The last one has left: the exchange ends in the same tick.
				forget(entry);
				entry.controller.abort();
			};
			const onAbort = () => leave("aborted");
			const user = {
				learn,
				done(outcome) {
					if (timer !== null) clock.timers.clear(timer);
					signal?.removeEventListener("abort", onAbort);
					resolve(outcome);
				}
			};
			entry.users.add(user);
			if (until < entry.ends) timer = clock.timers.set(() => leave("timeout"), time);
			signal?.addEventListener("abort", onAbort, { once: true });
		});
	}

	/**
	 * Join the exchange that runs under `key`, or start one. Looking, `gate` and joining are one step: nothing else runs between.
	 * @param {object} options
	 *   `key` from {@link shareKey}; null: alone.
	 *   `signal` the call's, or null. `time` how long this call waits at most, in milliseconds.
	 *   `gate({ sends, whole })` everything that belongs to this call: `{ stop }` when it may not ask, else `{ release }`, the place it
	 *   holds when it is the one that `sends`. `whole`: the exchange lasts as long as this call would wait.
	 *   `start(signal, release, heard)` sends the packet. The signal is the exchange's own; `heard` an empty object of the exchange's.
	 *   `learn(value)` notes what the exchange says. It runs for one call only.
	 * @returns {Promise<{ stop?: string, joined?: boolean, whole?: boolean, value?: unknown, error?: unknown, heard?: object }>}
	 *   `value` or `error` of `start`; an `error` with the code "aborted" or "timeout" when this call left first. `heard`: a copy of
	 *   what `start` had written.
	 */
	async function run({ key, gate, start, ...wait }) {
		const found = key === null ? undefined : running.get(key);
		const until = clock.now() + wait.time;
		const whole = found === undefined || until <= found.ends + TICK;
		const { stop, release } = gate({ sends: found === undefined, whole });
		if (stop !== undefined) return { stop };
		const outcome = await join(found ?? begin(key, until, release, start), wait, until);
		return { ...outcome, joined: found !== undefined, whole };
	}

	return Object.freeze({ run });
}
