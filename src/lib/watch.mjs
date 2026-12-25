/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/watch.mjs
 *	@Date: 2026-12-25T14:00:00-08:00 (1798236000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T14:00:00-08:00 (1798236000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Digby's own check of the servers of a route (design 4.5): when it asks `<zone> SOA`, what a check says, when a server
 * is down and when it is up again, and the copy of a client's question to a server that is passed over. The state of each server is
 * held by servers.mjs, which also answers the one question "is it down". A walk apart and an isolated call set off nothing and change
 * nothing. A check holds nothing of a client's.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { onInternet } from "./servers.mjs";

const { probe } = limits;
/** What ask.mjs says of a question that didn't go out, or of which nothing can be told. */
const UNSENT = ["may", "loop", "limit", "off", "repeats"];

/**
 * @param {object} options `ask` from ask.mjs, `clock` with `now` and `timers`, `servers` from servers.mjs, `own` from where.mjs
 */
export function createWatch({ ask, clock, servers, own }) {
	/** The checks that run, by their call. */
	const running = new Map();
	/** What ends each copy that runs. */
	const copies = new Set();
	let timer = null;
	let stopped = false;

	/** May a question of this call to this server teach or set off anything? */
	const watched = (call, server) => !stopped && !onInternet(server) && server.origin !== "none" && (!call.isolated || call.ours === true);

	/** The next check is due at `at`. With `need`, it is dropped if anything has come from the server since that count. */
	function plan(entry, at, need = null) {
		if (entry.due === null) {
			entry.due = at;
			entry.need = need;
		} else {
			entry.due = Math.min(entry.due, at);
			// The later silence counts: what came before it says nothing about it. Without a count, the check is due whatever came.
			entry.need = need === null || entry.need === null ? null : Math.max(entry.need, need);
		}
		run();
	}

	/**
	 * Is a check due, and when? The one place for it. `why`: "use", a client's question goes to the server or passes it over; "silent",
	 * such a question had its full wait and nothing has come since it left (`mark`); "second", a first check stayed silent; "again",
	 * the next one of a server that is down, or whose check wasn't sent.
	 */
	function due(entry, why, mark) {
		const now = clock.now();
		if (why === "second") return plan(entry, now, mark);
		/** No sooner than `probe.every` after the last one. */
		const soonest = entry.checked === null ? now : Math.max(now, entry.checked + probe.every);
		if (why === "again") return plan(entry, soonest);
		if (entry.running) return;
		if (why === "silent") {
			if (!entry.down && entry.seq === mark) plan(entry, soonest, mark);
		} else if (entry.checked === null || now - entry.checked >= probe.idle) plan(entry, now);
		else if (entry.down) plan(entry, soonest);
	}

	/** One timer, set to the next moment something is due. A check that waits for a free place is started by the check that ends. */
	function arm() {
		if (timer !== null) clock.timers.clear(timer);
		timer = null;
		if (stopped) return;
		const now = clock.now();
		let next = null;
		for (const entry of servers.watched.all()) {
			if (entry.due !== null && !entry.running && entry.due > now && (next === null || entry.due < next)) next = entry.due;
		}
		if (next === null) return;
		timer = clock.timers.set(() => {
			timer = null;
			run();
		}, next - now);
	}

	/** Start what is due, at most `probe.together` at once, the longest due first. */
	function run() {
		if (stopped) return;
		const now = clock.now();
		const ready = [...servers.watched.all()].filter((entry) => entry.due !== null && !entry.running && entry.due <= now);
		for (const entry of ready.sort((a, b) => a.due - b.due)) {
			if (running.size >= probe.together) break;
			if (entry.due === null || entry.running) continue;
			// A server that no client asked for during `probe.idle` isn't checked any more, and what its last check showed is old.
			const unused = now - entry.used >= probe.idle;
			const moot = entry.need !== null && entry.seq !== entry.need;
			entry.due = null;
			if (unused) entry.silent = 0;
			else if (!moot) start(entry);
		}
		arm();
	}

	async function start(entry) {
		const sent = clock.now();
		const controller = new AbortController();
		const call = ask.begin({ lan: entry.lan, checking: false, signal: controller.signal, ipv6: entry.ipv6, ours: true, wait: probe.wait });
		own.call(call);
		const check = { entry, sent, seq: entry.seq, answered: false, controller };
		running.set(call, check);
		entry.running = true;
		entry.checked = sent;
		const zone = entry.server.from.zone;
		let out = null;
		try {
			out = await ask.one(call, { name: zone, type: wire().constants.type().SOA, server: entry.server, cut: zone });
		} catch {
			// Not sent, or cut off: no check.
		} finally {
			ask.end(call);
			running.delete(call);
			entry.running = false;
		}
		if (stopped) return;
		judge(check, out);
		run();
	}

	/**
	 * Did a check pass, and what follows. It passed with any packet that counts. It was silent after its full wait, or when the server
	 * can't be reached. Anything else wasn't a check.
	 */
	function judge({ entry, sent, seq, answered }, out) {
		const now = clock.now();
		if (answered) {
			entry.passed = true;
			entry.failing = null;
			return;
		}
		const silent = out?.next === "unreachable" || (out?.next === "timeout" && out.clipped !== true);
		if (!silent) {
			if (entry.down || entry.silent > 0) due(entry, "again");
			// One that never left is no check: the next question after `probe.every` has one.
			else if (UNSENT.includes(out?.next)) entry.checked = sent - probe.idle + probe.every;
			return;
		}
		if (entry.down) return due(entry, "again");
		// "Passed" is forgotten when every check for `probe.forget` stayed silent while the server answered other questions.
		// After `probe.forget` without any check they aren't one run of checks any more.
		if (entry.failing === null || sent - entry.failing.last >= probe.forget * 1000) entry.failing = { at: sent, last: sent, seq };
		entry.failing.last = sent;
		if (now - entry.failing.at >= probe.forget * 1000 && entry.seq !== entry.failing.seq) entry.passed = false;
		// Something came from the server while this check ran: it shows nothing.
		if (entry.seq !== seq) {
			entry.silent = 0;
			return;
		}
		entry.silent++;
		// The second one goes right after a silent first.
		if (entry.silent < probe.silent) return due(entry, "second", seq);
		entry.silent = 0;
		// A server that has answered questions and never passed a check is never down.
		if (entry.passed || entry.seq === 0) {
			entry.down = true;
			entry.since = now;
			entry.failing = null;
			due(entry, "again");
		}
	}

	return Object.freeze({
		/**
		 * A client's question to a server of a route leaves.
		 * @returns {number | null} what `silent` needs to know whether anything came since
		 */
		asked(call, server) {
			if (!watched(call, server) || call.ours) return null;
			const entry = servers.watched.add(call, server);
			const now = clock.now();
			entry.used = now;
			entry.ipv6 = call.ipv6;
			due(entry, "use");
			return entry.seq;
		},

		/** A client's question had its full wait over UDP, and no packet came. */
		silent(call, server, mark) {
			if (mark === null || !watched(call, server) || call.ours) return;
			const entry = servers.watched.find(call, server);
			if (entry !== undefined) due(entry, "silent", mark);
		},

		/** A packet that counts came from a server of a route, to whomever: it is up. */
		spoke(call, server) {
			if (!watched(call, server)) return;
			const entry = servers.watched.add(call, server);
			entry.seq++;
			entry.silent = 0;
			const check = running.get(call);
			if (check?.entry === entry) check.answered = true;
			if (!entry.down) return;
			entry.down = false;
			entry.since = null;
			entry.due = null;
			arm();
		},

		/**
		 * A server that is down was passed over for another one. It is still in use, and once every `probe.copy` the client's question
		 * goes to it too. Nobody waits for that.
		 */
		passed(call, server, question) {
			if (!watched(call, server) || call.ours) return;
			const entry = servers.watched.find(call, server);
			if (entry?.down !== true) return;
			const now = clock.now();
			entry.used = now;
			due(entry, "use");
			if (entry.copied !== null && now - entry.copied < probe.copy) return;
			entry.copied = now;
			const controller = new AbortController();
			copies.add(controller);
			ask
				.copy(call, { name: question.name, type: question.type, server }, controller.signal)
				.catch(() => {})
				.finally(() => copies.delete(controller));
		},

		/** The end: no timer, nothing running, nothing down any more, and nothing further is taken up. */
		stop() {
			stopped = true;
			if (timer !== null) clock.timers.clear(timer);
			timer = null;
			for (const { controller } of running.values()) controller.abort();
			for (const controller of copies) controller.abort();
			servers.watched.clear();
		},

		status: () =>
			[...servers.watched.all()].map(({ address, port, down, passed, since }) => ({ address, port, down, passed, since }))
	});
}
