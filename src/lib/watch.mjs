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
 * @fileoverview Digby's own check of the servers of a route (design 4.5): when it asks `<zone> SOA`, what a check says, and the copy of
 * a client's question to a server that is down. What is known about a server is held by servers.mjs, which also answers the one
 * question "is it down": that follows from the silent checks in a row and from whether anything has been heard since. A walk apart
 * and an isolated call set off nothing and change nothing. A check holds nothing of a client's.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { onInternet, teaches } from "./servers.mjs";

const { probe } = limits;

/**
 * @param {object} options `ask` from ask.mjs, `clock` with `now` and `timers`, `servers` from servers.mjs, `own` from where.mjs
 */
export function createWatch({ ask, clock, servers, own }) {
	const { watched } = servers;
	/** The checks that run, by their call. */
	const running = new Map();
	/** What ends each copy that runs. */
	const copies = new Set();
	let timer = null;
	let stopped = false;

	/** May a question of this call to this server teach or set off anything? */
	const watches = (call, server) => !stopped && !onInternet(server) && teaches(call, server);

	/**
	 * When is the next check of this server due? null: none is. The one place for it. The first goes with the first question, the second
	 * right after a silent first. While the server is down, or a question to it is in doubt, there is one every `probe.every`, else
	 * one with the first question after `probe.idle`. As long as none has passed, a server that dies can't be told from one that answers
	 * no check, so then it is one with the first question after `probe.again`.
	 */
	function due(entry) {
		const { checked, doubt, machine, passed, used } = entry;
		if (entry.running) return null;
		if (checked === null) return used;
		const silent = watched.silences(entry);
		if (silent > 0 && silent < probe.silent) return checked;
		if (watched.down(entry) || doubt === machine.heard) return checked + probe.every;
		return used - checked >= (passed ? probe.idle : probe.again) ? used : null;
	}

	/** One timer, set to the next moment something is due. A check that waits for a free place is started by the check that ends. */
	function arm() {
		if (timer !== null) clock.timers.clear(timer);
		timer = null;
		const now = clock.now();
		const next = Math.min(...[...watched.all()].map((entry) => due(entry) ?? Infinity).filter((at) => at > now));
		if (next === Infinity) return;
		timer = clock.timers.set(() => {
			timer = null;
			run();
		}, next - now);
	}

	/** Start what is due, at most `probe.together` at once, the longest due first. */
	function run() {
		if (stopped) return;
		const now = clock.now();
		const ready = [];
		for (const entry of watched.all()) {
			// No client asked for it during `probe.idle`: the checks end, and what they showed is too old to pass the server over.
			if (now - entry.used >= probe.idle) Object.assign(entry, { silent: 0, doubt: null });
			const at = due(entry);
			if (at !== null && at <= now) ready.push({ entry, at });
		}
		ready.sort((a, b) => a.at - b.at);
		for (const { entry } of ready.slice(0, probe.together - running.size)) start(entry);
		arm();
	}

	async function start(entry) {
		const controller = new AbortController();
		const call = ask.begin({ lan: entry.lan, checking: false, signal: controller.signal, ipv6: entry.ipv6, ours: true, wait: probe.wait });
		own.call(call);
		const check = { entry, sent: clock.now(), heard: entry.machine.heard, down: watched.down(entry), answered: false, controller };
		running.set(call, check);
		entry.running = true;
		entry.checked = check.sent;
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
	 * can't be reached. Anything else wasn't a check and shows nothing.
	 */
	function judge({ entry, sent, heard, down, answered }, out) {
		const { machine } = entry;
		if (answered) {
			entry.passed = true;
			entry.failing = null;
			return;
		}
		const silent = out?.next === "unreachable" || (out?.next === "timeout" && out.clipped !== true);
		if (!silent) {
			// A second check that wasn't sent ends the run, and what the first one asked is still open: both go again after `probe.every`,
			// unless something comes from the server until then.
			if (!watched.down(entry)) entry.silent = 0;
			entry.doubt = machine.heard;
			return;
		}
		// "Passed" is forgotten when every check for `probe.forget` stayed silent while the server answered other questions. A check of a
		// server that is down shows only that it is down. After `probe.forget` without any check they aren't one run any more.
		if (!down) {
			if (entry.failing === null || sent - entry.failing.last >= probe.forget * 1000) entry.failing = { at: sent, last: sent, heard };
			entry.failing.last = sent;
			if (sent - entry.failing.at >= probe.forget * 1000 && machine.heard !== entry.failing.heard) entry.passed = false;
		}
		// Something came from the server while this check ran: it shows nothing. A question that stayed silent after that is still in doubt.
		if (machine.heard !== heard) return;
		entry.doubt = null;
		// A server that has answered something and never passed a check is never down.
		if (!entry.passed && heard > 0) return;
		entry.silent = watched.silences(entry) + 1;
		entry.mark = heard;
		if (entry.silent === probe.silent) entry.since = clock.now();
	}

	return Object.freeze({
		/**
		 * A client's question to a server of a route leaves.
		 * @returns {number | null} what `silent` needs to know whether anything came since
		 */
		asked(call, server) {
			if (!watches(call, server) || call.ours) return null;
			const entry = watched.add(call, server);
			const now = clock.now();
			Object.assign(entry, { used: now, lan: call.lan, ipv6: call.ipv6 });
			if ((due(entry) ?? Infinity) <= now) run();
			return entry.machine.heard;
		},

		/** A client's question had its full wait over UDP, and no packet came: is the server there? */
		silent(call, server, mark) {
			if (mark === null || !watches(call, server) || call.ours) return;
			const entry = watched.find(server);
			if (entry === undefined) return;
			if (mark === entry.machine.heard) entry.doubt = mark;
			run();
		},

		/** A packet that counts came from a server of a route, to whomever: its machine is there. */
		spoke(call, server) {
			if (!watches(call, server)) return;
			const { machine } = watched.add(call, server);
			const check = running.get(call);
			machine.heard++;
			if (check !== undefined) check.answered = true;
		},

		/**
		 * A question goes to the servers of a zone, and this one is down. It is still in use, and once every `probe.copy` the question goes
		 * to it with the wait of a check. Nobody waits for that.
		 */
		passed(call, server, question) {
			if (!watches(call, server) || call.ours) return;
			const entry = watched.find(server);
			if (entry === undefined) return;
			const now = clock.now();
			entry.used = now;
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
			watched.clear();
		},

		status: () =>
			[...watched.all()].map((entry) => {
				const down = watched.down(entry);
				return { address: entry.address, port: entry.port, down, passed: entry.passed, since: down ? entry.since : null };
			})
	});
}
