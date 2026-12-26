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
 * @fileoverview Digby's own check of the servers that were set up (design 4.5): what it asks, when, what a check says, and the copy of
 * a client's question to a server that is down. A server of a route is asked `<zone> SOA`. A forwarder that takes every name is
 * asked a made-up name below `com.`, which it has to look up each time. One that has never answered such a check may drop names it
 * doesn't know: it is down when it leaves clients' names unanswered (servers.mjs), and while it is down it is asked `. SOA`. What is
 * known about a server is held by servers.mjs, which also answers "is it down" and "is it away". A walk apart and an isolated call
 * set off nothing and change nothing. A check holds nothing of a client's.
 */

import { madeUp } from "./back.mjs";
import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { isGlobal, onInternet, teaches } from "./servers.mjs";

const { probe, health } = limits;

/**
 * @param {object} options `ask` from ask.mjs, `clock` with `now` and `timers`, `servers` from servers.mjs, `own` from where.mjs,
 *   `random` whose `int` can't be guessed, for the checks of a global forwarder, and `listed`: is that one still on the
 *   administrator's list? `forward.has`
 */
export function createWatch({ ask, clock, servers, own, random, listed = () => true }) {
	const { watched } = servers;
	/** The checks that run, by their call. */
	const running = new Map();
	/** What ends each copy that runs. */
	const copies = new Set();
	let timer = null;
	let stopped = false;

	/** May a question of this call to this server teach or set off anything? */
	const watches = (call, server) => !stopped && !onInternet(server) && teaches(call, server);

	/** What a check of this server asks. The one place for it. */
	function wanted(entry) {
		const { server } = entry;
		const types = wire().constants.type();
		// It has never answered a made-up name, so one needn't bring it back: it is asked what it has to know. Whatever made it down.
		if (isGlobal(server) && !entry.passed && watched.down(entry)) return { name: ".", type: types.SOA, cut: "." };
		if (isGlobal(server)) return { name: `${madeUp(random)}.com.`, type: types.A, cut: "." };
		return { name: server.from.zone, type: types.SOA, cut: server.from.zone };
	}

	/**
	 * Is a question to it in doubt, so that a check has to say whether it is there? A server of a route: it stayed silent and nothing
	 * has come since. A global forwarder may know the names at home and nothing else, so it stays in doubt whatever it answers, until
	 * a check; and so it is when it refuses one name after the other.
	 */
	const doubted = (entry) =>
		isGlobal(entry.server) ? entry.doubt !== null || entry.refused.length >= health.down : entry.doubt === entry.machine.heard;

	/**
	 * When is the next check of this server due? null: none is. The one place for it. The first goes with the first question, the second
	 * right after a silent first. While the server is down or away, or a question to it is in doubt, there is one every `probe.every`, else
	 * one with the first question after `probe.idle`. As long as none has passed, a server that dies can't be told from one that answers
	 * no check, so then it is one with the first question after `probe.again`.
	 */
	function due(entry) {
		const { checked, passed, used } = entry;
		if (entry.running) return null;
		if (checked === null) return used;
		const silent = watched.silences(entry);
		if (silent > 0 && silent < probe.silent) return checked;
		// A global forwarder that has just failed a check: the second goes at once when the first was silent.
		if (entry.failed > 0 && entry.failed < probe.silent) return entry.mute ? checked : checked + probe.every;
		if (watched.down(entry) || watched.away(entry) || doubted(entry)) return checked + probe.every;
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
			// One that was taken off the list gets no further name from us, and nothing is kept of it.
			if (isGlobal(entry.server) && !listed(entry.server)) {
				watched.drop(entry);
				continue;
			}
			// No client asked for it during `probe.idle`: the checks end, and what they showed is too old to pass the server over.
			if (now - entry.used >= probe.idle) {
				Object.assign(entry, { silent: 0, doubt: null, quiet: null, failed: 0, mute: false, refused: [], unable: [] });
			}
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
		// This check is about what put a global forwarder in doubt. What comes while it runs is for the next one.
		if (isGlobal(entry.server)) Object.assign(entry, { doubt: null, refused: [] });
		let out = null;
		try {
			const question = wanted(entry);
			check.root = isGlobal(entry.server) && question.name === ".";
			out = await ask.one(call, { ...question, server: entry.server });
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
	 * Every check for `probe.forget` failed while the server answered: what it once showed is forgotten. A check of a server that is
	 * down shows only that it is down. After `probe.forget` without any check they aren't one run any more.
	 */
	function lapse(entry, sent, heard) {
		if (entry.failing === null || sent - entry.failing.last >= probe.forget * 1000) entry.failing = { at: sent, last: sent, heard };
		entry.failing.last = sent;
		if (sent - entry.failing.at >= probe.forget * 1000 && entry.machine.heard !== entry.failing.heard) {
			Object.assign(entry, { passed: false, well: false, failed: 0 });
		}
	}

	/** One more failed check of a global forwarder; `mute`: it stayed silent. The one that makes it away is dated. */
	function failedCheck(entry, mute) {
		Object.assign(entry, { failed: entry.failed + 1, mute });
		if (entry.failed === probe.silent) entry.lost = clock.now();
	}

	/**
	 * A packet came back from a check of a global forwarder. It is good when it answers the name. Anything else is a failed check of a
	 * server that has answered one well before, and says nothing of one that never has: that one may refuse made-up names. But one that
	 * says SERVFAIL to the check and to one client's name after the other can look nothing up. That is a failed check whatever it did
	 * before, and however long it lasts it is no sign that the server answers no checks.
	 */
	function heardBack(entry, { sent, heard, down, rcode }, good) {
		if (good) {
			Object.assign(entry, { passed: true, well: true, failed: 0, mute: false, failing: null });
			return;
		}
		const helpless = rcode === wire().constants.rcode().SERVFAIL && entry.unable.length >= health.down;
		if (!entry.well || helpless) entry.failing = null;
		else if (!down) lapse(entry, sent, heard);
		entry.passed = true;
		if (entry.well || helpless) failedCheck(entry, false);
		else Object.assign(entry, { failed: 0, mute: false });
	}

	/**
	 * What a check showed, and what follows. The one place for it. A server of a route passes with any packet that counts, a global
	 * forwarder as `heardBack` says. It was silent after its full wait, or when the server can't be reached. Anything else wasn't a
	 * check and shows nothing.
	 */
	function judge(check, out) {
		const { entry, sent, heard, down, answered } = check;
		const { machine } = entry;
		const global = isGlobal(entry.server);
		// The root's SOA only brings a forwarder back, which the packet itself has done: it says nothing about made-up names.
		if (check.root) return;
		if (answered) {
			if (global) heardBack(entry, check, out?.reply !== undefined);
			else Object.assign(entry, { passed: true, failing: null });
			return;
		}
		const silent = out?.next === "unreachable" || (out?.next === "timeout" && out.clipped !== true);
		if (!silent) {
			// A second check that wasn't sent ends the run, and what the first one asked is still open: both go again after `probe.every`,
			// unless something comes from the server until then.
			if (!watched.down(entry)) entry.silent = 0;
			if (entry.failed < probe.silent) entry.mute = false;
			entry.doubt = machine.heard;
			return;
		}
		if (!down) lapse(entry, sent, heard);
		// Also when something else came meanwhile: the names it knows itself say nothing about its internet.
		if (global && entry.passed) failedCheck(entry, true);
		// Something came from the server while this check ran: it shows nothing. A question that stayed silent after that is still in doubt.
		if (machine.heard !== heard) return;
		if (!global) entry.doubt = null;
		// A server that has answered something and never passed a check is never down.
		if (!entry.passed && heard > 0) return;
		entry.silent = watched.silences(entry) + 1;
		entry.mark = heard;
		if (entry.silent === probe.silent) entry.since = clock.now();
	}

	/** A global forwarder's reply to a client's question: does it refuse one name after the other, or say that it can't look them up? */
	function tally(entry, { name, rcode }) {
		const rcodes = wire().constants.rcode();
		if (rcode === rcodes.NOERROR || rcode === rcodes.NXDOMAIN) Object.assign(entry, { refused: [], unable: [] });
		if (rcode !== rcodes.SERVFAIL && rcode !== rcodes.REFUSED) return;
		const key = wire().domain.key(name);
		// REFUSED may be a filter's word for a name it blocks: only SERVFAIL says that it can't.
		for (const names of rcode === rcodes.SERVFAIL ? [entry.refused, entry.unable] : [entry.refused]) {
			if (names.length < health.down && !names.includes(key)) names.push(key);
		}
	}

	return Object.freeze({
		/**
		 * A client's question to a server that was set up leaves.
		 * @returns {number | null} what `silent` needs to know whether anything came since
		 */
		asked(call, server) {
			if (!watches(call, server) || call.ours || call.upkeep) return null;
			const entry = watched.add(call, server);
			const now = clock.now();
			Object.assign(entry, { used: now, lan: call.lan, ipv6: call.ipv6 });
			if ((due(entry) ?? Infinity) <= now) run();
			return entry.machine.heard;
		},

		/** A client's question for `name` had its full wait over UDP, and no packet came: is the server there? */
		silent(call, server, mark, name) {
			if (mark === null || !watches(call, server) || call.ours) return;
			const entry = watched.find(server);
			if (entry === undefined) return;
			if (isGlobal(server) || mark === entry.machine.heard) entry.doubt = mark;
			// Not a question that went before the last packet came.
			if (isGlobal(server) && !entry.passed && mark === entry.machine.heard) {
				const down = watched.down(entry);
				watched.unanswer(entry, mark, wire().domain.key(name));
				if (!down && watched.down(entry)) entry.since = clock.now();
			}
			run();
		},

		/**
		 * A packet that counts came from a server that was set up, to whomever: its machine is there. `reply` has the name and the
		 * rcode of a reply that could be read.
		 */
		spoke(call, server, reply) {
			if (!watches(call, server)) return;
			const entry = watched.add(call, server);
			const check = running.get(call);
			// A global forwarder that was down and is heard is checked at once.
			const returns = isGlobal(server) && check === undefined && !entry.running && watched.down(entry);
			entry.machine.heard++;
			if (check !== undefined) Object.assign(check, { answered: true, rcode: reply?.rcode });
			if (!isGlobal(server)) return;
			entry.quiet = null;
			if (!call.ours && reply !== undefined) tally(entry, reply);
			if (returns) entry.checked = null;
			// Not from here: the exchange that was heard is still being told.
			if (returns || doubted(entry)) queueMicrotask(run);
		},

		/**
		 * A question goes to the servers of a zone, and this one is down. It is still in use, and once every `probe.copy` the question goes
		 * to it with the wait of a check. Nobody waits for that.
		 */
		passed(call, server, question) {
			if (!watches(call, server) || call.ours || call.upkeep) return;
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
				const away = watched.away(entry);
				const since = down ? entry.since : away ? entry.lost : null;
				// One address may be a global forwarder and a route's server, each with a state of its own.
				const global = isGlobal(entry.server);
				return { address: entry.address, port: entry.port, global, down, away, mute: entry.mute, passed: entry.passed, since };
			})
	});
}
