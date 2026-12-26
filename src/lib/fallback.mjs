/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/fallback.mjs
 *	@Date: 2026-12-26T00:00:00-08:00 (1798272000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T00:00:00-08:00 (1798272000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What Digby does while all the forwarders are down (CLDMV/digby#119). Their set of parts stays and goes on checking
 * them; where Digby may look names up itself, a second set that walks from the root stands beside it and is dropped when one of them is
 * back. So nothing that was learnt one way is used the other way. It has the interface of graph.mjs's set.
 *
 * A call begins by the state it finds and ends the way it began.
 */

import { CODES } from "./answer.mjs";
import { rejection } from "./ask.mjs";
import { wire } from "./codec.mjs";
import { alone } from "./forward.mjs";
import { limits } from "./limits.mjs";

const LINES = Object.freeze({
	on: "resolver: none of the DNS servers answers, so Digby looks names up itself",
	off: "resolver: none of the DNS servers answers, and new names aren't looked up",
	over: "resolver: Digby no longer looks names up itself"
});

/**
 * @param {object} options `options` createGraph's for the forwarders' set; `create` createGraph; `entries()` the entries for single
 *   domains for one more set, its own object; `homes` homes.mjs's; `apart(fn)`; `clock` the machine's; `time` Digby's; `warn(line)`
 * @returns {Readonly<object>} a set of graph.mjs's, and `look()`
 */
export function createFallback({ options, create, entries, homes, apart, clock, time, warn }) {
	const { policy } = options;
	const allowed = alone(policy.forward);
	const chosen = create(options);
	/** The listeners and addresses that came after the start: a set made later gets them too. */
	let told = {};
	/** The set that walks from the root, `{ graph, entries, calls, timer }`, and one that only finishes its calls. */
	let own = null;
	let leaving = null;
	/** null: a forwarder can be used. Else `on`, `waiting` or `off`. */
	let state = null;
	let since = null;
	let stopped = false;
	/** The calls that are on their way while Digby looks names up itself. */
	let between = 0;

	function end(set) {
		if (set.timer !== null) clock.timers.clear(set.timer);
		set.timer = null;
		if (leaving === set) leaving = null;
		set.graph.stop();
	}

	/** The own set gets no new call, and is stopped when its calls have ended. At most one such set is kept. */
	function retire() {
		const set = own;
		own = null;
		if (set === null) return;
		if (leaving !== null) end(leaving);
		if (set.calls === 0) return end(set);
		leaving = set;
		set.timer = clock.timers.set(() => end(set), limits.drain);
	}

	function make() {
		apart(() => {
			const mine = entries();
			const graph = create({
				...options,
				...told,
				policy: { ...policy, mode: "recursive", minimise: true },
				held: true,
				exceptions: mine
			});
			own = { graph, entries: mine, calls: 0, timer: null };
			graph.start();
		});
	}

	/** The one place that says which state it is. */
	function look() {
		if (stopped) return;
		let next = null;
		if (!chosen.lost()) retire();
		else if (!allowed) next = "off";
		else {
			if (own === null) make();
			next = own.graph.rooted() ? "on" : "waiting";
		}
		if (next === state) return;
		if (next === "on" || next === "off") warn(LINES[next]);
		else if (state === "on") warn(LINES.over);
		since = next === null ? null : (since ?? time.wall());
		state = next;
		// Without the root's keys it may have paused for up to a minute, and no name could be checked until then.
		if (next === null) chosen.again();
	}

	/** Run one call on the own set, which lives until its calls have ended. */
	async function on(set, call) {
		set.calls++;
		try {
			return await call(set.graph);
		} finally {
			set.calls--;
			if (leaving === set && set.calls === 0) end(set);
		}
	}

	/** A name that is only known at home: one label asked for an address, or what homes.mjs holds. */
	function staysHome({ name, type }) {
		const { A, AAAA, HTTPS, SVCB } = wire().constants.type();
		return (wire().domain.count(name) === 1 && [A, AAAA, HTTPS, SVCB].includes(type)) || homes.holds(name);
	}

	/** While Digby looks names up itself: a zone's servers are never replaced, and the forwarders are asked before the internet. */
	function away(question, way, set) {
		return on(set, async (graph) => {
			if (way.route === null || way.route === undefined) {
				let said;
				try {
					said = await chosen.first(question, way);
				} catch (cause) {
					if (CODES.has(cause?.code)) throw cause;
					throw rejection("failed", "the forwarders couldn't be asked", { cause });
				}
				// They have said something: what they give is final, a failure too.
				if (said) return chosen.resolve(question, way);
				if (staysHome(question)) throw rejection("address", `${question.name} may not be asked`);
			}
			return graph.resolve(question, way);
		});
	}

	/** For the repair check: the set that would answer now. */
	const answering = (call) => (state === "on" ? on(own, call) : call(chosen));

	return Object.freeze({
		look,
		start: () => chosen.start(),

		stop() {
			stopped = true;
			chosen.stop();
			state = null;
			for (const set of [own, leaving]) if (set !== null) end(set);
			own = null;
		},

		own(next) {
			told = { ...told, ...next };
			for (const graph of [chosen, own?.graph, leaving?.graph]) graph?.own(next);
		},

		resolve(question, way) {
			look();
			// What isn't the class of the internet is refused as ever. And whoever may be sent to none of the forwarders gets no more from an
			// outage: all of the call stays here, over a route too, since an alias there may lead to a name without one.
			if (state !== "on" || question.class !== wire().constants.class().IN || !chosen.open(question, way)) return chosen.resolve(question, way);
			between++;
			return away(question, way, own).finally(() => between--);
		},

		/**
		 * A key for the root goes to the set that answers. Once taken it is there for every set, since the keys are shared, but one that has
		 * lost them would only look again with its next round. It isn't offered twice: that would write the note on it once more.
		 */
		async offer(records, by) {
			look();
			let asked;
			const out = await answering((graph) => (asked = graph).offer(records, by));
			// The sets there are now: one may have come or gone meanwhile.
			if (out.taken) for (const graph of [chosen, own?.graph]) if (graph !== asked) graph?.again();
			return out;
		},

		/** Always the forwarders' set: own keys are mostly for a zone of the house, and nothing says so of a name that is only tried. */
		check: (...args) => chosen.check(...args),
		repaired: (entry) => answering((graph) => graph.repaired(entry)),

		/** See exceptions.mjs's `direct`: undefined, but while the own set answers: its entries say it. */
		direct(name, sample) {
			// The round that follows runs on the set this names.
			look();
			return state === "on" ? own.entries.direct(name, sample) : undefined;
		},

		running() {
			const sets = chosen.running() + (own?.graph.running() ?? 0) + (leaving?.graph.running() ?? 0);
			// Between two parts of a call no set may count it.
			return Math.max(sets, between);
		},

		arrived(bytes, from) {
			for (const graph of [chosen, own?.graph, leaving?.graph]) {
				const answer = graph?.arrived(bytes, from) ?? false;
				if (answer !== false) return answer;
			}
			return false;
		},

		wrong: (to) => chosen.wrong(to),
		test: (request) => chosen.test(request),
		passes: (request) => chosen.passes(request),

		status() {
			look();
			const parts = chosen.status();
			const fallback = state === null ? null : Object.freeze({ state, since });
			const out = { ...parts, forward: { ...parts.forward, fallback } };
			if (state !== "on") return out;
			const { root, anchors, families, memory, bogus } = own.graph.status();
			return { ...out, root, anchors, families, memory, bogus };
		}
	});
}
