/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/repair.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is a domain whose check is switched off repaired (CLDMV/digby#16)? Repaired means that Digby would answer for it now
 * with full checking, twice, an hour apart: then its entry is taken away. An entry whose time is over is taken away too. It does one
 * thing at a time and decides nothing about answers.
 */

import { wire } from "./codec.mjs";
import { readEntry } from "./exceptions.mjs";
import { limits } from "./limits.mjs";

/** How a round asks: strictly, from inside, without a route, and from nothing: what was learnt before counts for nothing. */
const OPTIONS = Object.freeze({
	lan: true,
	route: null,
	isolated: true,
	blank: true,
	strict: true,
	address: () => null,
	dnssec: Object.freeze({ wanted: true, unchecked: false })
});

/**
 * One round: is the domain of this entry repaired? All of its names have to come back with nothing that failed. An answer that isn't
 * signed is good: the owner took the signing back. An alias is followed only to a name that a client's question went to as well, so
 * nothing is asked here that wasn't asked before. Where it isn't followed, its own signature is what counts.
 * @param {{ name: string, sample: string|null }} entry
 * @param {{ resolve: Function, direct: (at: string, name: string) => boolean }} set of one set of parts, for all of the round
 * @returns {Promise<true>} rejects when one of them can't be answered
 */
export async function repaired({ name, sample }, { resolve, direct }) {
	const { type, class: classes } = wire().constants;
	const types = type();
	const asks = [[name, types.SOA], [name, types.A]];
	if (sample !== null) asks.push([sample, types.A], [sample, types.AAAA]);
	const options = { ...OPTIONS, stop: (target) => !direct(name, target) };
	for (const [asked, wanted] of asks) await resolve({ name: asked, type: wanted, class: classes().IN }, options);
	return true;
}

/**
 * @param {object} options `resolver` (`repaired`, `direct`); `time` `{ wall, passed, now }`: Digby's time and a time that has
 *   certainly passed, both in seconds, and monotonic milliseconds; `remove(row)` takes a stored entry away,
 *   rejecting when it has been saved again since it was read; `warn(line)`
 * @returns {Readonly<object>}
 */
export function createRepair({ resolver, time, remove, warn = () => {} }) {
	/** By record id: the revision this is about, the good rounds in a row, when the last round was and the last try to take it away. */
	const seen = new Map();
	let running = null;

	function stateOf(row) {
		let state = seen.get(row.id);
		if (state === undefined || state.rowVersion !== row.rowVersion) {
			seen.set(row.id, (state = { rowVersion: row.rowVersion, good: 0, last: -Infinity, tried: -Infinity }));
		}
		return state;
	}

	async function round(row, entry, state) {
		state.good = (await resolver.repaired(entry).catch(() => false)) ? state.good + 1 : 0;
		state.last = time.now();
		if (state.good < limits.trust.good) return;
		state.good = 0;
		try {
			await remove(row);
		} catch {
			return;
		}
		warn(`resolver: ${entry.name} is repaired and is checked again`);
	}

	/** The first entry that something is due for, and it done. */
	function next(rows) {
		const ids = new Set(rows.map((row) => row?.id));
		for (const id of seen.keys()) if (!ids.has(id)) seen.delete(id);
		const wall = time.wall();
		const passed = time.passed();
		const now = time.now();
		for (const row of rows) {
			const { entry } = readEntry(row, wall);
			if (entry?.kind !== "unchecked") continue;
			const state = stateOf(row);
			// Not by Digby's time, which a machine's clock may put too far ahead for a while: a deleted entry doesn't come back.
			if (passed >= entry.until) {
				if (now - state.tried < limits.trust.again * 1000) continue;
				state.tried = now;
				// Failed: it counts for nothing all the same, and is tried again.
				return remove(row).catch(() => {});
			}
			const due = wall >= entry.from + limits.trust.every && now - state.last >= limits.trust.every * 1000;
			// Never a name that only a route may be asked for: see `direct`.
			if (due && resolver.direct(entry.name, entry.sample)) return round(row, entry, state);
		}
		return null;
	}

	return Object.freeze({
		/**
		 * What is due among these stored entries, one of them, unless one is under way.
		 * @param {object[]} rows
		 * @returns {Promise<void>} never rejects
		 */
		run(rows) {
			if (running !== null) return running;
			const work = next(rows);
			if (work === null) return Promise.resolve();
			running = work.finally(() => (running = null));
			return running;
		}
	});
}
