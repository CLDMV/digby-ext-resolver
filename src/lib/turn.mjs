/**
 * @fileoverview The job's work (CLDMV/digby#16): the only place where the policy record and the private ranges are read, the machine's
 * addresses looked at, and the resolver told what is wanted.
 */

import { limits } from "./limits.mjs";
import { read } from "./policy.mjs";

/** The pause after a read that failed, doubling up to the longest. */
const RETRY = { first: 5_000, most: 60_000 };

/**
 * @param {object} options `resolver`; `record()` the rows of the record type; `ranges()` the setting; `interfaces()` the machine's
 *   addresses; `repair` createRepair's, left out: none; `now` monotonic milliseconds; `clock()` what rummage's time service says, `{ reading, servers }`, left out where the
 *   host has none; `exceptions()` the rows of the entries for single domains, left out: the resolver is told nothing of them
 * @returns {Readonly<object>}
 */
export function createTurn({ resolver, record, ranges, interfaces, clock, exceptions, repair, now = () => performance.now() }) {
	/** What has to be read at the next turn. */
	const due = new Set(["policy", "ranges", "interfaces"]);
	const wanted = { policy: null, ranges: undefined, interfaces: null };
	let retryAt = Infinity;
	let pause = RETRY.first;
	let lookAt = -Infinity;
	/** What couldn't be read the last time: it is read again at `retryAt`. */
	const failed = new Set();
	let stopped = false;

	/** The turn under way: the two jobs don't read beside each other. */
	let turning = null;

	const sources = {
		/** The record, or the defaults where there is none. More than one can't be used. */
		async policy() {
			const rows = await record();
			return rows.length > 1 ? null : (read(rows[0] ?? null).policy ?? null);
		},
		ranges: async () => ranges()
	};
	// The administrator's entries for single domains, as they are stored. null until the first reading that works: no set is made
	// before, since one without them would check what he had switched off and skip the keys he gave.
	if (exceptions !== undefined) {
		sources.exceptions = async () => exceptions();
		wanted.exceptions = null;
		due.add("exceptions");
	}

	/**
	 * Reads what is due from the store. Where that fails the last value stays: the running set goes on. Before the first reading there
	 * is no policy, so names are unready, and no private ranges but the fixed ones.
	 * @returns {Promise<boolean>} whether anything was read
	 */
	async function stored(again) {
		const reading = Object.keys(sources).filter((what) => due.has(what) || (again && failed.has(what)));
		for (const what of reading) {
			due.delete(what);
			try {
				wanted[what] = await sources[what]();
				failed.delete(what);
			} catch {
				failed.add(what);
			}
		}
		if (failed.size === 0) {
			retryAt = Infinity;
			pause = RETRY.first;
		} else if (reading.some((what) => failed.has(what))) {
			retryAt = now() + pause;
			pause = Math.min(pause * 2, RETRY.most);
		}
		return reading.length > 0;
	}

	async function turn() {
		const time = now();
		let changed = await stored(time >= retryAt);
		if (due.has("interfaces") || time >= lookAt) {
			due.delete("interfaces");
			lookAt = time + limits.network.every;
			try {
				wanted.interfaces = interfaces();
			} catch {
				// The resolver keeps the last good list.
				wanted.interfaces = null;
			}
			changed = true;
		}
		if (stopped) return;
		// Read at every turn: rummage's event is silent when a new check finds the same difference.
		if (clock !== undefined) {
			let got = { reading: null, servers: [] };
			try {
				got = clock();
			} catch {
				// Nothing is measured then.
			}
			resolver.measured(got);
		}
		if (changed) resolver.apply({ ...wanted });
		resolver.look();
		// Not waited for: a round asks servers, and the next turn mustn't wait for them.
		if (repair !== undefined && Array.isArray(wanted.exceptions)) repair.run(wanted.exceptions);
	}

	return Object.freeze({
		run: () => (turning ??= turn().finally(() => (turning = null))),
		/** `policy`, `ranges`, `exceptions` or `interfaces`: read it at the next turn. */
		mark: (what) => due.add(what),
		/** The record or the private ranges couldn't be read since their last change. */
		stale: () => failed.size > 0,
		/** Nothing is applied after this, also by a turn that is under way. */
		stop() {
			stopped = true;
		}
	});
}
