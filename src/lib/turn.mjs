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
 *   addresses; `now` monotonic milliseconds
 * @returns {Readonly<object>}
 */
export function createTurn({ resolver, record, ranges, interfaces, now = () => performance.now() }) {
	/** What has to be read at the next turn. */
	const due = new Set(["policy", "ranges", "interfaces"]);
	const wanted = { policy: null, ranges: undefined, interfaces: null };
	let retryAt = Infinity;
	let pause = RETRY.first;
	let lookAt = -Infinity;
	let failed = false;
	let stopped = false;

	/** The turn under way: the two jobs don't read beside each other. */
	let turning = null;

	/** The record, or the defaults where there is none. More than one can't be used. */
	async function policy() {
		let rows;
		try {
			rows = await record();
		} catch {
			// The last policy stays: the running set goes on, and before the first reading there is none, so names are unready.
			failed = true;
			retryAt = now() + pause;
			pause = Math.min(pause * 2, RETRY.most);
			return;
		}
		failed = false;
		retryAt = Infinity;
		pause = RETRY.first;
		wanted.policy = rows.length > 1 ? null : (read(rows[0] ?? null).policy ?? null);
	}

	async function turn() {
		const time = now();
		let changed = false;
		if (due.has("policy") || time >= retryAt) {
			due.delete("policy");
			await policy();
			changed = true;
		}
		if (due.has("ranges")) {
			due.delete("ranges");
			try {
				wanted.ranges = await ranges();
			} catch {
				wanted.ranges = undefined;
			}
			changed = true;
		}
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
		if (changed) resolver.apply({ ...wanted });
		resolver.look();
	}

	return Object.freeze({
		run: () => (turning ??= turn().finally(() => (turning = null))),
		/** `policy`, `ranges` or `interfaces`: read it at the next turn. */
		mark: (what) => due.add(what),
		/** A read of the record failed since the last one that worked. */
		stale: () => failed,
		/** Nothing is applied after this, also by a turn that is under way. */
		stop() {
			stopped = true;
		}
	});
}
