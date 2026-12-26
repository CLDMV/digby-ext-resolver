/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/forward.mjs
 *	@Date: 2026-12-25T16:00:00-08:00 (1798243200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T16:00:00-08:00 (1798243200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The forwarders that take every name that has no route (design 10): the list as the administrator gave it, and
 * whether it can be used. Which of them a client may be sent to is said by where.mjs.
 */

import { limits } from "./limits.mjs";
import { addressKey, isPort, unzoned } from "./where.mjs";

const PORT = 53;
const RECURSIVE = Object.freeze({ mode: "recursive" });
const UNUSABLE = Object.freeze({ mode: "unusable" });

/** An entry of the list with what was left out. */
const entry = (each) => ({ address: each?.address, port: each?.port ?? PORT, outside: each?.outside === true, tls: each?.tls ?? null });

/**
 * @param {object} options `ranges` from ranges.mjs, `own` from where.mjs
 */
export function createForward({ ranges, own }) {
	let held = UNUSABLE;

	/**
	 * Why this list can't be used, or null.
	 * @returns {"empty" | "many" | "address" | "port" | "twice" | "own" | "mixed" | "encrypted" | null}
	 */
	function wrong(to) {
		if (!Array.isArray(to) || to.length === 0) return "empty";
		if (to.length > limits.lookup.names) return "many";
		const list = to.map(entry);
		if (list.some(({ address }) => addressKey(address) === null || ranges.refused(unzoned(address), { lan: true }) === "never")) {
			return "address";
		}
		if (list.some(({ port }) => !isPort(port))) return "port";
		if (new Set(list.map(({ address, port }) => `${addressKey(address)} ${port}`)).size < list.length) return "twice";
		if (list.some((each) => own.has(each))) return "own";
		const encrypted = list.filter((each) => each.tls !== null).length;
		if (encrypted === 0) return null;
		return encrypted < list.length ? "mixed" : "encrypted";
	}

	return Object.freeze({
		wrong,

		/** Whole, each time. */
		set({ mode, to }) {
			if (mode === "recursive") held = RECURSIVE;
			else if (mode !== "forward" || wrong(to) !== null) held = UNUSABLE;
			else {
				const servers = to.map((each) => {
					const { address, port, outside } = entry(each);
					return Object.freeze({ address, port, outside });
				});
				held = Object.freeze({ mode, servers: Object.freeze(servers) });
			}
		},

		/** `{ mode: "recursive" }`, `{ mode: "forward", servers }` or `{ mode: "unusable" }`, which it is before the first `set`. */
		current: () => held,

		/** Is this server on the list as it is now? */
		has: ({ address, port }) =>
			held.servers?.some((each) => each.port === port && addressKey(each.address) === addressKey(address)) === true
	});
}
