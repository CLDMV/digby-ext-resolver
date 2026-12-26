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
 * @fileoverview The forwarders that take every name that has no route (design 10): the list as the administrator gave it, whether
 * it can be used, the test before it is saved and what status says of them. Which of them a client may be sent to is said by
 * where.mjs.
 */

import { limits } from "./limits.mjs";
import { globalAt } from "./servers.mjs";
import { addressKey, isPort, unzoned } from "./where.mjs";

const PORT = 53;
const RECURSIVE = Object.freeze({ mode: "recursive" });
const UNUSABLE = Object.freeze({ mode: "unusable" });

/** An entry of the list with what was left out. */
const entry = (each) => ({ address: each?.address, port: each?.port ?? PORT, outside: each?.outside === true, tls: each?.tls ?? null });

/** Is the list encrypted? `none`, `all` or `mixed`. @param {object[]} to entries as the administrator gave them */
export function encryption(to) {
	const encrypted = to.filter((each) => entry(each).tls !== null).length;
	return encrypted === 0 ? "none" : encrypted === to.length ? "all" : "mixed";
}

/**
 * May Digby look names up itself while every server of this list is down? Always with unencrypted ones; with encrypted ones only when
 * the setting says so, and a setting that is left out is no.
 * @param {{ to: object[], fallback?: boolean }} forward the policy's
 */
export function alone({ to, fallback }) {
	const encrypted = encryption(to);
	return encrypted === "none" || (encrypted === "all" && fallback === true);
}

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
		const encrypted = encryption(to);
		if (encrypted === "none") return null;
		return encrypted === "mixed" ? "mixed" : "encrypted";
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

/** One server, whatever way its address is written. */
const keyOf = (address, port) => `${addressKey(address)} ${port}`;

/**
 * The test of a list before it is saved (design 11.1). Each server by itself: does it ask us back, does it answer a made-up name below
 * `com.`, which it has to look up, and what does it give of the root's keys? Only the answer to that name shows
 * that it is of use: many a router refuses the question for the keys, and a server that has them may refuse everything else. Nothing is
 * noted of it. What was found is kept in memory, for `passes`.
 * @param {object} options `clock` with `now`, `back` from back.mjs, `own` from where.mjs, `anchors` from anchors.mjs. `tested`: where
 *   the results are kept, for whoever makes a new trial and wants them to go on counting
 */
export function createTrial({ clock, back, own, anchors, tested = new Map() }) {
	const NOTHING = { reached: false, tcp: false, dnssec: false, elapsed: null };

	/** Older than `forward.tested` counts for nothing. */
	const old = (result) => clock.now() - result.at > limits.forward.tested;

	async function one(each) {
		const { address, port } = entry(each);
		let found;
		if (own.has({ address, port })) found = { ...NOTHING, loop: true };
		else {
			// Of no origin, so that nothing is noted of it.
			const server = globalAt({ address, port }, "none");
			const { loop, elapsed } = await back.probe(server);
			// What would come from a server that asks us is ours.
			found = loop ? { ...NOTHING, loop } : { ...(await anchors.one(server)), loop, reached: elapsed !== null, elapsed };
		}
		const { reached, loop, dnssec, tcp, elapsed } = found;
		tested.set(keyOf(address, port), { at: clock.now(), reached, loop, dnssec });
		return Object.freeze({ address, port, reached, loop, dnssec, tcp, elapsed });
	}

	/** Why a server's last test doesn't let it be saved, or null. */
	function reasonOf(result, validation) {
		if (result === undefined) return "untested";
		if (old(result)) return "old";
		if (result.loop) return "loop";
		if (!result.reached) return "silent";
		return result.dnssec || validation === "off" ? null : "unsigned";
	}

	return Object.freeze({
		/** @returns {Promise<object[]>} `{ address, port, reached, loop, dnssec, tcp, elapsed }` for each entry of `to` */
		test({ to }) {
			for (const [key, result] of tested) if (old(result)) tested.delete(key);
			return Promise.all(to.map(one));
		},

		/** @returns {{ address: string, port: number, reason: string } | null} the first of `to` that doesn't pass, or null */
		passes({ to, validation }) {
			for (const each of to) {
				const { address, port } = entry(each);
				const reason = reasonOf(tested.get(keyOf(address, port)), validation);
				if (reason !== null) return { address, port, reason };
			}
			return null;
		}
	});
}

/**
 * What `status.forward` says.
 * @param {object} options `forward` from createForward, `servers` from servers.mjs, which says whether one is down or away, `watch`
 *   from watch.mjs and `back` from back.mjs for since when, `anchors` from anchors.mjs
 * @returns {() => { servers: object[], dnssec: boolean | null }} `since` on the clock of watch.mjs and back.mjs: since when it is down,
 *   away or asking, else null; `back`: it asks Digby. `dnssec` false: the root's keys came without any signature, and nothing can be checked
 */
export function createForwardStatus({ forward, servers, watch, back, anchors }) {
	return () => {
		const now = forward.current();
		const global = watch.status().filter((each) => each.global);
		const seen = new Map(global.map((each) => [keyOf(each.address, each.port), each]));
		const list = (now.mode === "forward" ? now.servers : []).map(({ address, port }) => {
			const server = globalAt({ address, port });
			const loop = back.has(address, port);
			const down = servers.down(server);
			const away = servers.away(server);
			const silent = servers.brief(server);
			const reason = loop ? "loop" : !down && !away ? null : silent ? "silent" : "rcode";
			const since = loop ? back.since({ address, port }) : (seen.get(keyOf(address, port))?.since ?? null);
			return { address, port, down, away, reason, since, back: loop };
		});
		const { state, reason } = anchors.status();
		return { servers: list, dnssec: state === "known" ? true : reason === "unsigned" ? false : null };
	};
}
