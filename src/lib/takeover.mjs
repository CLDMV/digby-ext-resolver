/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/takeover.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview IANA's file over HTTPS, for a Digby that slept through a change of the root's keys (CLDMV/digby#109): when it may be
 * asked for, the request, and the one name that needs no check while it runs. A key of the file counts only as one entered by hand
 * does: the root's set has it and it signed that set (anchors.mjs, `offer`). One for all sets of parts.
 */

import { wire } from "./codec.mjs";
import { read } from "./iana.mjs";
import { limits } from "./limits.mjs";
import { doubled } from "./servers.mjs";

const { takeover: rules } = limits;

/** Where IANA's file is, and nowhere else is asked. */
const SOURCE = "https://data.iana.org/root-anchors/root-anchors.xml";
const HOST = "data.iana.org.";

/** A certificate's dates don't fit the machine's clock: Node's codes. */
const DATES = Object.freeze({ CERT_HAS_EXPIRED: "expired", CERT_NOT_YET_VALID: "soon" });

/** A failure with the reason the status shows. */
const failure = (reason) => Object.assign(new Error(reason), { reason });

/** The body as text, at most `rules.size` octets of it. */
async function body(response) {
	const reader = response.body?.getReader();
	if (!reader) throw failure("file");
	const parts = [];
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		size += value.length;
		if (size > rules.size) {
			reader.cancel().catch(() => {});
			throw failure("file");
		}
		parts.push(value);
	}
	try {
		return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts));
	} catch {
		throw failure("file");
	}
}

/**
 * @param {object} options `web(url, { signal, redirect })` answers as `fetch` does; left out, nothing is asked. `follow` is
 *   follow.mjs's, `offer(records, by)` hands keys to the set in use, `state()` is the state of its root keys, `clock` is
 *   `createTime`'s, `warn(line)` the log
 */
export function createTakeover({ web, follow, offer, state, clock, warn = () => {} }) {
	/** The request that runs, and what aborts it. */
	let running = null;
	let life = null;
	/** Is the file on its way? Only then is its host answered without a check. */
	let loading = false;
	/** When the last request was made, when it ended, and when the next may start by itself: on clock.now() but `at`, Unix seconds. */
	let at = null;
	let ended = -Infinity;
	let next = -Infinity;
	let pause = 0;
	let reason = null;
	/** The good sets there had been when the pause was last looked at. */
	let sights = follow.sights();

	/** Only a good set of the root resets the pause. The minute after a request stays: sets good and strange may take turns. */
	function rested() {
		if (follow.sights() === sights) return;
		sights = follow.sights();
		pause = 0;
		next = ended + rules.least;
	}

	/** Why the file isn't to be asked for, or null. */
	function barred() {
		if (web === undefined) return "web";
		if (follow.unread()) return "unread";
		return follow.slept() || follow.waiting() ? null : "early";
	}

	/** The file, as the DS records that count. */
	async function ask(signal) {
		const response = await web(SOURCE, { signal, redirect: "error" });
		if (response.status !== 200) {
			// Unread, the body would hold its connection.
			response.body?.cancel().catch(() => {});
			throw failure("unreachable");
		}
		const text = await body(response);
		let records;
		try {
			records = read(text, clock.wall());
		} catch {
			throw failure("file");
		}
		// A key that has waited its 30 days short is offered alone; and one revoked key would refuse the whole offer.
		const slept = follow.slept();
		return records.filter((record) => (slept || follow.waiting(record)) && !follow.revoked(record));
	}

	/** One request and what follows from it. */
	async function attempt(mine) {
		const timer = clock.timers.set(() => mine.abort(), rules.wait);
		const aborted = new Promise((resolve, reject) => {
			mine.signal.addEventListener("abort", () => reject(failure("unreachable")), { once: true });
		});
		let records;
		loading = true;
		try {
			records = await Promise.race([ask(mine.signal), aborted]);
		} catch (error) {
			return { taken: null, reason: error.reason ?? DATES[error.cause?.code] ?? "unreachable" };
		} finally {
			loading = false;
			clock.timers.clear(timer);
		}
		if (records.length === 0) return { taken: null, reason: "none" };
		// A stop: the keys go nowhere.
		if (mine.signal.aborted) return { taken: null, reason: "unreachable" };
		try {
			const out = await offer(records, "iana");
			if (out.taken) warn(`resolver: took over the root key with tag ${out.taken.tag} from IANA's file`);
			return out;
		} catch {
			return { taken: null, reason: "unanswered" };
		}
	}

	function start() {
		life = new AbortController();
		const mine = life;
		at = clock.wall();
		running = attempt(mine).then((out) => {
			running = null;
			ended = clock.now();
			pause = doubled(pause, rules.retry);
			next = ended + pause;
			reason = out.reason;
			return out;
		});
		return running;
	}

	return Object.freeze({
		/** After a round for the root's keys that ended in `lost`, with that state's reason. */
		look(why) {
			// Another set may be the one that answers, and know the keys: it would take none.
			if (state() !== "lost") return;
			rested();
			if (running !== null || clock.now() < next) return;
			// With a clock that is ahead no key is taken, whoever offers it.
			const no = why === "clock" ? "clock" : barred();
			if (no !== null) reason = no;
			else start();
		},

		/**
		 * An administrator's "try again": at once, without the pause, but never within a minute of the last request, and only while no
		 * trusted key fits.
		 * @returns {Promise<{ taken: { tag: number, digest: string } | null, reason: string|null }>}
		 */
		now() {
			if (running !== null) return running;
			rested();
			const now = state();
			// A key that waits its 30 days is no reason to ask while Digby knows the root's keys, or can't say yet.
			const fits = now === "lost" ? null : now === "known" ? "known" : "unclear";
			const no = clock.now() - ended < rules.least ? "wait" : web === undefined ? "web" : (fits ?? barred());
			if (no === null) return start();
			return Promise.resolve({ taken: null, reason: no });
		},

		/** Is this the name that is answered without a check: IANA's host, and only while a request runs? */
		open(name) {
			if (!loading) return false;
			try {
				return wire().domain.equal(name, HOST);
			} catch {
				return false;
			}
		},

		/** Ends a request that runs. The pause stays. */
		stop() {
			life?.abort();
		},

		/** @returns {{ running: boolean, at: number|null, next: number|null, reason: string|null }} `at` and `next` in Unix seconds */
		status: () => ({
			running: running !== null,
			at,
			next: next > clock.now() ? Math.ceil(clock.wall() + (next - clock.now()) / 1000) : null,
			// What came of asking is over once a good set of the root was seen.
			reason: follow.sights() === sights ? reason : null
		})
	});
}
