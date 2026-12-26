/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/back.mjs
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
 * @fileoverview Questions of ours that come back to us (design 7.5). The one place that says whether a query is one of ours.
 *
 * A query with the id and the question of a running exchange is ours: that exchange ends. Whether the address it went to is Digby
 * itself is then asked with a test name of 128 random bits. A server of a route that asks Digby for names is found with such a name
 * too, and marked: its own questions for what Digby is asking it get an answer at once. A machine may ask over IPv4 and IPv6 at
 * once, so a test name is known until its time is over, and what it shows doesn't depend on which copy comes first. `arrived` runs
 * for every query of everybody, so it reads the question's octets and nothing else.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { idOf, onInternet, teaches } from "./servers.mjs";
import { addressKey } from "./where.mjs";

const HEADER = 12;
const DIGITS = 32;
/** A test name lives this much longer than it is waited for, in milliseconds. */
const LATE = 5_000;
const NOTHING = () => {};

const { back, probe } = limits;

/**
 * The question of a packet, without decoding it.
 * @returns {{ id: number, key: string, octets: Uint8Array } | null} `key` has the name in small letters and the type. null: a packet
 *   that hasn't one question that can be read
 */
function read(bytes) {
	if (!(bytes instanceof Uint8Array) || bytes.length < HEADER + 5 || bytes[4] !== 0 || bytes[5] !== 1) return null;
	let at = HEADER;
	let key = "";
	for (let length = bytes[at]; length !== 0; length = bytes[at]) {
		const end = at + 1 + length;
		// A question's name is never compressed, and none is longer than 255 octets.
		if (length > 63 || end >= bytes.length || end - HEADER > 254) return null;
		key += String.fromCharCode(length);
		for (at++; at < end; at++) key += String.fromCharCode(bytes[at] >= 0x41 && bytes[at] <= 0x5a ? bytes[at] | 0x20 : bytes[at]);
	}
	at++;
	if (at + 4 > bytes.length) return null;
	return { id: bytes[0] * 256 + bytes[1], key: `${key} ${bytes[at] * 256 + bytes[at + 1]}`, octets: bytes.subarray(HEADER, at + 4) };
}

const sameOctets = (a, b) => a.length === b.length && a.every((octet, i) => octet === b[i]);
/** Is this the very packet that went out? */
const same = (sent, query) => sent.id === query.id && sameOctets(sent.octets, query.octets);

/** A label of 128 random bits, for a name that nobody can guess. `random` is one whose `int` can't be. */
export const madeUp = (random) => Array.from({ length: DIGITS }, () => random.int(16).toString(16)).join("");

/**
 * @param {object} options `clock` with `now`, `random` whose `int` can't be guessed (in use `crypto.randomInt`), `ask` from ask.mjs,
 *   `own` from where.mjs, `ipv6` the setting: with "off" no test name goes to an IPv6 address,
 *   `apart(fn)` runs what sends a test name, so that it is the package's own work: a packet that arrives comes in no call of ours
 */
export function createBack({ clock, random, ask, own, ipv6 = "auto", apart = (fn) => fn() }) {
	/** The exchanges that run, by name and type. */
	const running = new Map();
	/** The test names that are out, by name and type, the oldest first. */
	const tests = new Map();
	/** The servers that are marked, by address and port. */
	const marks = new Map();
	/** When the last test name of each kind went to a server, the oldest first. */
	const last = { mark: new Map(), own: new Map() };
	/** What ends each test that runs. */
	const sending = new Set();
	let stopped = false;

	/** Is `address` that of this server? */
	function at(server, address) {
		const sender = addressKey(address);
		return sender !== null && sender === addressKey(server.address);
	}

	/** Does a query from `address` come from this server, which is known to ask us? For `arrived` here and for where.mjs. */
	const asks = (server, address) => at(server, address) && marked(server);

	const live = (mark) => mark !== undefined && mark.until > clock.now();
	const marked = (server) => live(marks.get(idOf(server)));

	function expire() {
		const now = clock.now();
		for (const [key, test] of tests) {
			if (test.until > now) return;
			tests.delete(key);
		}
	}

	/**
	 * Send one test name, and remember it for its time. `zone` is what it lies below, `test` what is told when it arrives.
	 * @returns {Promise<object | undefined> | undefined} the reply, if a good one came, when its exchange is over; undefined when nothing
	 *   went
	 */
	function dispatch(server, zone, cut, lan, test) {
		const name = `${madeUp(random)}.${zone}`;
		const type = wire().constants.type().A;
		let sent;
		try {
			const packet = wire().encode({ id: 0, flags: {}, questions: [{ name, type, class: wire().constants.class().IN }], edns: null });
			sent = read(packet);
		} catch {
			// A zone so long that the name doesn't fit.
			return undefined;
		}
		expire();
		if (tests.size >= back.names) tests.delete(tests.keys().next().value);
		tests.set(sent.key, { until: clock.now() + probe.wait + LATE, server, sent, asks: false, ...test });
		return send(server, name, type, cut, lan);
	}

	/** Send a test name to a server, at most one in `window` for each server and kind. */
	function test(server, kind, lan, window) {
		if (stopped) return;
		const id = idOf(server);
		const now = clock.now();
		const before = last[kind].get(id);
		if (before !== undefined && now - before < window) return;
		for (const [other, at] of last[kind]) {
			if (now - at < back.every) break;
			last[kind].delete(other);
		}
		last[kind].delete(id);
		last[kind].set(id, now);

		// A server of a route is sent nothing but names of its zone.
		const zone = onInternet(server) ? null : (server.from?.zone ?? null);
		apart(() => {
			dispatch(server, zone === null || zone === "." ? "invalid." : zone, zone ?? ".", lan, { kind });
		});
	}

	async function send(server, name, type, cut, lan) {
		const controller = new AbortController();
		sending.add(controller);
		// Isolated: what a made-up name does says nothing about the server.
		const call = ask.begin({ lan, isolated: true, checking: false, signal: controller.signal, ipv6, ours: true, wait: probe.wait });
		own.call(call);
		try {
			return (await ask.one(call, { name, type, server, cut })).reply;
		} catch {
			// Not sent, or cut off.
			return undefined;
		} finally {
			ask.end(call);
			sending.delete(controller);
		}
	}

	/**
	 * A test name has arrived. From the asked address: that server asks us, and it isn't Digby itself, whatever came before. From
	 * another one, after a match, and still the packet that went out: it is Digby itself. With an id of its own it is a server that
	 * asks us from another of its addresses.
	 */
	function found(test, query, from) {
		const { server } = test;
		const sender = addressKey(from?.address);
		if (sender === null) return;
		// A probe only says that the name came back: nothing is marked and nothing is taken for ourselves.
		if (test.kind === "probe") {
			if (at(server, from.address) || same(test.sent, query)) test.hit();
			return;
		}
		if (at(server, from.address)) {
			test.asks = true;
			own.drop(server);
			if (onInternet(server)) return;
			for (const [id, mark] of marks) if (!live(mark)) marks.delete(id);
			const id = idOf(server);
			// Dated from the first time it was seen to ask, not from the last.
			const since = marks.get(id)?.since ?? clock.now();
			marks.set(id, { address: sender, since, until: clock.now() + back.keep });
		} else if (test.kind === "own" && same(test.sent, query) && !test.asks && !marked(server)) own.add(server);
	}

	return Object.freeze({
		/**
		 * An exchange starts.
		 * @param {Uint8Array} packet what goes out
		 * @param {object} server
		 * @param {() => void} end ends the exchange as one to ourselves
		 * @param {object} call
		 * @returns {() => void} to be called when the exchange is over
		 */
		sent(packet, server, end, call) {
			const asked = stopped ? null : read(packet);
			if (asked === null) return NOTHING;
			const ours = tests.get(asked.key);
			if (ours !== undefined) ours.sent = asked;
			// What notes nothing about a server sends it no test name.
			const quiet = !teaches(call, server);
			const entry = { id: asked.id, octets: asked.octets, server, end, quiet, lan: call.lan };
			let held = running.get(asked.key);
			if (held === undefined) running.set(asked.key, (held = new Set()));
			held.add(entry);
			// Just before the first question to a server of a route, and once every `back.every` while it is in use.
			if (!call.ours && !quiet && !onInternet(server)) test(server, "mark", call.lan, back.every);
			return () => {
				held.delete(entry);
				if (held.size === 0 && running.get(asked.key) === held) running.delete(asked.key);
			};
		},

		/**
		 * Is this query one of ours? Asked for every query, before it is answered.
		 * @param {Uint8Array} bytes
		 * @param {{ address: string }} from who sent it
		 * @returns {false | true | "back"} true: drop it. "back": answer SERVFAIL at once, and ask nothing
		 */
		arrived(bytes, from) {
			if (running.size === 0 && tests.size === 0) return false;
			expire();
			if (running.size === 0 && tests.size === 0) return false;
			const query = read(bytes);
			if (query === null) return false;
			const ours = tests.get(query.key);
			if (ours !== undefined) {
				found(ours, query, from);
				return "back";
			}
			const held = running.get(query.key);
			if (held === undefined) return false;
			for (const entry of held) {
				if (!same(entry, query)) continue;
				held.delete(entry);
				entry.end();
				if (!entry.quiet) test(entry.server, "own", entry.lan, back.again);
				return true;
			}
			const theirs = [...held].filter((entry) => !onInternet(entry.server) && at(entry.server, from?.address));
			if (theirs.some((entry) => asks(entry.server, from.address))) return "back";
			// A server that may have begun to ask us: find out at once.
			for (const entry of theirs) if (!entry.quiet) test(entry.server, "mark", entry.lan, back.again);
			return false;
		},

		asks,

		/**
		 * Ask a server whether it asks us, without waiting for a question to go to it: for each forwarder when a set starts. It marks
		 * as any test name does, and nothing else is noted of it.
		 */
		check: (server) => test(server, "mark", true, back.again),

		/**
		 * Does this server ask us for what it doesn't know, and does it look names up? For the test of a forwarder: two test names, one
		 * below `invalid.` and one below `com.` for a router that answers the first itself. Nothing is noted of the server.
		 * @returns {Promise<{ loop: boolean, elapsed: number | null }>} `loop`: one of them arrived, from its address or as the very packet
		 *   that went to it. `elapsed`: how long the answer to the one below `com.` took, null when none came that says anything of the name
		 */
		async probe(server) {
			if (stopped) return { loop: false, elapsed: null };
			let loop = false;
			const hit = () => (loop = true);
			const [, reply] = await Promise.all(["invalid.", "com."].map((zone) => dispatch(server, zone, ".", true, { kind: "probe", hit })));
			return { loop, elapsed: reply?.elapsed ?? null };
		},

		/** Since when this server is marked, or null. */
		since: (server) => (marked(server) ? marks.get(idOf(server)).since : null),

		/** Is a server at this address marked? With a port: that server. */
		has(address, port) {
			if (port !== undefined) return marked({ address, port });
			const sought = addressKey(address);
			return sought !== null && [...marks.values()].some((mark) => mark.address === sought && live(mark));
		},

		/** The end: nothing running, nothing marked, and nothing further is taken up. */
		stop() {
			stopped = true;
			for (const controller of sending) controller.abort();
			running.clear();
			tests.clear();
			marks.clear();
		}
	});
}
