/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/exchange.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The stand-in for the network: rummage's upstream-exchange interface (`udp` and `tcp`, digby-ext-server design r8
 * section 3.4) answered from rules a test sets. No socket, no real timer: time is the fake clock's.
 *
 * Rules are per address and port. `answer` is per transport; `silent`, `refuse` and `fail` cover both, the last one set counting.
 * `forge` is for UDP only. An exchange to an address with no rule for its transport rejects as `unreachable`. Every exchange is
 * in `calls`; `ended` is "answer", the rejection code, or "fault" when a test's own answer or forge function failed.
 *
 * A fault and a wrong call are mistakes, not the network's doing. The code under test could catch them like any rejection, so each
 * also goes to `raise`, which by default leaves it unhandled: vitest then fails the run whatever the rows say.
 */

import { SocketAddress, isIP } from "node:net";

const ENTRIES = ["recursion", "forward", "forward.any"];
/** Every code of section 3.4 but `timeout`, which only the clock makes. */
const CODES = ["unreachable", "limit", "read-only", "denied", "aborted", "closed"];

const copy = (bytes) => new Uint8Array(bytes);

/**
 * An address and port from a test's `to`: a string means port 53.
 * @param {string|{ address: string, port: number }} to
 * @returns {{ address: string, port: number }}
 */
function place(to) {
	const at = typeof to === "string" ? { address: to, port: 53 } : to;
	if (typeof at?.address !== "string" || isIP(at.address) === 0) throw new TypeError(`exchange: ${at?.address} is not an IP address`);
	if (!Number.isInteger(at.port) || at.port < 1 || at.port > 65535) throw new TypeError(`exchange: ${at.port} is not a port`);
	return { address: at.address, port: at.port };
}

/**
 * One form for each address, as rummage compares them: IPv6 in lower case and compressed, an IPv4-mapped one as its IPv4.
 * @param {string} address
 * @returns {string}
 */
function canonical(address) {
	if (isIP(address) === 4) return address;
	const [bare, zone] = address.split("%");
	const short = new SocketAddress({ address: bare, family: "ipv6" }).address;
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(short);
	if (mapped !== null) return mapped[1];
	return zone === undefined ? short : `${short}%${zone}`;
}

/** @param {unknown} bytes @returns {Uint8Array} a copy */
function own(bytes) {
	if (!(bytes instanceof Uint8Array)) throw new TypeError("exchange: a packet must be a Uint8Array");
	return copy(bytes);
}

/**
 * @param {{ clock: { now: () => number, timers: { set: Function, clear: Function } }, raise?: (err: unknown) => void }} options
 *   `raise` gets every mistake of the test or of the code's call; only the rows about such mistakes pass one
 */
export function createExchange({ clock, raise = (err) => void Promise.reject(err) } = {}) {
	if (typeof clock?.now !== "function" || typeof clock.timers?.set !== "function") throw new TypeError("createExchange: a clock is needed");
	const servers = new Map();
	const holds = new Map();
	const calls = [];

	const keyOf = ({ address, port }) => `${canonical(address)} ${port}`;
	const server = (to) => {
		const key = keyOf(place(to));
		if (!servers.has(key)) servers.set(key, { udp: null, tcp: null, state: null, delay: 0, forged: [] });
		return servers.get(key);
	};

	/** One exchange. A wrong call throws here, before anything is recorded. */
	function exchange(transport, { entry, to, data, timeout, signal, match } = {}) {
		if (!ENTRIES.includes(entry)) throw new TypeError(`exchange: unknown entry ${entry}`);
		if (typeof to !== "object" || to === null) throw new TypeError("exchange: `to` must be { address, port }");
		const target = place(to);
		if (!(data instanceof Uint8Array)) throw new TypeError("exchange: data must be a Uint8Array");
		if (!Number.isFinite(timeout) || timeout <= 0) throw new TypeError("exchange: a timeout in milliseconds is needed");
		if (signal !== undefined && typeof signal?.addEventListener !== "function") throw new TypeError("exchange: signal is not an AbortSignal");
		if (transport === "udp" && typeof match !== "function") throw new TypeError("exchange: udp needs match");

		const sent = copy(data);
		const record = { transport, entry, to: target, data: sent, timeout, at: clock.now(), ended: null };
		calls.push(record);

		return new Promise((resolve, reject) => {
			const travelling = new Set();
			let deadline = null;
			let mismatched = 0;
			const onAbort = () => fail("aborted");

			const finish = (ended) => {
				record.ended = ended;
				if (deadline !== null) clock.timers.clear(deadline);
				for (const id of travelling) clock.timers.clear(id);
				signal?.removeEventListener("abort", onAbort);
			};
			const fail = (code) => {
				finish(code);
				const err = new Error(`exchange: ${code}`);
				err.code = code;
				if (code === "timeout") err.mismatched = mismatched;
				reject(err);
			};
			const fault = (err) => {
				raise(err);
				if (record.ended !== null) return;
				finish("fault");
				reject(err);
			};

			if (signal?.aborted) return fail("aborted");
			if (entry === "recursion" && target.port !== 53) return fail("denied");
			const key = keyOf(target);
			const rules = servers.get(key);
			const state = rules?.state ?? null;
			if (state !== null && state !== "silent") return fail(state);
			const answer = state === "silent" ? null : (rules?.[transport] ?? null);
			const forged = transport === "udp" ? [...(rules?.forged ?? [])] : [];
			if (state === null && answer === null && forged.length === 0) return fail("unreachable");
			const delay = rules.delay;
			const hold = answer !== null || forged.length > 0 ? holds.get(key) : undefined;
			hold?.members.push(record);

			signal?.addEventListener("abort", onAbort, { once: true });
			deadline = clock.timers.set(() => fail("timeout"), timeout);

			/** Packets reach the caller, in order. */
			const arrive = (packets) => {
				for (const packet of packets) {
					if (record.ended !== null) return;
					if (transport === "udp") {
						// The socket is connected: a packet from anywhere else never arrives.
						if (keyOf(packet.from) !== key) continue;
						let accepted = false;
						try {
							accepted = match(copy(packet.data)) === true;
						} catch {
							accepted = false;
						}
						// match itself may have aborted the call.
						if (record.ended !== null) return;
						if (!accepted) {
							mismatched++;
							continue;
						}
					}
					finish("answer");
					const reply = { data: packet.data, from: { ...target }, elapsed: clock.now() - record.at };
					if (transport === "udp") reply.mismatched = mismatched;
					resolve(reply);
				}
			};

			/** Send packets on their way: through a hold first, then taking the server's delay. */
			const send = (packets) => {
				if (record.ended !== null || packets.length === 0) return;
				const travel = () => {
					if (record.ended !== null) return;
					if (delay === 0) return queueMicrotask(() => arrive(packets));
					const id = clock.timers.set(() => {
						travelling.delete(id);
						arrive(packets);
					}, delay);
					travelling.add(id);
				};
				if (hold !== undefined && !hold.released) hold.jobs.push(travel);
				else travel();
			};

			/** The server's own packets from what its function returned. */
			const packetsOf = (out) => {
				if (out === null) return [];
				if (transport === "tcp" && Array.isArray(out)) throw new TypeError("exchange: tcp returns one message");
				return (Array.isArray(out) ? out : [out]).map((bytes) => ({ data: own(bytes), from: target }));
			};

			try {
				send(
					forged.map(({ bytes, from }) => ({
						data: own(typeof bytes === "function" ? bytes(copy(sent)) : bytes),
						from: from ?? target
					}))
				);
				if (answer !== null) {
					const out = answer(copy(sent), { transport, entry, to: { ...target }, data: copy(sent), timeout });
					if (typeof out?.then === "function") out.then((later) => record.ended === null && send(packetsOf(later))).catch(fault);
					else send(packetsOf(out));
				}
			} catch (err) {
				fault(err);
			}
		});
	}

	const call = (transport, options) => {
		try {
			return exchange(transport, options);
		} catch (err) {
			raise(err);
			throw err;
		}
	};
	const udp = (options) => call("udp", options);
	const tcp = (options) => call("tcp", options);
	for (const [transport, fn] of [
		["udp", udp],
		["tcp", tcp]
	]) {
		fn.answer = (to, answer) => {
			if (typeof answer !== "function") throw new TypeError("exchange: answer needs a function");
			server(to)[transport] = answer;
		};
	}

	const fail = (to, code) => {
		if (code !== null && !CODES.includes(code)) throw new TypeError(`exchange: ${code} is not a code to fail with`);
		server(to).state = code;
	};

	return {
		udp,
		tcp,
		calls,
		running: () => calls.filter((call) => call.ended === null).length,
		silent(to) {
			server(to).state = "silent";
		},
		refuse(to) {
			fail(to, "unreachable");
		},
		fail,
		forge(to, bytes, from) {
			if (typeof bytes !== "function" && !(bytes instanceof Uint8Array)) throw new TypeError("exchange: forge needs bytes");
			server(to).forged.push({ bytes: typeof bytes === "function" ? bytes : copy(bytes), from: from === undefined ? null : place(from) });
		},
		delay(to, ms) {
			if (!Number.isFinite(ms) || ms < 0) throw new TypeError("exchange: delay needs milliseconds");
			server(to).delay = ms;
		},
		/** Replies of exchanges that start from now on wait for `release`. A later hold of the same server takes the later ones. */
		hold(to) {
			const key = keyOf(place(to));
			const hold = { released: false, jobs: [], members: [] };
			holds.set(key, hold);
			return {
				release() {
					hold.released = true;
					if (holds.get(key) === hold) holds.delete(key);
					for (const travel of hold.jobs.splice(0)) travel();
				},
				count: () => (hold.released ? 0 : hold.members.filter((member) => member.ended === null).length)
			};
		}
	};
}
