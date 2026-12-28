/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/ask.mjs
 *	@Date: 2026-12-23T21:59:11-08:00 (1798091951)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:59:11-08:00 (1798091951)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview One question to one server, and one question to the servers of one cut. The only file that sends.
 *
 * Nothing leaves without `may`, which is asked right before every single exchange with the question that then goes out. There is
 * no second way to the network in here. Its `"loop"` says that the server is Digby itself.
 *
 * `watch` (watch.mjs) hears what becomes of the questions to configured servers, and `back` (back.mjs) every exchange that starts, so
 * that one which comes back to us ends.
 *
 * Calls that want the same exchange at the same moment share it (share.mjs). What an exchange says about its server is noted once, in
 * `learn`. Everything else belongs to a call and is done for each by itself. A silence is evidence only from a call that waited its
 * full time.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";
import { delegation, referral } from "./referral.mjs";
import { familyOf, idOf, isForwarder, isGlobal, onInternet } from "./servers.mjs";
import { createShare, shareKey } from "./share.mjs";

const HEADER = 12;
const isLetter = (octet) => (octet | 0x20) >= 0x61 && (octet | 0x20) <= 0x7a;

/** Does silence to a question of this type say something about a server or a zone? Only A (1) and PTR (12). */
const evidential = (type) => type === wire().constants.type().A || type === wire().constants.type().PTR;
/** Does silence count, against a server or a cut? Not for a configured one, and never for a shortened name. */
const silenceCounts = (internet, short, type) => internet && !short && evidential(type);

/** Are the letters of a question to this server mixed? `notes` is what has been noted about it. */
const mixes = (server, lower, notes) => onInternet(server) && !lower && notes.mix;
/** May the server be one that doesn't keep the case of letters? Not once it has answered a mixed question. */
const unproven = (notes) => !notes.mixed;
/** What an exchange may end with. Anything else is a fault of this host. */
const ENDS = new Set(["timeout", "unreachable", "limit", "closed", "read-only", "aborted", "held"]);

/** A decoded message that several calls read: nobody can change it. A byte array can't be frozen, and nothing writes into one. */
function sealed(value) {
	if (value === null || typeof value !== "object" || ArrayBuffer.isView(value)) return value;
	Object.values(value).forEach(sealed);
	return Object.freeze(value);
}

/** A rejection: `code` is one of the design's section 3.4. */
export const rejection = (code, message, more = {}) => Object.assign(new Error(`resolver: ${message}`), { code, ...more });

/** When a call ends that names no deadline. */
export const lastsUntil = (clock) => clock.now() + limits.call.time;

/**
 * Does a packet answer the question in `sent`? Never throws.
 * @param {unknown} data the packet that came
 * @param {unknown} sent the octets of the question that went out
 * @returns {"match"|"bare"|"case"|null} "match": the id, a response, opcode 0 and the question's octets as sent. "bare": no question
 *   section at all, with FORMERR or NOTIMP. "case": only the case of the name's letters differs. null: anything else.
 */
export function match(data, sent) {
	if (!(data instanceof Uint8Array) || !(sent instanceof Uint8Array) || data.length < HEADER || sent.length < HEADER) return null;
	if (data[0] !== sent[0] || data[1] !== sent[1]) return null;
	if ((data[2] & 0x80) === 0 || (data[2] & 0x78) !== 0) return null;
	const questions = data[4] * 256 + data[5];
	if (questions === 0) return (data[3] & 0x0f) === 1 || (data[3] & 0x0f) === 4 ? "bare" : null;
	if (questions !== 1) return null;
	let same = true;
	let at = HEADER;
	while (at < sent.length) {
		const length = sent[at];
		if (data[at] !== length) return null;
		at++;
		if (length === 0) break;
		for (const end = at + length; at < end; at++) {
			if (data[at] === sent[at]) continue;
			if (!isLetter(sent[at]) || (data[at] ^ sent[at]) !== 0x20) return null;
			same = false;
		}
	}
	// Type and class.
	for (const end = at + 4; at < end; at++) if (data[at] !== sent[at]) return null;
	return same ? "match" : "case";
}

/**
 * Is a packet taken as the reply? Its letters count only where this packet's were mixed here: elsewhere a difference in case says
 * nothing. A reply without a question is taken only where `bare` allows it.
 */
function taken(data, packet, mixed, bare) {
	const result = match(data, packet);
	return result === "match" || (result === "case" && !mixed) || (result === "bare" && bare);
}

/**
 * What came back, judged once against the packet that went out, for all who wait.
 * @returns {{ is: "other"|"crowded"|"unread"|"bare"|"read", message?: object, mismatched: number, elapsed: number }} "other": it
 *   answers another question. "crowded": too many packets were turned away before it. "unread": it can't be read. "bare": it is
 *   without the question. "read": it is a reply, and `message` is frozen
 */
function judged({ data, mismatched = 0, elapsed }, packet, mixed, bare) {
	const as = (is, message) => ({ is, message, mismatched, elapsed });
	if (!taken(data, packet, mixed, bare)) return as("other");
	if (mismatched > limits.exchange.mismatched) return as("crowded");
	let message;
	try {
		message = sealed(wire().decode(data));
	} catch {
		return as("unread");
	}
	return as(match(data, packet) === "bare" ? "bare" : "read", message);
}

/**
 * Set the case of the letters in the question's labels: at random, or all small. A length octet is never touched.
 * @returns {number} how many letters were mixed
 */
function recase(packet, random) {
	let letters = 0;
	let at = HEADER;
	while (packet[at] !== 0 && at < packet.length) {
		const end = at + 1 + packet[at];
		for (at++; at < end; at++) {
			if (!isLetter(packet[at])) continue;
			const upper = random !== null && random.int(2) === 1;
			packet[at] = upper ? packet[at] & ~0x20 : packet[at] | 0x20;
			if (random !== null) letters++;
		}
	}
	return letters;
}

/** Is `record` a DNAME that leads `name` elsewhere: one at a strict ancestor of it? */
export function redirects(record, name) {
	const { domain, constants } = wire();
	return record.type === constants.type().DNAME && domain.within(name, record.name) && !domain.equal(name, record.name);
}

/** What a NOERROR or NXDOMAIN reply is (design 4.4), "lame" when it is of no use from this server. */
function classify(message, question, zone, server) {
	const { domain, constants } = wire();
	const types = constants.type();
	const nxdomain = message.rcode === constants.rcode().NXDOMAIN;
	const answered = message.answers.some((record) => {
		// ANY is answered by whatever the name has.
		if (domain.equal(record.name, question.name) && (question.type === types.ANY || record.type === question.type || record.type === types.CNAME)) {
			return true;
		}
		return redirects(record, question.name);
	});
	const usable = nxdomain || !answered ? "negative" : "answer";
	// A forwarder has no zone: what it says is an answer, never a referral and never a sign that it is the wrong server.
	if (message.flags.aa || isForwarder(server)) return usable;
	if (!nxdomain && !answered) {
		// An old server answers a DS question with a referral to the zone itself: for DS the new cut has to lie above the name.
		const count = domain.count(question.name);
		const name = question.type === types.DS && count > 0 ? domain.last(question.name, count - 1) : question.name;
		if (referral(message, { name, zone }) !== null) return "referral";
		// A referral to the same cut, upwards or elsewhere.
		if (delegation(message).length > 0) return "lame";
	}
	// A small router as a stub target often doesn't say that the zone is its own.
	return onInternet(server) ? "lame" : usable;
}

/**
 * @param {object} options `exchange` is rummage's upstream exchange, `may(question, server, call)` decides whether a name may go to a
 *   server: only `true` is yes, `"loop"` that the server is ourselves. None of the three may be left out. `watch` and `back` may be.
 *   `notice(info, call)`, optional, hears every reply of a server of
 *   the internet before anything is noted from what it says: `false` or a throw drops the reply. It is asked once for each
 *   exchange, with the first call that waits, and what it says holds for every call that shares it.
 *   `told({ server, name, message })`, optional, hears what a global forwarder says to a client's question, once for each exchange.
 *
 * `gate`, optional, is `{ shut(family), held(family), settled(family, { deadline, signal }), unsent(family) }`: nothing goes to a
 * server of the internet of a shut family, `held` says whether a check holds the family, and `settled` resolves when none does any
 * more. `unsent`, optional, is the signal that is raised when the family is shut: it goes to the exchange, which then writes nothing
 * it hasn't written yet (docs/asking.md). Without `gate` no family is ever shut. The root's own question (a call begun with `through`)
 * is neither held nor barred by it.
 */
export function createAsk({ exchange, clock, random, servers, may, notice, gate, watch, back, told }) {
	if (typeof may !== "function") throw new TypeError("createAsk: may is needed");
	if (typeof exchange?.udp !== "function" || typeof exchange.tcp !== "function") throw new TypeError("createAsk: exchange is needed");
	if (typeof servers?.choose !== "function") throw new TypeError("createAsk: servers is needed");

	const share = createShare({ clock });

	/** One exchange with the place it holds, both let go in the same tick as its abort. */
	function send(signal, transport, options, release) {
		return new Promise((resolve, reject) => {
			const done = () => {
				release();
				signal.removeEventListener("abort", onAbort);
			};
			const onAbort = () => {
				done();
				reject(Object.assign(new Error("resolver: aborted"), { code: "aborted" }));
			};
			// Before the exchange's own listener, so that the place is free before anything else runs.
			signal.addEventListener("abort", onAbort, { once: true });
			const settle = (fn) => (value) => {
				done();
				fn(value);
			};
			try {
				exchange[transport]({ ...options, signal }).then(settle(resolve), settle(reject));
			} catch (err) {
				settle(reject)(err);
			}
		});
	}

	const aborted = () => rejection("timeout", "the call was aborted", { aborted: true });

	/**
	 * Why no server of this family may be asked for this call, or null. The one place that reads the setting and the gate, and it reads
	 * the gate each time: calls that already run stop too.
	 * @returns {"setting"|"shut"|null} `internet`: is it a server of the internet? Only those are barred by the gate
	 */
	function refusal(call, family, internet) {
		if (family === 6 && call.ipv6 === "off") return "setting";
		return gated(call, internet) && gate?.shut(family) === true ? "shut" : null;
	}
	/** Does the gate have a say about this call's question to such a server? */
	const gated = (call, internet) => internet && !call.through;
	/** For a question the gate has a say about: what is raised if its family is shut before it is written. Else undefined. */
	const unsentOf = (call, server) => (gated(call, onInternet(server)) ? gate?.unsent?.(familyOf(server.address)) : undefined);
	const why = (call, server) => refusal(call, familyOf(server.address), onInternet(server));
	/** May this server not be asked? A call without IPv6 asks no server that only has such an address. */
	const barred = (call, server) => why(call, server) !== null;
	/** May no server of the internet of this family be asked? */
	const bars = (call, family) => refusal(call, family, true) !== null;
	/** Is that because the family is shut, and not because of the setting? */
	const shuts = (call, family) => refusal(call, family, true) === "shut";

	/** How long the call has left. Throws once it is over. */
	function timeLeft(call) {
		if (call.signal?.aborted) throw aborted();
		const left = call.deadline - clock.now();
		if (left < limits.call.margin) throw rejection("timeout", "no time is left");
		return left;
	}

	/**
	 * The packet of one exchange, on its way. Always settles with what became of it. Nothing in it that lives as long as the exchange
	 * holds `call`, the one that began it: others may still wait when that one is long gone.
	 * @param {AbortSignal} signal the exchange's own
	 * @param {() => void} release the place it holds
	 */
	function launch(signal, release, heard, { question, server, entry, transport, flags, edns, lower, mix, bare, time }, call) {
		let packet;
		let mixed = false;
		try {
			packet = wire().encode({
				id: random.int(65536),
				flags,
				questions: [{ name: question.name, type: question.type, class: wire().constants.class().IN }],
				edns
			});
			if (lower) recase(packet, null);
			else if (mix) mixed = recase(packet, random) > 0;
		} catch (err) {
			release();
			throw err;
		}

		// What a call that leaves before the end has seen: the packets turned away so far, and whether one had other letters.
		heard.mismatched = 0;
		heard.caseSeen = false;
		const options = {
			entry,
			to: { address: server.address, port: server.port },
			data: packet,
			timeout: time
		};
		// Asked in the same step as the gate was: the family isn't shut now.
		const unsent = unsentOf(call, server);
		if (unsent !== undefined) options.unsent = unsent;
		if (transport === "udp") {
			options.match = (data) => {
				if (mixed && match(data, packet) === "case") heard.caseSeen = true;
				const answers = taken(data, packet, mixed, bare);
				if (!answers) heard.mismatched++;
				return answers;
			};
		}

		// Told to `back` before the packet goes, which may send a test name first. It can end the exchange.
		let looped = false;
		let over = null;
		let ending = signal;
		if (back !== undefined) {
			const loop = new AbortController();
			over = back.sent(
				packet,
				server,
				() => {
					looped = true;
					loop.abort();
				},
				call
			);
			ending = AbortSignal.any([signal, loop.signal]);
		}
		const became = (more) => ({ mixed, looped, ...more });
		return send(ending, transport, options, () => {
			release();
			over?.();
		}).then(
			(reply) => became(judged(reply, packet, mixed, bare)),
			// "held" is only true of a signal that was raised.
			(error) => became({ error, fault: !ENDS.has(error?.code) || (error.code === "held" && unsent?.aborted !== true) })
		);
	}

	/**
	 * What one exchange says about its server. The only place that notes it: share.mjs calls it once for each exchange, for the first
	 * call that is still there, before any call wakes up. Of a copy only that the server is there.
	 */
	function learn(call, server, value, asked) {
		const { looped, fault, is, message, elapsed } = value;
		// What a configured server said of which name, for its checks. Nothing of a copy's.
		const said = () => (is === "read" && asked !== null ? { name: asked.name, rcode: message.rcode } : undefined);
		if (looped) return;
		if (fault) servers.fault(call);
		if (is === undefined || is === "other") return;
		// It has been heard, whether or not the packet can be read: its silences are over.
		if (onInternet(server)) servers.replied(call, server);
		else watch?.spoke(call, server, said());
		// Nothing is judged of a copy's reply.
		if (is !== "read" || asked === null) return;
		// What a forwarder that takes every name says to a client: names of the house are noted from it (homes.mjs).
		if (told !== undefined && isGlobal(server) && !call.isolated && !call.ours) {
			try {
				told({ server, name: asked.name, message });
			} catch {
				// It ends nothing.
			}
		}
		// A reply that somebody else may have made: `foreign` is written for all who wait, and nothing more is noted from what it says.
		if (notice !== undefined && onInternet(server)) {
			try {
				const { rcode, flags } = message;
				value.foreign = notice({ server, ...asked, rcode, aa: flags.aa, ra: flags.ra, message }, call) === false;
			} catch {
				value.foreign = true;
			}
			if (value.foreign) return;
		}
		servers.good(call, server);
		servers.answered(call, server, elapsed);
	}

	/**
	 * One exchange, or why there was none. Rejections of the whole call are thrown.
	 * @returns {Promise<{ why?: string, clipped?: boolean, is?: string, message?: object, mixed?: boolean, mismatched: number,
	 *   caseSeen: boolean, elapsed?: number }>} `is` and `message` from {@link judged}
	 */
	async function once(call, question, server, how) {
		const { transport } = how;
		// A copy outlives its call: nobody waits for it, and it has a signal and a wait of its own.
		const own = how.copy ?? null;
		const signal = own ?? call.signal;
		if (own?.aborted) throw aborted();
		// A copy has a wait of its own: the call's signal and time say nothing about it.
		const left = own === null ? timeLeft(call) : 0;
		if (call.exchanges >= limits.call.exchanges) throw rejection("limit", "this question needs too many exchanges");
		const repeat = `${wire().domain.key(question.name)} ${question.type} ${idOf(server)} ${transport}`;
		const repeats = call.repeats.get(repeat) ?? 0;
		if (own === null && repeats >= limits.call.repeats) return { why: "repeats", mismatched: 0, caseSeen: false };

		// CD to a forwarder: it mustn't keep back what is checked here, nor what a client with CD asks for.
		const flags = { rd: isForwarder(server), cd: isForwarder(server) && (call.checking || call.unchecked === true) };
		const edns = how.edns ? { udpSize: how.size, version: 0, dnssecOk: call.checking, options: [] } : null;
		// Over TCP nobody can slip a reply in, so the case is left as it is.
		const mix = how.mix && transport === "udp";
		const bare = how.bare && transport === "udp";
		const letters = how.lower ? "lower" : mix ? "mixed" : "given";
		/** A configured server that is asked briefly and once: its silence sets off nothing. */
		const brief = servers.brief(server);
		const sentBefore = how.sent;
		const full = own !== null ? limits.probe.wait : (call.wait ?? servers.wait(call, server, transport));
		const time = own !== null ? full : Math.min(full, left);

		let admitted = false;
		/** Gives back the trial of a server that has rested, if this call took it. */
		let unclaim;
		/**
		 * Does this call wait as long as the server is due? Else, if nothing comes, that says nothing about the server: no trial is taken
		 * and no silence is noted.
		 */
		let patient = false;
		/** What this call needs before its question goes out or joins one that is out. */
		const gate = ({ sends, whole }) => {
			const release = sends ? servers.place(server) : undefined;
			if (release === null) return { stop: "limit" };
			let verdict = false;
			try {
				const name = how.lower ? question.name.toLowerCase() : question.name;
				verdict = may({ name, type: question.type }, server, call);
			} catch {
				verdict = false;
			}
			if (verdict !== true || signal?.aborted) {
				release?.();
				if (signal?.aborted) throw aborted();
				return { stop: verdict === "loop" ? "loop" : "may" };
			}
			call.exchanges++;
			how.sent = true;
			if (own === null) call.repeats.set(repeat, repeats + 1);
			admitted = true;
			patient = whole && time >= full;
			// The trial of a server that has rested goes to a call whose silence would end it, whether it sends the question or joins it.
			if (transport === "udp" && patient && how.counted) unclaim = servers.claim(call, server, time);
			return { release };
		};
		const entry = onInternet(server) ? "recursion" : server.port === 53 ? "forward" : "forward.any";
		const key = shareKey(call, server, {
			entry,
			transport,
			name: question.name,
			type: question.type,
			...flags,
			edns,
			letters,
			cut: how.cut,
			copy: own !== null
		});
		const pending = share.run({
			key,
			signal,
			time,
			gate,
			start(ending, release, heard) {
				const sent = { question, server, entry, transport, flags, edns, lower: how.lower, mix, bare, time };
				return launch(ending, release, heard, sent, call);
			},
			learn: (value) => learn(call, server, value, own !== null ? null : { name: question.name, type: question.type, cut: how.cut })
		});
		// A check and a test name of ours aren't a client's question, and `watch.passed` has seen to a copy.
		const seen = admitted && own === null && !call.ours && !onInternet(server) ? (watch?.asked(call, server) ?? null) : null;

		const out = await pending;
		if (out.stop !== undefined) return { why: out.stop, mismatched: 0, caseSeen: false };
		const { mixed, looped, fault, is, message, foreign, mismatched, elapsed, error = out.error } = out.value ?? {};
		const { caseSeen = false, mismatched: turnedAway = 0 } = out.heard;
		const toward = { why: "loop", mismatched: 0, caseSeen: false };
		if (is === undefined) {
			if (looped && !signal?.aborted) return toward;
			switch (fault ? "fault" : error?.code) {
				case "timeout": {
					// Another call's exchange ended before this call's time: that was no try of its own.
					if (!out.whole) call.repeats.set(repeat, call.repeats.get(repeat) - 1);
					// Its full wait has passed over UDP and no packet came.
					const others = error.mismatched ?? turnedAway;
					if (seen !== null && !brief && patient && transport === "udp" && others === 0) watch.silent(call, server, seen, question.name);
					return { why: "timeout", clipped: !patient, mismatched: others, caseSeen, mixed };
				}
				case "held":
					// Its family was shut before the first byte: nothing was asked, so nothing is counted and nothing is known of the server.
					call.exchanges--;
					if (own === null) call.repeats.set(repeat, call.repeats.get(repeat) - 1);
					how.sent = sentBefore;
					unclaim?.();
					return { why: "held", mismatched: 0, caseSeen };
				case "unreachable":
				case "limit":
				case "closed":
					return { why: error.code, mismatched: 0, caseSeen };
				case "read-only":
					throw rejection("read-only", "the exchange is read-only", {
						to: { address: server.address, port: server.port, transport }
					});
				case "aborted":
					throw aborted();
				default:
					if (fault) throw rejection("failed", "an exchange failed for a reason of this host");
					// The packet was never on its way: what was thrown is handed on.
					throw error;
			}
		}
		if (signal?.aborted) throw aborted();
		if (looped) return toward;
		return { is, message, foreign, mixed, mismatched, caseSeen, elapsed };
	}

	/**
	 * One question to one server, with what that takes: TCP after TC, mismatches or a changed case, once without EDNS, once in lower
	 * case before an unsigned NXDOMAIN.
	 * @returns {Promise<{ reply: object } | { next: string, clipped?: true, shut?: true }>} clipped: a timeout after less than the
	 *   server's own wait. shut: nothing went out because the server's family is shut
	 */
	async function one(call, options, heard = {}) {
		const { name, type, server, cut, short = false, lower = false, transport = "udp", size = limits.edns.size, closed } = options;
		if (transport !== "udp" && transport !== "tcp") throw new TypeError("ask: transport is udp or tcp");
		if (size !== limits.edns.size && size !== limits.edns.large) throw new TypeError("ask: size is edns.size or edns.large");

		const rcodes = wire().constants.rcode();
		const rrsig = wire().constants.type().RRSIG;
		const question = { name, type };
		const cutKey = wire().domain.key(cut);
		const known = servers.notes(call, server);
		const internet = onInternet(server);
		/** A server found of no use for this cut: it is asked last there. */
		const unfit = () => {
			if (internet && !short) servers.lame.note(call, server, cutKey);
		};
		// A name server noted as not keeping case is asked in lower case, whatever case the name came in.
		const small = lower || (internet && !known.mix);
		const how = { transport, size, lower: small, edns: known.edns, mix: mixes(server, lower, known), bare: known.edns, cut };
		// Only such a question counts towards "down": many servers drop other types.
		how.counted = silenceCounts(internet, short, type);
		// What is learnt on the way, noted only once the server has given a usable reply.
		let formerr = false;
		let changed = false;
		let nxdomain = false;

		for (;;) {
			// Before every packet. While the family is checked, the packet waits, and again if the family is held once more by the time
			// this wakes up. From the last look at the gate to the packet there is no await, so that nothing changes in between.
			if (gated(call, internet)) {
				const family = familyOf(server.address);
				while (gate?.held(family) === true) {
					await gate.settled(family, { deadline: call.deadline, signal: call.signal });
					// The time or the signal ended the wait: nothing was sent and nothing is noted.
					timeLeft(call);
				}
			}
			// The question this one belongs to is over: it has nothing more to send.
			if (closed?.()) return { next: "off" };
			const refused = why(call, server);
			if (refused !== null) return refused === "shut" ? { next: "off", shut: true } : { next: "off" };
			const out = await once(call, question, server, how);
			if (how.sent) heard.sent = true;
			const udp = how.transport === "udp";

			if (out.why !== undefined) {
				// Nothing was asked: it is a new question again, and the gate above says what becomes of it now.
				if (out.why === "held") continue;
				if (out.why === "timeout" && udp && out.mismatched > 0) {
					changed = out.caseSeen && out.mismatched <= limits.exchange.mismatched;
					how.transport = "tcp";
					continue;
				}
				// Not waited for long enough: not silent, not the family, and nothing against its cut.
				if (out.why === "timeout" && out.clipped) return { next: "timeout", clipped: true };
				/** Silent over UDP, with the full wait. TCP may simply be blocked. */
				const silent = out.why === "timeout" && udp;
				if (silent) heard.quiet = true;
				if (out.why === "unreachable") heard.unreachable = true;
				// What this call saw. A shortened name's silence puts the server last and doubles no wait: the full name needs the time.
				if (out.why === "timeout") {
					const id = idOf(server);
					call.silent.set(id, (call.silent.get(id) ?? 0) + (short ? 0 : 1));
					if (silent && how.counted) servers.silent(call, server, wire().domain.key(name));
				}
				if (!short && (silent || out.why === "unreachable")) servers.families.failed(call, server);
				return out.why === "timeout" && !udp ? { next: "timeout", tcp: true } : { next: out.why };
			}

			// Over TCP the exchange hands on whatever came: a packet that answers another question is not heard.
			if (out.is === "other") return { next: "bad" };
			// The server has been heard, whether or not the packet can be read: the cut is not silent.
			heard.spoke = true;
			heard.reasons?.delete("timeout");
			if (internet) servers.failed.drop(call, cutKey, heard.origin ?? server.origin);
			if (out.is === "crowded") {
				changed = false;
				how.transport = "tcp";
				continue;
			}
			if (out.is === "unread") return { next: "bad" };
			if (out.is === "bare") {
				// Without the question it may be a forger's: one more try without EDNS, and nothing is noted.
				if (!how.edns) return { next: "bad" };
				how.edns = false;
				how.bare = false;
				continue;
			}
			if (out.foreign) return { next: "foreign" };

			const { message } = out;
			if (!short) servers.families.answered(call, server);

			if (message.flags.tc) {
				if (!udp) return { next: "bad" };
				how.transport = "tcp";
				continue;
			}
			if (how.edns && [rcodes.FORMERR, rcodes.NOTIMP, rcodes.BADVERS].includes(message.rcode)) {
				formerr = true;
				how.edns = false;
				how.bare = false;
				continue;
			}
			if (message.rcode !== rcodes.NOERROR && message.rcode !== rcodes.NXDOMAIN) {
				unfit();
				return { next: message.rcode === rcodes.REFUSED ? "refused" : message.rcode === rcodes.FORMERR ? "formerr" : "rcode" };
			}
			const kind = classify(message, question, cut, server);
			if (kind === "lame") {
				unfit();
				return { next: "lame" };
			}
			const unsigned = !message.authorities.some((record) => record.type === rrsig);
			if (message.rcode === rcodes.NXDOMAIN && unsigned && out.mixed && unproven(known)) {
				nxdomain = true;
				how.mix = false;
				how.lower = true;
				continue;
			}

			const positive = message.rcode === rcodes.NOERROR;
			// Not for a forwarder, and not for a server that has spoken EDNS before: there the FORMERR was about the question.
			if (formerr && internet && !known.extended) servers.note(call, server, "edns");
			if (internet && how.edns && message.edns !== null) servers.extended(call, server);
			servers.lame.drop(call, server, cutKey);
			if ((changed && !udp) || (nxdomain && positive)) servers.note(call, server, "case");
			if (out.mixed && positive) servers.mixed(call, server);
			return {
				reply: {
					rcode: message.rcode,
					aa: message.flags.aa,
					ra: message.flags.ra,
					kind,
					message,
					transport: how.transport,
					elapsed: out.elapsed
				}
			};
		}
	}

	/**
	 * A client's question once more, to a configured server that is down. Its reply is used by nobody and kept by nobody: all it
	 * can show is that the server is there. It counts in the call's exchanges, and ends with `signal`, not with the call.
	 */
	async function copy(call, { name, type, server }, signal) {
		const { edns } = servers.notes(call, server);
		const how = { transport: "udp", size: limits.edns.size, lower: false, edns, mix: false, bare: edns, counted: false, copy: signal };
		await once(call, { name, type }, server, how);
	}

	/** The code for a cut whose servers are used up, from what happened to each (rule 20 of the slice). */
	function used(reasons) {
		const only = (set, why) => set.size === 1 && set.has(why);
		// There never was a server.
		if (reasons.length === 0) return "address";
		if (reasons.some((set) => only(set, "limit"))) return "busy";
		if (reasons.some((set) => set.has("timeout") || set.has("clipped") || set.has("tcp"))) return "timeout";
		if (reasons.every((set) => only(set, "unreachable"))) return "unreachable";
		// No server may be asked. Where one of them is Digby itself, that is the reason told.
		if (reasons.every((set) => only(set, "off") || (set.size > 0 && [...set].every((why) => why === "may" || why === "loop")))) {
			return reasons.some((set) => set.has("loop")) ? "loop" : "address";
		}
		return "failed";
	}

	/**
	 * One question to the servers of one cut, until one gives a usable reply.
	 *
	 * With `short` (a shortened name) each server is asked once, but for the one asked again beside a lookup.
	 * `accept(reply, server, zone)` returning false makes a reply of no use; a throw of it ends the question.
	 * `more` returns further servers, null when there are none, or false when there may be some that it did not get: then the question shows nothing against the cut. It is called each time every server has had its one
	 * try. `origin` is the cut's own: left out it is that of the list, and with an empty list it is needed. A
	 * pause of the cut is read and noted only when every server's origin is that one.
	 * With `again` this server's reply was of no use: it is left out while another usable one is there that isn't down, and else it is
	 * asked once more, over TCP.
	 *
	 * `more` is given `{ waits, closed }`: it calls `waits` before it waits for a lookup, and takes nothing for this question once `closed`
	 * says so. Then a server that has had one try and no reply gets its second one beside the lookup, once for the question: a lost
	 * packet doesn't wait for a lookup that hangs. The first reply of either wins, and the other isn't waited for.
	 * @returns {Promise<{ reply: object, server: object }>}
	 */
	async function cut(call, { name, type, list, cut: zone, short = false, signed = false, accept, more = null, origin: own, again }) {
		if (call.signal?.aborted) throw aborted();
		if (list.length === 0 && more === null) throw rejection("address", "there is no server to ask");
		const cutKey = wire().domain.key(zone);
		const origin = own ?? origins.fact(...list.map((server) => server.origin));
		/** A shortened name goes to each address once, however many names lead there. */
		const twin = (server, among) => short && among.some((each) => idOf(each) === idOf(server));
		/** `more` left servers out, or one was left out because its family is shut. */
		let left = false;
		/**
		 * For each family the addresses that gave this question a foreign reply. Whoever answers in place of the root does so for each
		 * of its addresses, so after `prime.signs` of one family the question goes to no further server of it.
		 */
		const foreign = new Map();
		const over = (server) => onInternet(server) && (foreign.get(familyOf(server.address))?.size ?? 0) >= limits.prime.signs;
		/** May the question go to this server? One left out because its family is shut shows nothing against the cut. */
		function allowed(server) {
			const refused = why(call, server);
			if (refused === "shut") left = true;
			return refused === null && !over(server);
		}
		/** The server of `again`, held back until nothing else is left. */
		let shelved = null;
		let retried = null;
		const shunned = (server) => {
			if (again === undefined || idOf(server) !== idOf(again.server)) return false;
			shelved = server;
			return true;
		};
		const usable = list
			.filter(allowed)
			.filter((server) => !shunned(server))
			.filter((server, i, every) => !twin(server, every.slice(0, i)));
		if (usable.length === 0 && shelved === null && more === null) throw rejection("address", "no server has a usable address");
		/** Every server of the question, those of `more` included. */
		const all = [...list];
		const agreed = () => all.every((server) => server.origin === origin);
		// A configured server has no zone that could fail.
		const internet = list.every(onInternet);
		if (internet && agreed() && !servers.failed.enter(call, cutKey, origin, evidential(type))) {
			throw rejection("timeout", `the servers of ${zone} stayed silent a short while ago`, { unsent: true });
		}

		/** What happened to a server. A reply from it drops the cut's note under `origin`: under none, when a server differs. */
		const blank = () => ({
			reasons: new Set(),
			get origin() {
				return agreed() ? origin : "none";
			}
		});
		const seen = new Map(usable.map((server) => [server, blank()]));
		/** The servers that got a question with mixed case. */
		const asked = new Set();
		const pool = [...usable];
		const tries = new Map();
		/** `more`, until it has said null or false. */
		let further = more;

		/** A server that came later takes part like the others. */
		function join(server) {
			all.push(server);
			if (!allowed(server) || shunned(server) || twin(server, usable)) return;
			seen.set(server, blank());
			usable.push(server);
			pool.push(server);
		}

		/** The first reply that is taken, `{ reply, server }`: it ends the question. */
		let won = null;
		/** The question is over, with a reply or without. */
		let finished = false;
		/** What is still out for it then counts no more, and sends nothing more. */
		const closed = () => finished || won !== null;
		/** The second question that went beside a lookup, while it may still be out, and the server it went to. */
		let beside = null;
		let asking = null;
		let seconded = false;
		/** Those that got a shortened name and sent nothing: they have left the pool, and may still get that second question. */
		const unheard = [];

		async function put(server, lower) {
			if (mixes(server, lower, servers.notes(call, server))) asked.add(server);
			const facts = seen.get(server);
			const brief = servers.brief(server);
			const transport = server === retried ? "tcp" : "udp";
			const out = await one(call, { name, type, server, cut: zone, short, lower, transport, closed }, facts);
			// Another reply was first: this one is shown to nobody.
			if (closed()) return null;
			if (out.reply !== undefined) {
				if (accept === undefined || accept(out.reply, server, zone) !== false) {
					won = { reply: out.reply, server };
					return out.reply;
				}
				facts.reasons.add("failed");
				if (pool.includes(server)) pool.splice(pool.indexOf(server), 1);
				return null;
			}
			if (out.shut) left = true;
			if (out.next === "foreign" && onInternet(server)) {
				const family = familyOf(server.address);
				foreign.set(family, (foreign.get(family) ?? new Set()).add(server.address.toLowerCase()));
				for (let i = pool.length - 1; i >= 0; i--) if (over(pool[i])) pool.splice(i, 1);
			}
			// A repeat that was not allowed says nothing new, but for a server that stayed silent the call ends as timed out.
			if (out.next !== "repeats") facts.reasons.add(out.clipped ? "clipped" : out.tcp ? "tcp" : out.next);
			else if (!facts.spoke && call.silent.has(idOf(server))) facts.reasons.add("clipped");
			// A server that is asked briefly, before or after this, is asked once.
			const missed = out.next === "timeout" && !brief && !servers.brief(server);
			if (missed && short) unheard.push(server);
			if ((short || !missed) && pool.includes(server)) pool.splice(pool.indexOf(server), 1);
			return null;
		}

		/** The next try of one of these servers. */
		function chosen(among) {
			const server = servers.choose(call, among, tries, signed, cutKey);
			tries.set(server, (tries.get(server) ?? 0) + 1);
			return server;
		}

		/** A lookup is waited for: a server with one try and no reply gets its second one now. */
		function waits() {
			if (seconded || closed()) return;
			const waiting = short ? unheard : pool;
			const due = waiting.filter((server) => tries.get(server) === 1 && !servers.unwell(call, server) && !over(server));
			if (due.length === 0) return;
			seconded = true;
			asking = chosen(due);
			beside = put(asking, false);
			// It may fail when nobody looks any more. Who waits for it sees the failure all the same.
			beside.catch(() => {});
		}

		/** Waits for `job`, and no longer than until the second question has its reply, which `won` then holds. */
		function first(job) {
			return beside === null ? job : Promise.race([job, beside.then((reply) => (reply === null ? job : null))]);
		}

		/** Before the question is given up: in lower case to those that refused, then to silent ones. */
		async function lowercase() {
			const last = (server) => [...seen.get(server).reasons];
			const refused = usable.filter((server) => last(server).some((why) => why === "refused" || why === "formerr"));
			const silent = usable.filter((server) => !refused.includes(server) && last(server).includes("timeout"));
			for (const server of [...refused, ...silent].filter((each) => asked.has(each)).slice(0, limits.health.lower)) {
				if (over(server)) continue;
				const reply = await put(server, true);
				if (reply === null) continue;
				if (unproven(servers.notes(call, server))) servers.note(call, server, "case");
				return { reply, server };
			}
			return null;
		}

		/**
		 * Does this call show that the cut is silent? Every server was asked, none sent anything, each was silent after its full wait
		 * or unreachable, and one at least was silent. Not while further servers may still come.
		 */
		const evidence = () => {
			// A server that replied and is asked `again` isn't silent, and the cut neither.
			if (!silenceCounts(internet, short, type) || further !== null || left || again !== undefined || !agreed()) return;
			const each = [...seen.values()];
			if (each.every((facts) => !facts.spoke && (facts.quiet || facts.unreachable)) && each.some((facts) => facts.quiet)) {
				servers.failed.note(call, cutKey, origin, wire().domain.key(name));
			}
		};

		/** A question that never left, to any server, says nothing about them: its rejection is marked. */
		const marked = (err) => {
			if (err instanceof Error && [...seen.values()].every((facts) => !facts.sent)) err.unsent = true;
			return err;
		};

		let lowered = false;
		/** Nothing further is due to a server: it was asked, or it is down and passed over. */
		const done = (server) => tries.has(server) || servers.down(server);
		try {
			for (;;) {
				if (further !== null && pool.every(done)) {
					const found = await first(further({ waits, closed }));
					if (won !== null) return won;
					if (call.signal?.aborted) throw aborted();
					if (found === null || found === false) {
						further = null;
						if (found === false) left = true;
					} else for (const server of found) join(server);
					continue;
				}
				// A server isn't asked twice at the same moment, nor is its address under another name.
				const free = beside === null ? pool : pool.filter((server) => idOf(server) !== idOf(asking));
				// Nothing else is left to do before the second question is through.
				if (beside !== null && free.every(done)) {
					await beside;
					beside = null;
					if (won !== null) return won;
					continue;
				}
				// A shortened name gets no second round. When all are down, none has been asked yet.
				if (!lowered && !short && tries.size > 0 && pool.every(done)) {
					lowered = true;
					const found = await lowercase();
					if (found !== null) return found;
				}
				// The server of `again` comes back when no other is left, or only one that is down.
				if (shelved !== null && retried === null && pool.every((server) => servers.down(server))) {
					retried = shelved;
					seen.set(shelved, blank());
					pool.push(shelved);
				}
				if (pool.length === 0) break;
				const server = chosen(free);
				if (watch !== undefined) {
					for (const other of pool) if (servers.down(other)) watch.passed(call, other, { name, type });
				}
				await first(put(server, false));
				if (won !== null) return won;
			}
		} catch (err) {
			// An aborted call is over: it gives its trials back at once.
			if (err.aborted) servers.failed.release(call);
			else evidence();
			throw marked(err);
		} finally {
			finished = true;
		}
		evidence();
		throw marked(rejection(used([...seen.values()].map((facts) => facts.reasons)), `no server of ${zone} gave a usable reply`));
	}

	return Object.freeze({
		/**
		 * @param {object} options `lan` only true is inside; `deadline` on clock.now(); `checking` sets DO; `unchecked`: the client set CD; `timeout` is the setting;
		 *   `through` only true for the root's own question `. NS`; `upkeep`: Digby's own round, not a client's use of a server;
		 *   `blank`: what the memory holds about names and zones isn't for this call (store.mjs). What is known about servers is.
		 */
		begin({ lan, isolated, checking, unchecked, deadline, signal, timeout, ipv6 = "auto", through, ours, upkeep, wait, blank } = {}) {
			const alone = Boolean(isolated);
			return {
				lan: lan === true,
				isolated: alone,
				checking: checking === true,
				// The client set CD.
				...(unchecked === true && { unchecked: true }),
				deadline: deadline ?? lastsUntil(clock),
				signal: signal ?? null,
				timeout: timeout ?? limits.wait.most,
				ipv6,
				through: through === true,
				ranks: servers.families.ranks({ isolated: alone, ipv6 }),
				exchanges: 0,
				repeats: new Map(),
				/** For each server that stayed silent in this call: how many of its silences double the wait. */
				silent: new Map(),
				/** The trials of resting cuts this call holds. */
				trials: new Map(),
				// A check or a test name of ours, and the wait it has in place of the server's.
				...(ours === true && { ours: true }),
				...(upkeep === true && { upkeep: true }),
				...(blank === true && { blank: true }),
				...(wait !== undefined && { wait })
			};
		},
		/**
		 * The call is over. The caller calls this in a `finally`: it gives back the trials the call still holds. Calling it twice, or
		 * for a call that holds none, does nothing.
		 */
		end(call) {
			servers.failed.release(call);
		},
		one: (call, options) => one(call, options),
		cut,
		barred,
		bars,
		shuts,
		copy
	});
}
