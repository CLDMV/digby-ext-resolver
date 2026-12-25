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
 * no second way to the network in here.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import * as origins from "./origin.mjs";
import { delegation, referral } from "./referral.mjs";
import { familyOf, idOf, isForwarder, onInternet } from "./servers.mjs";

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
 *   server: only `true` is yes. None of the three may be left out. `notice(info, call)`, optional, hears every reply of a server of
 *   the internet before anything is noted from what it says: `false` or a throw drops the reply.
 *
 * `gate`, optional, is `{ shut(family), held(family), settled(family, { deadline, signal }) }`: nothing goes to a server of the
 * internet of a shut family, `held` says whether a check holds the family, and `settled` resolves when none does any more. Without it no family is ever shut. The root's own question
 * (a call begun with `through`) is neither held nor barred by it.
 */
export function createAsk({ exchange, clock, random, servers, may, notice, gate }) {
	if (typeof may !== "function") throw new TypeError("createAsk: may is needed");
	if (typeof exchange?.udp !== "function" || typeof exchange.tcp !== "function") throw new TypeError("createAsk: exchange is needed");
	if (typeof servers?.choose !== "function") throw new TypeError("createAsk: servers is needed");

	/** One exchange with the place it holds, both let go in the same tick as the call's abort. */
	function send(call, transport, options, release) {
		return new Promise((resolve, reject) => {
			const done = () => {
				release();
				call.signal?.removeEventListener("abort", onAbort);
			};
			const onAbort = () => {
				done();
				reject(Object.assign(new Error("resolver: aborted"), { code: "aborted" }));
			};
			// Before the exchange's own listener, so that the place is free before anything else runs.
			call.signal?.addEventListener("abort", onAbort, { once: true });
			const settle = (fn) => (value) => {
				done();
				fn(value);
			};
			try {
				exchange[transport](call.signal === null ? options : { ...options, signal: call.signal }).then(settle(resolve), settle(reject));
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
		return internet && !call.through && gate?.shut(family) === true ? "shut" : null;
	}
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
	 * One exchange, or why there was none. Rejections of the whole call are thrown.
	 * @returns {Promise<{ why?: string, clipped?: boolean, data?: Uint8Array, packet?: Uint8Array, mixed?: boolean, mismatched: number,
	 *   caseSeen: boolean, elapsed?: number }>}
	 */
	async function once(call, question, server, how) {
		const { transport } = how;
		const left = timeLeft(call);
		if (call.exchanges >= limits.call.exchanges) throw rejection("limit", "this question needs too many exchanges");
		const repeat = `${wire().domain.key(question.name)} ${question.type} ${idOf(server)} ${transport}`;
		const repeats = call.repeats.get(repeat) ?? 0;
		if (repeats >= limits.call.repeats) return { why: "repeats", mismatched: 0, caseSeen: false };

		const packet = wire().encode({
			id: random.int(65536),
			flags: { rd: isForwarder(server), cd: isForwarder(server) && call.checking },
			questions: [{ name: question.name, type: question.type, class: wire().constants.class().IN }],
			edns: how.edns ? { udpSize: how.size, version: 0, dnssecOk: call.checking, options: [] } : null
		});
		// Over TCP nobody can slip a reply in, so the case is left as it is.
		const mix = how.mix && transport === "udp";
		let mixed = false;
		if (how.lower) recase(packet, null);
		else if (mix) mixed = recase(packet, random) > 0;

		const release = servers.place(server);
		if (release === null) return { why: "limit", mismatched: 0, caseSeen: false };
		let allowed = false;
		try {
			const name = how.lower ? question.name.toLowerCase() : question.name;
			allowed = may({ name, type: question.type }, server, call) === true;
		} catch {
			allowed = false;
		}
		if (!allowed || call.signal?.aborted) {
			release();
			if (call.signal?.aborted) throw aborted();
			return { why: "may", mismatched: 0, caseSeen: false };
		}

		call.exchanges++;
		how.sent = true;
		call.repeats.set(repeat, repeats + 1);
		const full = servers.wait(call, server, transport);
		const time = Math.min(full, left);
		// Less than the server would have had: if nothing comes, that says nothing about it.
		const clipped = time < full;
		if (transport === "udp" && !clipped && how.counted) servers.claim(call, server, time);

		let caseSeen = false;
		const options = {
			entry: onInternet(server) ? "recursion" : server.port === 53 ? "forward" : "forward.any",
			to: { address: server.address, port: server.port },
			data: packet,
			timeout: time
		};
		if (transport === "udp") {
			options.match = (data) => {
				if (mixed && match(data, packet) === "case") caseSeen = true;
				return taken(data, packet, mixed, how.bare);
			};
		}

		let reply;
		try {
			reply = await send(call, transport, options, release);
		} catch (err) {
			switch (err?.code) {
				case "timeout":
					return { why: "timeout", clipped, mismatched: err.mismatched ?? 0, caseSeen, mixed };
				case "unreachable":
				case "limit":
				case "closed":
					return { why: err.code, mismatched: 0, caseSeen };
				case "read-only":
					throw rejection("read-only", "the exchange is read-only", {
						to: { address: server.address, port: server.port, transport }
					});
				case "aborted":
					throw aborted();
				default:
					servers.fault(call);
					throw rejection("failed", "an exchange failed for a reason of this host");
			}
		}
		if (call.signal?.aborted) throw aborted();
		return { data: reply.data, packet, mixed, mismatched: reply.mismatched ?? 0, caseSeen, elapsed: reply.elapsed };
	}

	/**
	 * One question to one server, with what that takes: TCP after TC, mismatches or a changed case, once without EDNS, once in lower
	 * case before an unsigned NXDOMAIN.
	 * @returns {Promise<{ reply: object } | { next: string, clipped?: true, shut?: true }>} clipped: a timeout after less than the
	 *   server's own wait. shut: nothing went out because the server's family is shut
	 */
	async function one(call, { name, type, server, cut, short = false, lower = false, transport = "udp", size = limits.edns.size }, heard = {}) {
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
		const how = { transport, size, lower: small, edns: known.edns, mix: mixes(server, lower, known), bare: known.edns };
		// Only such a question counts towards "down": many servers drop other types.
		how.counted = silenceCounts(internet, short, type);
		// What is learnt on the way, noted only once the server has given a usable reply.
		let formerr = false;
		let changed = false;
		let nxdomain = false;

		for (;;) {
			// Before every packet. While the family is checked, the packet waits, and again if the family is held once more by the time
			// this wakes up. From the last look at the gate to the packet there is no await, so that nothing changes in between.
			if (internet && !call.through) {
				const family = familyOf(server.address);
				while (gate?.held(family) === true) {
					await gate.settled(family, { deadline: call.deadline, signal: call.signal });
					// The time or the signal ended the wait: nothing was sent and nothing is noted.
					timeLeft(call);
				}
			}
			const refused = why(call, server);
			if (refused !== null) return refused === "shut" ? { next: "off", shut: true } : { next: "off" };
			const out = await once(call, question, server, how);
			if (how.sent) heard.sent = true;
			const udp = how.transport === "udp";

			if (out.why !== undefined) {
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
			if (!taken(out.data, out.packet, out.mixed, udp && how.bare)) return { next: "bad" };
			// The server has been heard, whether or not the packet can be read: its silences are over and the cut is not silent.
			heard.spoke = true;
			heard.reasons?.delete("timeout");
			if (internet) servers.replied(call, server);
			if (internet) servers.failed.drop(call, cutKey, heard.origin ?? server.origin);
			if (out.mismatched > limits.exchange.mismatched) {
				changed = false;
				how.transport = "tcp";
				continue;
			}
			let message;
			try {
				message = wire().decode(out.data);
			} catch {
				return { next: "bad" };
			}
			if (match(out.data, out.packet) === "bare") {
				// Without the question it may be a forger's: one more try without EDNS, and nothing is noted.
				if (!how.edns) return { next: "bad" };
				how.edns = false;
				how.bare = false;
				continue;
			}
			// A reply that somebody else may have made is dropped before anything is noted from what it says.
			if (internet && notice !== undefined) {
				let take;
				try {
					const { rcode, flags } = message;
					take = notice({ server, name, type, cut, rcode, aa: flags.aa, ra: flags.ra, message }, call) !== false;
				} catch {
					take = false;
				}
				if (!take) return { next: "foreign" };
			}

			servers.good(call, server);
			servers.answered(call, server, out.elapsed);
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

	/** The code for a cut whose servers are used up, from what happened to each (rule 20 of the slice). */
	function used(reasons) {
		const only = (set, why) => set.size === 1 && set.has(why);
		// There never was a server.
		if (reasons.length === 0) return "address";
		if (reasons.some((set) => only(set, "limit"))) return "busy";
		if (reasons.some((set) => set.has("timeout") || set.has("clipped") || set.has("tcp"))) return "timeout";
		if (reasons.every((set) => only(set, "unreachable"))) return "unreachable";
		if (reasons.every((set) => only(set, "may") || only(set, "off"))) return "address";
		return "failed";
	}

	/**
	 * One question to the servers of one cut, until one gives a usable reply.
	 *
	 * With `short` (a shortened name) each server is asked once. `accept(reply, server, zone)` returning false makes a reply of no use; a
	 * throw of it ends the question. `more` returns further servers, null when there are none, or false when there may be some
	 * that it did not get: then the question shows nothing against the cut. It is called each time every server has had its one
	 * try. `origin` is the cut's own: left out it is that of the list, and with an empty list it is needed. A
	 * pause of the cut is read and noted only when every server's origin is that one.
	 * With `again` this server's reply was of no use: it is left out while another usable one is there, and when none is left it is
	 * asked once more, over TCP.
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

		async function put(server, lower) {
			if (mixes(server, lower, servers.notes(call, server))) asked.add(server);
			const facts = seen.get(server);
			const out = await one(call, { name, type, server, cut: zone, short, lower, transport: server === retried ? "tcp" : "udp" }, facts);
			if (out.reply !== undefined) {
				if (accept === undefined || accept(out.reply, server, zone) !== false) return out.reply;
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
			if ((short || out.next !== "timeout") && pool.includes(server)) pool.splice(pool.indexOf(server), 1);
			return null;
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
		try {
			for (;;) {
				if (further !== null && pool.every((server) => tries.has(server))) {
					const found = await further();
					if (call.signal?.aborted) throw aborted();
					if (found === null || found === false) {
						further = null;
						if (found === false) left = true;
					} else for (const server of found) join(server);
					continue;
				}
				// A shortened name gets no second round.
				if (!lowered && !short && pool.every((server) => tries.has(server))) {
					lowered = true;
					const found = await lowercase();
					if (found !== null) return found;
				}
				if (pool.length === 0) {
					if (shelved === null || retried !== null) break;
					retried = shelved;
					seen.set(shelved, blank());
					pool.push(shelved);
				}
				const server = servers.choose(call, pool, tries, signed, cutKey);
				tries.set(server, (tries.get(server) ?? 0) + 1);
				const reply = await put(server, false);
				if (reply !== null) return { reply, server };
			}
		} catch (err) {
			// An aborted call is over: it gives its trials back at once.
			if (err.aborted) servers.failed.release(call);
			else evidence();
			throw marked(err);
		}
		evidence();
		throw marked(rejection(used([...seen.values()].map((facts) => facts.reasons)), `no server of ${zone} gave a usable reply`));
	}

	return Object.freeze({
		/**
		 * @param {object} options `lan` only true is inside; `deadline` on clock.now(); `checking` sets DO; `timeout` is the setting;
		 *   `through` only true for the root's own question `. NS`.
		 */
		begin({ lan, isolated, checking, deadline, signal, timeout, ipv6 = "auto", through } = {}) {
			const alone = Boolean(isolated);
			return {
				lan: lan === true,
				isolated: alone,
				checking: checking === true,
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
				trials: new Map()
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
		shuts
	});
}
