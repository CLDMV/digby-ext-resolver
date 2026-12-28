/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/servers.mjs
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
 * @fileoverview Which server is asked next, how long it is waited for, who is down, lame or resting, who holds the trial of a resting cut, and how many
 * exchanges may run.
 *
 * What one question shows counts against that question only. A note about a server, a zone or an address family needs evidence
 * about the server, the zone or the family itself, and a note made on weaker evidence only changes the order of asking.
 *
 * What is known about a server or a cut lives in the store, under the side of the call and the origin of the server. An isolated call
 * reads it and changes nothing. Only the numbers of running exchanges, the state of the two address families and the time of the last
 * good exchange are shared by all. Lame, down, failed and the families count only for servers of the internet (`route: null`).
 *
 * A forwarder that takes every name can be away as well: it answers, or did, and its own checks fail. That too is worked out from
 * what the checks showed. One that asks Digby back is down for everybody, since it knows nothing by itself.
 *
 * Whether a configured server is down is said by Digby's own check alone (watch.mjs). What the checks showed is held here, in memory
 * and not in the store, whose notes end too soon for it, for each origin, address and port and for both sides together: it says
 * whether a machine is there, and what is asked is Digby's own. That it was heard counts for its address and port, whatever it
 * was asked for.
 */

import { limits } from "./limits.mjs";
import { global, near } from "./ranges.mjs";
import { kinds } from "./store.mjs";

const { choice, exchange, health, rest, wait, keep, probe: check } = limits;

/** One server: the port is part of it, two ports are two servers. */
export const idOf = (server) => `${server.address.toLowerCase()} ${server.port}`;
const keyOf = (server) => [server.address.toLowerCase(), server.port];
export const familyOf = (address) => (address.includes(":") ? 6 : 4);

/**
 * A server of the internet, not one an administrator configured. Only what such a server does is noted against it, its cuts or
 * its family.
 */
export const onInternet = (server) => server.route === null;

/** A server of a forwarder route: it has no zone, its time depends on the name, and the administrator gave the order. */
export const isForwarder = (server) => server.route === "forward";

/** A forwarder that takes every name that has no route: it belongs to no zone. */
export const isGlobal = (server) => isForwarder(server) && server.from === null;
/** Such a forwarder as a server. The one place that makes it: what is known of it is held by what is said here. */
export const globalAt = ({ address, port }, origin = "public") => ({ address, port, origin, route: "forward", from: null });

/**
 * May what becomes of this call's questions to this server be noted? Not for an isolated call and not for a walk apart. A test name of
 * ours goes in an isolated call, since what a made-up name does says nothing, but that a packet came does.
 */
export const teaches = (call, server) => server.origin !== "none" && (!call.isolated || call.ours === true);

/** The next pause after `pause` (0 or none: there was none): the first, then twice as long up to the most. */
export const doubled = (pause, { first, most }) => (pause ? Math.min(2 * pause, most) : first);
/** Is EDNS switched off for the server whose entry this is, at `now`? */
const ednsOff = (held, now) => held.edns > now;

/** The rank of a family that is absent or rests: its addresses are asked last, and no call counts on them. */
export const LAST = 3;

/** Does this address of the machine's own show that the family is there? */
function shows(address) {
	const bare = address.split("%")[0].toLowerCase();
	// Outside 2000::/3 a tailnet's or a link's own address is no IPv6 internet.
	return bare.includes(":") ? global(bare) : !near(bare);
}

/**
 * @param {{ clock: { now: () => number }, random: { int: (max: number) => number }, store: object, probe?: (family: 4|6) => Promise<boolean>,
 *   marked?: (server: object) => boolean, total?: number }} options `marked`: is this server known to ask Digby back? `back.has`.
 *   `total`: the most exchanges in flight, the setting `limit.total`
 */
export function createServers({ clock, random, store, probe, marked, total: ceiling = exchange.total }) {
	let total = 0;
	/** How many trials have been taken: each gets a number, so that a call gives back its own and no other. */
	let trials = 0;
	const busy = new Map();
	let faults = 0;
	// A network that was never there is an outage too, so the gap counts from the start.
	let lastGood = clock.now();

	const family = () => ({ present: true, state: "unknown", until: 0, pause: 0, failed: new Set(), probing: false });
	const families = { 4: family(), 6: family() };

	function rests(each) {
		each.pause = doubled(each.pause, rest.family);
		each.until = clock.now() + each.pause;
		each.state = "rests";
		each.failed.clear();
	}

	function works(each) {
		each.state = "works";
		each.until = 0;
		each.pause = 0;
		each.failed.clear();
	}

	/** At most one question of our own for each family, and never a client's. */
	function ask(number) {
		const each = families[number];
		if (typeof probe !== "function" || each.probing || !each.present) return;
		each.probing = true;
		const done = (good) => {
			each.probing = false;
			if (!each.present) return;
			if (good) works(each);
			else rests(each);
		};
		let answer;
		try {
			answer = Promise.resolve(probe(number));
		} catch {
			answer = Promise.resolve(false);
		}
		answer.then(
			(good) => done(good === true),
			() => done(false)
		);
	}

	const side = (call) => store.for(call.lan, { isolated: call.isolated });

	/** What the check of configured servers knows, for watch.mjs. A walk apart reads what the server's own route learnt. */
	const checks = new Map();
	const checkKey = (server) => `${server.learnt ?? server.origin} ${idOf(server)}`;
	/** How many checks in a row stayed silent. Anything heard from the machine since ends them. */
	const silences = (entry) => (entry.mark === entry.machine.heard ? entry.silent : 0);
	/**
	 * A forwarder that no check can judge, since it has never answered one: so many different names without any packet from it, over
	 * so long. Like the silences, anything heard from the machine ends them.
	 */
	const unanswered = (entry) => {
		const { quiet } = entry;
		if (quiet === null || quiet.heard !== entry.machine.heard) return false;
		return quiet.names.size >= check.unanswered.names && quiet.last - quiet.since >= check.unanswered.over;
	};
	/** Is it down? This follows from what is held and is noted nowhere. */
	const isGone = (entry) => silences(entry) >= check.silent || unanswered(entry);
	/** What is held of a configured server, or undefined. */
	const checked = (server) => (onInternet(server) ? undefined : checks.get(checkKey(server)));
	/** Is a configured server down? A server of the internet never is, in this sense. */
	function gone(server) {
		if (isGlobal(server) && marked?.(server) === true) return true;
		const entry = checked(server);
		return entry !== undefined && isGone(entry);
	}
	/** Have so many checks in a row failed, and it isn't down? Only those of a global forwarder are counted. */
	const isAway = (entry) => !isGone(entry) && entry.failed >= check.silent;
	/** Is it alive and without its internet? */
	function away(server) {
		const entry = checked(server);
		return entry !== undefined && !gone(server) && isAway(entry);
	}
	/** Is it asked with the shortest wait, and only once in a call: down, or away and silent about what it doesn't know? */
	const brief = (server) => gone(server) || (away(server) && checked(server).mute);
	const watched = Object.freeze({
		silences,
		down: isGone,
		away: isAway,
		/** A client's question for this name got no packet. `mark`: what had been heard when it went. */
		unanswer(entry, mark, name) {
			const now = clock.now();
			if (entry.quiet?.heard !== mark) entry.quiet = { heard: mark, names: new Set(), since: now, last: now };
			if (entry.quiet.names.size < check.unanswered.names) entry.quiet.names.add(name);
			entry.quiet.last = now;
		},
		find: (server) => checks.get(checkKey(server)),
		/** The entry of a server, a new one when there is none. Entries that weren't used for `probe.forget` go then. */
		add(call, server) {
			const key = checkKey(server);
			let entry = checks.get(key);
			const { address, port, route, from } = server;
			// What a check asks follows the route as a client's question has it now.
			const asked = { address, port, route, from, origin: server.learnt ?? server.origin };
			if (entry !== undefined) {
				if (!call.ours) entry.server = asked;
				return entry;
			}
			const now = clock.now();
			for (const [other, held] of checks) if (!held.running && now - held.used >= check.forget * 1000) checks.delete(other);
			const id = idOf(server);
			entry = {
				id,
				address,
				port,
				/** How many packets that count have come from this address and port, shared by every route that has it. */
				machine: [...checks.values()].find((each) => each.id === id)?.machine ?? { heard: 0 },
				/** What a check asks, and as whom: as the last client did. */
				server: asked,
				lan: call.lan,
				ipv6: call.ipv6,
				/** Has a check been answered, and since then: when the first and the last silent one went, and what was heard then. */
				passed: false,
				failing: null,
				/**
				 * Of a global forwarder: has a check been answered with NOERROR or NXDOMAIN, how many have failed in a row, was the last
				 * of those silent, and the names in a row that it refused. `unable`: those in a row it said SERVFAIL to, whatever it was
				 * checked meanwhile.
				 */
				well: false,
				failed: 0,
				mute: false,
				refused: [],
				unable: [],
				/** The silent checks in a row, what was heard when the last of them went, and when they were enough. */
				silent: 0,
				mark: 0,
				since: null,
				/** What was heard when a client's question stayed silent, null after a check. */
				doubt: null,
				/** Of a forwarder that has never answered a check: the names it was silent about since it was last heard. */
				quiet: null,
				/** When the last check, the last client's question and the last copy went. */
				checked: null,
				used: now,
				copied: null,
				running: false
			};
			checks.set(key, entry);
			return entry;
		},
		drop: (entry) => checks.delete(checkKey(entry.server)),
		all: () => checks.values(),
		clear: () => checks.clear()
	});

	/** What is held about a server, or an empty object. */
	const read = (call, server) => side(call).get("server", keyOf(server), { origins: [server.origin] })?.value ?? {};

	function change(call, server, fn) {
		// The store's handle of an isolated call writes nothing: that is decided there and nowhere else.
		const value = fn(read(call, server));
		side(call).put("server", keyOf(server), { origin: server.origin, value, ttl: keep.health });
	}

	/** Is the rest of a down server or of a failed cut still running? */
	const resting = (held) => held.until > clock.now();
	/** The server has been heard: its silences are over. */
	const heardAgain = (held) => ({ ...held, names: [], until: 0, pause: 0, trial: false });
	const enough = (names) => (names?.length ?? 0) >= health.down;
	const isDown = (held) => enough(held.names) && resting(held);

	const failedEntry = (call, cut, origin) => side(call).get("failed", cut, { origins: [origin] })?.value ?? null;
	/** An entry with a pause lives this long from its last change, a first name alone as long as the longest pause. */
	const keepFailed = (call, cut, origin, value) =>
		side(call).put("failed", cut, { origin, value, ttl: value.pause === 0 ? rest.cut.most / 1000 : kinds.failed.most });
	const trialKey = (cut, origin) => JSON.stringify([cut, origin]);

	/** Is the trial on this cut's entry this call's? */
	const holds = (call, id, held) => call.trials.get(id)?.owner === held.owner;

	/** A server that is of no use for one cut, for `rest.lame`. */
	const lame = Object.freeze({
		note(call, server, cut) {
			side(call).put("lame", [...keyOf(server), cut], { origin: server.origin, value: true, ttl: rest.lame / 1000 });
		},
		drop(call, server, cut) {
			side(call).drop("lame", [...keyOf(server), cut], { origin: server.origin });
		},
		has: (call, server, cut) => side(call).get("lame", [...keyOf(server), cut], { origins: [server.origin] }) !== null
	});

	return Object.freeze({
		down: gone,
		away,
		brief,
		watched,

		families: Object.freeze({
			/** The machine's own addresses, at the start and whenever its interfaces change. */
			addresses(list) {
				for (const number of [4, 6]) {
					const each = families[number];
					const present = list.some((address) => familyOf(address) === number && shows(address));
					if (!present || !each.present) {
						each.state = "unknown";
						each.until = 0;
						each.pause = 0;
						each.failed.clear();
					}
					each.present = present;
					ask(number);
				}
			},

			/** The order of the families for one call, the lower number first. A call that may change something starts a due probe. */
			ranks({ isolated, ipv6 }) {
				if (!isolated) {
					for (const number of [4, 6]) if (families[number].state === "rests" && clock.now() >= families[number].until) ask(number);
				}
				if (ipv6 === "on") return { 4: 0, 6: 0 };
				const rank = (number) => {
					const each = families[number];
					if (each.present && each.state === "works") return 0;
					// While neither is known, IPv4 goes first.
					if (each.present && each.state === "unknown") return number === 4 ? 1 : 2;
					return LAST;
				};
				return { 4: rank(4), 6: rank(6) };
			},

			/** A reply came from the internet. It doesn't end a rest: only a probe does that. */
			answered(call, server) {
				const each = families[familyOf(server.address)];
				if (!onInternet(server) || call.isolated || each.state === "rests" || !each.present) return;
				works(each);
			},

			/** Silence, or an address that couldn't be reached. Enough of them start the probe, and only that rests the family. */
			failed(call, server) {
				const number = familyOf(server.address);
				const each = families[number];
				if (!onInternet(server) || call.isolated || each.state === "rests") return;
				each.failed.add(idOf(server));
				if (each.failed.size >= health.family && families[number === 4 ? 6 : 4].state === "works") ask(number);
			},

			state: () => Object.fromEntries([4, 6].map((number) => [number, families[number].present ? families[number].state : "absent"]))
		}),

		/**
		 * Take a place among the running exchanges.
		 * @returns {(() => void) | null} gives the place back, once; null when there is none
		 */
		place(server) {
			const address = server.address.toLowerCase();
			const most = onInternet(server) ? exchange.public : exchange.route;
			if (total >= ceiling || (busy.get(address) ?? 0) >= most) return null;
			total++;
			busy.set(address, (busy.get(address) ?? 0) + 1);
			let held = true;
			return () => {
				if (!held) return;
				held = false;
				total--;
				const left = busy.get(address) - 1;
				if (left === 0) busy.delete(address);
				else busy.set(address, left);
			};
		},

		/**
		 * How long the next exchange with a server is waited for, in milliseconds. A forwarder gets the setting: its time depends on
		 * the name. For any other, each silence of the server in this call, but one to a shortened name, doubles the wait, and over TCP it
		 * is `wait.tcp` times as long. A configured server that is asked briefly is waited for `wait.least`.
		 */
		wait(call, server, transport = "udp") {
			if (brief(server)) return Math.min(wait.least, call.timeout);
			if (isForwarder(server)) return call.timeout;
			const held = read(call, server);
			const time = held.srtt === undefined ? wait.first : Math.max(wait.least, held.srtt + 4 * held.spread);
			const trips = transport === "tcp" ? wait.tcp : 1;
			return Math.min(time * 2 ** (call.silent.get(idOf(server)) ?? 0) * trips, call.timeout);
		},

		/**
		 * Is the server noted as down, of either kind: a configured one by its checks, one of the internet by the names it left
		 * unanswered, while it rests.
		 */
		unwell: (call, server) => gone(server) || isDown(read(call, server)),

		/** A server that was down and has rested is being tried: the others leave it last while that runs. */
		claim(call, server, time) {
			const held = read(call, server);
			if (!enough(held.names) || isDown(held)) return undefined;
			const until = clock.now() + time;
			change(call, server, (value) => ({ ...value, trial: true, until }));
			// For a question that was never written: the rest is over again. Only while the entry still shows the trial taken here; a
			// silence or a reply noted meanwhile stands.
			return () => {
				const now = read(call, server);
				if (now.trial === true && now.until === until) change(call, server, (value) => ({ ...value, trial: false, until: clock.now() }));
			};
		},

		/** A reply came: its time (RFC 6298 2), and the silences are over. Nothing is kept about a forwarder. */
		answered(call, server, elapsed) {
			if (isForwarder(server)) return;
			change(call, server, (held) => {
				const first = held.srtt === undefined;
				const spread = first ? elapsed / 2 : 0.75 * held.spread + 0.25 * Math.abs(held.srtt - elapsed);
				const srtt = first ? elapsed : 0.875 * held.srtt + 0.125 * elapsed;
				return { ...heardAgain(held), srtt, spread };
			});
		},

		/** A reply came that may be of no use: nothing is measured, and nothing is kept about a server without silences. */
		replied(call, server) {
			if (read(call, server).names?.length > 0) change(call, server, heardAgain);
		},

		/** A server of the internet stayed silent for `name`. Only different names put it last. */
		silent(call, server, name) {
			change(call, server, (held) => {
				const before = held.names ?? [];
				const names = before.includes(name) || enough(before) ? before : [...before, name];
				const next = { ...held, names, trial: false };
				if (enough(names) && (held.trial === true || !resting(held))) {
					next.pause = doubled(held.pause, rest.server);
					next.until = clock.now() + next.pause;
				}
				return next;
			});
		},

		/** What has been noted: whether EDNS is sent, whether the case is mixed, whether a mixed question was ever answered. */
		notes(call, server) {
			const held = read(call, server);
			return { edns: !ednsOff(held, clock.now()), extended: held.extended === true, mix: !(held.case > clock.now()), mixed: held.mixed === true };
		},

		/** A usable reply came with EDNS: a later FORMERR is about its question, not about the server. */
		extended(call, server) {
			change(call, server, (held) => ({ ...held, extended: true }));
		},

		/** `what` is "edns" (don't send it) or "case" (don't mix it). */
		note(call, server, what) {
			change(call, server, (held) => ({ ...held, [what]: clock.now() + rest.note }));
		},

		mixed(call, server) {
			change(call, server, (held) => ({ ...held, mixed: true }));
		},

		lame,

		/** A cut whose servers stayed silent for different names rests. Only one call tries it after a rest. */
		failed: Object.freeze({
			/**
			 * May this call ask the cut? After a rest, a call that `takes` the trial holds it until `release` or its deadline, and others
			 * that would take it are turned away meanwhile.
			 */
			enter(call, cut, origin, takes) {
				const held = failedEntry(call, cut, origin);
				if (held === null) return true;
				if (resting(held)) return false;
				if (held.pause === 0 || !takes || call.isolated) return true;
				const id = trialKey(cut, origin);
				if (held.trial > clock.now()) return holds(call, id, held);
				const owner = ++trials;
				call.trials.set(id, { cut, origin, owner });
				keepFailed(call, cut, origin, { ...held, trial: call.deadline, owner });
				return true;
			},

			/** A call showed the cut silent for `name`. The first such name is only noted, a second one starts the rest. */
			note(call, cut, origin, name) {
				const held = failedEntry(call, cut, origin);
				if (held !== null && resting(held)) return;
				const before = held?.pause ?? 0;
				if (before === 0) {
					// Until a rest has started, the names that stayed silent are collected.
					const names = held?.names ?? [];
					if (names.includes(name)) return;
					if (names.length + 1 < health.names) {
						keepFailed(call, cut, origin, { names: [...names, name], until: 0, pause: 0, trial: 0, owner: 0 });
						return;
					}
				}
				// The root's key is the empty string (`domain.key(".")`).
				const next = doubled(before, rest.cut);
				const pause = cut === "" ? rest.root : next;
				keepFailed(call, cut, origin, { until: clock.now() + pause, pause, trial: 0, owner: 0 });
			},

			/** A reply came from a server of the cut. */
			drop(call, cut, origin) {
				side(call).drop("failed", cut, { origin });
			},

			/** The call is over: give back the trials it still holds, and no other call's. */
			release(call) {
				for (const [id, { cut, origin }] of call.trials) {
					const held = failedEntry(call, cut, origin);
					if (held !== null && holds(call, id, held)) keepFailed(call, cut, origin, { ...held, trial: 0, owner: 0 });
				}
				call.trials.clear();
			}
		}),

		/**
		 * After an outage nothing noted during it is believed: the first good exchange with a public server after `rest.gap` without one
		 * clears the failures and notes of public origin made since, on both sides.
		 */
		good(call, server) {
			// A forwarder is public too, and a router in the house answers all through an outage.
			if (call.isolated || !onInternet(server) || server.origin !== "public") return;
			const now = clock.now();
			if (now - lastGood > rest.gap) store.clear({ origin: "public", kinds: ["failed", "lame", "server"], since: lastGood + 1 });
			lastGood = now;
		},

		/**
		 * The next server of a cut. A configured server that is down is passed over while another of the pool isn't.
		 * A forwarder: among those asked least often, the first of the list, which is the administrator's order. Any other, in this order: asked less often in this round, the better family, not silent in this call, not down, not
		 * lame for the cut, and for a signed zone with EDNS. Among equals: with `choice.other` percent one outside `choice.spread` of
		 * the fastest, else one within it.
		 * @param {object} call
		 * @param {object[]} pool at least one server
		 * @param {Map<object, number>} tries how often each was asked in this round
		 * @param {boolean} signed
		 * @param {string} [cut] the key of the cut
		 */
		choose(call, all, tries, signed, cut) {
			const up = all.filter((server) => !gone(server));
			const pool = up.length > 0 ? up : all;
			if (isForwarder(pool[0])) {
				const least = Math.min(...pool.map((server) => tries.get(server) ?? 0));
				return pool.find((server) => (tries.get(server) ?? 0) === least);
			}
			let best = null;
			let equals = [];
			for (const server of pool) {
				const held = read(call, server);
				const internet = onInternet(server);
				const tier = [
					tries.get(server) ?? 0,
					internet ? call.ranks[familyOf(server.address)] : 0,
					call.silent.has(idOf(server)) ? 1 : 0,
					isDown(held) ? 1 : 0,
					internet && cut !== undefined && lame.has(call, server, cut) ? 1 : 0,
					signed && ednsOff(held, clock.now()) ? 1 : 0
				];
				const differs = best === null ? -1 : tier.findIndex((value, i) => value !== best[i]);
				if (best === null || (differs >= 0 && tier[differs] < best[differs])) {
					best = tier;
					equals = [];
				} else if (differs >= 0) continue;
				equals.push({ server, time: held.srtt ?? choice.unknown });
			}
			const fastest = Math.min(...equals.map((each) => each.time));
			const near = equals.filter((each) => each.time <= fastest + choice.spread);
			const far = equals.filter((each) => each.time > fastest + choice.spread);
			const from = far.length > 0 && random.int(100) < choice.other ? far : near;
			return from[from.length === 1 ? 0 : random.int(from.length)].server;
		},

		/** An exchange failed in a way that says nothing about the server: a fault here or in the host. */
		fault(call) {
			if (!call.isolated) faults++;
		},

		status: () => ({ running: { total, addresses: Object.fromEntries(busy) }, fault: faults })
	});
}
