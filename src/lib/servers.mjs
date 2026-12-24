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
 * @fileoverview Which server is asked next, how long it is waited for, who is down, lame or resting, and how many exchanges may run.
 *
 * What is known about a server or a cut lives in the store, under the side of the call and the origin of the server. An isolated call
 * reads it and changes nothing. Only the numbers of running exchanges, the state of the two address families and the time of the last
 * good exchange are shared by all.
 */

import { limits } from "./limits.mjs";

const { choice, exchange, health, rest, wait, keep } = limits;

/** One server: the port is part of it, two ports are two servers. */
export const idOf = (server) => `${server.address.toLowerCase()} ${server.port}`;
const keyOf = (server) => [server.address.toLowerCase(), server.port];
const familyOf = (address) => (address.includes(":") ? 6 : 4);

/** Does this address of the machine's own show that the family is there? */
function shows(address) {
	const bare = address.split("%")[0].toLowerCase();
	// 2000::/3: a tailnet's or a link's own address is no IPv6 internet.
	if (bare.includes(":")) return (parseInt(bare.split(":")[0] || "0", 16) & 0xe000) === 0x2000;
	return !bare.startsWith("127.") && !bare.startsWith("169.254.");
}

/**
 * @param {{ clock: { now: () => number }, random: { int: (max: number) => number }, store: object, probe?: (family: 4|6) => Promise<boolean> }} options
 */
export function createServers({ clock, random, store, probe }) {
	let total = 0;
	const busy = new Map();
	let faults = 0;
	// A network that was never there is an outage too, so the gap counts from the start.
	let lastGood = clock.now();

	const family = () => ({ present: true, state: "unknown", until: 0, pause: 0, failed: new Set(), probing: false });
	const families = { 4: family(), 6: family() };

	function rests(each) {
		each.pause = each.pause === 0 ? rest.family.first : Math.min(2 * each.pause, rest.family.most);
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

	/** What is held about a server, or an empty object. */
	const read = (call, server) => side(call).get("server", keyOf(server), { origins: [server.origin] })?.value ?? {};

	function change(call, server, fn) {
		if (call.isolated) return;
		const value = fn(read(call, server));
		side(call).put("server", keyOf(server), { origin: server.origin, value, ttl: keep.health });
	}

	const isDown = (held) => (held.timeouts ?? 0) >= health.down && held.until > clock.now();

	const failedEntry = (call, cut, origin) => side(call).get("failed", cut, { origins: [origin] })?.value ?? null;

	return Object.freeze({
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
					return 3;
				};
				return { 4: rank(4), 6: rank(6) };
			},

			/** A reply came. It doesn't end a rest: only a probe does that. */
			answered(call, server) {
				const each = families[familyOf(server.address)];
				if (call.isolated || each.state === "rests" || !each.present) return;
				works(each);
			},

			/** Silence, or an address that couldn't be reached. */
			failed(call, server) {
				const number = familyOf(server.address);
				const each = families[number];
				if (call.isolated || each.state === "rests") return;
				each.failed.add(idOf(server));
				if (each.failed.size >= health.family && families[number === 4 ? 6 : 4].state === "works") rests(each);
			},

			state: () => Object.fromEntries([4, 6].map((number) => [number, families[number].present ? families[number].state : "absent"]))
		}),

		/**
		 * Take a place among the running exchanges.
		 * @returns {(() => void) | null} gives the place back, once; null when there is none
		 */
		place(server) {
			const address = server.address.toLowerCase();
			const most = server.route === null ? exchange.public : exchange.route;
			if (total >= exchange.total || (busy.get(address) ?? 0) >= most) return null;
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

		/** How long the next exchange with a server is waited for, in milliseconds. */
		wait(call, server) {
			const held = read(call, server);
			const time = held.srtt === undefined ? wait.first : Math.max(wait.least, held.srtt + 4 * held.spread);
			return Math.min(time, call.timeout);
		},

		/** A server that was down and has rested is being tried: the others leave it last while that runs. */
		claim(call, server, time) {
			const held = read(call, server);
			if ((held.timeouts ?? 0) < health.down || held.until > clock.now()) return;
			change(call, server, (value) => ({ ...value, trial: true, until: clock.now() + time }));
		},

		/** A reply came: its time (RFC 6298 2), and the silences are over. */
		answered(call, server, elapsed) {
			change(call, server, (held) => {
				const first = held.srtt === undefined;
				const spread = first ? elapsed / 2 : 0.75 * held.spread + 0.25 * Math.abs(held.srtt - elapsed);
				const srtt = first ? elapsed : 0.875 * held.srtt + 0.125 * elapsed;
				return { ...held, srtt, spread, timeouts: 0, until: 0, pause: 0, trial: false };
			});
		},

		silent(call, server) {
			change(call, server, (held) => {
				const timeouts = (held.timeouts ?? 0) + 1;
				const next = { ...held, timeouts, trial: false };
				if (timeouts >= health.down && (held.trial === true || !(held.until > clock.now()))) {
					next.pause = held.pause ? Math.min(2 * held.pause, rest.server.most) : rest.server.first;
					next.until = clock.now() + next.pause;
				}
				return next;
			});
		},

		/** What has been noted: whether EDNS is sent, whether the case is mixed, whether a mixed question was ever answered. */
		notes(call, server) {
			const held = read(call, server);
			return { edns: !(held.edns > clock.now()), mix: !(held.case > clock.now()), mixed: held.mixed === true };
		},

		/** `what` is "edns" (don't send it) or "case" (don't mix it). */
		note(call, server, what) {
			change(call, server, (held) => ({ ...held, [what]: clock.now() + rest.note }));
		},

		mixed(call, server) {
			change(call, server, (held) => ({ ...held, mixed: true }));
		},

		/** A server that is of no use for one cut, for `rest.lame`. */
		lame: Object.freeze({
			note(call, server, cut) {
				side(call).put("lame", [...keyOf(server), cut], { origin: server.origin, value: true, ttl: rest.lame / 1000 });
			},
			drop(call, server, cut) {
				side(call).drop("lame", [...keyOf(server), cut], { origin: server.origin });
			},
			has: (call, server, cut) => side(call).get("lame", [...keyOf(server), cut], { origins: [server.origin] }) !== null
		}),

		resting(call, cut, origin) {
			const held = failedEntry(call, cut, origin);
			return held !== null && held.until > clock.now();
		},

		/** Every server of a cut failed. The pause doubles; the entry outlives it, so that it is known the next time. */
		fail(call, cut, origin) {
			if (call.isolated) return;
			const held = failedEntry(call, cut, origin);
			if (held !== null && held.until > clock.now()) return;
			let pause = held === null ? rest.cut.first : Math.min(2 * held.pause, rest.cut.most);
			// The root's key is the empty string (`domain.key(".")`).
			if (cut === "") pause = rest.root;
			side(call).put("failed", cut, { origin, value: { until: clock.now() + pause, pause }, ttl: (2 * pause) / 1000 });
		},

		/**
		 * After an outage nothing noted during it is believed: the first good exchange with a public server after `rest.gap` without one
		 * clears the failures and notes of public origin made since, on both sides.
		 */
		good(call, server) {
			if (call.isolated || server.origin !== "public") return;
			const now = clock.now();
			if (now - lastGood > rest.gap) store.clear({ origin: "public", kinds: ["failed", "lame", "server"], since: lastGood + 1 });
			lastGood = now;
		},

		/**
		 * The next server of a cut. In this order: asked less often in this round, the better family, not silent in this call, not down,
		 * and for a signed zone with EDNS. Among equals: with `choice.other` percent one outside `choice.spread` of the fastest,
		 * else one within it.
		 * @param {object} call
		 * @param {object[]} pool at least one server
		 * @param {Map<object, number>} tries how often each was asked in this round
		 * @param {boolean} signed
		 */
		choose(call, pool, tries, signed) {
			let best = null;
			let equals = [];
			for (const server of pool) {
				const held = read(call, server);
				const tier = [
					tries.get(server) ?? 0,
					call.ranks[familyOf(server.address)],
					call.silent.has(idOf(server)) ? 1 : 0,
					isDown(held) ? 1 : 0,
					signed && held.edns > clock.now() ? 1 : 0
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
