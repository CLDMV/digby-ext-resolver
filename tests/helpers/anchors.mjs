/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/anchors.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A world for the rows about the root's keys: the root's world (root.mjs), the real keys, verify, time and anchors, and
 * a root zone signed at run time with keys of the test's own. `real` is the true time, apart from what the machine's clock says.
 */

import { verify as cryptoVerify } from "node:crypto";
import { createRootWorld, HINTED, HOSTS, addressesOf, packet, primingReply } from "./root.mjs";
import { createSigner, type } from "./sign.mjs";
import { decode } from "./asking.mjs";
import { createAnchors } from "../../src/lib/anchors.mjs";
import { createKeys } from "../../src/lib/keys.mjs";
import { createTime } from "../../src/lib/time.mjs";
import { createVerify } from "../../src/lib/verify.mjs";

export const DAY = 86_400;
export const HOUR = 3_600_000;
/** The true time when a world begins: after the floor. */
export const REAL = 1_800_000_000;

/** crypto.verify without the thread pool, so that a row's clock never has to wait for it. */
export function direct(...args) {
	const done = args.pop();
	const good = cryptoVerify(...args);
	queueMicrotask(() => done(null, good));
}

/** A machine's memory: what was stored, its uptime and its boot. */
export function createMemory(clock, { uptime = 1000, boot = "boot-1" } = {}) {
	let from = clock.now() - uptime * 1000;
	const memory = {
		value: null,
		boots: boot,
		writes: [],
		read: async () => memory.value,
		write: async (value) => {
			memory.value = value;
			memory.writes.push(value);
		},
		uptime: () => (clock.now() - from) / 1000,
		boot: () => memory.boots,
		reboot(name) {
			from = clock.now();
			memory.boots = name;
		}
	};
	return memory;
}

/**
 * @param {object} [options] `off`: seconds the machine's clock is wrong by. `ds`: the trusted records, by default those of key A;
 *   a function gets the signers, null takes the built-in ones. `hosts`: the root's name servers. `run` stands in for crypto.verify.
 */
export function createAnchorWorld({ seed = 1, off = 0, ds, hosts = HOSTS, run = direct, ipv6, nsTtl } = {}) {
	const world = createRootWorld({ seed, ipv6 });
	const { clock } = world;
	const born = clock.now();
	clock.shift(REAL - clock.wall() + off);
	let paused = 0;
	const real = () => Math.floor(REAL + paused + (clock.now() - born) / 1000);

	const signers = {};
	for (const id of ["a", "b", "c"]) signers[id] = createSigner({ zone: ".", algorithm: 13, clock, id });

	/** What the root serves. A row replaces what it needs; `answer` may return undefined to leave a question to the zone. */
	const zone = {
		keys: [signers.a.key],
		signers: [signers.a],
		ttl: 172_800,
		keyDates: () => ({ inception: real() - 3600, expiration: real() + 14 * DAY }),
		soaDates: () => ({ inception: real() - 3600, expiration: real() + 14 * DAY }),
		answer: null,
		forged: false
	};

	const spoil = (record) => {
		if (!zone.forged) return record;
		const signature = Uint8Array.from(record.data.signature);
		signature[0] ^= 1;
		return { ...record, data: { ...record.data, signature } };
	};

	function keyReply(query, { keys = zone.keys, by = zone.signers, dates = zone.keyDates(), ttl = zone.ttl, extra = [] } = {}) {
		const records = keys.map((key) => ({ ...key, ttl }));
		const signatures = by.map((signer) => spoil(signer.sign(records, dates)));
		return packet(query, { answers: [...records, ...signatures, ...extra] });
	}

	function soaReply(query, { by = zone.signers[0], dates = zone.soaDates() } = {}) {
		const data = { mname: "a.root.example.", rname: "admin.example.", serial: 1, refresh: 1800, retry: 900, expire: 604_800, minimum: DAY };
		const soa = { name: ".", type: type.SOA, class: 1, ttl: DAY, data };
		return packet(query, { answers: [soa, spoil(by.sign([soa], dates))] });
	}

	function serve(query, address, transport) {
		const asked = decode(query).questions[0];
		const own = zone.answer?.(query, { address, transport, type: asked.type });
		if (own !== undefined) return own;
		if (asked.type === type.NS) return primingReply(query, { hosts, ttl: nsTtl });
		if (asked.type === type.DNSKEY) return keyReply(query);
		if (asked.type === type.SOA) return soaReply(query);
		return null;
	}

	const addresses = [...HINTED, ...addressesOf(hosts)];
	for (const address of addresses) {
		for (const transport of ["udp", "tcp"]) world.exchange[transport].answer({ address, port: 53 }, (query) => serve(query, address, transport));
	}

	const trusted = ds === undefined ? [signers.a.ds(2)] : typeof ds === "function" ? ds(signers) : ds;

	/** Everything that is made again when the resolver is restarted. */
	const made = { keys: null, time: null, verify: null, anchors: null };
	const counts = { loaded: [], checks: 0, scheduled: 0 };
	/** The delays `later` was given and that are not cancelled or run. */
	const planned = new Set();
	const later = (ms, fn) => {
		counts.scheduled++;
		const each = {};
		const id = clock.timers.set(() => {
			planned.delete(each);
			fn();
		}, ms);
		planned.add(each);
		return () => {
			planned.delete(each);
			clock.timers.clear(id);
		};
	};

	function build({ memory, floor, prove, kept } = {}) {
		const real = createKeys({ run });
		made.keys = {
			...real,
			prove: prove ? () => prove(real) : real.prove,
			load: (records) => {
				counts.loaded.push(records.length);
				return real.load(records);
			}
		};
		made.time = createTime({ clock, floor, memory });
		const verify = createVerify({ clock: made.time, keys: real, run });
		made.verify = {
			...verify,
			check: (call, set) => {
				counts.checks++;
				return verify.check(call, set);
			}
		};
		made.anchors = createAnchors({
			ask: world.ask,
			root: world.root,
			keys: made.keys,
			verify: made.verify,
			time: made.time,
			store: world.store,
			random: world.random,
			later,
			ds: trusted ?? undefined,
			memory: kept,
			ipv6
		});
	}

	/** The questions for one type that went out, as `{ address, transport }`. */
	const asked = (wanted) =>
		world.exchange.calls
			.filter((call) => decode(call.data).questions[0].type === wanted)
			.map((call) => ({ address: call.to.address, transport: call.transport, at: call.at, data: call.data }));

	return {
		...world,
		signers,
		zone,
		made,
		counts,
		planned,
		real,
		keyReply,
		soaReply,
		asked,
		build,
		/** The true time passes while the machine sleeps: neither its clock nor its uptime sees it. */
		pause(seconds) {
			paused += seconds;
		},
		/** Start the root and the anchors and let the first round finish. */
		async start(options, wait = 0) {
			build(options);
			world.root.start();
			made.anchors.start();
			await clock.run(wait);
		},
		stop() {
			made.anchors.stop();
			world.root.stop();
		}
	};
}
