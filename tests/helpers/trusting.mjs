/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/trusting.mjs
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
 * @fileoverview A world for the rows about checking: a signed tree of name servers (tree.mjs) with everything real around
 * trust.mjs: codec, store, servers, ask, ranges, cuts, walk, keys, time, verify, anchors and denial. The root hints are a stand-in,
 * as in walking.mjs. Every walk sets DO (`checking`), and asks full names unless a row says otherwise.
 */

import { createHash } from "node:crypto";
import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createRandom } from "./random.mjs";
import { createTree } from "./tree.mjs";
import { direct } from "./anchors.mjs";
import { type } from "./sign.mjs";
import { createAnchors } from "../../src/lib/anchors.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createDenial } from "../../src/lib/denial.mjs";
import { createWalk } from "../../src/lib/iterate.mjs";
import { createKeys } from "../../src/lib/keys.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";
import { createTime } from "../../src/lib/time.mjs";
import { createTrust } from "../../src/lib/trust.mjs";
import { createVerify } from "../../src/lib/verify.mjs";
import { sets } from "../../src/lib/sets.mjs";

export { type };
/** The true time when a world begins: after the floor of time.mjs. */
export const REAL = 1_800_000_000;

export const ROOT = "198.51.100.1";
export const COM = "198.51.100.2";
export const EXAMPLE = "203.0.113.5";
export const SUB = "203.0.113.6";
export const EVIL = "203.0.113.99";
export const SIGN = Object.freeze({ algorithm: 13 });

/** `owner NS host` and the host's address, as a parent writes a delegation. */
export const delegate = (owner, host, address) => `${owner} 86400 NS ${host}\n${host} 86400 A ${address}`;

/**
 * Four zones down: the root, com., example.com. and sub.example.com., each on a server of its own, all signed unless a row says
 * otherwise. `more` adds lines to a zone, `sign` replaces its `sign` (null: unsigned).
 */
export function chain({ more = {}, sign = {}, at = {} } = {}) {
	const where = { ".": ROOT, "com.": COM, "example.com.": EXAMPLE, "sub.example.com.": SUB, ...at };
	const first = (name) => [where[name]].flat()[0];
	const zones = {
		".": { zone: delegate("com.", "a.nic.com.", first("com.")) },
		"com.": { zone: delegate("example.com.", "ns1.example.com.", first("example.com.")) },
		"example.com.": { zone: `${delegate("sub", "ns1.sub", first("sub.example.com."))}\nwww A 203.0.113.80\nftp A 203.0.113.81` },
		"sub.example.com.": { zone: "www A 203.0.113.82\nmail A 203.0.113.83" }
	};
	for (const [name, zone] of Object.entries(zones)) {
		zone.at = where[name];
		if (more[name] !== undefined) zone.zone += `\n${more[name]}`;
		const given = sign[name];
		if (given !== null) zone.sign = { ...SIGN, ...given };
	}
	return zones;
}

/** The names of what went out, each as "address name TYPE", without the questions anchors.mjs asks about the root itself. */
function written(calls) {
	return calls.flatMap((call) => {
		const [question] = wire.decode(call.data).questions;
		const name = question.name.toLowerCase();
		return name === "." ? [] : [`${call.to.address} ${name} ${wire.type.mnemonic(question.type)}`];
	});
}

/**
 * @param {Record<string, object>} zones for createTree
 * @param {object} [options] `tree`: options of createTree. `trusted`: the trusted DS records, by default the tree's root's. `run`
 *   stands in for crypto.verify in the checks trust.mjs makes. `verdict(set, outcome)` may replace a check's outcome.
 *   `seenAs(request, found)` may change what a walk of trust.mjs comes back with. `start: false` leaves the anchors unstarted.
 *   `proofs(clock)` gives the proof memory that trust.mjs gets, then `proofs` of the world.
 */
export async function createTrustWorld(zones, { seed = 1, tree: treeOptions = {}, trusted, run = direct, verdict, seenAs, start = true, proofs: remember } = {}) {
	const clock = createClock({ wall: REAL });
	const proofs = remember?.(clock);
	const tree = createTree(zones, { clock, ...treeOptions });
	const { exchange } = tree;
	const random = createRandom({ seed });
	const store = createStore({ clock, size: 8_000_000 });
	const servers = createServers({ clock, random, store });
	const ask = createAsk({ exchange, clock, random, servers, may: () => true });
	const ranges = createRanges({ list: [], own: [] });
	const cuts = createCuts({ ranges, clock, random });
	const addresses = [zones["."].at].flat();
	const hosts = addresses.map((address, i) => `${String.fromCharCode(97 + i)}.root-servers.net.`);
	const rootCut = {
		zone: ".",
		names: hosts.map((host) => ({ host, from: null })),
		glue: addresses.map((address, i) => ({ host: hosts[i], address, origin: "public" })),
		ds: null,
		whole: false
	};
	const root = { ready: async () => rootCut, status: () => ({ intercepted: false }) };
	const walk = createWalk({ ask, cuts, ranges, root, clock, random, store });

	/** What the row can look at: every check, every set of keys loaded, every request of trust's walks. */
	const seen = { checks: [], loads: [], finds: [], most: 0, outstanding: 0 };
	const real = createKeys({ run: direct });
	const keys = {
		...real,
		load: (records) => {
			seen.loads.push(records.length);
			return real.load(records);
		}
	};
	const time = createTime({ clock });
	const checker = createVerify({ clock: time, keys: real, run });
	const verify = {
		...checker,
		async check(call, set) {
			seen.checks.push(set);
			seen.most = Math.max(seen.most, ++seen.outstanding);
			const outcome = await checker.check(call, set);
			seen.outstanding--;
			return verdict === undefined ? outcome : verdict(set, outcome);
		}
	};
	const anchors = createAnchors({
		ask,
		root,
		keys: real,
		verify: createVerify({ clock: time, keys: real, run: direct }),
		time,
		store,
		random,
		later: (ms, fn) => {
			const id = clock.timers.set(fn, ms);
			return () => clock.timers.clear(id);
		},
		ds: trusted ?? tree.root.keys,
		ipv6: "off"
	});
	const trustWalk = {
		...walk,
		find: async (call, request) => {
			seen.finds.push(request);
			const found = await walk.find(call, request);
			return seenAs === undefined ? found : seenAs(request, found);
		}
	};
	const trust = createTrust({ walk: trustWalk, verify, keys, denial: createDenial(), store, clock: time, anchors, proofs });

	if (start) {
		anchors.start();
		await clock.run(0);
	}
	let from = exchange.calls.length;

	const world = {
		clock,
		tree,
		exchange,
		random,
		store,
		servers,
		ask,
		walk,
		verify,
		time,
		anchors,
		trust,
		proofs,
		seen,
		/** Every exchange since the start, or since `forget`. */
		asked: () => written(exchange.calls.slice(from)),
		calls: () => exchange.calls.slice(from),
		forget() {
			from = exchange.calls.length;
			seen.checks.length = 0;
			seen.loads.length = 0;
			seen.finds.length = 0;
		},
		/** The entries of one kind: `{ key, origin, value, said }`. */
		kept: (...kinds) => store.entries().filter((entry) => kinds.includes(entry.kind)),
		/** Checks of sets of one type. */
		checked: (kind) => seen.checks.filter((set) => set.type === kind).length,

		/** One call of the walk with its trust work, run to its end: `{ value }` or `{ error }`. */
		run(fn, options = {}) {
			return settle(
				world,
				walk.run({ lan: true, checking: true, minimise: false, address: () => null, ...options }, async (call) => {
					const work = trust.begin(call);
					try {
						return await fn(work, call);
					} finally {
						trust.end(work);
					}
				})
			);
		},

		find: (call, name, kind = type.A) => walk.find(call, { name, type: kind }),

		/**
		 * The walk for a name, then what trust says of the reply: `set` of the answer, or `denies` for a negative one. The value has
		 * `found` beside it.
		 */
		async judge(work, call, name, kind = type.A, how) {
			const found = await world.find(call, name, kind);
			const answers = sets(found.reply.message.answers);
			const set = answers.find((each) => each.type === kind) ?? answers[0];
			const out =
				set === undefined ? await trust.denies(work, { name, type: kind, found, how }) : await trust.set(work, set, { found, how });
			return { ...out, found };
		},

		/** One name in a call of its own. */
		look: (name, kind = type.A, options = {}) => world.run((work, call) => world.judge(work, call, name, kind, options.how), options),

		/** The state of a zone in a call of its own. */
		zone: (name, options = {}) => world.run((work) => trust.zone(work, name, options.how), options)
	};
	return world;
}

/** An RRSIG record of a set of `kind` at `name`. */
export const signs = (record, kind, name) => record.type === type.RRSIG && record.data.typeCovered === kind && record.name === name;

/** `count` signatures like this one that are wrong: the same key tag, other octets. */
export const wrong = (signature, count) =>
	Array.from({ length: count }, (_, i) => {
		const octets = new Uint8Array(signature.data.signature);
		octets[octets.length - 1] ^= i + 1;
		return { ...signature, data: { ...signature.data, signature: octets } };
	});

/** `after` for a zone: every A set of `names` gets `count` wrong signatures in place of its own. */
export const spoil =
	(names, count = 8) =>
	(records) =>
		records.flatMap((each) => (names.some((name) => signs(each, type.A, name)) ? wrong(each, count) : [each]));

/** `count` A records at `name`. */
export const addresses = (name, count) =>
	Array.from({ length: count }, (_, i) => ({ name, type: type.A, class: 1, ttl: 300, data: { address: `10.0.${i >> 8}.${i & 255}` } }));

/** A set signed by a zone of the world, as `trust.set` takes it, without asking anybody. */
export function signedSet(world, zone, records) {
	const [set] = sets([...records, world.tree.signers[zone].sign(records)]);
	return set;
}

/** What `trust.set` and `trust.denies` take as `found` when a row makes it up. */
export const made = (zone, { authorities = [], origin = "public", kind = "negative" } = {}) => ({
	zone,
	origin,
	cuts: [],
	reply: { kind, message: { answers: [], authorities } }
});

/** The DS of another DNSKEY record than the signer's own. */
function dsOf(key) {
	const owner = [...key.name.split(".").filter(Boolean).flatMap((label) => [label.length, ...Buffer.from(label)]), 0];
	const { flags, protocol, algorithm, publicKey } = key.data;
	const rdata = [flags >> 8, flags & 255, protocol, algorithm, ...publicKey];
	let sum = 0;
	for (const [i, octet] of rdata.entries()) sum += i & 1 ? octet : octet << 8;
	const keyTag = (sum + (sum >> 16)) & 0xffff;
	const digest = new Uint8Array(createHash("sha256").update(Buffer.from([...owner, ...rdata])).digest());
	return { name: key.name, type: type.DS, class: 1, ttl: 3600, data: { keyTag, algorithm, digestType: 2, digest } };
}

/**
 * `count` different RSA keys with the key tag of the signer's: one word of the modulus goes up and another down by the same, so the
 * sum the tag is made of stays.
 */
function sameTag(key, count) {
	const octets = Buffer.from(key.data.publicKey);
	const start = 1 + octets[0];
	const words = [];
	for (let at = start + 2; at < octets.length - 2; at += 2) words.push(at);
	const up = words.find((at) => octets.readUInt16BE(at) < 0xff00);
	const downAt = words.find((at) => at !== up && octets.readUInt16BE(at) > 0x100);
	return Array.from({ length: count }, (_, i) => {
		const publicKey = Buffer.from(octets);
		publicKey.writeUInt16BE(publicKey.readUInt16BE(up) + i + 1, up);
		publicKey.writeUInt16BE(publicKey.readUInt16BE(downAt) - i - 1, downAt);
		return { ...key, data: { ...key.data, publicKey: new Uint8Array(publicKey) } };
	});
}

/**
 * `sign` for a hostile zone (KeyTrap): `keys` DNSKEY records of one tag, four of them named by DS records, and eight signatures over
 * the set that are all wrong.
 */
export const crowded = (keys = 32) => ({
	algorithm: 8,
	ds: (signer) => sameTag(signer.key, 4).map(dsOf),
	after: (records, signer) => {
		const rest = records.filter((each) => each.type !== type.DNSKEY && !signs(each, type.DNSKEY, signer.key.name));
		const set = [signer.key, ...sameTag(signer.key, keys - 1)];
		return [...rest, ...set, ...wrong(signer.sign(set), 8)];
	}
});

/**
 * The fake clock run until the call has ended. Bounded: a call that waits for itself would otherwise be run for ever, since
 * anchors.mjs always has a timer set.
 */
async function settle({ clock }, promise) {
	let out = null;
	promise.then(
		(value) => (out = { value }),
		(error) => (out = { error })
	);
	await clock.run(0);
	for (let step = 0; out === null && step < 2_000; step++) await clock.run(10);
	return out ?? { error: { code: "hung" } };
}

/** `state reason`, or the code of the rejection. */
export const said = (out) => (out?.error !== undefined ? `rejected ${out.error.code}` : `${out?.value.state} ${out?.value.reason}`);
