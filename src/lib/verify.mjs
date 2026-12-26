/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/verify.mjs
 *	@Date: 2026-12-23T21:20:58-08:00 (1798089658)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:20:58-08:00 (1798089658)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Is this record set signed by this key? (RFC 4035 5.3, RFC 4034 3.1.8.1 and 6.) Trust, denial of
 * existence, limits for one lookup and TTLs are not decided here.
 *
 * The signature itself is checked on Node's thread pool, at most limits.check.together at once over all calls, one check
 * of each waiting call in turn. Everything that needs no cryptography is looked at before a check waits for its turn.
 */

import { verify as cryptoVerify } from "node:crypto";
import { wire } from "./codec.mjs";
import { algorithms, flag, readKey } from "./dnskey.mjs";
import { limits } from "./limits.mjs";

const outcome = (reason, wildcard = false, until = null) => Object.freeze({ ok: reason === null, reason, wildcard, until });

const same = (a, b) => Buffer.compare(a, b) === 0;

const octets = (name) => wire().domain.octets(name);

/** The labels of an owner that an RRSIG counts: not the root, and not a leading "*" (RFC 4034 3.1.3). */
function counted(owner) {
	const name = octets(owner);
	return wire().domain.count(owner) - (name[0] === 1 && name[1] === 0x2a ? 1 : 0);
}

/**
 * Was a set made from a wildcard? Its RRSIG counts fewer labels than the owner has.
 * @param {string} owner
 * @param {number} labels - the RRSIG's Labels field
 * @returns {boolean}
 */
export const expanded = (owner, labels) => labels < counted(owner);

/**
 * Is a signature in date at a given moment? Both ends take `check.tolerance`. Serial number arithmetic (RFC 4034 3.1.5): "| 0" is the
 * signed distance modulo 2^32. With `to`, is there a moment between the two at which it is in date?
 * @param {{ inception: number, expiration: number }} rrsig - RRSIG rdata
 * @param {number} now - Unix seconds
 * @param {number} [to] - Unix seconds, not before `now`
 * @returns {null|"expired"|"early"}
 */
export function dated(rrsig, now, to = now) {
	const [begins, ends] = [(rrsig.inception - now) | 0, (rrsig.expiration - now) | 0];
	if (ends < -limits.check.tolerance) return "expired";
	if (((rrsig.inception - to) | 0) > limits.check.tolerance) return "early";
	// One that ends before it begins is in date at no moment, however far apart `now` and `to` are. Both are seen from `now`, since one
	// may last longer than 68 years. Without `to` the two checks above have settled it.
	return ends - begins < -2 * limits.check.tolerance ? "expired" : null;
}

/**
 * A 32-bit date of an RRSIG as Unix seconds: the one nearest `now` (RFC 4034 3.1.5).
 * @param {number} field
 * @param {number} now - Unix seconds
 */
export const near = (field, now) => now + ((field - now) | 0);

/** The labels of a name in wire form, each with its length octet, without the root. */
function labelsOf(name) {
	const labels = [];
	for (let at = 0; name[at] !== 0; at += name[at] + 1) labels.push(name.subarray(at, at + name[at] + 1));
	return labels;
}

/** The fields of one record that are signed, before its rdata: type, class, original TTL, rdata length. */
function fields(type, klass, ttl, length) {
	const out = Buffer.alloc(10);
	out.writeUInt16BE(type, 0);
	out.writeUInt16BE(klass, 2);
	out.writeUInt32BE(ttl, 4);
	out.writeUInt16BE(length, 8);
	return out;
}

/**
 * All of RFC 4035 5.3.1, then the octets that were signed.
 * @returns {{ reason: string }|{ reason: null, data: Buffer, wildcard: boolean, until: number }}
 */
function prepare(clock, { owner, type, records, signature, zone, key, dates = true }) {
	const { RRSIG } = wire().constants.type();
	const bad = { reason: "signature" };
	const rrsig = signature.data;
	if (records.length === 0 || signature.type !== RRSIG || rrsig.typeCovered !== type) return bad;

	const name = octets(owner);
	if (!same(octets(signature.name), name)) return bad;
	for (const record of records) if (record.type !== type || record.class !== signature.class || !same(octets(record.name), name)) return bad;

	const apex = octets(zone);
	if (!same(octets(rrsig.signerName), apex)) return bad;
	const labels = labelsOf(name);
	const top = labelsOf(apex);
	// The owner is the zone or below it, at a label edge.
	if (!wire().domain.within(owner, zone)) return bad;
	if (!same(octets(key.record.name), apex) || key.record.class !== signature.class || key.algorithm !== rrsig.algorithm || key.tag !== rrsig.keyTag) return { reason: "key" };

	// A wildcard above the zone is not this zone's.
	const count = counted(owner);
	if (rrsig.labels > count || rrsig.labels < top.length) return bad;
	const wildcard = expanded(owner, rrsig.labels);

	const now = clock.wall();
	if (dates !== false) {
		const span = clock.between?.() ?? null;
		const out = dated(rrsig, span?.from ?? now, span?.to ?? now);
		if (out !== null) return { reason: out };
	}

	const signed = wildcard ? Buffer.concat([Buffer.from([1, 0x2a]), ...labels.slice(labels.length - rrsig.labels), Buffer.from([0])]) : name;
	// The RRSIG rdata without the signature, then each record in the order of its rdata, the same one only once.
	const head = wire().rdata.canonical(RRSIG, rrsig).subarray(0, -rrsig.signature.length);
	const sorted = records.map((record) => wire().rdata.canonical(type, record.data)).sort(Buffer.compare);
	const parts = [head];
	for (let i = 0; i < sorted.length; i++) {
		if (i > 0 && same(sorted[i], sorted[i - 1])) continue;
		parts.push(signed, fields(type, signature.class, rrsig.originalTtl, sorted[i].length), sorted[i]);
	}
	return { reason: null, data: Buffer.concat(parts), wildcard, until: near(rrsig.expiration, now) };
}

/**
 * `clock.between` is for the names of the time servers alone (rescue.mjs): where it gives a span, a signature is in date when it is at
 * some moment of it. Without it, at `clock.wall()`.
 * @param {{ clock: { wall: () => number, between?: () => {from: number, to: number}|null }, keys: { supports: (algorithm: number) => boolean }, run?: typeof cryptoVerify }} options -
 *   `run` stands in for crypto.verify in tests
 * @returns {Readonly<object>}
 */
export function createVerify({ clock, keys, run = cryptoVerify }) {
	/** @type {Map<object, object[]>} the checks that wait for a place, by call, the call served longest ago first */
	const waiting = new Map();
	/** @type {Set<object>} the checks that hold a place */
	const active = new Set();
	let pumping = false;

	/** The next check: of the waiting calls with the fewest places held, the one served longest ago. */
	function next() {
		let pick = null;
		let least = Infinity;
		for (const call of waiting.keys()) {
			let held = 0;
			for (const job of active) if (job.call === call) held++;
			if (held < least) {
				pick = call;
				least = held;
			}
		}
		const jobs = waiting.get(pick);
		const job = jobs.shift();
		waiting.delete(pick);
		if (jobs.length > 0) waiting.set(pick, jobs);
		return job;
	}

	function pump() {
		// A run that answers at once comes back here from inside the loop.
		if (pumping) return;
		pumping = true;
		while (active.size < limits.check.together && waiting.size > 0) start(next());
		pumping = false;
	}

	/** A check's answer has come: its place is free. A second answer of the same check finds no place to free. */
	function settle(job, good) {
		if (!active.delete(job)) return;
		job.resolve(good ? outcome(null, job.wildcard, job.until) : outcome("signature"));
		pump();
	}

	function start(job) {
		active.add(job);
		const { hash, data, key, signature } = job;
		try {
			run(hash, data, { key, dsaEncoding: "ieee-p1363" }, signature, (error, good) => settle(job, !error && good === true));
		} catch {
			settle(job, false);
		}
	}

	/** Tell a check's owner its call has ended, and forget the call. */
	function end(job) {
		job.call = null;
		job.resolve(outcome("gone"));
	}

	const verify = Object.freeze({
		/**
		 * Never rejects and never throws.
		 * @param {object} call - any object, the same for all checks of one lookup
		 * @param {{ owner: string, type: number, records: object[], signature: object, zone: string, key: object, dates?: boolean }} set -
		 *   `signature` is one RRSIG record, `zone` the zone whose key `key` is (an entry of keys.load)
		 * @returns {Promise<Readonly<{ ok: boolean, reason: null|"signature"|"key"|"expired"|"early"|"gone", wildcard: boolean, until: number|null }>>}
		 */
		check(call, set) {
			let job;
			try {
				const prepared = prepare(clock, set);
				if (prepared.reason !== null) return Promise.resolve(outcome(prepared.reason));
				const { data, wildcard, until } = prepared;
				const { key } = set;
				job = { call, data, wildcard, until, hash: algorithms[key.algorithm].hash, key: key.key, signature: set.signature.data.signature };
			} catch {
				return Promise.resolve(outcome("signature"));
			}
			const answer = new Promise((resolve) => {
				job.resolve = resolve;
			});
			const jobs = waiting.get(call);
			if (jobs) jobs.push(job);
			else waiting.set(call, [job]);
			pump();
			return answer;
		},

		/**
		 * This call has ended: its waiting checks are dropped, its running ones answer "gone" now. A running one keeps its
		 * place until its answer comes.
		 * @param {object} call
		 */
		leave(call) {
			const jobs = waiting.get(call) ?? [];
			waiting.delete(call);
			for (const job of jobs) end(job);
			for (const job of active) if (job.call === call) end(job);
		},

		/**
		 * Whether a DNSKEY record with REVOKE set signed the DNSKEY set it is in, at its own zone (RFC 5011 2.1). This is the
		 * one place such a key is used: only follow.mjs may call it. The dates of the signature don't count: nobody but the key's owner
		 * can make it, and a revocation doesn't end.
		 * @param {object} call
		 * @param {{ zone: string, records: object[], signature: object, record: object }} set
		 */
		own(call, set) {
			let key = null;
			try {
				const { zone, records, record } = set;
				const { DNSKEY } = wire().constants.type();
				const { flags, algorithm } = record.data;
				if (record.type === DNSKEY && same(octets(record.name), octets(zone)) && flags & flag.revoke && keys.supports(algorithm)) {
					const rdata = wire().rdata.canonical(DNSKEY, record.data);
					if (records.some((other) => same(wire().rdata.canonical(DNSKEY, other.data), rdata))) key = readKey(record);
				}
			} catch {
				key = null;
			}
			if (key === null) return Promise.resolve(outcome("key"));
			const { zone, records, signature } = set;
			return verify.check(call, { owner: zone, type: key.record.type, records, signature, zone, key, dates: false });
		},

		/** @returns {{ running: number, waiting: number }} */
		status() {
			let count = 0;
			for (const jobs of waiting.values()) count += jobs.length;
			return { running: active.size, waiting: count };
		}
	});
	return verify;
}
