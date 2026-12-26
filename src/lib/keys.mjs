/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/keys.mjs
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
 * @fileoverview The keys we can check with: which algorithms work on this Node, DNSKEY records read into key objects,
 * and which of those keys a DS record names.
 */

import { createHash, verify as cryptoVerify } from "node:crypto";
import { wire } from "./codec.mjs";
import { flag, readKey } from "./dnskey.mjs";
import { vectors } from "./vectors.mjs";
import { createVerify } from "./verify.mjs";

/** DS digest types (RFC 4509, RFC 6605). 1 is SHA-1, taken only when there is nothing better. */
const digests = Object.freeze({ 1: "sha1", 2: "sha256", 4: "sha384" });

/** The digest types that count for more than SHA-1, each with the octets of its digest. */
export const STRONG = Object.freeze({ 2: 32, 4: 48 });
const strong = (record) => Object.hasOwn(STRONG, record.data.digestType);

/** The digest of a DS record over a DNSKEY record's data (RFC 4034 5.1.4): the owner name and the DNSKEY rdata. */
export const digestOf = (owner, data, digestType) =>
	createHash(digests[digestType])
		.update(wire().domain.octets(owner))
		.update(wire().rdata.canonical(wire().constants.type().DNSKEY, data))
		.digest();

/**
 * @param {{ run?: typeof cryptoVerify }} [options] - `run` stands in for crypto.verify in tests
 * @returns {Readonly<object>}
 */
export function createKeys({ run = cryptoVerify } = {}) {
	// Empty until prove() has finished: nothing is supported before.
	let proven = new Set();
	let failed = [];

	const keys = Object.freeze({
		/**
		 * Check the published signature of each algorithm through the real check.
		 * @returns {Promise<{ algorithm: number, reason: string }[]>} those that failed; they count as unsupported
		 */
		async prove() {
			const verify = createVerify({ clock: { wall: () => 0 }, keys, run });
			const results = await Promise.all(
				vectors.map(async ({ algorithm, zone, key, records, signature }) => {
					let reason = "key";
					try {
						// The published keys test the algorithm, not whether we would load them.
						const entry = readKey(key, { sizes: false });
						if (entry) {
							const [{ name, type }] = records;
							({ reason } = await verify.check({}, { owner: name, type, records, signature, zone, key: entry, dates: false }));
						}
					} catch {
						reason = "signature";
					}
					return { algorithm, reason };
				})
			);
			proven = new Set(results.filter((result) => result.reason === null).map((result) => result.algorithm));
			failed = results.filter((result) => result.reason !== null);
			return failed;
		},

		/** @returns {number[]} the algorithms whose check failed at the last `prove`, none before it */
		unsupported: () => failed.map((each) => each.algorithm),

		/**
		 * @param {number} algorithm
		 * @returns {boolean}
		 */
		supports: (algorithm) => proven.has(algorithm),

		/**
		 * @param {object[]} records - DNSKEY, DS or RRSIG records
		 * @returns {object[]} those we can use, in the same order
		 */
		sift(records) {
			const { DS } = wire().constants.type();
			const known = records.filter((record) => keys.supports(record.data.algorithm));
			// RFC 4509 3: SHA-1 digests are ignored beside SHA-256 (or SHA-384) ones.
			const better = known.some((record) => record.type === DS && strong(record));
			return known.filter((record) => record.type !== DS || strong(record) || (!better && record.data.digestType === 1));
		},

		/**
		 * @param {object[]} records - DNSKEY records
		 * @returns {ReadonlyArray<object>} `{ tag, algorithm, flags, record, key }` of each key that can be used
		 */
		load(records) {
			const loaded = [];
			for (const record of records) {
				if (!keys.supports(record.data.algorithm) || record.data.flags & flag.revoke) continue;
				const entry = readKey(record);
				if (entry) loaded.push(entry);
			}
			return Object.freeze(loaded);
		},

		/**
		 * Which key is this, revoked or not? The REVOKE bit changes a key's tag and digest, so both are taken with it cleared.
		 * @param {object} record - a DNSKEY record of a supported algorithm
		 * @returns {{ tag: number, algorithm: number, digest: string }} `digest`: SHA-256, in hex
		 */
		fingerprint(record) {
			const data = { ...record.data, flags: record.data.flags & ~flag.revoke };
			return { tag: wire().key.tag(data), algorithm: data.algorithm, digest: digestOf(record.name, data, 2).toString("hex") };
		},

		/**
		 * @param {string} zone - the owner of the keys and the DS records
		 * @param {object[]} ds - DS records, as sift() kept them
		 * @param {ReadonlyArray<object>} loaded - from load()
		 * @returns {ReadonlyArray<object>} the loaded keys that one of the DS records names
		 */
		match(zone, ds, loaded) {
			return Object.freeze(
				loaded.filter((entry) =>
					ds.some(({ data }) => {
						if (data.keyTag !== entry.tag || data.algorithm !== entry.algorithm || !Object.hasOwn(digests, data.digestType)) return false;
						return digestOf(zone, entry.record.data, data.digestType).equals(data.digest);
					})
				)
			);
		}
	});
	return keys;
}
