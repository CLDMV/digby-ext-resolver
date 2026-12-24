/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/sets.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A list of records as record sets with their signatures. Everybody who needs to know which records are one set, and
 * what its TTL is, asks here.
 */

import { wire } from "./codec.mjs";

/**
 * Records with the same owner (letters of either case), class and type are one set. A record that appears twice (the same rdata
 * octets) is in it once, and the set's TTL is the lowest of its records' `[RFC 2181 §5.2]`. An RRSIG belongs to the set it covers;
 * one that covers none of the sets here is in a set of its own type. Sets and records keep the order they came in.
 * @param {object[]} records decoded records, each with `data` (so: not the empty records of an update)
 * @returns {{ name: string, type: number, records: object[], ttl: number, signatures: object[] }[]} `name` is the first record's
 */
export function sets(records) {
	const { domain, constants, rdata } = wire();
	const rrsig = constants.type().RRSIG;
	const idOf = (record, type) => JSON.stringify([domain.key(record.name), record.class, type]);
	/** The sets that have records an RRSIG can cover. */
	const covered = new Set(records.filter((record) => record.type !== rrsig).map((record) => idOf(record, record.type)));
	const found = new Map();
	for (const record of records) {
		const signature = record.type === rrsig && covered.has(idOf(record, record.data.typeCovered));
		const type = signature ? record.data.typeCovered : record.type;
		const id = idOf(record, type);
		let set = found.get(id);
		if (set === undefined) {
			set = { name: record.name, type, records: [], ttl: Infinity, signatures: [], seen: new Set() };
			found.set(id, set);
		}
		const list = signature ? set.signatures : set.records;
		if (!signature) {
			if (set.records.length === 0) set.name = record.name;
			set.ttl = Math.min(set.ttl, record.ttl);
		}
		// The type keeps a signature's octets apart from a record's.
		const octets = `${record.type} ${Buffer.from(rdata.encode(record.type, record.data)).toString("base64")}`;
		if (set.seen.has(octets)) continue;
		set.seen.add(octets);
		list.push(record);
	}
	return [...found.values()].map(({ name, type, records: list, ttl, signatures }) => ({ name, type, records: list, ttl, signatures }));
}
