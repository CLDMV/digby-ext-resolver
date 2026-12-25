/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/cut.mjs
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
 * @fileoverview What a referral teaches, keeping it, and finding the deepest cut for a name. A server is believed only about what
 * lies below its own zone, and nothing it says about a host's address is kept as that host's address: glue lives inside its cut.
 *
 * Nobody else in this package asks the store for a cut or an address: an entry may be used only when `address` still says nothing
 * about what it depended on, and here getting and asking are one function.
 */

import { wire } from "./codec.mjs";
import { limits } from "./limits.mjs";
import { below } from "./origin.mjs";
import { delegation, referral } from "./referral.mjs";
import { sets } from "./sets.mjs";
import { still } from "./store.mjs";

/** A name in the codec's text form, in small letters. */
const fold = (name) => wire().domain.canonical(name).toLowerCase();
/** The key a name is filed under. The text form, not `domain.key`: the store tells a top-level name by its dots. */
const keyOf = (name) => fold(name);

/** New objects all the way down, so that no packet stays alive through a cut. */
function fresh(value) {
	if (value instanceof Uint8Array) return new Uint8Array(value);
	if (Array.isArray(value)) return value.map(fresh);
	if (value !== null && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, each]) => [key, fresh(each)]));
	return value;
}

/** Fisher and Yates, with the source handed in. */
function shuffle(list, random) {
	for (let i = list.length - 1; i > 0; i--) {
		const j = random.int(i + 1);
		[list[i], list[j]] = [list[j], list[i]];
	}
	return list;
}

/** The first entry of an origin in `origins` that may be used, asked one origin at a time: one that doesn't hold hides no other. */
function usable(half, kind, key, { address, origins }) {
	for (const origin of origins) {
		const entry = half.get(kind, key, { origins: [origin] });
		if (entry !== null && still(entry, address)) return entry;
	}
	return null;
}

/**
 * @param {{ ranges: object, clock: { now: () => number }, random: { int: (max: number) => number } }} options `ranges` from
 *   ranges.mjs; `clock` is the store's
 */
export function createCuts({ ranges, clock, random }) {
	/**
	 * The DS, NSEC, NSEC3 and RRSIG records of a referral that belong with the new cut, or null. Nothing here says that they are
	 * genuine, and no date of a signature is read: whoever checks them does that and then sets their end.
	 */
	function proofOf(message, cut, zone) {
		const { domain, constants } = wire();
		const types = constants.type();
		const IN = constants.class().IN;
		const depth = domain.count(zone) + 1;
		const authority = message.authorities.filter((record) => record.class === IN);
		const main = authority.filter((record) => {
			// An NSEC3 record's owner is a hash, so any owner one label below the zone may be part of the proof.
			if (record.type === types.NSEC3) return domain.within(record.name, zone) && domain.count(record.name) === depth;
			return (record.type === types.DS || record.type === types.NSEC) && domain.equal(record.name, cut);
		});
		if (main.length === 0) return null;
		const owners = new Set(main.map((record) => `${record.type} ${domain.key(record.name)}`));
		const chosen = new Set(main);
		for (const record of authority) {
			if (record.type !== types.RRSIG || !domain.equal(record.data.signerName, zone)) continue;
			if (owners.has(`${record.data.typeCovered} ${domain.key(record.name)}`)) chosen.add(record);
		}
		// Too many: as if none had come. Asked before anything is encoded: a reply can hold thousands.
		if (chosen.size > limits.referral.records) return null;
		const came = authority.filter((record) => chosen.has(record));
		const records = sets(came).flatMap((set) => [...set.records, ...set.signatures]);
		return { records: records.map(fresh), until: clock.now() + Math.min(...came.map((record) => record.ttl)) * 1000 };
	}

	/**
	 * The glue of a referral, or of the root's reply to `. NS`: addresses of its name servers that lie at or below the zone that is
	 * speaking, and that may be followed.
	 */
	function glueOf(message, hosts, { zone, server, lan }) {
		const { domain, constants } = wire();
		const types = constants.type();
		const IN = constants.class().IN;
		const wanted = new Set(hosts.map((host) => domain.key(host)));
		const records = message.additionals.filter(
			(record) =>
				record.class === IN &&
				(record.type === types.A || record.type === types.AAAA) &&
				wanted.has(domain.key(record.name)) &&
				domain.within(record.name, zone)
		);
		const glue = [];
		// One set for each host and family.
		for (const set of sets(records)) {
			let taken = 0;
			for (const record of set.records) {
				if (taken === limits.lookup.addresses) break;
				const { address } = record.data;
				if (!ranges.follow(address, { by: server.address, lan })) continue;
				glue.push({ host: fold(set.name), address, origin: server.origin });
				taken++;
			}
		}
		return glue;
	}

	/**
	 * What a referral teaches, or null when this is none. `server` is the one that answered: its names get its `from`, its glue its
	 * origin. The value's `ttl` is for `keep`.
	 * @returns {{ zone: string, names: object[], glue: object[], ds: object | null, whole: false, ttl: number } | null}
	 */
	function read(message, { name, zone, server, lan }) {
		const owner = referral(message, { name, zone });
		if (owner === null) return null;
		const { domain } = wire();
		const cut = fold(owner);
		// A referral's delegation has one owner: one set.
		const [nameServers] = sets(delegation(message));
		const targets = new Map(nameServers.records.map((record) => [domain.key(record.data.target), fold(record.data.target)]));
		const hosts = shuffle([...targets.values()], random).slice(0, limits.lookup.names);
		return {
			zone: cut,
			names: hosts.map((host) => ({ host, from: server.from ?? null })),
			glue: glueOf(message, hosts, { zone, server, lan }),
			ds: proofOf(message, cut, zone),
			whole: false,
			ttl: nameServers.ttl
		};
	}

	/**
	 * Keep what `read` gave. `under` is the entry of the cut above, left out below the root, null when that wasn't kept. The store
	 * can't see inside a value, so glue of another origin than `origin` is looked for here.
	 * @returns {object | null} the store's entry, or null
	 */
	function keep(half, value, { origin, said, under }) {
		if (value.glue.some((each) => each.origin !== origin)) return null;
		const { ttl, ...held } = value;
		return half.put("cut", keyOf(held.zone), { origin, value: held, ttl, said, under });
	}

	/**
	 * The deepest cut that may be used for a name, from the name upwards, never the root and never above `floor`. For DS it starts
	 * above the name. null: start at the root, or at the route's zone.
	 * @returns {object | null} the store's entry
	 */
	function find(half, name, type, { address, origins, floor = null }) {
		const { domain, constants } = wire();
		const folded = fold(name);
		const count = domain.count(folded);
		for (let labels = type === constants.type().DS ? count - 1 : count; labels > 0; labels--) {
			const zone = domain.last(folded, labels);
			if (floor !== null && !domain.within(zone, floor)) break;
			const entry = usable(half, "cut", keyOf(zone), { address, origins });
			if (entry !== null) return entry;
		}
		return null;
	}

	/**
	 * Note that the servers of a cut want full names. The entry is put again for the time it has left, so its life never grows.
	 * A cut of at most one label is left as it is: the servers of the root and of top-level domains are made for short names, so a
	 * failure there is an outage, and the note would show them every full name for up to a day.
	 * It goes below itself: that brings its `said`, with the questions of the cuts above, and the store refuses it on the other side.
	 * @returns {object} the new entry, or the old one
	 */
	function whole(half, entry) {
		const left = entry.end - clock.now();
		// With less than the least left the store would lengthen it.
		if (entry.value.whole || left < limits.keep.least * 1000 || wire().domain.count(entry.value.zone) <= 1) return entry;
		const value = { ...entry.value, whole: true };
		return half.put("cut", entry.key, { origin: entry.origin, value, ttl: left / 1000, under: entry }) ?? entry;
	}

	/**
	 * A host's addresses. `origin` is where the entry is filed (for a host a route's server named: the route), `found` the origin of
	 * the walk that found the address. `find` gives `found` back as the origin, so that an address that came from the public DNS is
	 * never taken for the route's own. Under an origin goes only what was found in public or under that same origin: a route's
	 * address filed as public would be used for clients without that route.
	 */
	const address = Object.freeze({
		keep(half, host, family, { addresses, origin, found, ttl, said, under }) {
			if (!below(origin, found)) return null;
			return half.put("address", [keyOf(host), family], { origin, value: { addresses, found }, ttl, said, under });
		},
		find(half, host, family, { address: asked, origins }) {
			const entry = usable(half, "address", [keyOf(host), family], { address: asked, origins });
			return entry === null ? null : { addresses: entry.value.addresses, origin: entry.value.found, entry };
		}
	});

	return Object.freeze({ read, keep, find, whole, address, glueOf });
}
