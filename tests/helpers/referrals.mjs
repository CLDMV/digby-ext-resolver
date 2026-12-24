/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/referrals.mjs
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
 * @fileoverview For the rows about referrals and cuts: the fake clock, the real store and codec, and replies built from records and
 * then sent through the codec, so that they hold what a decoded packet holds.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createRandom } from "./random.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createStore } from "../../src/lib/store.mjs";

export const types = wire.constants.type();
export const rcodes = wire.constants.rcode();

export const record = (name, type, data, ttl = 3600) => ({ name, type, class: 1, ttl, data });
export const ns = (name, target, ttl) => record(name, types.NS, { target }, ttl);
export const a = (name, address, ttl) => record(name, address.includes(":") ? types.AAAA : types.A, { address }, ttl);
export const ds = (name, ttl) => record(name, types.DS, { keyTag: 1, algorithm: 13, digestType: 2, digest: new Uint8Array(32).fill(7) }, ttl);
export const nsec = (name, ttl) => record(name, types.NSEC, { next: name, types: [types.NS] }, ttl);
export const nsec3 = (name, ttl) =>
	record(name, types.NSEC3, { hashAlgorithm: 1, flags: 1, iterations: 0, salt: new Uint8Array(0), nextHashed: new Uint8Array(20), types: [types.NS] }, ttl);
export const rrsig = (name, covered, signer, ttl) =>
	record(
		name,
		types.RRSIG,
		{
			typeCovered: covered,
			algorithm: 13,
			labels: 2,
			originalTtl: 3600,
			expiration: 1_800_000_000,
			inception: 1_700_000_000,
			keyTag: 1,
			signerName: signer,
			signature: new Uint8Array(64).fill(3)
		},
		ttl
	);

/** A decoded reply. */
export const message = ({ rcode = 0, aa = false, answers = [], authorities = [], additionals = [] } = {}) =>
	wire.decode(wire.encode({ id: 1, flags: { qr: true, aa }, rcode, questions: [], answers, authorities, additionals, edns: null }));

export const PUBLIC = Object.freeze({ address: "203.0.113.53", port: 53, origin: "public", route: null, from: null });
export const PRIVATE = Object.freeze({ ...PUBLIC, address: "10.0.20.53" });

export function createWorld({ seed = 1, list = [], own = [], size = 4_000_000, ranges } = {}) {
	const clock = createClock();
	const store = createStore({ clock, size });
	const using = ranges ?? createRanges({ list, own });
	return { clock, store, ranges: using, cuts: createCuts({ store, ranges: using, clock, random: createRandom({ seed }) }) };
}

/** A cut value as `read` gives it, for the rows about keeping. */
export const value = (zone, { hosts = ["ns1.example.net."], glue = [], ttl = 600 } = {}) => ({
	zone,
	names: hosts.map((host) => ({ host, from: null })),
	glue,
	ds: null,
	whole: false,
	ttl
});

/** `address` as the engine gives it: something for the hosts named, null for the others. */
export const says = (...hosts) => (host) => (hosts.includes(host) ? { addresses: ["10.0.10.53"] } : null);
export const nothing = () => null;
