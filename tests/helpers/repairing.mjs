/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/repairing.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview For the rows about noticing that a domain is repaired: the whole resolver over a signed tree with one domain,
 * `lost.com.`, whose owner can break it, repair it, take its signing back or let its servers fall silent, and the repair check over it.
 */

import { createRepair } from "../../src/lib/repair.mjs";
import { settle } from "./asking.mjs";
import { another } from "./excepting.mjs";
import { createWorld, INTERFACES, policy, tree } from "./resolving.mjs";
import { delegate, REAL, SIGN, signs, type, wrong } from "./trusting.mjs";

export const LOST = "203.0.113.30";
export const HOUR = 3_600_000;

/** Every signature but those over the DNSKEY set is wrong. */
const spoiled = (records) => records.flatMap((each) => (each.type === type.RRSIG && each.data.typeCovered !== type.DNSKEY ? wrong(each, 1) : [each]));

/** The A set of this name has a wrong signature. */
const one = (records, name) => records.flatMap((each) => (signs(each, type.A, name) ? wrong(each, 1) : [each]));

/** An entry for `lost.com.`, its check off for six days, with the name that had failed. */
export const entry = (more = {}) => ({
	id: "r1",
	rowVersion: 1,
	name: "lost.com.",
	kind: "unchecked",
	from: REAL,
	until: REAL + 6 * 86_400,
	sample: "www.lost.com.",
	note: "",
	...more
});

/**
 * @param {object} [options] `rows` the entries; `more` goes to createWorld; `remove` stands in for the delete
 * @returns {Promise<object>} `world`, `state` (`broken`: true, or the one name whose A set is, `signed`, `silent`, `foreign`: the zone above has the DS of another key), `rows`, `removed`, `warned` and the helpers below
 */
export async function repairing({ rows = [entry()], how = {}, remove, ...more } = {}) {
	const state = { broken: true, signed: true, silent: false, foreign: false };
	const texts = tree({
		"com.": {
			at: "198.51.100.2",
			zone: `${delegate("example.com.", "ns1.example.com.", "203.0.113.5")}\n${delegate("lost.com.", "ns1.lost.com.", LOST)}`,
			sign: SIGN
		},
		"lost.com.": {
			at: LOST,
			zone: "www A 203.0.113.141\nhost A 203.0.113.142\nalias CNAME www.example.com.\ninner CNAME host.lost.com.\nvpn CNAME nas.lan.lost.com.\nlan NS ns.lan.lost.com.\nns.lan A 203.0.113.31",
			sign: {
				algorithm: 13,
				ds: (signer) => (state.signed ? [state.foreign ? another("lost.com.") : signer.ds(2)] : []),
				after: (records) => (state.broken === true ? spoiled(records) : state.broken ? one(records, state.broken) : records)
			}
		},
		"lan.lost.com.": { at: "203.0.113.31", zone: "nas A 203.0.113.143" }
	});
	const world = await createWorld({
		...more,
		texts,
		tree: { change: (message, about) => (state.silent && about.address === LOST ? null : message), ...more.tree }
	}).start(policy(how));
	const site = { world, state, rows, removed: [], warned: [] };
	site.entries = async (next, settings = how) => {
		site.rows = next;
		world.resolver.apply({ policy: policy(settings), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions: next });
		await world.clock.run(0);
	};
	await site.entries(rows);
	site.repair = createRepair({
		resolver: world.resolver,
		time: { wall: () => world.resolver.now(), passed: () => world.resolver.passed(), now: () => world.clock.now() },
		remove:
			remove ??
			(async (row) => {
				site.removed.push(row);
			}),
		warn: (line) => site.warned.push(line)
	});
	/** A client asks, without a route: from then on the repair check may ask these names too. */
	site.used = async (...names) => {
		for (const name of names.length > 0 ? names : ["www.lost.com."]) await world.question(name);
	};
	/** One turn of the job; what it asked, as "address name type". */
	site.turn = async () => {
		const since = world.mark();
		await settle(world, Promise.resolve(site.repair.run(site.rows)));
		return world.sent(since);
	};
	/** One round by itself: was it good? */
	site.good = async () => (await settle(world, world.resolver.repaired(site.rows[0]))).value === true;
	site.hour = () => world.clock.run(HOUR);
	/** The owner changes his zone; what was learnt is gone, and a client asks again. */
	site.owner = async (change) => {
		Object.assign(state, change);
		world.roll("lost.com.");
		world.resolver.flush();
		await world.clock.run(0);
		await site.used();
	};
	/** The zone above changes the DS record, and what was learnt is still there. */
	site.parent = (change) => {
		Object.assign(state, change);
		// Signs all zones again and gives none a new key.
		world.roll("none.");
	};
	return site;
}
