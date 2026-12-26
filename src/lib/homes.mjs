/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/homes.mjs
 *	@Date: 2026-12-26T00:00:00-08:00 (1798272000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T00:00:00-08:00 (1798272000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The names that only a forwarder in the home knows (CLDMV/digby#119), kept so that they don't go to the internet when
 * Digby looks names up itself. A name is noted when a forwarder at a private address gives a private address for it. A filter's block
 * page is told apart by how many different domains one address is given under. In memory only.
 */

import { wire } from "./codec.mjs";
import { fold } from "./cut.mjs";
import { limits } from "./limits.mjs";
import { standard } from "./ranges.mjs";
import { idOf } from "./servers.mjs";
import { addressKey, unzoned } from "./where.mjs";

export function createHomes() {
	/** The noted names by their key, the oldest first: `{ name, parent, domain, by, server, heard }`. `by`: who spoke for it, with what. */
	const names = new Map();
	/** For each forwarder its addresses, the oldest first, each with the domains it was given under. */
	const given = new Map();
	/** Counts up, so that the last heard of two is known. */
	let turn = 0;

	const parentOf = (name) => {
		const { domain } = wire();
		const labels = domain.count(name);
		return labels > 1 ? fold(domain.last(name, labels - 1)) : ".";
	};

	/**
	 * Whose name is this, as far as the bounds go: the last two labels of its parent. Everything below one domain counts as one, so
	 * that whoever owns it gains nothing by making up names in between.
	 */
	const domainOf = (name) => {
		const { domain } = wire();
		const parent = parentOf(name);
		return domain.count(parent) > 2 ? fold(domain.last(parent, 2)) : parent;
	};

	/** Is this address a block page of this forwarder, now that it was given for `name`? The one place that says so. */
	function blockPage(forwarder, address, name) {
		const addresses = given.get(forwarder) ?? new Map();
		given.set(forwarder, addresses);
		let domains = addresses.get(address);
		if (domains === undefined) {
			if (addresses.size >= limits.homes.addresses) addresses.delete(addresses.keys().next().value);
			addresses.set(address, (domains = new Set()));
		}
		if (domains.size <= limits.homes.domains) domains.add(domainOf(name));
		return domains.size > limits.homes.domains;
	}

	/** Nothing speaks for a name because of `by` any more; what only it spoke for goes. */
	function takeBack(by) {
		for (const [key, each] of names) if (each.by.delete(by) && each.by.size === 0) names.delete(key);
	}

	/**
	 * Room for one more name, of `added`: the oldest name of the domain with the most goes. The new one counts already, so a domain
	 * that has half of the places makes room for itself and pushes nobody out.
	 */
	function makeRoom(added) {
		const counts = new Map([[added, 1]]);
		for (const { domain } of names.values()) counts.set(domain, (counts.get(domain) ?? 0) + 1);
		const most = Math.max(...counts.values());
		for (const [key, { domain }] of names) if (counts.get(domain) === most) return names.delete(key);
	}

	function note(name, by, { address, port }) {
		const key = wire().domain.key(name);
		let each = names.get(key);
		if (each === undefined) {
			const domain = domainOf(name);
			if (names.size >= limits.homes.names) makeRoom(domain);
			names.set(key, (each = { name: fold(name), parent: parentOf(name), domain, by: new Set() }));
		}
		each.by.add(by);
		each.server = { address, port };
		each.heard = ++turn;
	}

	/**
	 * The domains that hold everything below them: two labels at least, and two noted names or more directly below. Worked out each
	 * time, so that one goes by itself when its names do. Each with the forwarder that was heard last about them.
	 */
	function above() {
		const found = new Map();
		for (const { parent, server, heard } of names.values()) {
			const each = found.get(parent) ?? { count: 0, heard: 0 };
			each.count++;
			if (heard > each.heard) Object.assign(each, { heard, server });
			found.set(parent, each);
		}
		for (const [parent, { count }] of found) if (count < 2 || wire().domain.count(parent) < 2) found.delete(parent);
		return found;
	}

	return Object.freeze({
		/** A global forwarder's reply to a client's question. @param {{ server: object, name: string, message: object }} reply */
		told({ server, name, message }) {
			if (!standard(unzoned(server.address))) return;
			const types = wire().constants.type();
			const forwarder = idOf(server);
			for (const record of message.answers) {
				if ((record.type !== types.A && record.type !== types.AAAA) || !standard(record.data.address)) continue;
				const address = addressKey(record.data.address);
				const owners = wire().domain.equal(record.name, name) ? [name] : [name, record.name];
				for (const each of owners) {
					const by = `${forwarder} ${address}`;
					if (blockPage(forwarder, address, each)) takeBack(by);
					else note(each, by, server);
				}
			}
		},

		/** Is this name a noted one, or at or below a domain of the house? */
		holds(name) {
			const { domain } = wire();
			const domains = above();
			for (let labels = domain.count(name); labels > 0; labels--) {
				const each = domain.last(name, labels);
				if (names.has(domain.key(each)) || domains.has(fold(each))) return true;
			}
			return false;
		},

		/** The domains of the house, for the page: a forward zone can be offered for each. */
		list: () => Object.freeze([...above()].map(([name, { server }]) => Object.freeze({ name, ...server }))),

		clear() {
			names.clear();
			given.clear();
		}
	});
}
