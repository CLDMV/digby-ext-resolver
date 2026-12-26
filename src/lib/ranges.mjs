/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/ranges.mjs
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
 * @fileoverview May an address that a server named be followed? Which addresses are private is the codec's answer
 * (`address.standard`, `address.private`); this file adds what is never asked, the setting's list and the networks of this machine.
 * The list and those networks may only refuse, never make a server trusted.
 */

import { wire } from "./codec.mjs";

/** What is never asked: "this network" with the unspecified address, multicast, broadcast and class E. */
const NEVER = ["0.0.0.0/8", "::/128", "224.0.0.0/4", "ff00::/8", "240.0.0.0/4"];
const PUBLIC_SIX = "2000::/3";
/** Loopback and link-local: such an address means the machine or the link of whoever says it. */
const NEAR = ["127.0.0.0/8", "::1/128", "169.254.0.0/16", "fe80::/10"];

/** An address as written and, for an IPv6 one that carries an IPv4 one, that one too. */
function forms(octets) {
	const carried = wire().address.inner(octets);
	return carried === null ? [octets] : [octets, carried.octets];
}

/**
 * Is it an IPv6 address of the public internet, 2000::/3?
 * @param {string} text
 * @returns {boolean} false for an IPv4 address and for what is no address
 */
export function global(text) {
	const { octets, range, holds } = wire().address;
	const given = octets(text);
	return given !== null && holds(range(PUBLIC_SIX), given);
}

/**
 * Is it a loopback or a link-local address, as written or inside an IPv6 one?
 * @param {string} text
 * @returns {boolean} false for what is no address
 */
export function near(text) {
	const { octets, range, holds } = wire().address;
	const given = octets(text);
	return given !== null && NEAR.some((each) => forms(given).some((form) => holds(range(each), form)));
}

/**
 * In one of the nine private ranges, as written or as the IPv4 address inside `::ffff:0:0/96`. NAT64 and 6to4 are not unpacked
 * here: through them the machine at the other end is a stranger's.
 * @returns {boolean} false for what is no address
 */
export function standard(text) {
	const { address } = wire();
	const octets = address.octets(text);
	if (octets === null) return false;
	if (address.standard(octets)) return true;
	const carried = address.inner(octets);
	return carried?.form === "mapped" && address.standard(carried.octets);
}

/**
 * @param {{ list?: unknown, own?: { address: string, prefix: number }[] }} [options] `list` is the setting's texts or anything else,
 *   `own` the addresses of this machine's interfaces with their prefixes
 */
export function createRanges({ list, own } = {}) {
	const address = wire().address;
	const never = NEVER.map((text) => address.range(text));

	/** The entries of the list that can be read. A bad one is left out and named in `status`, never thrown. */
	const listed = [];
	let warning = null;
	if (!Array.isArray(list)) warning = "missing";
	else if (list.length === 0) warning = "empty";
	else {
		for (const text of list) {
			const range = address.range(text);
			if (range === null) warning = "entries";
			else listed.push(range);
		}
	}

	/** This machine's networks, and the /56 around each public IPv6 address: a home often has several networks out of one /56. */
	const networks = [];
	for (const each of Array.isArray(own) ? own : []) {
		const range = address.range(`${each?.address}/${each?.prefix}`);
		if (range !== null) networks.push(range);
		if (global(each?.address)) networks.push(address.range(`${each.address}/56`));
	}
	let turned = 0;

	/**
	 * Why an address may not be asked, or null. The first that fits: "never" (also for what is no address), "private", "never" for any
	 * other IPv6 address outside 2000::/3 that carries no IPv4 one, "list" (the setting's), "own" (this machine's networks, only for a
	 * call from outside).
	 * @param {string} text
	 * @param {{ lan?: boolean }} [options] only `true` is inside
	 * @returns {"never" | "private" | "list" | "own" | null}
	 */
	function refused(text, { lan } = {}) {
		const octets = address.octets(text);
		if (octets === null) return "never";
		const either = forms(octets);
		const held = (ranges) => ranges.some((range) => either.some((each) => address.holds(range, each)));
		if (held(never)) return "never";
		if (address.private(octets)) return "private";
		// Nobody is there: old forms like ::10.0.0.5 and ::ffff:0:10.0.0.5 are among them.
		if (octets.length === 16 && either.length === 1 && !global(text)) return "never";
		if (held(listed)) return "list";
		if (lan !== true && held(networks)) return "own";
		return null;
	}

	/**
	 * May an address that a server named be followed? One that is refused (other than "never") only when that server is itself in one
	 * of the nine ranges, and a loopback or link-local one only when the server is at such an address too.
	 * @param {string} text
	 * @param {{ by: string, lan?: boolean }} options `by` is the address of the server that named it
	 * @returns {boolean}
	 */
	function follow(text, { by, lan } = {}) {
		const why = refused(text, { lan });
		if (why === null) return true;
		if (why !== "never" && standard(by) && (!near(text) || near(by))) return true;
		turned++;
		return false;
	}

	return Object.freeze({
		standard,
		refused,
		follow,
		/** `refused` counts the addresses `follow` turned down. */
		status: () => ({ warning, refused: turned })
	});
}
