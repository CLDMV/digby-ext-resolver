/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/codec.mjs
 *	@Date: 2026-12-23T20:40:00-08:00 (1798087200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T20:40:00-08:00 (1798087200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The captured wire surface this package reads. Nothing here imports the codec: the root leaf's `activate()` reads
 * `self.wire` and hands it to {@link setWire}, and everything else asks {@link wire} for it.
 */

/** Every leaf this package calls, as a dotted path on the surface. A slice that calls another one adds it here. */
const REQUIRED = [
	"decode",
	"encode",
	"errors.is",
	"constants.type",
	"constants.class",
	"constants.rcode",
	"constants.opcode",
	"constants.edns.option",
	"domain.canonical",
	"domain.key",
	"rdata.encode",
	"rdata.decode",
	"rdata.parse",
	"record.parse",
	"type.mnemonic",
	"domain.equal",
	"domain.within",
	"domain.last",
	"domain.count",
	"domain.rebase",
	"address.octets",
	"address.standard",
	"address.private",
	"address.inner",
	"address.range",
	"address.holds",
	"rdata.canonical",
	"domain.octets",
	"key.tag",
	"domain.compare",
	"base32.decode"
];

/** The captured surface, or null before the first capture. */
let surface = null;

/**
 * Capture the wire surface. A surface that is missing a leaf, or has a non-function where a leaf belongs, is refused
 * before the current one is replaced.
 * @param {object} next - the wire extension's composed surface (`self.wire`)
 * @throws {Error} code BAD_WIRE
 */
export function setWire(next) {
	if (next === null || typeof next !== "object") {
		const err = new Error(`the wire surface must be an object, got ${next === null ? "null" : typeof next}`);
		err.code = "BAD_WIRE";
		throw err;
	}
	const missing = [];
	for (const path of REQUIRED) {
		let node = next;
		for (const part of path.split(".")) node = node?.[part];
		if (typeof node !== "function") missing.push(path);
	}
	if (missing.length > 0) {
		const err = new Error(`the wire surface is missing or mistyped: ${missing.join(", ")}`);
		err.code = "BAD_WIRE";
		err.field = missing[0];
		throw err;
	}
	surface = next;
}

/**
 * The captured surface.
 * @returns {object}
 * @throws {Error} code WIRE_NOT_READY before the first capture
 */
export function wire() {
	if (surface === null) {
		const err = new Error("the wire surface has not been captured yet: activate has not run");
		err.code = "WIRE_NOT_READY";
		throw err;
	}
	return surface;
}
