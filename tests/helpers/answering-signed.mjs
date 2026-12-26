/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/answering-signed.mjs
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
 * @fileoverview For the rows about checked answers: the signed world of trusting.mjs with answer.mjs on top, and one way to ask,
 * which holds every result against the engine's `wellFormed`.
 */

import { expect } from "vitest";
import { wire } from "./codec.mjs";
import { optionsFor } from "./answering.mjs";
import { wellFormed } from "./shape.mjs";
import { createTrustWorld, signs, type, wrong } from "./trusting.mjs";
import { createResolve } from "../../src/lib/answer.mjs";

/** The fake clock run until the call has ended, and no further than a bound: anchors.mjs always has a timer set. */
export async function ended({ clock }, promise) {
	let out = null;
	promise.then(
		(value) => (out = { value }),
		(error) => (out = { error })
	);
	await clock.run(0);
	for (let step = 0; out === null && step < 2_000; step++) await clock.run(10);
	return out ?? { error: { code: "hung" } };
}

/**
 * @param {object} zones for createTree
 * @param {object} [options] those of createTrustWorld, and `resolver` for createResolve
 * @returns {Promise<object>} the world, with `resolve` and `ask(name, { type, wanted, unchecked, resolve, ...of the question })`
 */
export async function signedWorld(zones, { resolver = {}, ...options } = {}) {
	const world = await createTrustWorld(zones, options);
	world.resolver = (more = {}) =>
		createResolve({ walk: world.walk, clock: world.clock, trust: world.trust, proofs: world.proofs, minimise: false, ...resolver, ...more });
	world.resolve = world.resolver();
	world.ask = async (name, { type: kind = "A", wanted = false, unchecked = false, resolve = world.resolve, ...more } = {}) => {
		const question = { name, type: wire.type.parse(kind), class: 1 };
		const out = await ended(world, resolve(question, optionsFor({ ...more, dnssec: { wanted, unchecked } })));
		if (out.value !== undefined) expect(wellFormed(out.value, question)).toBe(true);
		return out;
	};
	return world;
}

/** What an outcome comes to: `[rcode, authenticated]`, or the code and reason of the rejection. */
export const came = (out) => (out.error !== undefined ? [out.error.code, out.error.reason] : [out.value.rcode, out.value.authenticated]);

/** The records with every RRSIG over a set of `kind` at `name` made wrong. */
export const spoilt = (records, kind, name) =>
	records.flatMap((each) => (signs({ ...each, name: each.name.toLowerCase() }, kind, name.toLowerCase()) ? wrong(each, 1) : [each]));
export const unsigned = (records) => records.filter((each) => each.type !== type.RRSIG);
/** The name of a reply's question as `change` gets it, in small letters. */
export const asked = (about) => about.name.toLowerCase();
