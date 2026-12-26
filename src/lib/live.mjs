/**
 * @fileoverview The one resolver this package runs, held between `activate` and `deactivate`. It isn't a leaf, so only the package's own
 * files reach it, and a test with its stand-in for a way to send.
 */

import { rejection } from "./ask.mjs";

let held = null;

/** What `listeners.own` hands over while nothing runs: then no packet out there is one of ours. */
const nobody = () => false;
let arrived = nobody;

/** `{ resolver, apart, times, stale, mark, remove }`, or null: `apart` runs a function as the package's own work, `mark` asks the job to look. */
export function hold(next) {
	held = next;
	arrived = next === null ? nobody : (bytes, from) => next.resolver.own(bytes, from);
}

/** Is a query that arrives one of ours? Another function each time something is held, so whoever has one sees that it started anew. */
export const own = () => arrived;

/** What `activate` holds, or null. */
export const peek = () => held;

/** What `activate` holds, or the rejection `unready`. */
export function running() {
	if (held === null) throw rejection("unready", "the resolver isn't running");
	return held;
}

/** The way to send. A1 calls this at `activate`. */
export function use(exchange) {
	running().resolver.use(exchange);
}
