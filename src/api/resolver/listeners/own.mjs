/**
 * @fileoverview `resolver.listeners.own(bytes, from)`: is this query, which arrived at the server, one of ours?
 */

import { peek } from "../../../lib/live.mjs";

// Not `async`: the server's engine asks this of every query before it answers, and answers its own zones before its receive returns.
// `false` while nothing runs: then no packet out there is one of ours.
export function own(bytes, from) {
	return peek()?.resolver.own(bytes, from) ?? false;
}
