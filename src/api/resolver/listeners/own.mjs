/**
 * @fileoverview `resolver.listeners.own()`: the function `(bytes, from) => false | true | "back"` that says whether a query which
 * arrived at the server is one of ours.
 */

import { own as arrived } from "../../../lib/live.mjs";

// The server asks for every query before it answers, and a call of a leaf costs more than 10 µs. So the leaf, which only the server may
// call, hands over the function once; the server takes it anew before it gives its listeners, and a few times a second: another one means that the resolver was started anew. Neither of them is `async`: the
// server answers its own zones before its receive returns.
export function own() {
	return arrived();
}
