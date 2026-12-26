/**
 * @fileoverview `resolver.listeners.own(bytes, from)`: is this query, which arrived at the server, one of ours?
 */

import { running } from "../../../lib/live.mjs";

export async function own(bytes, from) {
	return running().resolver.own(bytes, from);
}
