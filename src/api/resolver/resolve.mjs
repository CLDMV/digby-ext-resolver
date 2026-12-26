/**
 * @fileoverview `resolver.resolve(question, options)`: the server's question (CLDMV/digby#16).
 */

import { running } from "../../lib/live.mjs";

export async function resolve(question, options) {
	return running().resolver.resolve(question, options);
}
