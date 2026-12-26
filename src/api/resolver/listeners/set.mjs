/**
 * @fileoverview `resolver.listeners.set({ listeners })`: the server's listeners, whole, at the start and at every rebind.
 */

import { running } from "../../../lib/live.mjs";

export async function set({ listeners }) {
	const { resolver, apart, mark } = running();
	// The set this may start is the package's own, not the caller's.
	apart(() => resolver.listeners({ listeners }));
	mark("interfaces");
}
