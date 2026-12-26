/**
 * @fileoverview `resolver.status()`: what a caller may see of how the resolver is (design 11.2).
 */

import { self } from "@cldmv/rummage/runtime";
import { peek } from "../../lib/live.mjs";
import { view, viewer } from "../../lib/view.mjs";

export async function status() {
	const permitted = await self.host.permissions.allows("digby.resolver.edit");
	const who = viewer(self.host.principal(), permitted === true);
	const held = peek();
	return view(held?.resolver.status(), { problem: held?.times.problem() ?? null, stale: held?.stale() === true }, who);
}
