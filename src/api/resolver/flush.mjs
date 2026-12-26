/**
 * @fileoverview `resolver.flush()`: forget what was learnt. The time and the stored values stay.
 */

import { self } from "@cldmv/rummage/runtime";
import { running } from "../../lib/live.mjs";

export async function flush() {
	await self.host.permissions.require("digby.resolver.edit", "resolver.flush");
	const { resolver, apart } = running();
	apart(() => resolver.flush());
}
