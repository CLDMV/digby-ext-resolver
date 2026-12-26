/**
 * @fileoverview `resolver.flush()`: forget what was learnt. The time and the stored values stay.
 */

import { self } from "@cldmv/rummage/runtime";
import { editor } from "../../lib/edit.mjs";
import { running } from "../../lib/live.mjs";

export async function flush() {
	await editor(self.host, "resolver.flush");
	const { resolver, apart } = running();
	apart(() => resolver.flush());
}
