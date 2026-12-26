/**
 * @fileoverview `resolver.time.set({ servers, interval })`: the time servers rummage asks. Who may change them, rummage alone says.
 */

import { self } from "@cldmv/rummage/runtime";
import { running } from "../../../lib/live.mjs";
import { usable } from "../../../lib/memory.mjs";
import { TEXTS } from "../../../lib/policy.mjs";

export async function set({ servers, interval }) {
	const value = interval === undefined ? { servers } : { servers, interval };
	// Without a list rummage would take its own public servers.
	if (!usable(value)) throw self.host.errors.answer("value", TEXTS.value, { field: "servers" });
	await running().times.set(value, (next) => self.host.time.configure(next));
}
