/**
 * @fileoverview `resolver.time.set({ servers, interval })`: the time servers rummage asks. Who may change them, rummage alone says.
 */

import { self } from "@cldmv/rummage/runtime";
import { running } from "../../../lib/live.mjs";

export async function set({ servers, interval }) {
	const value = interval === undefined ? { servers } : { servers, interval };
	await running().times.set(value, (next) => self.host.time.configure(next));
}
