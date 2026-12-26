/**
 * @fileoverview `resolver.forward.test({ to })`: try a list of forwarders before it is saved (design 11.1).
 */

import { self } from "@cldmv/rummage/runtime";
import { editor } from "../../../lib/edit.mjs";
import { running } from "../../../lib/live.mjs";
import { read, TEXTS } from "../../../lib/policy.mjs";

export async function test({ to }) {
	await editor(self.host, "resolver.forward.test");
	const { resolver, apart } = running();
	// A list that can't be asked is refused; without a set, the test itself rejects `unready`.
	const reason = read({ forward: { to } }).policy === undefined ? "value" : resolver.wrong(to);
	if (reason !== null) throw self.host.errors.answer(reason, TEXTS[reason], { field: "forward.to" });
	// What the test sends and starts is the package's own work.
	return apart(() => resolver.test({ to }));
}
