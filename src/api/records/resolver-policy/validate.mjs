/**
 * @fileoverview The `resolver-policy` record's validate leaf, composed at `self.records.resolverPolicy.validate`. It sends nothing.
 */

import { self } from "@cldmv/rummage/runtime";
import { editor } from "../../../lib/edit.mjs";
import { peek } from "../../../lib/live.mjs";
import { read, TEXTS } from "../../../lib/policy.mjs";

const refuse = (reason, field) => self.host.errors.answer(reason, TEXTS[reason], { field });

/** Has something changed that a test of the forwarders speaks about? A stored record that can't be read counts as changed. */
function retest(current, next) {
	const before = read(current ?? null).policy;
	const of = (policy) => JSON.stringify([policy.forward.to, policy.mode, policy.validation]);
	return before === undefined || of(before) !== of(next);
}

export async function validate(mutation, current) {
	await editor(self.host, "resolver-policy");
	if (mutation.op === "delete") return;
	const next = read({ ...current, ...mutation.fields });
	if (next.policy === undefined) throw refuse(next.reason, next.field);
	if (next.policy.mode === "forward") {
		const held = peek();
		if (held === null) throw refuse("stopped", "mode");
		const { forward, validation } = next.policy;
		const refused = held.resolver.refusal({ to: forward.to, tested: retest(current, next.policy), validation });
		if (refused !== null) throw refuse(refused.reason, "forward.to");
	}
	if (mutation.op === "create") return { fields: { ...mutation.fields, key: "default" } };
}
