/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/records/resolver-trust/validate.mjs
 *	@Date: 2026-12-25T19:00:00-08:00 (1798254000)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:00:00-08:00 (1798254000)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The `resolver-trust` record's validate leaf, composed at `self.records.resolverTrust.validate`. It sends nothing.
 */

import { self } from "@cldmv/rummage/runtime";
import { editor } from "../../../lib/edit.mjs";
import { readEntry, TEXTS } from "../../../lib/exceptions.mjs";
import { limits } from "../../../lib/limits.mjs";
import { peek } from "../../../lib/live.mjs";

const PACKAGE = "@cldmv/digby-ext-resolver";

const refuse = (reason, field) => self.host.errors.answer(reason, TEXTS[reason], { field });

export async function validate(mutation, current) {
	// This package's own work may take an entry away again.
	if (mutation.op === "delete") {
		const by = await self.host.principal();
		if (by?.kind === "extension" && by.module === PACKAGE) return;
	}
	await editor(self.host, "resolver-trust");
	if (mutation.op === "delete") return;
	const held = peek();
	if (held === null) throw refuse("stopped", "name");
	const now = held.resolver.now();
	const next = { ...current, ...mutation.fields };
	// When a check was switched off is Digby's to say, not the writer's.
	const set = next.kind === "unchecked" ? { from: now } : {};
	const read = readEntry({ ...next, ...set }, now);
	if (read.entry === undefined) throw refuse(read.reason, read.field);
	if (mutation.op === "create" && (await self.host.records.query("resolver-trust")).length >= limits.trust.list) {
		throw refuse("many", "name");
	}
	// The name is kept in the one form it is compared in, so that it can't be listed twice in two spellings.
	return { fields: { ...mutation.fields, ...set, name: read.entry.name } };
}
