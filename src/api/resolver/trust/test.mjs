/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/trust/test.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.trust.test({ name, keys, route, address })`: would a zone hold with these keys? Before they are saved. For
 * the server alone, which knows by which route a zone is asked.
 */

import { self } from "@cldmv/rummage/runtime";
import { editor } from "../../../lib/edit.mjs";
import { TEXTS } from "../../../lib/exceptions.mjs";
import { running } from "../../../lib/live.mjs";

export async function test({ name, keys, route, address }) {
	await editor(self.host, "resolver.trust.test");
	const { resolver, apart } = running();
	// What the test sends is the package's own work.
	const out = await apart(() => resolver.check({ name, keys, route, address }));
	if (out.field !== undefined) throw self.host.errors.answer(out.reason, TEXTS[out.reason], { field: out.field });
	return out;
}
