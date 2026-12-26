/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/button.mjs
 *	@Date: 2026-12-25T19:30:00-08:00 (1798255800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T19:30:00-08:00 (1798255800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The clock's button: who may press it, who is written down, and how a refusal is answered. It decides which old
 * signatures count and needs a look at a watch, so it is an administrator's, like the time servers: no read-only key and no AI
 * connection.
 */

import { TEXTS } from "./difference.mjs";

/**
 * @param {object} host `self.host`
 * @param {() => { resolver: object, apart: (fn: () => any) => any }} running what `activate` holds
 * @param {"accept"|"refuse"|"clear"} kind
 * @param {number} [offset] the difference shown, seconds
 * @returns {Promise<void>} rejects with rummage's answer, `changed` or `none` for the field `offset`, or what storing threw
 */
export async function press(host, running, kind, offset) {
	const caller = await host.admin.write(`resolver.clock.${kind}`);
	const { resolver, apart } = running();
	const who = caller?.sub ?? "the owner";
	try {
		await apart(() => (kind === "clear" ? resolver.clear({ who }) : resolver.decide({ kind, offset, who })));
	} catch (error) {
		if (!Object.hasOwn(TEXTS, error?.code)) throw error;
		throw host.errors.answer(error.code, TEXTS[error.code], { field: "offset" });
	}
}
