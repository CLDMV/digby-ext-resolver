/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/anchors/add.mjs
 *	@Date: 2026-12-25T22:00:00-08:00 (1798264800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T22:00:00-08:00 (1798264800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview `resolver.anchors.add({ key })`: a key for the root, entered by hand, for a Digby that knows none that fits. It decides
 * what every answer on the internet rests on, so it is an administrator's: no read-only key and no AI connection.
 */

import { self } from "@cldmv/rummage/runtime";
import { wire } from "../../../lib/codec.mjs";
import { dsOf } from "../../../lib/exceptions.mjs";
import { running } from "../../../lib/live.mjs";
import { ROOT_TEXTS } from "../../../lib/policy.mjs";

/**
 * @param {{ key: string }} args `tag algorithm digest-type hex`, or a whole DS or DNSKEY record of the root
 * @returns {Promise<{ tag: number, digest: string }>} the key that is trusted now
 */
export async function add({ key } = {}) {
	const caller = await self.host.admin.write("resolver.anchors.add");
	const { resolver, apart } = running();
	const refused = (reason) => self.host.errors.answer(reason, ROOT_TEXTS[reason], { field: "key" });
	const data = dsOf(".", key);
	if (data === null) throw refused("line");
	const { type, class: classes } = wire().constants;
	const record = { name: ".", type: type().DS, class: classes().IN, ttl: 0, data };
	const { taken, reason } = await apart(() => resolver.offer([record], "person"));
	if (reason !== null) throw refused(reason);
	const when = new Date(resolver.now() * 1000).toISOString();
	console.warn(`resolver: the root key with tag ${taken.tag} was entered at ${when} by ${caller?.sub ?? "the owner"}`);
	return taken;
}
