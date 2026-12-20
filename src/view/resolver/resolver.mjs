/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/view/resolver/resolver.mjs
 *	@Date: 2026-10-31T21:58:50-07:00 (1793509130)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-20T15:09:19-08:00 (1797808159)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/*
 * @cldmv/digby-ext-resolver — the RENDERER half's root leaf. The presence of src/view/ opts
 * this package into COMPOSED views: rummage mounts this folder on the app's
 * composed api at ext.<app>.resolver (renderer instance), and the
 * registry consumes this file's manifest/activate/deactivate.
 *
 * THE EXTENT RULE: slothlet's `self` (and the extent-bound context) only
 * dereferences inside a call that entered through the composed api. activate()
 * is such a call — a DOM click / timer / SSE callback later is NOT. So capture
 * what stored closures need HERE: `context.own` is this extension's own
 * composed node, handed over by the registry; leaves called off it
 * re-establish context themselves.
 */

import { resolveAssets } from "@cldmv/rummage/browser";

export const name = "resolver";

export const manifest = {
	id: "resolver",
	displayName: { i18n: { key: "resolver.displayName" } },
	description: { i18n: { key: "resolver.description" } },
	version: "0.0.1",
	required: false,
	activationEvents: ["onStartup"],
	contributes: {
		styles: resolveAssets(import.meta.url, ["../../styles/resolver.css"]),
		views: [{ id: "resolver.main", title: { i18n: { key: "resolver.displayName" } }, where: "middle.top" }]
	}
};

export function activate(context) {
	// CAPTURE-AT-ENTRY: the view factory fires from a shell tab/tile click,
	// outside any api-call extent — capture the render leaf now, off ctx.own.
	const render = context.own.main.render;
	context.views?.register?.("resolver.main", (host) => render(host, context));
}

export function deactivate() {}
