/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: rummage.manifest.mjs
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
 * THE manifest — rummage discovers this package by this file's PRESENCE and reads
 * its default export. Almost everything is derived, so this stays small:
 *
 *   id / slug     from the package name        version   from package.json
 *   main          from package.json `main`     browser   the "./view" exports subpath
 *   activationEvents  defaults to ["onStartup"]
 *   contributes   auto-loaded from rummage.manifest.jsonv when that file exists
 *   displayName / description  from <i18n.prefix>.displayName / .description
 *
 * THE SECTIONAL LAYOUT (every extension, and any separable core section, uses it):
 *   src/api/resolver/   node slothlet leaves — the ext-host mounts them at
 *                       ext.<app>.resolver.*; siblings reach each other via `self`
 *   src/view/resolver/  composed RENDERER leaves — the folder's presence opts the
 *                       package into view composition (same mount, renderer instance)
 *   src/lib/            internal shared code + framework-called hooks (server-attach)
 *   sql/                declarative schema + settings (drizzle; `rummage generate`)
 *
 * Declare only what rummage cannot know:
 *   protocol.version   which extension protocol this targets (absent FAILS CLOSED)
 *   i18n.prefix        your app's i18n namespace; {slug} is expanded
 *   required           true if the user must not be able to disable it
 *   platforms          ["desktop"] etc. — omit to activate everywhere
 *   server.attach      an exports subpath exporting attachServer(app, host), for web
 */

export default {
	protocol: { version: "1.0" },
	i18n: { prefix: "resolver" },
	// The DNS wire codec lives in the wire extension: the loader mounts and activates it before this one, and the root
	// leaf's activate() captures self.wire.
	requires: ["@cldmv/digby-ext-wire"],
	// The policy (CLDMV/digby#16): one record. No record means the defaults.
	records: {
		"resolver-policy": { scope: "org", title: "resolver policy", unique: ["key"] },
		// One domain's DNSSEC check switched off for a while, or keys of the administrator's own for it (CLDMV/digby#118).
		"resolver-trust": { scope: "org", title: "resolver trust", unique: ["name"] }
	},
	// The record's write announces itself content-free; the job reads it again.
	subscribes: ["data:changed"],
	// Who may change the policy, empty the memory and test forwarders. The time servers are rummage's to allow.
	permissions: {
		"digby.resolver.edit": { label: "Change how names are looked up" }
	},
	// The server asks and passes on its listeners and queries; the health extension reads the status. Nothing is public.
	callers: {
		resolve: ["@cldmv/digby-ext-server"],
		"listeners.set": ["@cldmv/digby-ext-server"],
		"listeners.own": ["@cldmv/digby-ext-server"],
		"trust.test": ["@cldmv/digby-ext-server"],
		"trust.follow": ["@cldmv/digby-ext-server"],
		status: ["@cldmv/digby-ext-server", "@cldmv/digby-ext-health"]
	}
};
