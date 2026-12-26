/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: sql/settings.mjs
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

/**
 * Settings schema for @cldmv/digby-ext-resolver. The canonical declaration of every
 * user-controllable + cross-extension-readable setting this extension
 * exposes. Read by the slothlet leaves at src/api/resolver/settings/*.mjs
 * (which wrap protectedGet/Set/List) and by the host's settings UI.
 *
 * Access policies per key:
 *   omitted / "public"   — any caller reads + writes (default)
 *   "readable"           — any caller reads, only the owner writes
 *   "private"            — only the owner reads + writes
 *   { read, write }      — per-axis booleans or allowlists
 *
 * Defaults live HERE — not as DB rows. A never-set setting returns its
 * declared default at read time. Resetting deletes the row; next read
 * returns the default again.
 *
 * Mirror each entry into manifest.contributes.settings (the VIEW leaf,
 * src/view/resolver/resolver.mjs) for back-compat with the legacy
 * settings-pages UI until it switches to reading from the slothlet leaves.
 */

export const settings = {
	// The private-range table (CLDMV/digby#15 §7.1), declared as views declares its own: the app pins it, any caller reads it and only
	// this package writes it, which it never does. So no outside caller can store a value that makes every address private.
	privateRanges: {
		type: "json",
		default: [],
		access: "readable",
		label: { i18nKey: "resolver.settings.privateRanges.label" },
		description: { i18nKey: "resolver.settings.privateRanges.description" }
	}
};
