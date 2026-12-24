/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/api/resolver/resolver.mjs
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
 * @cldmv/digby-ext-resolver — the NODE half's root leaf. The ext-host mounts this package's
 * src/api tree at ext.<app>.resolver (filename-matches-folder flatten:
 * this file's exports land on the mount root). Sibling leaves reach each other
 * through slothlet's `self` — never by raw import (a raw import is a SECOND
 * module instance outside composition).
 *
 * Storage: this scaffold wires the storage tiers. If you don't need
 * persistence, delete sql/ and the setupSettings call below — the
 * extension still works without them.
 */

import { self } from "@cldmv/rummage/runtime";
import { setupSettings } from "@cldmv/rummage/storage";
import { settings as _settingsSchema } from "../../../sql/settings.mjs";
import { setWire } from "../../lib/codec.mjs";
// Uncomment when you have tables to query:
// import { eq } from "@cldmv/rummage/storage";
// import { someTable } from "../../../sql/schema.mjs";

export const name = "resolver";

export function activate(context) {
	// Wire this extension's settings declaration to its storage scope so the
	// sibling leaves at src/api/resolver/settings/*.mjs can resolve what they
	// validate against + which scope to read/write. Must run before any
	// cross-extension call into our settings leaves.
	setupSettings({ settings: _settingsSchema, scope: context.storage, extId: context.extId });

	// Capture the wire extension's surface into the codec seam (src/lib/codec.mjs). The manifest requires it, so wire is
	// mounted and activated before this leaf runs. `self` is in-call-only, so this is where `self.wire` resolves. A missing
	// or unpublished surface fails the mount here, not at the first message.
	let wire;
	try {
		wire = self.wire;
	} catch (err) {
		throw new Error(
			`digby-ext-resolver requires the @cldmv/digby-ext-wire extension — reading its surface (self.wire) failed (${err?.message ?? err}). Is wire in the app, and does this package declare it in its package.json dependencies?`
		);
	}
	// A host that never mounted wire reads `self.wire` as undefined inside a composed call.
	if (typeof wire?.errors?.is !== "function") {
		throw new Error(
			`digby-ext-resolver requires the @cldmv/digby-ext-wire extension — self.wire.errors.is is ${wire === undefined ? "undefined" : typeof wire?.errors?.is}, not a function: the wire surface is not mounted or does not publish errors.is`
		);
	}
	// The boot probe. setWire only reads properties, and reads are not gated: one real call shows that the leaf is
	// published, and its answer shows that this is the codec's own predicate.
	let probe;
	try {
		probe = wire.errors.is(new Error("digby-ext-resolver boot probe"));
	} catch (err) {
		throw new Error(
			`digby-ext-resolver requires the @cldmv/digby-ext-wire extension — the errors.is leaf refused the boot probe call (${err?.message ?? err}). Is wire's manifest still publishing errors.is?`
		);
	}
	if (probe !== false) {
		throw new Error(
			`digby-ext-resolver requires the @cldmv/digby-ext-wire extension — the errors.is boot probe answered ${String(probe)} for a plain Error, not false: the captured surface is not the wire codec's`
		);
	}
	// Refuses a surface that lacks a leaf this package calls.
	setWire(wire);

	// Reading own settings (fast — the storage tier directly, no access check for self):
	// const theme = await context.storage.settings.get("theme");
	// Reading own custom tables:
	// const rows = await context.storage.db.select().from(someTable).all();

	// Register node-side commands here (the renderer reaches them via
	// context.ext.invoke("resolver.<cmd>", …)). Track disposables on context.
	// context.commands.register("resolver.hello", () => ({ ok: true }));
}

export function deactivate() {
	// Tear down anything not auto-disposed.
}
