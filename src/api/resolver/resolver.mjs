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

import { randomBytes, randomInt } from "node:crypto";
import { readFileSync } from "node:fs";
import os from "node:os";
import { self } from "@cldmv/rummage/runtime";
import { setupSettings } from "@cldmv/rummage/storage";
import { settings as _settingsSchema } from "../../../sql/settings.mjs";
import { setWire } from "../../lib/codec.mjs";
import { createTurn } from "../../lib/turn.mjs";
import { hold } from "../../lib/live.mjs";
import { createMemory, createTimeServers, within } from "../../lib/memory.mjs";
import { exchangeOf } from "../../lib/network.mjs";
import { createRepair } from "../../lib/repair.mjs";
import { createResolver } from "../../lib/resolver.mjs";
// Uncomment when you have tables to query:
// import { eq } from "@cldmv/rummage/storage";
// import { someTable } from "../../../sql/schema.mjs";

export const name = "resolver";

/** How often the job looks whether something is to do, in milliseconds, and the names of its two registrations. */
const EVERY = 250;
const JOB = "digby-ext-resolver.turn";
const BOOT_JOB = `${JOB}.boot`;

/** What `deactivate` takes down. */
const offs = [];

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

	begin(context);
}

/** The machine's boot, on Linux, or null. */
function bootId() {
	try {
		return readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
	} catch {
		return null;
	}
}

/** The machine's addresses with their prefixes. */
const interfaces = () =>
	Object.values(os.networkInterfaces())
		.flat()
		.filter((each) => each?.cidr)
		.map((each) => ({ address: each.address, prefix: Number(each.cidr.split("/")[1]) }));

/**
 * Puts the resolver together and lets it run (CLDMV/digby#16). It awaits nothing, and it does nothing in a host that isn't there.
 * `self` is in-call-only and `activate` is a call, so every surface used later is captured here.
 */
function begin(context) {
	const host = self.host;
	if (!host) return;
	const { storage } = context;
	const get = (key) => storage.get(key);
	// Runs a function as this package's own work, whoever's call it is in.
	const apart = host.principal.hold((fn) => fn());
	const run = host.actions.run;
	// Each stored value is written in an action of its own, as the package's work whoever's call it is in.
	const write = (key, value) =>
		apart(() =>
			run(`resolver.${key}`, async () => {
				if ((await storage.set(key, value)) === false) throw new Error(`the value ${key} couldn't be stored`);
			})
		);

	const timers = {
		set: (fn, ms) => setTimeout(fn, ms).unref(),
		clear: (timer) => clearTimeout(timer)
	};
	// The time servers first: rummage asks them before it asks anything else.
	const times = createTimeServers({ get: within(get, timers), write, configure: host.time?.configure, servers: host.time?.servers });
	apart(() => times.start());

	let booted;
	const boot = () => (booted === undefined ? (booted = bootId()) : booted);
	const resolver = createResolver({
		exchange: exchangeOf(),
		clock: {
			now: () => performance.now(),
			wall: () => Date.now() / 1000,
			timers
		},
		random: { int: (max) => randomInt(max), bytes: (size) => randomBytes(size) },
		memory: createMemory({ get, write, uptime: () => os.uptime(), boot }),
		later: (ms, fn) => {
			const timer = setTimeout(() => apart(fn), ms);
			timer.unref();
			return () => clearTimeout(timer);
		},
		warn: (line) => console.warn(line),
		apart
	});

	const recordsQuery = host.records.query;
	const settingsGet = storage.settings.get;
	// Never `time.now()`: it follows any two servers, and here the difference is judged first.
	const timeRead = host.time?.read;
	const timeServers = host.time?.servers;
	const recordsApply = host.records.apply;
	// An entry is taken away as this package's own work, and only as it was read: one that was saved again since stays.
	const remove = (row) =>
		apart(() =>
			run("resolver.repair", async () => {
				const out = await recordsApply({ recordType: "resolver-trust", op: "delete", id: row.id, ifRevision: row.rowVersion });
				// The store deletes what was saved again too, and says so with a review: the throw takes both back with the action, which
				// needs `actions.transactions` in the app, as Digby has it.
				if (out?.review !== undefined) throw new Error("the entry was saved again meanwhile");
			})
		);
	const repair = createRepair({
		resolver,
		time: { wall: () => resolver.now(), passed: () => resolver.passed(), now: () => performance.now() },
		remove,
		warn: (line) => console.warn(line)
	});
	const turn = createTurn({
		resolver,
		repair,
		clock: timeRead && timeServers ? () => ({ reading: timeRead(), servers: timeServers() }) : undefined,
		record: () => recordsQuery("resolver-policy"),
		ranges: () => settingsGet("privateRanges"),
		exceptions: () => recordsQuery("resolver-trust"),
		interfaces
	});
	hold({ resolver, apart, times, stale: turn.stale, mark: turn.mark, remove });

	// A listener only marks: what it started would run as the person whose save set it off.
	offs.push(
		context.events.on("data:changed", (frame) => {
			if (frame?.type === "resolver-policy") turn.mark("policy");
			if (frame?.type === "resolver-trust") turn.mark("exceptions");
		})
	);
	const { off } = self.slothlet.event.on(`settings:changed:${host.settings.owner()}`, ({ key }) => {
		if (key === "privateRanges") turn.mark("ranges");
	});
	if (typeof off === "function") offs.push(off);
	const jobs = [host.scheduler.every(EVERY, turn.run, { name: JOB }), host.scheduler.once(0, turn.run, { name: BOOT_JOB })];
	offs.push(
		...jobs.map((job) => () => job.cancel()),
		() => {
			turn.stop();
			hold(null);
			resolver.stop();
		}
	);
}

export function deactivate() {
	// Jobs and listeners first, so that nothing starts what was just stopped.
	while (offs.length) offs.shift()();
}
