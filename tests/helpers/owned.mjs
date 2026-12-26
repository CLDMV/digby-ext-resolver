/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/owned.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *

/**
 * @fileoverview For the rows about checking a zone of our own behind a route: the whole resolver with trust.mjs in front of a signed
 * tree, with the stand-in engine of zones.mjs. A zone of the engine may carry `above`, which goes into its route as it is, also for
 * a delegation: what the resolver does with it is what the rows look at.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createRandom } from "./random.mjs";
import { createTree } from "./tree.mjs";
import { direct } from "./anchors.mjs";
import { createSigner } from "./sign.mjs";
import { settle } from "./asking.mjs";
import { wellFormed } from "./shape.mjs";
import { walls } from "./walls.mjs";
import { asked, createEngine, OURS, types } from "./zones.mjs";
import { delegate, REAL } from "./trusting.mjs";
import { createAnchors } from "../../src/lib/anchors.mjs";
import { createResolve } from "../../src/lib/answer.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createDenial } from "../../src/lib/denial.mjs";
import { createWalk } from "../../src/lib/iterate.mjs";
import { createKeys } from "../../src/lib/keys.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createForward } from "../../src/lib/forward.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";
import { createTime } from "../../src/lib/time.mjs";
import { createTrust } from "../../src/lib/trust.mjs";
import { createVerify } from "../../src/lib/verify.mjs";
import { createWhere } from "../../src/lib/where.mjs";

export const ROOT = "198.51.100.1";
export const COM = "198.51.100.2";
export const ORG = "198.51.100.3";
export const EXAMPLE = "203.0.113.5";
export const PUBLISHED = "203.0.113.58";
export const STUB = "10.0.10.53";
export const SIGN = Object.freeze({ algorithm: 13 });
const { domain } = wire;
const fold = (name) => domain.canonical(name).toLowerCase();

/** What the zone of our own holds: names at several depths. */
export const RECORDS = "www A 10.0.30.7\nwww2 A 10.0.30.8\na.b A 10.0.30.9\na.b.c.d.e A 10.0.30.10";

/**
 * The public tree and `lan.example.com.` on a server of our own. `parent` is what the public `example.com.` says of it: "ds" (a
 * signed delegation), "nods" (an unsigned one) or "nx" (nothing). `more` adds lines to the private zone, `others` whole zones.
 */
export function signedTree({ parent = "nx", more = "", others = {} } = {}) {
	const published = parent === "nx" ? "" : `${delegate("lan", "ns1.lan", "203.0.113.77")}\n`;
	return {
		".": { at: ROOT, zone: `${delegate("com.", "a.nic.com.", COM)}\n${delegate("org.", "a.nic.org.", ORG)}`, sign: { algorithm: 8 } },
		"com.": { at: COM, zone: delegate("example.com.", "ns1.example.com.", EXAMPLE), sign: SIGN },
		"org.": { at: ORG, zone: delegate("example.org.", "ns1.example.org.", PUBLISHED), sign: SIGN },
		"example.com.": { at: EXAMPLE, zone: `${published}www A 203.0.113.80`, sign: SIGN },
		"example.org.": { at: [PUBLISHED, STUB], zone: RECORDS, sign: SIGN },
		"lan.example.com.": { at: STUB, zone: `${RECORDS}\n${more}`, sign: { ...SIGN, ds: parent === "ds" ? [2] : false } },
		...others
	};
}

/**
 * @param {object} options `zones` of the engine, `tree` for createTree, `servers` its options, `connected: false` leaves trust.mjs
 *   without `where.hidden`, `claim` stands in for every route's `above`, `forwarders` are the ones that take every name (and give the
 *   root's keys), `validation` the resolver's setting
 */
export async function createOwned({
	zones,
	tree = signedTree(),
	servers: treeOptions = {},
	connected = true,
	claim,
	seed = 1,
	forwarders,
	validation,
	proofs: remember
}) {
	const clock = createClock({ wall: REAL });
	const proofs = remember?.(clock);
	const { exchange, roll } = createTree(tree, { clock, ...treeOptions });
	const random = createRandom({ seed });
	const real = createStore({ clock, size: 8_000_000 });
	const store = { ...real, for: (lan, options) => real.for(walls.sides ? true : lan, options) };
	const servers = createServers({ clock, random, store });
	const ranges = createRanges({ list: ["10.0.0.0/8"], own: [] });
	let walk;
	const forward = forwarders && createForward({ ranges, own: { has: (server) => where.own.has(server) } });
	const where = createWhere({ ranges, forward, question: (call) => walk.question(call), asks: () => false });
	where.own.set({ listeners: [{ address: OURS, port: 53 }], outside: [], interfaces: [OURS] });
	forward?.set({ mode: "forward", to: forwarders });
	const ask = createAsk({ exchange, clock, random, servers, may: where.may });
	const cuts = createCuts({ ranges, clock, random });
	const rootCut = {
		zone: ".",
		names: [{ host: "a.root-servers.net.", from: null }],
		glue: [{ host: "a.root-servers.net.", address: ROOT, origin: "public" }],
		ds: null,
		whole: false
	};
	const root = { ready: async () => rootCut, status: () => ({ intercepted: false }) };
	walk = createWalk({ ask, cuts, ranges, root, clock, random, store, where });
	const keys = createKeys({ run: direct });
	const time = createTime({ clock });
	const verify = createVerify({ clock: time, keys, run: direct });
	const anchors = createAnchors({
		ask,
		root,
		keys,
		verify: createVerify({ clock: time, keys, run: direct }),
		time,
		store,
		random,
		later: (ms, fn) => {
			const id = clock.timers.set(fn, ms);
			return () => clock.timers.clear(id);
		},
		// The tree's root signs with the pair sign.mjs keeps for this id.
		ds: [createSigner({ zone: ".", algorithm: 8, clock, id: "." }).ds(2)],
		ipv6: "off",
		...(forwarders && { world: () => where.world({ lan: true }) })
	});
	const trust = createTrust({ walk, verify, keys, denial: createDenial(), store, clock: time, anchors, ...(connected && { hidden: where.hidden }), proofs });
	const engine = createEngine(zones);
	const above = new Map(zones.map((zone) => [fold(zone.name), zone.above]));
	const resolve = createResolve({ walk, start: where.start, hidden: where.hidden, clock, trust, minimise: false, validation, proofs });
	const shortening = createResolve({ walk, start: where.start, hidden: where.hidden, clock, trust, proofs });
	anchors.start();
	await clock.run(0);
	const from = exchange.calls.length;

	const site = { clock, exchange, store: real, where, walk, trust, engine, forward, anchors, proofs, roll };

	function optionsFor(client, name, { type = "A", route, deadline, wanted = true } = {}) {
		const lan = client === "inside";
		let way = route !== undefined ? route : engine.route(lan, name);
		if (way !== null && way !== "engine") {
			const said = claim ?? above.get(way.zone);
			if (said !== undefined) way = { ...way, above: said };
		}
		const code = types[type];
		return {
			lan,
			view: lan ? "home" : "stranger",
			route: way,
			isolated: false,
			deadline,
			dnssec: { wanted, unchecked: false },
			stop: (each) => engine.stops(each, { lan, route: way, type: code }),
			address: (host, origin) => engine.address(lan, host, origin)
		};
	}

	/** One question to its end: `{ value }` or `{ error }`. */
	site.question = async (name, { client = "inside", type = "A", shortened = false, ...more } = {}) => {
		const question = { name, type: types[type], class: 1 };
		const out = await settle(site, (shortened ? shortening : resolve)(question, optionsFor(client, name, { type, ...more })));
		if (out.value !== undefined && !wellFormed(out.value, question)) throw new Error(`the answer for ${name} is not well formed`);
		return out;
	};
	/** How many exchanges there have been, without those of the start. */
	site.mark = () => asked(site).length;
	/** Every exchange with a public address since `since`, each once, sorted, without what anchors.mjs asks about the root itself. */
	site.outside = (since = from) =>
		[...new Set(asked(site).slice(since).filter((each) => !each.startsWith("10.") && each.split(" ")[1] !== "."))].sort();
	/** Every exchange since `since`. */
	site.all = (since = from) => asked(site).slice(since);
	/** What is kept of zones, as "kind key origin", sorted. */
	site.zonesKept = () =>
		real
			.entries()
			.filter((entry) => ["ds", "keys", "whole", "cut", "bad"].includes(entry.kind))
			.map((entry) => `${entry.kind} ${entry.key} ${entry.origin === "public" ? "public" : entry.origin === "none" ? "none" : "route"}`)
			.sort();
	return site;
}

/** `[addresses, authenticated]`, or the code and reason of the rejection. */
export const came = (out) =>
	out.error !== undefined
		? [out.error.code, out.error.reason]
		: [out.value.answers.filter((record) => record.data.address).map((record) => record.data.address), out.value.authenticated];
