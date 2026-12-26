/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/resolving.mjs
 *	@Date: 2026-12-25T17:50:37-08:00 (1798249837)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T17:50:37-08:00 (1798249837)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview For the rows about the resolver as one thing: createResolver over a signed tree of servers, with the stand-in engine
 * of zones.mjs. The root's keys and the root servers are the tree's, and checks of signatures answer in the same turn.
 */

import { verify as cryptoVerify } from "node:crypto";
import { createClock } from "./clock.mjs";
import { wire } from "./codec.mjs";
import { createMemory } from "./anchors.mjs";
import { createRandom } from "./random.mjs";
import { createSigner } from "./sign.mjs";
import { createTree } from "./tree.mjs";
import { asked, settle } from "./asking.mjs";
import { createEngine, OURS, types } from "./zones.mjs";
import { delegate, REAL } from "./trusting.mjs";
import { COM, ROOT, SIGN, signedTree } from "./owned.mjs";
import { createResolver } from "../../src/lib/resolver.mjs";

export { asked, OURS, types, ROOT, COM, REAL };
export const FWD = "10.0.10.1";
export const SECOND = "10.0.10.2";
/** An unsigned zone below com. */
export const PLAIN = "203.0.113.9";
export const WWW = "203.0.113.80";

/** The signed tree of owned.mjs with `plain.com.` beside it, unsigned. `more` replaces or adds zones. */
export const tree = (more = {}, parent = "nx") =>
	signedTree({
		parent,
		others: {
			"com.": {
				at: COM,
				zone: `${delegate("example.com.", "ns1.example.com.", "203.0.113.5")}\n${delegate("plain.com.", "ns1.plain.com.", PLAIN)}`,
				sign: SIGN
			},
			"plain.com.": { at: PLAIN, zone: "www A 203.0.113.81\nmail A 203.0.113.82\nftp A 203.0.113.83" },
			...more
		}
	});

/** The servers of a tree, each at these addresses too: one there knows everything the tree does, as a forwarder. */
export const behind = (texts, ...addresses) =>
	Object.fromEntries(Object.entries(texts).map(([name, each]) => [name, { ...each, at: [each.at].flat().concat(addresses) }]));

export const POLICY = Object.freeze({
	key: "default",
	mode: "recursive",
	forward: { to: [], fallback: false },
	validation: "on",
	minimise: true,
	ipv6: "auto",
	timeout: 1500,
	reachable: [],
	limit: { total: 1500, memory: 33554432 }
});
export const policy = (more = {}) => ({ ...POLICY, ...more });
export const forwardTo = (...addresses) => policy({ mode: "forward", forward: { to: addresses.map((address) => ({ address })), fallback: false } });

export const LISTENERS = [{ address: OURS, port: 53 }];
export const INTERFACES = [{ address: OURS, prefix: 24 }];

/**
 * @param {object} [options] `texts` the tree, `zones` of the engine, `tree` options of createTree, `roots` the root's addresses,
 *   `seed`, `wall` the machine's clock, `exchange(stand-in)` wraps the exchange, `memory` the stored values, `warn`
 */
export function createWorld({ texts = tree(), zones = [], tree: treeOptions = {}, roots = [ROOT], seed = 1, wall = REAL, exchange: wrap, memory, warn } = {}) {
	const clock = createClock({ wall });
	const served = createTree(roots.length > 1 ? { ...texts, ".": { ...texts["."], at: roots } } : texts, { clock, ...treeOptions });
	const exchange = served.exchange;
	/** Checks of signatures that wait, while `hold` is true. */
	const held = [];
	const world = { clock, exchange, held, hold: false, roll: served.roll };
	const run = (...args) => {
		const done = args.pop();
		const good = cryptoVerify(...args);
		if (world.hold) held.push(() => done(null, good));
		else queueMicrotask(() => done(null, good));
	};
	const stored = memory?.(clock) ?? { clock: createMemory(clock) };
	const warnings = [];
	const options = {
		exchange: wrap?.(exchange, world) ?? exchange,
		clock,
		random: createRandom({ seed }),
		memory: stored,
		later: (ms, fn) => {
			const id = clock.timers.set(fn, ms);
			return () => clock.timers.clear(id);
		},
		warn: warn ?? ((line) => warnings.push(line)),
		hints: [{ host: "a.root-servers.net.", addresses: roots }],
		// The tree's root signs with the pair sign.mjs keeps for this id.
		ds: [createSigner({ zone: ".", algorithm: 8, clock, id: "." }).ds(2)],
		run
	};
	const resolver = createResolver(options);
	const engine = createEngine(zones);

	Object.assign(world, { resolver, engine, warnings, memory: stored, options });

	world.apply = (next = policy(), { ranges = ["10.0.0.0/8"], interfaces = INTERFACES } = {}) => resolver.apply({ policy: next, ranges, interfaces });
	world.listen = (listeners = LISTENERS) => resolver.listeners({ listeners });
	/** Everything that is needed, and the start's own questions answered. */
	world.start = async (next, more) => {
		world.listen();
		world.apply(next, more);
		await clock.run(0);
		return world;
	};

	/** The options of a question, as the engine gives them. */
	world.asking = (name, { client = "inside", type = "A", route, stop, ...more } = {}) => {
		const lan = client === "inside";
		const way = route !== undefined ? route : engine.route(lan, name);
		const code = types[type];
		return {
			lan,
			view: lan ? "home" : "stranger",
			route: way,
			isolated: false,
			dnssec: { wanted: true, unchecked: false },
			stop: stop ?? ((each) => engine.stops(each, { lan, route: way, type: code })),
			address: (host, origin) => engine.address(lan, host, origin),
			...more
		};
	};
	/** The promise of one question. */
	world.resolve = (name, more = {}) => resolver.resolve({ name, type: types[more.type ?? "A"], class: 1 }, world.asking(name, more));
	/** One question to its end: `{ value }` or `{ error }`. */
	world.question = (name, more) => settle(world, world.resolve(name, more));

	/** How many exchanges there have been. */
	world.mark = () => exchange.calls.length;
	/** Each exchange since `since` as "address name type". */
	world.sent = (since = 0) =>
		exchange.calls.slice(since).map((call) => {
			const { name, type } = wire.decode(call.data).questions[0];
			return `${call.to.address} ${name.toLowerCase()} ${wire.type.mnemonic(type)}`;
		});
	let asks = 0;
	/**
	 * Has the set in use forgotten what was learnt, that is, is it a new one? A new name below plain.com. is asked: a set that kept
	 * its cuts asks plain.com.'s server alone, a new one com.'s too. Once a question below plain.com. has been asked.
	 */
	world.forgotten = async () => {
		const since = exchange.calls.length;
		await world.question(`n${asks++}.plain.com.`);
		return world.sent(since).some((each) => each.startsWith("198.51.100.2 "));
	};
	/** Let the held checks answer, and those that follow. */
	world.release = async () => {
		world.hold = false;
		for (const answer of held.splice(0)) answer();
		await clock.run(0);
	};
	return world;
}

/** A promise's outcome as it comes: `done` is null until then, then `{ value }` or `{ error }`. */
export function watched(promise) {
	const out = { done: null };
	promise.then(
		(value) => (out.done = { value }),
		(error) => (out.done = { error })
	);
	return out;
}

/**
 * A forwarder at `address` that asks us back about what it doesn't know: a made-up name below `invalid.`, which Digby sends to find
 * that out, comes back to us from it. For `createWorld`'s `exchange`.
 */
export const asksBack = (address) => (stand, world) => {
	const through = (send) => (options) => {
		const { name } = wire.decode(options.data).questions[0];
		if (options.to.address === address && name.toLowerCase().endsWith(".invalid.")) {
			queueMicrotask(() => world.resolver.own(options.data, { address }));
		}
		return send.call(stand, options);
	};
	return { udp: through(stand.udp), tcp: through(stand.tcp) };
};

/** `[addresses, authenticated]`, or the code of the rejection; "pending" for a call that has no outcome. */
export const came = (out) =>
	out === null
		? ["pending"]
		: out.error !== undefined
		? [out.error.code]
		: [out.value.answers.filter((record) => record.data.address).map((record) => record.data.address), out.value.authenticated];
