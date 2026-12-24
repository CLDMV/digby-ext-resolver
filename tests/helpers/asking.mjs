/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/asking.mjs
 *	@Date: 2026-12-23T22:02:56-08:00 (1798092176)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T22:02:56-08:00 (1798092176)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A small world for the rows about asking servers: the fake clock and network, the real store and codec, and replies
 * made from the question that was sent. `checkQuestions` holds every question of every world against design 4.2 (row W16).
 */

import { expect } from "vitest";
import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";
import { createRandom } from "./random.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createServers } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";

export const types = wire.constants.type();
export const rcodes = wire.constants.rcode();
export const decode = (bytes) => wire.decode(bytes);
/** The name in a question that went out, with its letters as sent. */
export const nameOf = (bytes) => decode(bytes).questions[0].name;

export const server = (address, { port = 53, origin = "public", route = null } = {}) => ({ address, port, origin, route });

export const record = (name, type, data, ttl = 300) => ({ name, type, class: 1, ttl, data });

/** A reply to the question in `query`. */
export function reply(query, { rcode = 0, aa = true, ra = false, tc = false, answers = [], authorities = [], bare = false, lower = false } = {}) {
	const asked = decode(query);
	return wire.encode({
		id: asked.id,
		flags: { qr: true, aa, tc, rd: asked.flags.rd, ra },
		rcode,
		questions: bare ? [] : asked.questions.map((question) => (lower ? { ...question, name: question.name.toLowerCase() } : question)),
		answers,
		authorities,
		edns: asked.edns === null || bare ? null : { udpSize: 1232, version: 0, dnssecOk: asked.edns.dnssecOk, options: [] }
	});
}

/** An authoritative answer with one address. */
export const answer = (query, extra = {}) =>
	reply(query, { answers: [record(nameOf(query), types.A, { address: "203.0.113.80" })], ...extra });

const worlds = [];

export function createWorld({ seed = 1, may = () => true, probe, check = true } = {}) {
	const clock = createClock();
	const random = createRandom({ seed });
	const exchange = createExchange({ clock });
	const store = createStore({ clock, size: 4_000_000 });
	const servers = createServers({ clock, random, store, probe });
	/** For each question `may` let go, in the order of `exchange.calls`. */
	const sent = [];
	const ask = createAsk({
		exchange,
		clock,
		random,
		servers,
		may(question, to, call) {
			const allowed = may(question, to, call);
			if (allowed === true) sent.push({ name: question.name, route: to.route, checking: call.checking });
			return allowed;
		}
	});
	const world = { clock, random, exchange, store, servers, ask, sent, call: (options = {}) => ask.begin({ lan: true, ...options }) };
	if (check) worlds.push(world);
	return world;
}

/** What a server does over UDP and over TCP: `fn(query, info)` returns the reply, or null for silence. */
export function serve(world, to, fn, tcp = fn) {
	const at = { address: to.address, port: to.port };
	world.exchange.udp.answer(at, fn);
	world.exchange.tcp.answer(at, tcp);
}

/** Run the fake clock until a promise has settled: `{ value }` or `{ error }`, null when it can't settle any more. */
export async function settle(world, promise) {
	let out = null;
	promise.then(
		(value) => (out = { value }),
		(error) => (out = { error })
	);
	await world.clock.run(0);
	while (out === null && world.clock.pending() > 0) await world.clock.run(10);
	return out;
}

/** What the store holds about a server for one side, or null. Reads without changing anything. */
export const held = (world, to, lan = true) =>
	world.store.for(lan, { isolated: true }).get("server", [to.address, to.port], { origins: [to.origin] })?.value ?? null;

export const entriesOf = (world, kind) => world.store.entries().filter((entry) => entry.kind === kind);

/** The addresses asked, in order. */
export const asked = (world) => world.exchange.calls.map((call) => call.to.address);
export const transports = (world) => world.exchange.calls.map((call) => call.transport);

/** Row W16, over every question of every world since the last check. */
export function checkQuestions() {
	for (const world of worlds.splice(0)) {
		world.exchange.calls.forEach((call, i) => {
			const message = decode(call.data);
			const to = world.sent[i];
			const forwarder = to?.route === "forward";
			expect({
				ad: message.flags.ad,
				opcode: message.flags.opcode,
				questions: message.questions.length,
				subnet: (message.edns?.options ?? []).filter((option) => option.code === 8).length,
				rd: message.flags.rd,
				cd: message.flags.cd
			}).toEqual({ ad: false, opcode: 0, questions: 1, subnet: 0, rd: forwarder, cd: forwarder && to.checking });
		});
	}
}
