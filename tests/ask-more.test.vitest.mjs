/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/ask-more.test.vitest.mjs
 *	@Date: 2026-12-24T03:51:23-08:00 (1798113083)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T03:51:23-08:00 (1798113083)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What the walk needs of ask.mjs: one round for a shortened name, `accept`, `origin`, `more`, and the referral rule
 * (design 4.4, 4.5, 5.2).
 */

import { afterEach, describe, expect, it } from "vitest";
import {
	answer,
	asked,
	checkQuestions,
	createWorld,
	entriesOf,
	nameOf,
	rcodes,
	record,
	reply,
	serve,
	server,
	settle,
	types
} from "./helpers/asking.mjs";

afterEach(checkQuestions);

const S = server("198.51.100.1");
const T = server("198.51.100.2");
const U = server("198.51.100.3");
const NONE = server("198.51.100.4", { origin: "none" });
const NAME = "somewhere.example.com.";
const silent = () => null;
const rcodeReply = (rcode) => (query) => reply(query, { rcode });
const question = (list, extra = {}) => ({ name: NAME, type: types.A, list, cut: "example.com.", ...extra });
const cut = (world, call, list, extra) => settle(world, world.ask.cut(call, question(list, extra)));
/** A `more` that gives each batch once, then null. */
const batches = (...list) => {
	const left = [...list];
	let called = 0;
	const more = async () => {
		called++;
		return left.shift() ?? null;
	};
	more.called = () => called;
	return more;
};
/** The cut's note, after two names. `brings` makes the `more` of each of the two questions; the rest goes to both as it is. */
async function twice(world, list, { brings, ...extra } = {}) {
	for (const name of [NAME, "other.example.com."]) await cut(world, world.call(), list, { ...extra, name, more: brings?.() });
	return entriesOf(world, "failed").map((entry) => `${entry.origin} ${entry.value.pause}`);
}

describe("a shortened name", () => {
	it("asks each server once, with no lower-case question at the end", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, rcodeReply(rcodes.REFUSED));
		serve(world, U, silent);
		const out = await cut(world, world.call(), [S, T, U], { short: true });
		expect(out.error?.code).toBe("timeout");
		expect(asked(world).sort()).toEqual([S.address, T.address, U.address]);
	});
});

describe("one address under two names", () => {
	it("gets a shortened name once, also when it came later", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const out = await cut(world, world.call(), [S, { ...S }], { short: true, more: batches([{ ...S }]) });
		expect(out.error?.code).toBe("timeout");
		expect(asked(world)).toEqual([S.address]);
	});
});

describe("a question that never left", () => {
	it("is marked so, unlike one that was sent", async () => {
		const world = createWorld();
		serve(world, S, rcodeReply(rcodes.REFUSED));
		const call = world.call();
		const marks = [];
		// The same question may go to a server three times in a call.
		for (let i = 0; i < 4; i++) marks.push((await cut(world, call, [S], { short: true })).error?.unsent);
		expect(asked(world)).toHaveLength(3);
		expect(marks).toEqual([undefined, undefined, undefined, true]);
	});
});

describe("accept", () => {
	it("goes to the next server when it says false, and notes nothing about server or cut", async () => {
		const world = createWorld();
		for (const to of [S, T]) serve(world, to, answer);
		const seen = [];
		const accept = (given, from) => {
			seen.push([given.kind, from.address]);
			return seen.length > 1;
		};
		const out = await cut(world, world.call(), [S, T], { accept });
		expect(seen.map(([kind]) => kind)).toEqual(["answer", "answer"]);
		expect(out.value?.server.address).toBe(seen[1][1]);
		expect(new Set(asked(world)).size).toBe(2);
		expect([...entriesOf(world, "lame"), ...entriesOf(world, "failed")]).toEqual([]);
	});

	it("fails the cut as failed when it takes no reply, and ends with its error when it throws", async () => {
		const world = createWorld();
		serve(world, S, answer);
		expect((await cut(world, world.call(), [S], { accept: () => false })).error?.code).toBe("failed");
		const thrown = new Error("not this one");
		const out = await cut(world, world.call(), [S], {
			accept: () => {
				throw thrown;
			}
		});
		expect(out.error).toBe(thrown);
	});
});

describe("more", () => {
	it("is asked when every server has had its one try, and what it returns is asked before any repeat", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, silent);
		serve(world, U, answer);
		const more = batches([U]);
		const out = await cut(world, world.call(), [S, T], { more });
		expect(out.value?.server).toBe(U);
		expect(asked(world).slice(0, 2).sort()).toEqual([S.address, T.address]);
		expect(asked(world).slice(2)).toEqual([U.address]);
		expect(more.called()).toBe(1);
	});

	it("is asked until it says null, also with an empty list", async () => {
		const world = createWorld();
		serve(world, S, rcodeReply(rcodes.REFUSED));
		serve(world, T, answer);
		const more = batches([S], [T]);
		const out = await cut(world, world.call(), [], { more, origin: "public" });
		expect(out.value?.server).toBe(T);
		expect(asked(world)).toEqual([S.address, T.address]);
		const nobody = batches();
		expect((await cut(world, world.call(), [], { more: nobody, origin: "public" })).error?.code).toBe("address");
		expect(nobody.called()).toBe(1);
	});

	it("shows nothing against a cut while it may still bring servers", async () => {
		const world = createWorld();
		serve(world, S, silent);
		const busy = () => Promise.reject(Object.assign(new Error("busy"), { code: "busy" }));
		for (const name of [NAME, "other.example.com."]) {
			expect((await cut(world, world.call(), [S], { name, more: busy })).error?.code).toBe("busy");
		}
		expect(entriesOf(world, "failed")).toEqual([]);
	});

	it("counts the servers it brought: one that spoke makes the call no evidence", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, rcodeReply(rcodes.SERVFAIL));
		expect(await twice(world, [S], { brings: () => batches([T]) })).toEqual([]);
		expect(new Set(asked(world))).toEqual(new Set([S.address, T.address]));
	});

	it("rests the cut after two names when the servers it brought are silent too", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, T, silent);
		expect(await twice(world, [S], { brings: () => batches([T]) })).toEqual(["public 5000"]);
	});
});

describe("origin", () => {
	it("notes a silent cut under it only when every server has that origin", async () => {
		for (const [list, origin, expected] of [
			[[S], "public", ["public 5000"]],
			[[S], "none", []],
			[[S, NONE], "public", []]
		]) {
			const world = createWorld();
			for (const to of list) serve(world, to, silent);
			expect(await twice(world, list, { origin }), `${origin} ${list.length}`).toEqual(expected);
		}
	});

	it("leaves a resting cut alone when a server's origin differs", async () => {
		const world = createWorld();
		serve(world, S, silent);
		expect(await twice(world, [S])).toEqual(["public 5000"]);
		serve(world, NONE, answer);
		const out = await cut(world, world.call(), [S, NONE], { origin: "public" });
		expect(out.value?.reply.kind).toBe("answer");
	});
});

describe("a reply from a server that differs", () => {
	it("leaves the cut's note as it is", async () => {
		const world = createWorld();
		serve(world, S, silent);
		serve(world, NONE, answer);
		await cut(world, world.call(), [S]);
		expect(entriesOf(world, "failed")).toHaveLength(1);
		const out = await cut(world, world.call(), [S], { more: batches([NONE]), origin: "public" });
		expect(out.value?.server).toBe(NONE);
		expect(entriesOf(world, "failed")).toHaveLength(1);
	});
});

describe("what is a referral", () => {
	const referring = (owners) => (query) =>
		reply(query, { aa: false, authorities: owners.map((owner) => record(owner, types.NS, { target: "ns1.example.com." })) });
	const one = async (world, type, owners, name = NAME) => {
		serve(world, S, referring(owners));
		const out = await settle(world, world.ask.one(world.call(), { name, type, server: S, cut: "com." }));
		return out.value?.reply?.kind ?? out.value.next;
	};

	it("W5: takes NS records with two owners for no referral", async () => {
		expect(await one(createWorld(), types.A, ["example.com.", "other.com."])).toBe("lame");
		expect(await one(createWorld(), types.A, ["example.com.", "somewhere.example.com."])).toBe("lame");
	});

	it("W5: takes a referral to the name itself for no referral when the question is its DS", async () => {
		expect(await one(createWorld(), types.DS, [NAME])).toBe("lame");
		expect(await one(createWorld(), types.DS, ["example.com."])).toBe("referral");
		expect(await one(createWorld(), types.A, [NAME])).toBe("referral");
	});

	it("reads the name a question is about with its letters in either case", async () => {
		const world = createWorld();
		serve(world, S, (query) => (nameOf(query).toLowerCase() === NAME ? referring(["EXAMPLE.com."])(query) : null));
		const out = await settle(world, world.ask.one(world.call(), { name: NAME, type: types.A, server: S, cut: "com." }));
		expect(out.value?.reply?.kind).toBe("referral");
	});
});
