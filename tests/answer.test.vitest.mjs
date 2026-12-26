/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/answer.test.vitest.mjs
 *	@Date: 2026-12-25T09:34:00-08:00 (1798220040)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T09:34:00-08:00 (1798220040)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview What `resolve` gives for one question (design 3.1, 3.2, 3.4): the records of the two sections with and without DO, a
 * denial, the DS of a zone that has a route, the rejections, and records that are the result's own.
 */

import { describe, expect, it } from "vitest";
import { types, route } from "./helpers/walking.mjs";
import { ds, nsec, nsec3, ns, rrsig } from "./helpers/referrals.mjs";
import { settle } from "./helpers/asking.mjs";
import { showsSigned, wellFormed } from "./helpers/shape.mjs";
import { NET, a, ask, cname, dname, lines, optionsFor, says, soa, stopper, ttls, world } from "./helpers/answering.mjs";
import { createResolve } from "../src/lib/answer.mjs";

const ZONE = "example.net.";
const WWW = "www.example.net.";
const sig = (name, covered) => rrsig(name, covered, ZONE, 300);

/** A world whose example.net. server says this about one name. */
function saying(entry, name = WWW) {
	const where = world();
	says(where, NET, { [name]: entry });
	return where;
}

describe("DNSSEC records and DO", () => {
	const positive = { answers: [a(WWW, "203.0.113.9"), sig(WWW, types.A)], authorities: [ns(ZONE, `ns1.${ZONE}`)] };
	const denial = {
		authorities: [
			soa(ZONE, 3600, 300),
			sig(ZONE, types.SOA),
			nsec(WWW),
			sig(WWW, types.NSEC),
			nsec3(`abc.${ZONE}`),
			sig(`abc.${ZONE}`, types.NSEC3)
		]
	};

	it("C9: leaves them out without DO, and passes them on with it", async () => {
		const off = await ask(saying(positive), WWW);
		expect([lines(off.value?.answers ?? []), off.value?.authorities]).toEqual([[`${WWW} A 203.0.113.9`], []]);
		const on = await ask(saying(positive), WWW, { wanted: true });
		expect([lines(on.value?.answers ?? []), on.value?.authorities]).toEqual([[`${WWW} A 203.0.113.9`, `${WWW} RRSIG A`], []]);
	});

	it("C9: gives a denial its SOA alone without DO, and the signatures, NSEC and NSEC3 with it", async () => {
		const off = await ask(saying(denial), WWW);
		expect([off.value?.answers, lines(off.value?.authorities ?? [])]).toEqual([[], [`${ZONE} SOA`]]);
		const on = await ask(saying(denial), WWW, { wanted: true });
		expect(lines(on.value?.authorities ?? [])).toEqual([
			`${ZONE} SOA`,
			`${ZONE} RRSIG SOA`,
			`${WWW} NSEC`,
			`${WWW} RRSIG NSEC`,
			`abc.${ZONE} NSEC3`,
			`abc.${ZONE} RRSIG NSEC3`
		]);
	});

	it("C9: answers a question for RRSIG with the signatures at the name, without DO too", async () => {
		const out = await ask(saying({ answers: [sig(WWW, types.A), sig(WWW, types.TXT)] }), WWW, { type: "RRSIG" });
		expect(lines(out.value?.answers ?? [])).toEqual([`${WWW} RRSIG A`, `${WWW} RRSIG TXT`]);
	});

	it("C9: answers a question for NSEC with the NSEC alone, without DO", async () => {
		const out = await ask(saying({ answers: [nsec(WWW), sig(WWW, types.NSEC)] }), WWW, { type: "NSEC" });
		expect(lines(out.value?.answers ?? [])).toEqual([`${WWW} NSEC`]);
	});

	it("C9: keeps the type asked for to the name the chain ends at: no signature of a link, and no NSEC of a denial", async () => {
		const linked = { answers: [cname(WWW, `b.${ZONE}`), sig(WWW, types.CNAME), nsec(`b.${ZONE}`)] };
		const chain = await ask(saying(linked), WWW, { type: "NSEC" });
		expect(lines(chain.value?.answers ?? [])).toEqual([`${WWW} CNAME b.${ZONE}`, `b.${ZONE} NSEC`]);
		const name = `x.d.${ZONE}`;
		const redirected = { answers: [dname(`d.${ZONE}`, `t.${ZONE}`), sig(`d.${ZONE}`, types.DNAME), sig(`x.t.${ZONE}`, types.A)] };
		const signatures = await ask(saying(redirected, name), name, { type: "RRSIG" });
		expect(lines(signatures.value?.answers ?? [])).toEqual([
			`${name} CNAME x.t.${ZONE}`,
			`d.${ZONE} DNAME t.${ZONE}`,
			`x.t.${ZONE} RRSIG A`
		]);
		const out = await ask(saying(denial), WWW, { type: "NSEC" });
		expect(lines(out.value?.authorities ?? [])).toEqual([`${ZONE} SOA`]);
	});
});

describe("sets", () => {
	it("gives each record once and every record of a set the lowest TTL", async () => {
		const answers = [a(WWW, "203.0.113.9", 500), a(WWW, "203.0.113.10", 60), a("WWW.example.net.", "203.0.113.9", 400)];
		const out = await ask(saying({ answers }), WWW);
		expect([lines(out.value?.answers ?? []), ttls(out.value?.answers ?? [])]).toEqual([
			[`${WWW} A 203.0.113.9`, `${WWW} A 203.0.113.10`],
			[60, 60]
		]);
	});
});

describe("a denial", () => {
	it("passes on no SOA from above the zone that speaks and none of another name, and no TTL is lowered", async () => {
		const own = soa(ZONE, 3600, 300);
		const out = await ask(saying({ authorities: [soa("net."), soa(`other.${ZONE}`), own, nsec("org.")] }), WWW, { wanted: true });
		expect([lines(out.value?.authorities ?? []), ttls(out.value?.authorities ?? []), out.value?.rcode]).toEqual([[`${ZONE} SOA`], [3600], 0]);
	});

	it("says rcode 3 where the server said so, and 0 for a name that has nothing of the type", async () => {
		const where = world({ net: "bare TXT here" });
		const nodata = await ask(where, `bare.${ZONE}`);
		const nxdomain = await ask(where, `gone.${ZONE}`);
		expect([nodata.value?.rcode, nxdomain.value?.rcode]).toEqual([0, 3]);
		expect([lines(nodata.value?.authorities ?? []), lines(nxdomain.value?.authorities ?? [])]).toEqual([[`${ZONE} SOA`], [`${ZONE} SOA`]]);
	});
});

describe("the DS of a zone that has a route", () => {
	const start = () => ({ start: route(NET, ZONE), apart: false });

	it("C10: is what the zone's own servers say, with the signed SOA the engine looks for", async () => {
		const where = saying({ authorities: [soa(ZONE), sig(ZONE, types.SOA)] }, ZONE);
		const out = await ask(where, ZONE, { type: "DS", wanted: true, route: { kind: "stub" }, resolver: { start } });
		expect([out.value?.rcode, out.value?.answers, out.value?.authenticated]).toEqual([0, [], false]);
		expect(lines(out.value?.authorities ?? [])).toEqual([`${ZONE} SOA`, `${ZONE} RRSIG SOA`]);
		expect(showsSigned(out.value, ZONE)).toBe(true);
		expect(where.exchange.calls.map((call) => call.to.address)).toEqual([NET]);
	});

	it("C10: passes a DS the zone's server has as it came", async () => {
		const out = await ask(saying({ answers: [ds(ZONE, 300)] }, ZONE), ZONE, { type: "DS", resolver: { start } });
		expect(lines(out.value?.answers ?? [])).toEqual([`${ZONE} DS`]);
	});
});

describe("what resolve hands the walk", () => {
	/** A walk that notes what it is run and asked with. */
	function counting(walk) {
		const counted = {
			runs: [],
			finds: [],
			run: (options, fn) => {
				counted.runs.push(options);
				return walk.run(options, fn);
			},
			find: (call, request) => {
				counted.finds.push({ call, name: request.name.toLowerCase() });
				return walk.find(call, request);
			}
		};
		return counted;
	}

	it("runs the walk once for a question, with its settings, and finds each name of the chain in that one call", async () => {
		const where = world({ net: "www CNAME a.example.org.", org: "a A 203.0.113.9" });
		const walk = counting(where.walk);
		const signal = new AbortController().signal;
		const out = await ask(where, WWW, {
			wanted: true,
			lan: false,
			isolated: true,
			deadline: 60000,
			signal,
			resolver: { walk, minimise: false }
		});
		expect(out.value?.answers.length).toBe(2);
		expect(walk.runs).toHaveLength(1);
		const { address, ...settings } = walk.runs[0];
		expect([typeof address, settings]).toEqual([
			"function",
			{ signal, lan: false, isolated: true, deadline: 60000, checking: true, unchecked: false, minimise: false }
		]);
		expect(walk.finds.map((find) => find.name)).toEqual([WWW, "a.example.org."]);
		expect(walk.finds[0].call).toBe(walk.finds[1].call);
	});

	it("asks start for every name of the chain, with the options, and asks what it gives", async () => {
		const where = world({ net: "www CNAME a.example.org.", org: "a A 203.0.113.9" });
		const seen = [];
		const start = (name, options, from) => {
			seen.push([name.toLowerCase(), options.route, from?.kind]);
			return { start: null, apart: false };
		};
		await ask(where, WWW, { route: "r", resolver: { start } });
		expect(seen).toEqual([
			[WWW, "r", undefined],
			["a.example.org.", "r", undefined]
		]);
	});

	it("fails a question with a route when nothing says how to start there, and asks nothing", async () => {
		const where = world();
		const out = await ask(where, WWW, { route: { kind: "stub" } });
		expect([out.error?.code, where.exchange.calls.length]).toEqual(["failed", 0]);
	});

	it("answers no class but IN, and looks at nothing else first", async () => {
		const where = world();
		const walk = counting(where.walk);
		const resolve = createResolve({ walk, clock: where.clock });
		const out = await settle(where, resolve({ name: WWW, type: types.A, class: 3 }, optionsFor()));
		expect([out.error?.code, walk.runs.length, where.exchange.calls.length]).toEqual(["failed", 0, 0]);
	});
});

describe("a rejection", () => {
	const thrown = (error) => ({
		start: () => {
			throw error;
		}
	});

	it("goes through with its code, and a bogus one with its reason", async () => {
		for (const code of ["timeout", "unreachable", "bogus", "read-only", "limit", "busy", "unready", "address", "failed", "loop"]) {
			const cause = Object.assign(new Error("inner"), { code, reason: "expired" });
			const out = await ask(world(), WWW, { resolver: thrown(cause) });
			expect([out.error?.code, out.error?.reason, out.error?.cause]).toEqual([code, code === "bogus" ? "expired" : undefined, cause]);
		}
	});

	it("makes anything else failed, with the text in cause and not in the message", async () => {
		const cause = Object.assign(new Error("lost 10.0.10.7 on the way"), { code: "ECONNRESET" });
		const out = await ask(world(), WWW, { resolver: thrown(cause) });
		expect([out.error?.code, out.error?.cause]).toEqual(["failed", cause]);
		expect(out.error?.message).toBe(`resolver: ${WWW} A could not be answered (failed)`);
	});

	it("comes through from the walk: a server that never answers", async () => {
		const where = world();
		where.exchange.silent(NET);
		const out = await ask(where, WWW);
		expect(["timeout", "unreachable", "failed"]).toContain(out.error?.code);
		expect(out.error?.message).toBe(`resolver: ${WWW} A could not be answered (${out.error?.code})`);
	});
});

describe("the records of a result", () => {
	it("are new, frozen, and hold octets of their own", async () => {
		const name = `sub.${ZONE}`;
		const where = saying({ answers: [ds(name, 300)] }, name);
		let source;
		const walk = {
			run: where.walk.run,
			find: async (call, request) => {
				const found = await where.walk.find(call, request);
				source = found.reply.message.answers[0];
				return found;
			}
		};
		const out = await ask(where, name, { type: "DS", resolver: { walk } });
		const [record] = out.value.answers;
		expect([Object.isFrozen(out.value), Object.isFrozen(out.value.answers), Object.isFrozen(record), Object.isFrozen(record.data)]).toEqual([
			true,
			true,
			true,
			true
		]);
		expect(record).not.toBe(source);
		source.data.digest.fill(0);
		expect([...record.data.digest]).toEqual(Array(32).fill(7));
	});
});

describe("createResolve", () => {
	it("takes a question as it is given, and stop only gets names", async () => {
		const stop = stopper();
		const where = world({ net: "www CNAME b\nb A 203.0.113.9" });
		const resolve = createResolve({ walk: where.walk, clock: where.clock });
		const out = await settle(where, resolve({ name: "www.example.net.", type: types.A, class: 1 }, optionsFor({ stop })));
		expect(wellFormed(out.value, { name: "www.example.net.", type: types.A, class: 1 })).toBe(true);
		expect([out.value?.answers.length, stop.calls]).toEqual([2, [`b.${ZONE}`]]);
	});
});
