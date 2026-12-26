/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/chain.test.vitest.mjs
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
 * @fileoverview Following a chain of CNAMEs and DNAMEs (design 3.3): which records are believed, what `stop` and `hidden` are asked, where
 * a chain ends, and 500 made-up chains against a plain model of them.
 */

import { describe, expect, it } from "vitest";
import { createRandom } from "./helpers/random.mjs";
import { asked, respond, types } from "./helpers/walking.mjs";
import { ds, rrsig } from "./helpers/referrals.mjs";
import { wire } from "./helpers/codec.mjs";
import { setWire } from "../src/lib/codec.mjs";
import { COM, NET, ORG, a, ask, cname, dname, lines, says, soa, stopper, ttls, world } from "./helpers/answering.mjs";

/** A label of the longest length there is. */
const LONG = "x".repeat(63);
/** The questions, each once: a server that isn't known to keep case is asked about a missing name a second time, in small letters. */
const once = (where) => [...new Set(asked(where))];
/** A chain of `links` CNAMEs in example.net., l0 to the last, which has an address. */
const chain = (links) =>
	`${Array.from({ length: links }, (_, i) => `l${i} CNAME l${i + 1}`).join("\n")}\nl${links} A 203.0.113.9`;

describe("a chain of CNAMEs", () => {
	it("C1: sorts CNAMEs that came out of order, drops a stranger's record and a repeated one, and asks nothing more", async () => {
		const where = world();
		says(where, NET, {
			"a.example.net.": {
				answers: [
					cname("b.example.net.", "c.example.net."),
					cname("a.example.net.", "b.example.net."),
					a("c.example.net.", "203.0.113.9"),
					a("c.example.net.", "203.0.113.9"),
					a("evil.example.org.", "203.0.113.66")
				]
			}
		});
		const stop = stopper();
		const out = await ask(where, "a.example.net.", { stop });
		expect(lines(out.value?.answers ?? [])).toEqual([
			"a.example.net. CNAME b.example.net.",
			"b.example.net. CNAME c.example.net.",
			"c.example.net. A 203.0.113.9"
		]);
		expect([out.value?.rcode, out.value?.authorities, out.value?.next, out.value?.authenticated]).toEqual([0, [], null, false]);
		expect(stop.calls).toEqual(["b.example.net.", "c.example.net."]);
		expect(asked(where)).toEqual(["198.51.100.1 net. A", "198.51.100.2 example.net. A", `${NET} a.example.net. A`]);
	});

	it("C1b: asks anew for a target outside the speaking zone although the reply has a record of it", async () => {
		const where = world({ org: "a A 203.0.113.9" });
		says(where, NET, {
			"www.example.net.": { answers: [cname("www.example.net.", "a.example.org."), a("a.example.org.", "203.0.113.66")] }
		});
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(["www.example.net. CNAME a.example.org.", "a.example.org. A 203.0.113.9"]);
		expect(asked(where)).toEqual([
			"198.51.100.1 net. A",
			"198.51.100.2 example.net. A",
			`${NET} www.example.net. A`,
			"198.51.100.1 org. A",
			"198.51.100.3 example.org. A",
			`${ORG} a.example.org. A`
		]);
	});

	it("C1c: asks anew for a target in the speaking zone that the reply says nothing about", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": { answers: [cname("www.example.net.", "gone.example.net.")] },
			"gone.example.net.": { answers: [a("gone.example.net.", "203.0.113.9")] }
		});
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(["www.example.net. CNAME gone.example.net.", "gone.example.net. A 203.0.113.9"]);
		expect(asked(where).slice(2)).toEqual([`${NET} www.example.net. A`, `${NET} gone.example.net. A`]);
	});

	it("gives the CNAMEs their signatures after them and the address its own, when DO is set", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": {
				answers: [
					a("b.example.net.", "203.0.113.9"),
					rrsig("b.example.net.", types.A, "example.net.", 300),
					cname("www.example.net.", "b.example.net."),
					rrsig("www.example.net.", types.CNAME, "example.net.", 300)
				]
			}
		});
		const out = await ask(where, "www.example.net.", { wanted: true });
		expect(lines(out.value?.answers ?? [])).toEqual([
			"www.example.net. CNAME b.example.net.",
			"www.example.net. RRSIG CNAME",
			"b.example.net. A 203.0.113.9",
			"b.example.net. RRSIG A"
		]);
	});
});

describe("a name that doesn't exist at the end of a chain", () => {
	const gone = "www CNAME gone";
	const reply = ["www.example.org. CNAME gone.example.org."];

	it("NXD: follows the CNAME of an NXDOMAIN reply and gives rcode 3 with the SOA", async () => {
		const where = world({ org: gone });
		const stop = stopper();
		const out = await ask(where, "www.example.org.", { stop });
		expect(lines(out.value?.answers ?? [])).toEqual(reply);
		expect([out.value?.rcode, lines(out.value?.authorities ?? []), out.value?.next]).toEqual([3, ["example.org. SOA"], null]);
		expect(stop.calls).toEqual(["gone.example.org."]);
		expect(once(where).filter((line) => line.includes("gone"))).toEqual([]);
	});

	it("NXD-stop: gives rcode 0 and next when stop says yes at the missing target", async () => {
		const where = world({ org: gone });
		const out = await ask(where, "www.example.org.", { stop: stopper("gone.example.org.") });
		expect(lines(out.value?.answers ?? [])).toEqual(reply);
		expect([out.value?.rcode, out.value?.authorities, out.value?.next]).toEqual([0, [], "gone.example.org."]);
	});

	it("NXD-far: asks a target in another zone anew and takes that reply's rcode", async () => {
		const where = world({ org: "www CNAME gone.example.com." });
		const out = await ask(where, "www.example.org.");
		expect(lines(out.value?.answers ?? [])).toEqual(["www.example.org. CNAME gone.example.com."]);
		expect([out.value?.rcode, lines(out.value?.authorities ?? [])]).toEqual([3, ["example.com. SOA"]]);
		expect(once(where)).toContain(`${COM} gone.example.com. A`);
	});

	it("NXD-kept: takes no rcode from an earlier reply", async () => {
		const where = world({ org: "a A 203.0.113.9" });
		says(where, NET, { "www.example.net.": { rcode: 3, answers: [cname("www.example.net.", "a.example.org.")] } });
		const out = await ask(where, "www.example.net.");
		expect([out.value?.rcode, lines(out.value?.answers ?? [])]).toEqual([
			0,
			["www.example.net. CNAME a.example.org.", "a.example.org. A 203.0.113.9"]
		]);
	});

	it("gives the SOA and rcode 0 for a target in the same zone that has nothing of the type", async () => {
		const where = world({ org: "www CNAME bare\nbare TXT here" });
		const out = await ask(where, "www.example.org.");
		expect([out.value?.rcode, lines(out.value?.answers ?? []), lines(out.value?.authorities ?? [])]).toEqual([
			0,
			["www.example.org. CNAME bare.example.org."],
			["example.org. SOA"]
		]);
		expect(once(where).filter((line) => line.includes("bare"))).toEqual([]);
	});
});

describe("stop", () => {
	const three = "a CNAME b\nb CNAME c\nc A 203.0.113.9";
	const ab = "a.example.net. CNAME b.example.net.";
	const bc = "b.example.net. CNAME c.example.net.";

	it("C2: ends the chain at the first link, with next", async () => {
		const stop = stopper("b.example.net.");
		const out = await ask(world({ net: three }), "a.example.net.", { stop });
		expect([out.value?.rcode, lines(out.value?.answers ?? []), out.value?.authorities, out.value?.next]).toEqual([
			0,
			[ab],
			[],
			"b.example.net."
		]);
		expect(stop.calls).toEqual(["b.example.net."]);
	});

	it("C2: ends the chain at the second link although the reply has the target's records", async () => {
		const stop = stopper("c.example.net.");
		const out = await ask(world({ net: three }), "a.example.net.", { stop });
		expect([lines(out.value?.answers ?? []), out.value?.next]).toEqual([[ab, bc], "c.example.net."]);
		expect(stop.calls).toEqual(["b.example.net.", "c.example.net."]);
	});

	it("C2: asks nothing for a target that stop takes", async () => {
		const where = world({ net: "www CNAME a.example.org." });
		const out = await ask(where, "www.example.net.", { stop: stopper("a.example.org.") });
		expect([lines(out.value?.answers ?? []), out.value?.next]).toEqual([
			["www.example.net. CNAME a.example.org."],
			"a.example.org."
		]);
		expect(asked(where)).toHaveLength(3);
	});

	it("asks stop with the target folded, and keeps the letters the server sent in the records", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": {
				answers: [cname("WWW.Example.net.", "B.Example.NET."), a("b.example.net.", "203.0.113.9")]
			}
		});
		const stop = stopper();
		const out = await ask(where, "www.example.net.", { stop });
		expect(stop.calls).toEqual(["b.example.net."]);
		expect((out.value?.answers ?? []).map((each) => [each.name, each.data.target ?? each.data.address])).toEqual([
			["WWW.Example.net.", "B.Example.NET."],
			["b.example.net.", "203.0.113.9"]
		]);
	});

	it("fails the call when stop throws, with what it threw in cause", async () => {
		const out = await ask(world({ net: three }), "a.example.net.", {
			stop: () => {
				throw Object.assign(new Error("boom"), { code: "limit" });
			}
		});
		expect([out.error?.code, out.error?.cause?.cause?.message]).toEqual(["failed", "boom"]);
	});
});

describe("hidden", () => {
	const three = "a CNAME b\nb CNAME c\nc A 203.0.113.9";

	it("hidden: a target the same server has already answered is not handed out, and stop is asked first", async () => {
		const order = [];
		const stop = (name) => {
			order.push(`stop ${name}`);
			return false;
		};
		const hidden = (name, options) => {
			order.push(`hidden ${name} ${options.lan}`);
			return name === "c.example.net.";
		};
		const out = await ask(world({ net: three }), "a.example.net.", { stop, resolver: { hidden } });
		expect([out.error?.code, out.value]).toEqual(["address", undefined]);
		expect(order).toEqual([
			"stop b.example.net.",
			"hidden b.example.net. true",
			"stop c.example.net.",
			"hidden c.example.net. true"
		]);
	});

	it("never asks hidden about a target that stop takes", async () => {
		const seen = [];
		const out = await ask(world({ net: three }), "a.example.net.", {
			stop: stopper("b.example.net."),
			resolver: {
				hidden: (name) => {
					seen.push(name);
					return true;
				}
			}
		});
		expect([out.value?.next, seen]).toEqual(["b.example.net.", []]);
	});

	it("asks nothing about a hidden target in another zone", async () => {
		const where = world({ net: "www CNAME a.example.org." });
		const out = await ask(where, "www.example.net.", { resolver: { hidden: () => true } });
		expect(out.error?.code).toBe("address");
		expect(asked(where)).toHaveLength(3);
	});
});

describe("a DNAME", () => {
	const owner = "d.example.net.";
	const target = "t.example.net.";
	const above = dname(owner, target, 120);
	const there = { answers: [a("x.t.example.net.", "203.0.113.9")] };

	it("C3: makes the CNAME from a DNAME alone, with the DNAME's TTL and no signature of its own", async () => {
		const where = world();
		says(where, NET, {
			"x.d.example.net.": { answers: [above, rrsig(owner, types.DNAME, "example.net.", 120)] },
			"x.t.example.net.": there
		});
		const stop = stopper();
		const out = await ask(where, "x.d.example.net.", { wanted: true, stop });
		expect(lines(out.value?.answers ?? [])).toEqual([
			"x.d.example.net. CNAME x.t.example.net.",
			"d.example.net. DNAME t.example.net.",
			"d.example.net. RRSIG DNAME",
			"x.t.example.net. A 203.0.113.9"
		]);
		expect(ttls(out.value?.answers ?? []).slice(0, 2)).toEqual([120, 120]);
		expect(stop.calls).toEqual(["x.t.example.net."]);
		expect(once(where)).toContain(`${NET} x.t.example.net. A`);
	});

	it("C3: takes the server's CNAME when it is the DNAME's, with its own TTL and signature", async () => {
		const where = world();
		says(where, NET, {
			"x.d.example.net.": {
				answers: [
					above,
					cname("x.d.example.net.", "x.T.example.net.", 60),
					rrsig("x.d.example.net.", types.CNAME, "example.net.", 60),
					...there.answers
				]
			}
		});
		const out = await ask(where, "x.d.example.net.", { wanted: true });
		expect(lines(out.value?.answers ?? [])).toEqual([
			"x.d.example.net. CNAME x.t.example.net.",
			"d.example.net. DNAME t.example.net.",
			"x.d.example.net. RRSIG CNAME",
			"x.t.example.net. A 203.0.113.9"
		]);
		expect(ttls(out.value?.answers ?? [])[0]).toBe(60);
	});

	it("C3: refuses a reply whose CNAME differs from the DNAME's, and asks the next server", async () => {
		const where = world({ second: true });
		let first = null;
		for (const address of [NET, "203.0.113.8"]) {
			says(where, address, {
				"x.d.example.net.": () => {
					first ??= address;
					const to = address === first ? "y.example.net." : "x.t.example.net.";
					return { answers: [above, cname("x.d.example.net.", to)] };
				},
				"x.t.example.net.": there
			});
		}
		const out = await ask(where, "x.d.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual([
			"x.d.example.net. CNAME x.t.example.net.",
			"d.example.net. DNAME t.example.net.",
			"x.t.example.net. A 203.0.113.9"
		]);
		const full = asked(where).filter((line) => line.endsWith(" x.d.example.net. A"));
		expect(new Set(full.map((line) => line.split(" ")[0])).size).toBe(2);
	});

	it("C3: fails a name that the DNAME makes too long", async () => {
		const where = world();
		const far = `${LONG}.${LONG}.${LONG}.example.net.`;
		says(where, NET, { [`${LONG}.d.example.net.`]: { answers: [dname(owner, far)] } });
		const out = await ask(where, `${LONG}.d.example.net.`);
		expect([out.error?.code, out.value]).toEqual(["failed", undefined]);
	});

	it("doesn't redirect the DNAME's own name", async () => {
		const where = world();
		says(where, NET, { "d.example.net.": { answers: [above] } });
		const stop = stopper();
		const out = await ask(where, "d.example.net.", { stop });
		expect([out.value?.rcode, out.value?.answers, out.value?.next, stop.calls]).toEqual([0, [], null, []]);
	});

	it("takes no DNAME and no SOA from above the zone of the server that speaks", async () => {
		const where = world({ org: "x.net A 203.0.113.66" });
		says(where, NET, {
			"x.example.net.": { answers: [dname("net.", "org.")], authorities: [soa("net.")] }
		});
		const stop = stopper();
		const out = await ask(where, "x.example.net.", { stop });
		expect([out.value?.answers, out.value?.authorities, stop.calls]).toEqual([[], [], []]);
		expect(asked(where)).toHaveLength(3);
	});
});

/** A world with two servers for example.net.: the one asked first says `bad` about a name, the other `good`. `rest` is what both say of others. */
function twoServers(name, bad, good, rest = {}) {
	const where = world({ second: true });
	let first = null;
	for (const address of [NET, "203.0.113.8"]) {
		says(where, address, {
			...rest,
			[name]: () => {
				first ??= address;
				return address === first ? bad : good;
			}
		});
	}
	return where;
}

describe("a DNAME in the reply to a shortened name", () => {
	const name = "x.y.d.example.net.";
	const made = [
		"x.y.d.example.net. CNAME x.y.t.example.net.",
		"d.example.net. DNAME t.example.net.",
		"x.y.t.example.net. A 203.0.113.9"
	];
	const good = { answers: [dname("d.example.net.", "t.example.net."), a("x.y.t.example.net.", "203.0.113.9")] };

	it("short: has the whole name asked, and the target isn't asked by itself", async () => {
		const where = world({ net: "d DNAME t.example.net.\nx.y.t A 203.0.113.9" });
		const stop = stopper();
		const out = await ask(where, name, { stop });
		expect(lines(out.value?.answers ?? [])).toEqual(made);
		expect(stop.calls).toEqual(["x.y.t.example.net."]);
		expect(once(where).slice(-2)).toEqual([`${NET} y.d.example.net. A`, `${NET} ${name} A`]);
	});

	it("short-only: is not read itself", async () => {
		const where = world();
		says(where, NET, {
			"y.d.example.net.": { answers: [dname("d.example.net.", "u.example.net."), a(name, "203.0.113.66")] },
			[name]: good
		});
		const stop = stopper();
		const out = await ask(where, name, { stop });
		expect([lines(out.value?.answers ?? []), stop.calls]).toEqual([made, ["x.y.t.example.net."]]);
	});

	it("short-two: a contradiction in it ends nothing, and one in the reply to the whole name sends the question to the next server", async () => {
		const bad = { answers: [dname("d.example.net.", "t.example.net."), dname("d.example.net.", "u.example.net.")] };
		const out = await ask(twoServers(name, bad, good, { "y.d.example.net.": bad }), name);
		expect(lines(out.value?.answers ?? [])).toEqual(made);
	});
});

describe("what a name gives, for each mixture of records", () => {
	const name = "x.d.example.net.";
	const above = dname("d.example.net.", "t.example.net.");
	const agreeing = cname(name, "x.t.example.net.");
	const other = cname(name, "z.example.net.");
	const redirected = [`${name} CNAME x.t.example.net.`, "d.example.net. DNAME t.example.net."];
	const alias = `${name} CNAME z.example.net.`;
	/** For each type: a record at the name that answers it, and its line. */
	const own = {
		A: [a(name, "203.0.113.66"), `${name} A 203.0.113.66`],
		DS: [ds(name, 300), `${name} DS`],
		DNAME: [dname(name, "u.example.net."), `${name} DNAME u.example.net.`],
		CNAME: [other, alias],
		ANY: [a(name, "203.0.113.66"), `${name} A 203.0.113.66`]
	};
	for (const [type, [record, line]] of Object.entries(own)) {
		it(`mixture: a question for ${type}`, async () => {
			const below = type === "CNAME" ? agreeing : record;
			const beside = { CNAME: [alias], ANY: [alias, line] }[type] ?? [line];
			const cases = [
				["its records alone", [record], [line]],
				["a CNAME alone", [other], [alias]],
				["a CNAME beside its records", type === "CNAME" ? [other, a(name, "203.0.113.66")] : [other, record], beside],
				["two different CNAMEs", [other, agreeing], "failed"],
				["a DNAME above", [above], redirected],
				["a DNAME above, and its records below that", [above, below], redirected],
				["a DNAME above, and the CNAME it makes", [above, agreeing], redirected],
				["a DNAME above, and another CNAME", [above, other], "failed"],
				["two different DNAMEs above", [above, dname("d.example.net.", "u.example.net.")], "failed"]
			];
			for (const [what, answers, expected] of cases) {
				const where = world();
				says(where, NET, { [name]: { answers } });
				const out = await ask(where, name, { type });
				expect([what, out.error?.code ?? lines(out.value?.answers ?? [])]).toEqual([what, expected]);
			}
		});
	}
});

describe("one reading of a reply", () => {
	const good = { answers: [cname("www.example.net.", "z.example.net."), a("z.example.net.", "203.0.113.9")] };
	const taken = ["www.example.net. CNAME z.example.net.", "z.example.net. A 203.0.113.9"];

	it("below: ignores a second DNAME below the first", async () => {
		const where = world();
		says(where, NET, {
			"x.e.d.example.net.": {
				answers: [
					dname("e.d.example.net.", "other.example.net."),
					dname("e.d.example.net.", "more.example.net."),
					dname("d.example.net.", "t.example.net."),
					cname("x.e.d.example.net.", "x.e.t.example.net."),
					a("x.e.t.example.net.", "203.0.113.9")
				]
			}
		});
		const out = await ask(where, "x.e.d.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual([
			"x.e.d.example.net. CNAME x.e.t.example.net.",
			"d.example.net. DNAME t.example.net.",
			"x.e.t.example.net. A 203.0.113.9"
		]);
	});

	it("two-cnames: sets aside a reply with two different CNAMEs at one name, and asks the next server", async () => {
		const bad = { answers: [cname("www.example.net.", "x.example.net."), cname("www.example.net.", "y.example.net.")] };
		const where = twoServers("www.example.net.", bad, good);
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(taken);
	});

	it("letters: takes two CNAMEs whose targets differ in letters alone as one", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": { answers: [cname("www.example.net.", "z.example.net."), cname("www.example.net.", "Z.example.net.")] }
		});
		for (const type of ["CNAME", "ANY"]) {
			const out = await ask(where, "www.example.net.", { type });
			expect([type, lines(out.value?.answers ?? [])]).toEqual([type, ["www.example.net. CNAME z.example.net."]]);
		}
	});

	it("two-dnames: sets aside a reply with two different DNAMEs at one name", async () => {
		const bad = { answers: [dname("d.example.net.", "x.example.net."), dname("d.example.net.", "y.example.net.")] };
		const good = { answers: [dname("d.example.net.", "z.example.net."), a("w.z.example.net.", "203.0.113.9")] };
		const out = await ask(twoServers("w.d.example.net.", bad, good), "w.d.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual([
			"w.d.example.net. CNAME w.z.example.net.",
			"d.example.net. DNAME z.example.net.",
			"w.z.example.net. A 203.0.113.9"
		]);
	});

	it("later: a contradiction about a target costs the reply nothing: the target is asked by itself", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": {
				answers: [
					cname("www.example.net.", "b.example.net."),
					cname("b.example.net.", "x.example.net."),
					cname("b.example.net.", "y.example.net.")
				]
			},
			"b.example.net.": { answers: [a("b.example.net.", "203.0.113.9")] }
		});
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(["www.example.net. CNAME b.example.net.", "b.example.net. A 203.0.113.9"]);
	});

	it("elsewhere: a contradiction about a name that isn't in the chain counts for nothing", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": {
				answers: [...good.answers, cname("o.example.net.", "x.example.net."), cname("o.example.net.", "y.example.net.")]
			}
		});
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(taken);
	});

	it("zone: doesn't count a DNAME from above the zone against the CNAME below it", async () => {
		const where = world();
		says(where, NET, { "www.example.net.": { answers: [dname("net.", "org."), ...good.answers] } });
		const out = await ask(where, "www.example.net.");
		expect(lines(out.value?.answers ?? [])).toEqual(taken);
	});

	it("once: gives a DNAME that made a link and ends the chain once", async () => {
		const where = world({ net: "d DNAME e.example.net.\nx.e CNAME d.example.net." });
		const out = await ask(where, "x.d.example.net.", { type: "DNAME" });
		expect(lines(out.value?.answers ?? [])).toEqual([
			"x.d.example.net. CNAME x.e.example.net.",
			"x.e.example.net. CNAME d.example.net.",
			"d.example.net. DNAME e.example.net."
		]);
	});
});

/** What `group` has, but for `leaves`. */
const instead = (leaves, group) => new Proxy({}, { get: (_, key) => leaves[key] ?? group[key] });

/** How often the wire's name functions are called while `run` runs. */
async function counted(run) {
	let calls = 0;
	const domain = {};
	for (const name of ["canonical", "key", "equal", "within", "last", "count", "rebase", "octets", "compare"]) {
		domain[name] = (...args) => {
			calls++;
			return wire.domain[name](...args);
		};
	}
	setWire(instead({ domain: instead(domain, wire.domain) }, wire));
	try {
		return { out: await run(), calls };
	} finally {
		setWire(wire);
	}
}

describe("the work one reply gets", () => {
	const good = { answers: [a("www.example.net.", "203.0.113.9")] };
	const answer = ["www.example.net. A 203.0.113.9"];
	/** A reply that could be read, with `cnames` aliases below a DNAME and `dnames` other DNAMEs beside its answer. */
	const large = (cnames, dnames) => ({
		answers: [
			cname("www.example.net.", "t.example.net."),
			a("t.example.net.", "203.0.113.66"),
			dname("d.example.net.", "e.example.net."),
			...Array.from({ length: cnames }, (_, i) => cname(`x${i}.d.example.net.`, `x${i}.e.example.net.`)),
			...Array.from({ length: dnames }, (_, i) => dname(`y${i}.example.net.`, "z.example.net."))
		]
	});
	/** The octets of the reply of the server asked first. */
	const octets = (where) => {
		const [call] = where.exchange.calls.filter((each) => wire.decode(each.data).questions[0].name.toLowerCase() === "www.example.net.");
		return wire.encode({ ...wire.decode(call.data), answers: large(1100, 1100).answers }).length;
	};

	it("hostile: refuses a reply of 64 KB by its number of records, before it reads a name in it", async () => {
		const where = twoServers("www.example.net.", large(1100, 1100), good);
		const { out, calls } = await counted(() => ask(where, "www.example.net."));
		expect(octets(where)).toBeGreaterThan(50000);
		expect(octets(where)).toBeLessThan(65536);
		expect(lines(out.value?.answers ?? [])).toEqual(answer);
		expect(calls).toBeLessThan(2000);
	});

	it("long: reads no further into a chain than it may go", async () => {
		const where = world();
		const answers = Array.from({ length: 1000 }, (_, i) => cname(`w${i}.example.net.`, `w${i + 1}.example.net.`));
		says(where, NET, { "w0.example.net.": { answers } });
		const { out, calls } = await counted(() => ask(where, "w0.example.net."));
		expect(out.error?.code).toBe("limit");
		expect(calls).toBeLessThan(8000);
	});
});

describe("type CNAME and ANY", () => {
	const net = "d DNAME t.example.net.\nx.t A 203.0.113.9\nwww CNAME b\nb TXT here\nb A 203.0.113.9";
	const made = ["x.d.example.net. CNAME x.t.example.net.", "d.example.net. DNAME t.example.net."];

	for (const type of ["CNAME", "ANY"]) {
		it(`C4: ${type} below a DNAME gives the CNAME and the DNAME, and follows nothing`, async () => {
			const stop = stopper();
			const out = await ask(world({ net }), "x.d.example.net.", { type, stop });
			expect([lines(out.value?.answers ?? []), out.value?.next, stop.calls]).toEqual([made, null, []]);
		});

		it(`C4: ${type} at an alias gives the alias only, and follows nothing`, async () => {
			const stop = stopper();
			const out = await ask(world({ net }), "www.example.net.", { type, stop });
			expect([lines(out.value?.answers ?? []), out.value?.next, stop.calls]).toEqual([
				["www.example.net. CNAME b.example.net."],
				null,
				[]
			]);
		});
	}

	it("C4: drops a target's own records that were sent along", async () => {
		const where = world();
		says(where, NET, {
			"www.example.net.": { answers: [cname("www.example.net.", "b.example.net."), cname("b.example.net.", "c.example.net.")] }
		});
		const out = await ask(where, "www.example.net.", { type: "CNAME" });
		expect(lines(out.value?.answers ?? [])).toEqual(["www.example.net. CNAME b.example.net."]);
	});

	it("C4: ANY gives everything the name has", async () => {
		const out = await ask(world({ net }), "b.example.net.", { type: "ANY" });
		expect(lines(out.value?.answers ?? []).sort()).toEqual(["b.example.net. A 203.0.113.9", "b.example.net. TXT"]);
	});
});

describe("the end of a chain", () => {
	it("C5: follows 16 links", async () => {
		const out = await ask(world({ net: chain(16) }), "l0.example.net.");
		expect([out.value?.answers.length, lines(out.value?.answers.slice(16) ?? [])]).toEqual([17, ["l16.example.net. A 203.0.113.9"]]);
	});

	it("C5: fails with limit at the 17th link, without asking stop for it", async () => {
		const stop = stopper();
		const out = await ask(world({ net: chain(17) }), "l0.example.net.", { stop });
		expect([out.error?.code, stop.calls.length]).toEqual(["limit", 16]);
	});

	it("C5: sees a loop at once", async () => {
		const stop = stopper();
		const out = await ask(world({ net: "p CNAME q\nq CNAME p" }), "p.example.net.", { stop });
		expect([out.error?.code, stop.calls]).toEqual(["limit", ["q.example.net."]]);
	});

	it("C5: sees a loop of DNAMEs", async () => {
		const stop = stopper();
		const out = await ask(world({ net: "d DNAME e.example.net.\ne DNAME d.example.net." }), "x.d.example.net.", { stop });
		expect([out.error?.code, stop.calls]).toEqual(["limit", ["x.e.example.net."]]);
	});

	// Until R9 nothing is authenticated, so these two prove nothing yet: R9 has to prove them for a wildcard and a DNAME.
	it("C6: a chain that stop cuts after a CNAME from a wildcard is not authenticated", async () => {
		const where = world({ net: "*.w CNAME b" });
		const out = await ask(where, "a.w.example.net.", { wanted: true, stop: stopper("b.example.net.") });
		expect([out.value?.next, out.value?.authenticated]).toEqual(["b.example.net.", false]);
	});

	it("C6: a chain that stop cuts after a DNAME is not authenticated", async () => {
		const where = world({ net: "d DNAME t.example.net." });
		const out = await ask(where, "x.d.example.net.", { wanted: true, stop: stopper("x.t.example.net.") });
		expect([out.value?.next, out.value?.authenticated]).toEqual(["x.t.example.net.", false]);
	});
});

/* ---- 500 made-up chains against a plain model ---- */

const ZONES = ["example.net.", "example.org.", "example.com."];
const SERVER = { "example.net.": NET, "example.org.": ORG, "example.com.": COM };
const tld = (zone) => zone.slice("example.".length);
const full = (name) => `${name.first}.${name.parent}`;
const zoneOf = (name) => ZONES.find((zone) => name.parent.endsWith(`.${zone}`));

/** A chain, its end, and where stop and hidden say yes, from one seed. */
function made(seed) {
	const random = createRandom({ seed });
	const links = random.int(19);
	const names = [{ first: "h0", parent: `b0.${ZONES[random.int(3)]}` }];
	const redirected = [];
	for (let i = 0; i < links; i++) {
		redirected.push(random.int(3) === 0);
		const zone = random.int(2) === 0 ? zoneOf(names[i]) : ZONES[random.int(3)];
		names.push({ first: redirected[i] ? names[i].first : `h${i + 1}`, parent: `b${i + 1}.${zone}` });
	}
	let loop = false;
	if (links > 0 && !redirected[links - 1] && random.int(8) === 0) {
		loop = true;
		names[links] = names[random.int(links)];
	}
	const end = ["data", "nodata", "nxdomain"][random.int(3)];
	const stopAt = links > 0 && random.int(6) === 0 ? 1 + random.int(links) : 0;
	const hiddenAt = links > 0 && random.int(8) === 0 ? 1 + random.int(links) : 0;
	// The last name of a loop is an earlier one, and it is never put to stop or hidden again: they mean the earlier link then, or none.
	const once = (at) => (loop && at === links ? 0 : at);
	return { seed, random, links, names, redirected, loop, end, stopAt: once(stopAt), hiddenAt: once(hiddenAt) };
}

/** What the model says comes out: the outcome, the targets `stop` is asked for, and the lines of the answer. */
function expected(world) {
	const { links, names, redirected, loop, end, stopAt, hiddenAt } = world;
	const calls = [];
	const cnames = [];
	const dnames = [];
	for (let i = 1; i <= links; i++) {
		const [before, after] = [names[i - 1], names[i]];
		cnames.push(`${full(before)} CNAME ${full(after)}`);
		if (redirected[i - 1]) dnames.push(`${before.parent} DNAME ${after.parent}`);
		if ((loop && i === links) || i > 16) return { outcome: "limit", calls };
		calls.push(full(after));
		if (i === stopAt) return { outcome: "stopped", calls, answers: [...cnames, ...dnames], rcode: 0, next: full(after) };
		if (i === hiddenAt) return { outcome: "address", calls };
	}
	const last = names[links];
	const answers = [...cnames, ...dnames, ...(end === "data" ? [`${full(last)} A 203.0.113.9`] : [])];
	const authorities = end === "data" ? [] : [`${zoneOf(last)} SOA`];
	return { outcome: end, calls, answers, rcode: end === "nxdomain" ? 3 : 0, next: null, authorities };
}

/** What the server of one zone says about a name of the chain: as much of the chain as it follows, shuffled, doubled, with strangers. */
function replyOf(world, zone, asked) {
	const { random, links, names, redirected, loop, end } = world;
	let at = names.findIndex((name) => full(name) === asked);
	if (at < 0) return {};
	const answers = [];
	const authorities = [];
	let rcode = 0;
	for (;;) {
		if (at === links) {
			if (end === "data") answers.push(a(full(names[at]), "203.0.113.9"));
			else authorities.push(soa(zone));
			if (end === "nxdomain") rcode = 3;
			break;
		}
		const [before, after] = [names[at], names[at + 1]];
		if (redirected[at]) answers.push(dname(before.parent, after.parent));
		// A server may leave out the CNAME that a DNAME makes.
		if (!redirected[at] || random.int(2) === 0) answers.push(cname(full(before), full(after)));
		const next = zoneOf(after);
		if (next !== zone) {
			answers.push(a(full(after), "203.0.113.66"));
			if (tld(next) !== tld(zone)) answers.push(dname(tld(next), "evil.example.com."));
			break;
		}
		// Some servers don't follow their own aliases, and nobody follows a loop twice.
		if (random.int(4) === 0 || (loop && at + 1 === links)) break;
		at++;
	}
	answers.push(a(`zz.${zone}`, "203.0.113.66"), a("other.invalid.", "203.0.113.66"));
	for (let i = answers.length - 1; i >= 0; i--) if (random.int(4) === 0) answers.push(answers[i]);
	for (let i = answers.length - 1; i > 0; i--) {
		const j = random.int(i + 1);
		[answers[i], answers[j]] = [answers[j], answers[i]];
	}
	return { rcode, answers, authorities };
}

/** One seed through the resolver: what came out, and what differs from the model. */
async function run(seed, fault) {
	const chosen = made(seed);
	const model = expected(chosen);
	const where = world();
	const log = [];
	for (const zone of ZONES) {
		const serve = (query) => {
			const name = wire.decode(query).questions[0].name.toLowerCase();
			log.push(`ask ${name}`);
			return respond(query, replyOf(chosen, zone, name));
		};
		where.exchange.udp.answer(SERVER[zone], serve);
		where.exchange.tcp.answer(SERVER[zone], serve);
	}
	const target = (index) => (index === 0 ? null : full(chosen.names[index]));
	const stop = (name) => {
		log.push(`stop ${name}`);
		return fault !== "stop" && name === target(chosen.stopAt);
	};
	const hidden = (name) => fault !== "hidden" && name === target(chosen.hiddenAt);
	const out = await ask(where, full(chosen.names[0]), { stop, resolver: { hidden } });

	const calls = log.filter((line) => line.startsWith("stop ")).map((line) => line.slice(5));
	const got = out.error
		? { outcome: out.error.code, calls }
		: {
				outcome: model.outcome,
				calls,
				answers: lines(out.value.answers),
				rcode: out.value.rcode,
				next: out.value.next,
				...(model.authorities === undefined ? {} : { authorities: lines(out.value.authorities) })
			};
	const faults = [];
	if (JSON.stringify(got) !== JSON.stringify(model)) faults.push(`seed ${seed}: got ${JSON.stringify(got)}, expected ${JSON.stringify(model)}`);
	for (const name of calls) {
		// No question about a target, or the name its zone is shown for it, before stop was asked.
		const parent = name.slice(name.indexOf(".") + 1);
		const before = log.indexOf(`stop ${name}`);
		if (log.slice(0, before).some((line) => line === `ask ${name}` || line === `ask ${parent}`)) faults.push(`seed ${seed}: ${name} was asked before stop`);
	}
	return { outcome: model.outcome, faults, shape: `${chosen.links} ${chosen.redirected.map(Number).join("")} ${chosen.end} ${model.outcome}` };
}

describe("500 made-up chains", () => {
	it("give what the model reads from them, with stop asked once for each target before anything about it", { timeout: 240000 }, async () => {
		const faults = [];
		const outcomes = {};
		const shapes = new Set();
		for (let seed = 1; seed <= 500; seed++) {
			const result = await run(seed);
			faults.push(...result.faults);
			outcomes[result.outcome] = (outcomes[result.outcome] ?? 0) + 1;
			shapes.add(result.shape);
		}
		console.log(`random run: seeds 1..500, ${shapes.size} different shapes, outcomes ${JSON.stringify(outcomes)}`);
		expect(faults.slice(0, 5)).toEqual([]);
		for (const outcome of ["data", "nodata", "nxdomain", "stopped", "limit", "address"]) expect(outcomes[outcome] ?? 0).toBeGreaterThanOrEqual(10);
	});

	it("shows that the run finds a fault: a stop that never says yes, and a hidden that never does", { timeout: 240000 }, async () => {
		for (const fault of ["stop", "hidden"]) {
			let found = 0;
			for (let seed = 1; seed <= 100; seed++) found += (await run(seed, fault)).faults.length;
			console.log(`random run with the fault "${fault}": ${found} differences in seeds 1..100`);
			expect(found).toBeGreaterThan(0);
		}
	});
});
