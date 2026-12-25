/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/walk.test.vitest.mjs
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
 * @fileoverview The walk: referrals, shortened names, what fails a name, the limits of the steps and how a call lets go
 * (design 5.2, 5.3, 6, 3.5).
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { createRandom } from "./helpers/random.mjs";
import { answered, asked, basic, createWorld, kept, look, qname, respond, route, types } from "./helpers/walking.mjs";
import { nsec3, rrsig } from "./helpers/referrals.mjs";
import { createWalk } from "../src/lib/iterate.mjs";
import { negative } from "../src/lib/life.mjs";

const ROOT = "198.51.100.1";
const NET = "198.51.100.2";
const EXAMPLE = "203.0.113.5";
const record = (name, type, data, ttl = 300) => ({ name, type, class: 1, ttl, data });
const ns = (name, target) => record(name, types.NS, { target });
const a = (name, address) => record(name, types.A, { address });
const soa = (zone, ttl = 300) =>
	record(zone, types.SOA, { mname: `ns.${zone}`, rname: `hostmaster.${zone}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: ttl }, ttl);
const to = (world, address) => asked(world).filter((line) => line.startsWith(`${address} `));
/** A world whose dead.net. has two servers that stay silent. */
function deadZone() {
	const world = createWorld(
		basic({ net: "dead.net. NS ns1.dead.net.\ndead.net. NS ns2.dead.net.\nns1.dead.net. A 203.0.113.21\nns2.dead.net. A 203.0.113.22" })
	);
	world.exchange.silent("203.0.113.21");
	world.exchange.silent("203.0.113.22");
	return world;
}

describe("down the referrals", () => {
	it("W1: asks the root for net., net. for example.net. and example.net. for the name", async () => {
		const world = createWorld(basic());
		const out = await look(world, "www.example.net.");
		expect(answered(out)).toEqual(["203.0.113.80"]);
		expect(asked(world)).toEqual([`${ROOT} net. A`, `${NET} example.net. A`, `${EXAMPLE} www.example.net. A`]);
		expect([out.value?.zone, out.value?.entry?.value.zone, out.value?.origin, out.value?.from]).toEqual([
			"example.net.",
			"example.net.",
			"public",
			null
		]);
	});

	it("W5: asks the second server when the first refers to two owners, to the same cut, upwards or elsewhere", async () => {
		const bad = {
			"two owners": [ns("example.net.", "ns1.example.net."), ns("other.example.", "ns1.example.net.")],
			"same cut": [ns("net.", "ns1.example.net.")],
			upwards: [ns(".", "ns1.example.net.")],
			elsewhere: [ns("other.com.", "ns1.example.net.")]
		};
		for (const [what, authorities] of Object.entries(bad)) {
			const world = createWorld(basic({ root: "net. NS b.nic.net.\nb.nic.net. A 198.51.100.3" }));
			let first = null;
			for (const address of [NET, "198.51.100.3"]) {
				world.exchange.udp.answer(address, (query) => {
					first ??= address;
					if (address === first) return respond(query, { aa: false, authorities });
					const good = [ns("example.net.", "ns1.example.net.")];
					return respond(query, { aa: false, authorities: good, additionals: [a("ns1.example.net.", EXAMPLE)] });
				});
			}
			const out = await look(world, "www.example.net.");
			expect(answered(out), what).toEqual(["203.0.113.80"]);
			const second = first === NET ? "198.51.100.3" : NET;
			expect(asked(world), what).toEqual([
				`${ROOT} net. A`,
				`${first} example.net. A`,
				`${second} example.net. A`,
				`${EXAMPLE} www.example.net. A`
			]);
		}
	});

	it("takes no cut from a reply that answers with authority, NS records in its authority section or not", async () => {
		const world = createWorld(basic({ example: "a.b TXT x" }));
		world.exchange.udp.answer(EXAMPLE, (query) =>
			qname(query) === "b.example.net."
				? respond(query, { authorities: [ns("b.example.net.", "ns.other.example.")] })
				: respond(query, { answers: [a("a.b.example.net.", "203.0.113.80")] })
		);
		expect(answered(await look(world, "a.b.example.net."))).toEqual(["203.0.113.80"]);
		expect(to(world, EXAMPLE)).toEqual([`${EXAMPLE} b.example.net. A`, `${EXAMPLE} a.b.example.net. A`]);
		expect(kept(world, "cut")).toHaveLength(2);
	});

	it("starts at the deepest kept cut", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.");
		const before = asked(world).length;
		await look(world, "www.example.net.");
		expect(asked(world).slice(before)).toEqual([`${EXAMPLE} www.example.net. A`]);
	});

	it("uses a cut that wasn't kept, and keeps nothing for an isolated call", async () => {
		const world = createWorld(basic());
		const out = await look(world, "www.example.net.", { isolated: true });
		expect([answered(out), out.value?.entry]).toEqual([["203.0.113.80"], null]);
		expect(world.store.entries()).toEqual([]);
	});

	it("gives no entry at the root", async () => {
		const world = createWorld(basic());
		const out = await look(world, "nowhere.");
		expect([out.value?.reply.rcode, out.value?.zone, out.value?.entry]).toEqual([3, ".", undefined]);
	});

	it("W19: keeps the proof of a referral with its cut and sends no DS question", async () => {
		const world = createWorld(basic());
		const proof = ["0a.net.", "4k.net.", "9z.net."].map((owner) => nsec3(owner));
		const signatures = ["0a.net.", "4k.net.", "9z.net."].map((owner) => rrsig(owner, types.NSEC3, "net."));
		world.exchange.udp.answer(NET, (query) =>
			respond(query, {
				aa: false,
				authorities: [ns("example.net.", "ns1.example.net."), ...proof, ...signatures],
				additionals: [a("ns1.example.net.", EXAMPLE)]
			})
		);
		const out = await look(world, "www.example.net.");
		expect(out.value?.entry?.value.ds.records.map((each) => each.type).sort()).toEqual(
			[types.NSEC3, types.NSEC3, types.NSEC3, types.RRSIG, types.RRSIG, types.RRSIG].sort()
		);
		expect(asked(world).filter((line) => line.endsWith(" DS"))).toEqual([]);
	});

	it("L1: needs under 30 exchanges for a cold name with four cuts and two servers without glue", async () => {
		const world = createWorld({
			...basic({
				root: "com. NS a.nic.com.\na.nic.com. A 198.51.100.7\norg. NS a.nic.org.\na.nic.org. A 198.51.100.8",
				net: "far.net. NS ns.example.com."
			}),
			"com.": { at: "198.51.100.7", zone: "example.com. NS ns1.example.com.\nns1.example.com. A 203.0.113.7" },
			"org.": { at: "198.51.100.8", zone: "example.org. NS ns1.example.org.\nns1.example.org. A 203.0.113.8" },
			"example.com.": { at: "203.0.113.7", zone: "ns A 203.0.113.9" },
			"example.org.": { at: "203.0.113.8", zone: "ns A 203.0.113.10" },
			"far.net.": { at: "203.0.113.9", zone: "sub NS ns.example.org." },
			"sub.far.net.": { at: "203.0.113.10", zone: "www A 203.0.113.80" }
		});
		const out = await look(world, "www.sub.far.net.");
		expect(answered(out)).toEqual(["203.0.113.80"]);
		console.log(`L1: ${asked(world).length} exchanges`);
		expect(asked(world).length).toBeLessThan(30);
	});
});

describe("DS", () => {
	it("asks the second server of the parent after a referral to the name itself, and the zone's own never", async () => {
		const world = createWorld({
			".": { at: ROOT, zone: "org. NS a.nic.org.\norg. NS b.nic.org.\na.nic.org. A 198.51.100.2\nb.nic.org. A 198.51.100.3" }
		});
		let first = null;
		for (const address of [NET, "198.51.100.3"]) {
			world.exchange.udp.answer(address, (query) => {
				first ??= address;
				if (address !== first) return respond(query, { authorities: [soa("org.")] });
				const referral = [ns("example.org.", "ns1.example.org.")];
				return respond(query, { aa: false, authorities: referral, additionals: [a("ns1.example.org.", EXAMPLE)] });
			});
		}
		const out = await look(world, "example.org.", { type: "DS" });
		expect(out.value?.reply.kind).toBe("negative");
		const second = first === NET ? "198.51.100.3" : NET;
		expect(asked(world)).toEqual([`${ROOT} org. A`, `${first} example.org. DS`, `${second} example.org. DS`]);
	});

	it("asks the parent although the zone's own cut is kept", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.");
		const before = asked(world).length;
		const out = await look(world, "example.net.", { type: "DS" });
		expect(out.value?.reply.kind).toBe("negative");
		expect(asked(world).slice(before)).toEqual([`${NET} example.net. DS`]);
	});

	it("asks a route's servers for the DS of the route's own zone", async () => {
		const world = createWorld({ ".": { at: ROOT, zone: "" }, "corp.example.": { at: "10.0.10.53", zone: "www A 10.0.10.80" } });
		const out = await look(world, "corp.example.", { type: "DS", start: route("10.0.10.53", "corp.example.") });
		expect(out.value?.reply.kind).toBe("negative");
		expect(out.value?.zone).toBe("corp.example.");
		expect(asked(world)).toEqual(["10.0.10.53 corp.example. DS"]);
	});
});

describe("shortened names", () => {
	/** The server of example.net. does `bad` with the name b.example.net. and answers every other name. */
	function short(bad) {
		const world = createWorld(basic());
		world.exchange.udp.answer(EXAMPLE, (query) =>
			qname(query) === "b.example.net." || qname(query) === "d.example.net."
				? bad(query)
				: respond(query, { answers: [a(qname(query), "203.0.113.80")] })
		);
		return world;
	}

	it("W3: asks the full name after NXDOMAIN for a name in between, and shortens the next one there", async () => {
		const world = short((query) => respond(query, { rcode: 3, authorities: [soa("example.net.")] }));
		expect(answered(await look(world, "a.b.example.net."))).toEqual(["203.0.113.80"]);
		// The NXDOMAIN of a server not yet known to keep the case of letters is asked about once more, in lower case.
		expect(asked(world).slice(2)).toEqual([`${EXAMPLE} b.example.net. A`, `${EXAMPLE} b.example.net. A`, `${EXAMPLE} a.b.example.net. A`]);
		const before = asked(world).length;
		await look(world, "c.d.example.net.");
		expect(asked(world).slice(before)).toEqual([`${EXAMPLE} d.example.net. A`, `${EXAMPLE} c.d.example.net. A`]);
	});

	it("W4: asks the full name once a shortened one is refused, silent or answered without AA, and whole names there from then on", async () => {
		const failures = {
			refused: (query) => respond(query, { rcode: 5, aa: false }),
			silent: () => null,
			"without AA": (query) => respond(query, { aa: false })
		};
		for (const [what, bad] of Object.entries(failures)) {
			const world = short(bad);
			expect(answered(await look(world, "a.b.example.net.")), what).toEqual(["203.0.113.80"]);
			expect(asked(world).slice(2), what).toEqual([`${EXAMPLE} b.example.net. A`, `${EXAMPLE} a.b.example.net. A`]);
			expect(world.store.entries().filter((entry) => entry.kind === "lame" || entry.kind === "failed"), what).toEqual([]);
			const before = asked(world).length;
			await look(world, "c.d.example.net.");
			expect(asked(world).slice(before), what).toEqual([`${EXAMPLE} c.d.example.net. A`]);
		}
	});

	it("asks the whole name at once when a shortened one lies below a DNAME, and takes that reply", async () => {
		const world = createWorld(basic({ example: "a.b DNAME target.example.org." }));
		const out = await look(world, "d.c.a.b.example.net.", { type: "TXT" });
		expect(out.value?.reply.message.answers.map((each) => each.type)).toContain(types.DNAME);
		expect(asked(world).slice(2)).toEqual([
			`${EXAMPLE} b.example.net. A`,
			`${EXAMPLE} a.b.example.net. A`,
			`${EXAMPLE} c.a.b.example.net. A`,
			`${EXAMPLE} d.c.a.b.example.net. TXT`
		]);
	});

	it("goes on past a CNAME at a name in between", async () => {
		const world = createWorld(basic({ example: "b CNAME www.example.net." }));
		const out = await look(world, "a.b.example.net.", { type: "TXT" });
		expect(out.value?.reply.rcode).toBe(3);
		expect(asked(world).slice(2)).toEqual([`${EXAMPLE} b.example.net. A`, `${EXAMPLE} a.b.example.net. TXT`]);
	});

	it("sends the whole name from the first question on when minimise is false", async () => {
		const world = createWorld(basic());
		await look(world, "www.example.net.", { minimise: false });
		expect(asked(world)).toEqual([`${ROOT} www.example.net. A`, `${NET} www.example.net. A`, `${EXAMPLE} www.example.net. A`]);
	});

	it("sends a forwarder the whole name", async () => {
		const world = createWorld({ ".": { at: ROOT, zone: "" }, "corp.example.": { at: "10.0.10.53", zone: "a.b.c A 10.0.10.80" } });
		const start = route("10.0.10.53", "corp.example.", { kind: "forward" });
		await look(world, "a.b.c.corp.example.", { start });
		expect(asked(world)).toEqual(["10.0.10.53 a.b.c.corp.example. A"]);
	});

	it("gives accept the whole name's replies only", async () => {
		const world = createWorld(basic());
		const given = [];
		const accept = (reply) => {
			given.push(reply.message.questions[0].name.toLowerCase());
			return true;
		};
		await look(world, "www.example.net.", { accept });
		expect(given).toEqual(["www.example.net."]);
	});

	it("W8b: asks a dead zone's two servers the shortened name once each, then the whole name, and rests it after two names", async () => {
		const world = deadZone();
		const first = await look(world, "a.b.c.d.e.dead.net.");
		expect(first.error?.code).toBe("timeout");
		const at = asked(world).slice(2);
		expect(at.slice(0, 2).sort()).toEqual(["203.0.113.21 e.dead.net. A", "203.0.113.22 e.dead.net. A"]);
		expect(at.slice(2, 4).sort()).toEqual(["203.0.113.21 a.b.c.d.e.dead.net. A", "203.0.113.22 a.b.c.d.e.dead.net. A"]);
		expect(at.slice(4).filter((line) => line.endsWith(" e.dead.net. A"))).toEqual([]);
		expect(world.exchange.calls.slice(2, 6).map((call) => call.timeout)).toEqual([800, 800, 800, 800]);
		expect((await look(world, "v.w.x.y.z.dead.net.")).error?.code).toBe("timeout");
		const before = asked(world).length;
		expect((await look(world, "third.dead.net.")).error?.code).toBe("timeout");
		expect(asked(world).length).toBe(before);
	});

	it("W14: fails a dead zone's names at once for 5 s, then 10 s, and never asks the parent", async () => {
		const world = deadZone();
		await look(world, "a.dead.net.");
		await look(world, "b.dead.net.");
		const sends = async (name) => {
			const before = asked(world).length;
			expect((await look(world, name)).error?.code, name).toBe("timeout");
			return asked(world).slice(before);
		};
		expect(await sends("c.dead.net.")).toEqual([]);
		world.clock.advance(5000);
		const trial = await sends("d.dead.net.");
		expect(trial.length).toBeGreaterThan(0);
		expect(trial.filter((line) => !line.startsWith("203.0.113.2"))).toEqual([]);
		expect(await sends("e.dead.net.")).toEqual([]);
		world.clock.advance(5000);
		expect(await sends("f.dead.net.")).toEqual([]);
		world.clock.advance(5000);
		expect((await sends("g.dead.net.")).length).toBeGreaterThan(0);
	});
});

describe("the root", () => {
	it("fails as unready when somebody answers in place of the root servers", async () => {
		for (const [intercepted, code] of [
			[true, "unready"],
			[false, "unreachable"]
		]) {
			const world = createWorld(basic());
			world.exchange.fail(ROOT, "unreachable");
			world.rootState.intercepted = intercepted;
			expect((await look(world, "www.example.net.")).error?.code).toBe(code);
		}
	});

	it("shows no further name to anybody once somebody else answers in their place, but a route's servers", async () => {
		// Noticed on the way: the whole name doesn't follow the shortened one.
		const during = createWorld(basic());
		during.exchange.udp.answer(ROOT, (query) => {
			during.rootState.intercepted = true;
			return respond(query, { rcode: 5, aa: false });
		});
		expect((await look(during, "www.example.net.")).error?.code).toBe("unready");
		expect(asked(during)).toEqual([`${ROOT} net. A`]);
		// With a cut that is kept.
		const later = createWorld({ ...basic(), "corp.example.": { at: "10.0.10.53", zone: "www A 10.0.10.80" } });
		await look(later, "www.example.net.");
		later.rootState.intercepted = true;
		const before = asked(later).length;
		expect((await look(later, "ftp.example.net.")).error?.code).toBe("unready");
		expect(asked(later)).toHaveLength(before);
		expect(answered(await look(later, "www.corp.example.", { start: route("10.0.10.53", "corp.example.") }))).toEqual(["10.0.10.80"]);
	});

	it("goes on with a route's servers when one of them can only be looked up in public and somebody else answers there", async () => {
		const zone = "sub NS ns1.sub.corp.example.\nns1.sub A 203.0.113.9\nsub NS ns.example.net.\nonly NS ns.example.net.";
		const world = createWorld({ ...basic(), "corp.example.": { at: "10.0.10.53", zone } });
		world.rootState.intercepted = true;
		let seen = 0;
		// Its first packet is lost.
		world.exchange.udp.answer("203.0.113.9", (query) =>
			seen++ === 0 ? null : respond(query, { answers: [a("www.sub.corp.example.", "10.0.10.80")] })
		);
		const start = route("10.0.10.53", "corp.example.");
		const out = await look(world, "www.sub.corp.example.", { start });
		expect(out.error?.code).toBeUndefined();
		expect(answered(out)).toEqual(["10.0.10.80"]);
		// Without another server the reason is told.
		expect((await look(world, "www.only.corp.example.", { start })).error?.code).toBe("unready");
		expect([ROOT, NET, EXAMPLE].flatMap((address) => to(world, address))).toEqual([]);
	});

	it("sends a public name to nobody again when somebody else answers for the root during a lookup", async () => {
		const world = createWorld(basic({ net: "example.net. NS ns.example.com." }));
		world.exchange.udp.answer(EXAMPLE, () => {
			world.rootState.intercepted = true;
			return null;
		});
		expect((await look(world, "www.example.net.")).error?.code).toBe("unready");
		expect(to(world, EXAMPLE)).toHaveLength(1);
	});
});

describe("limits", () => {
	it("ends with limit after 10 steps and one for each label, when the cuts don't move down", async () => {
		const world = createWorld(basic());
		let n = 0;
		const address = (i) => `203.0.113.${100 + i}`;
		const referral = (query) => respond(query, { aa: false, authorities: [ns("net.", "a.nic.net.")] });
		world.exchange.udp.answer(ROOT, referral);
		for (let i = 0; i < 100; i++) world.exchange.udp.answer(address(i), referral);
		const read = () => {
			const host = `h${n}.example.`;
			return { zone: ".", names: [{ host, from: null }], glue: [{ host, address: address(n++), origin: "public" }], ds: null, whole: false, ttl: 300 };
		};
		const walk = createWalk({ ...world, cuts: { ...world.cuts, read, keep: () => null } });
		const out = await look({ ...world, walk }, "www.example.net.");
		expect(out.error?.code).toBe("limit");
		expect(asked(world)).toHaveLength(13);
	});

	it("negative: is the lower of the SOA's TTL and its minimum, with no limit of its own", () => {
		expect(negative({ ttl: 7200, data: { minimum: 7200 } })).toBe(7200);
		expect(negative({ ttl: 60, data: { minimum: 300 } })).toBe(60);
		expect(negative({ ttl: 900, data: { minimum: 30 } })).toBe(30);
	});
});

/** A world with two glueless name servers of example.net.: one can be found at once, the other's zone stays silent. */
function pending() {
	const world = createWorld({
		...basic({ root: "com. NS a.nic.com.\na.nic.com. A 198.51.100.7\norg. NS a.nic.org.\na.nic.org. A 198.51.100.8" }),
		"net.": { at: NET, zone: "example.net. NS ns.example.com.\nexample.net. NS ns.example.org." },
		"com.": { at: "198.51.100.7", zone: `example.com. NS ns1.example.com.\nns1.example.com. A 203.0.113.7` },
		"example.com.": { at: "203.0.113.7", zone: `ns A ${EXAMPLE}` }
	});
	world.exchange.silent("198.51.100.8");
	return world;
}

describe("letting go", () => {
	/** A caller's signal that counts who listens. */
	function listened() {
		const controller = new AbortController();
		const count = { now: 0 };
		const { signal } = controller;
		const add = signal.addEventListener.bind(signal);
		const remove = signal.removeEventListener.bind(signal);
		signal.addEventListener = (...args) => (count.now++, add(...args));
		signal.removeEventListener = (...args) => (count.now--, remove(...args));
		return { controller, signal, count };
	}

	async function ended(world, count, seen) {
		expect([world.exchange.running(), world.clock.pending(), count.now]).toEqual([0, 0, 0]);
		const sent = asked(world).length;
		const questions = seen.length;
		await world.clock.run(10_000);
		expect([asked(world).length, seen.length]).toEqual([sent, questions]);
	}

	it("ends a lookup that still runs when the function returns, and when it throws", async () => {
		for (const fails of [false, true]) {
			const world = pending();
			const { signal, count } = listened();
			const seen = [];
			const address = (host) => (seen.push(host), null);
			let during = null;
			let held;
			const run = world.walk.run({ lan: true, address, signal }, async (call) => {
				held = call;
				const out = await world.walk.find(call, { name: "www.example.net.", type: types.A });
				during = world.exchange.running();
				if (fails) throw new Error("thrown");
				return out;
			});
			const outcome = await run.then(
				(value) => value.zone,
				(error) => error.message
			);
			expect(outcome).toBe(fails ? "thrown" : "example.net.");
			expect(during).toBe(1);
			expect(held.signal?.aborted).toBe(true);
			await ended(world, count, seen);
		}
	});

	it("ends everything in the same tick as the caller's signal", async () => {
		const world = pending();
		world.exchange.silent("198.51.100.7");
		const { controller, signal, count } = listened();
		const seen = [];
		const outcome = world.walk
			.run({ lan: true, signal, address: (host) => (seen.push(host), null) }, (call) =>
				world.walk.find(call, { name: "www.example.net.", type: types.A })
			)
			.then(
				() => "answered",
				(error) => [error.code, error.aborted]
			);
		await world.clock.run(10);
		expect(world.exchange.running()).toBe(2);
		controller.abort();
		expect(world.exchange.running()).toBe(0);
		expect(await outcome).toEqual(["timeout", true]);
		await ended(world, count, seen);
	});

	it("sends nothing for a caller whose signal has fired already", async () => {
		const world = createWorld(basic());
		const controller = new AbortController();
		controller.abort();
		const out = await look(world, "www.example.net.", { signal: controller.signal });
		expect([out.error?.code, asked(world)]).toEqual(["timeout", []]);
	});

	it("lets a step that wakes up after the end ask address for nothing", async () => {
		const world = createWorld(basic());
		const seen = [];
		let held;
		await world.walk.run({ lan: true, address: (host) => (seen.push(host), null) }, async (call) => (held = call));
		await expect(world.walk.find(held, { name: "www.example.net.", type: types.A })).rejects.toMatchObject({ aborted: true });
		expect([seen, asked(world)]).toEqual([[], []]);
	});

	it("gives back the trial of a resting cut when the call ends", async () => {
		const world = deadZone();
		await look(world, "a.dead.net.");
		await look(world, "b.dead.net.");
		world.clock.advance(5000);
		for (const address of ["203.0.113.21", "203.0.113.22"]) world.exchange.fail(address, "limit");
		expect((await look(world, "c.dead.net.")).error?.code).toBe("busy");
		for (const address of ["203.0.113.21", "203.0.113.22"]) world.exchange.silent(address);
		const before = asked(world).length;
		await look(world, "d.dead.net.");
		expect(asked(world).length).toBeGreaterThan(before);
	});
});

/** One made-up tree: up to five levels, one or two servers each, some dead or lame, some without glue, some in a loop. */
function made(seed) {
	const random = createRandom({ seed });
	const depth = 1 + random.int(5);
	const drop = [];
	const lame = [];
	const zones = {};
	const owner = new Map();
	const hosts = [];
	const has = { dead: 0, lame: 0, glueless: 0, loop: 0 };
	let living = true;
	let texts = [
		"hosts. NS ns.hosts.",
		"ns.hosts. A 198.51.100.2",
		"loopa. NS ns.loopb.",
		"loopb. NS ns.loopa."
	];
	let parent = ".";
	for (let level = 1; level <= depth; level++) {
		const name = `l${level}.${parent === "." ? "" : parent}`;
		const addresses = [];
		let alive = 0;
		for (let i = 0; i < 1 + random.int(2); i++) {
			const address = `203.0.113.${level * 4 + i}`;
			const fate = random.int(5);
			const glue = random.int(3) !== 0;
			const loop = random.int(12) === 0;
			if (loop) {
				has.loop++;
				texts.push(`${name} NS ns.loop${random.int(2) === 0 ? "a" : "b"}.`);
				continue;
			}
			addresses.push(address);
			if (fate === 0) {
				drop.push(address);
				has.dead++;
			} else if (fate === 1) {
				lame.push(address);
				has.lame++;
			} else alive++;
			if (glue) texts.push(`${name} NS g${i}.${name}`, `g${i}.${name} A ${address}`);
			else {
				has.glueless++;
				texts.push(`${name} NS h${level}-${i}.hosts.`);
				hosts.push(`h${level}-${i} A ${address}`);
			}
		}
		if (alive === 0) living = false;
		zones[parent] = { at: parent === "." ? "198.51.100.1" : zones[parent].at, zone: texts.join("\n") };
		for (const address of addresses) owner.set(address, name);
		zones[name] = { at: addresses, zone: "" };
		texts = [];
		parent = name;
	}
	zones[parent].zone = "www A 203.0.113.250";
	zones["hosts."] = { at: "198.51.100.2", zone: hosts.join("\n") };
	owner.set("198.51.100.1", ".");
	owner.set("198.51.100.2", "hosts.");
	// A cut with no server but a loop has nobody to serve it.
	for (const [name, zone] of Object.entries(zones)) if (zone.at.length === 0) delete zones[name];
	const missing = random.int(4) === 0;
	return { zones, owner, drop, lame, has, living, depth, missing, name: `${missing ? "nope" : "www"}.${parent}` };
}

const CODES = ["timeout", "unreachable", "address", "failed", "busy", "limit"];

describe("made-up trees", () => {
	it("end within their limits with the answer or a code, and ask no server about a name outside its zone (300 seeds)", async () => {
		const seen = {};
		const note = (what) => (seen[what] = (seen[what] ?? 0) + 1);
		for (let seed = 1; seed <= 300; seed++) {
			const tree = made(seed);
			const world = createWorld(tree.zones, { seed, tree: { drop: tree.drop, lame: tree.lame } });
			const out = await look(world, tree.name, { deadline: world.clock.now() + 60_000 });
			const label = `seed ${seed}`;
			expect(out, label).not.toBeNull();
			expect(world.exchange.calls.length, label).toBeLessThanOrEqual(80);
			expect(world.clock.pending(), label).toBe(0);
			for (const call of world.exchange.calls) {
				const zone = tree.owner.get(call.to.address);
				expect(wire.domain.within(qname(call.data), zone), `${label}: ${qname(call.data)} to the server of ${zone}`).toBe(true);
			}
			if (out.error === undefined) {
				if (tree.missing) expect(out.value?.reply.rcode, label).toBe(3);
				else expect(answered(out), label).toEqual(["203.0.113.250"]);
			} else {
				expect(CODES, `${label}: ${out.error.stack}`).toContain(out.error.code);
				// With one living server for each cut only the lookups of a call can be what runs out: a loop takes three each time.
				const enough = tree.living && tree.has.loop * 3 + tree.has.glueless <= 12;
				expect(enough, `${label}: ${out.error.message}`).toBe(false);
			}
			// A second name of the same zone. A cut rests only when every server it has is dead.
			await look(world, `other.${tree.name.slice(tree.name.indexOf(".") + 1)}`, { deadline: world.clock.now() + 60_000 });
			for (const entry of world.store.entries().filter((each) => each.kind === "failed" && each.value.pause > 0)) {
				const zone = Object.keys(tree.zones).find((each) => wire.domain.key(each) === entry.key);
				expect([tree.zones[zone].at].flat().every((address) => tree.drop.includes(address)), `${label}: ${zone} rests`).toBe(true);
				note("rests");
			}
			note(out.error?.code ?? (tree.missing ? "nxdomain" : "answer"));
			note(`depth ${tree.depth}`);
			note(tree.living ? "one living server each" : "a cut without one");
			for (const [what, count] of Object.entries(tree.has)) if (count > 0) note(what);
		}
		console.log(`made-up trees, seeds 1 to 300: ${JSON.stringify(seen)}`);
		for (const what of ["answer", "nxdomain", "address", "dead", "lame", "glueless", "loop", "depth 5", "one living server each", "rests"]) {
			expect(seen[what] ?? 0, what).toBeGreaterThan(0);
		}
	});
});
