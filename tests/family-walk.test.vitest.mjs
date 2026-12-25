/**
 * @fileoverview Somebody else answers in place of the root for one address family: what lookups through the real walk and root
 * do then, and which packets go out.
 */

import { describe, expect, it } from "vitest";
import {
	COM,
	EXAMPLE_NET,
	EXAMPLE_ORG,
	ZONES,
	answered,
	createNetwork,
	done,
	house,
	lines,
	listed,
	look,
	of,
	times
} from "./helpers/network.mjs";
import { basic } from "./helpers/walking.mjs";
import { packet, watch } from "./helpers/root.mjs";

const ORG = ["198.51.100.12", "2001:db8::12"];
const other = (family) => (family === 4 ? 6 : 4);
/** 4 as the first of a pair, 6 as the second. */
const side = (family) => (family === 4 ? 0 : 1);

async function network(options) {
	const world = createNetwork(options);
	await world.start();
	return world;
}

/** Every packet of the lookup of www.example.org. that finds the family redirected, sorted. */
const detected = (family) =>
	[
		...times(2, `R${family} org. A`),
		...times(2, `R${family} . NS`),
		...times(2, `R${other(family)} . NS`),
		`R${other(family)} org. A`,
		`${ORG[side(other(family))]} example.org. A`,
		`${EXAMPLE_ORG[side(other(family))]} www.example.org. A`
	].sort();

/** A name whose servers have addresses of this family only. */
const only = (family) => (family === 4 ? "www.example.com." : "www.example.net.");

const status = (world) => world.root.status();

describe("one family is redirected", () => {
	const cases = [4, 6].flatMap((family) => ["ra", "aa", "bare"].map((how) => [family, how]));

	it.each(cases)("rule 3: IPv%i redirected (%s): it alone is shut, and the other answers", async (family, how) => {
		const world = await network({ present: [family] });
		world.redirect(family, how);
		const lookup = await look(world, "www.example.org.");
		expect(status(world), "rule 3: this family alone").toMatchObject({ intercepted: false, since: null, redirected: [family] });
		expect(answered(lookup), "rule 3: answered over the other family").toEqual(["203.0.113.85"]);
		expect(listed(world)).toEqual(detected(family));
		// After the second sign nothing but the root's own question.
		expect(of(world, family)).toEqual([...times(2, `R${family} org. A`), ...times(2, `R${family} . NS`)]);

		const from = world.exchange.calls.length;
		const alone = await look(world, only(family));
		expect([alone.value, alone.error !== undefined], "rule 13: its servers can't be asked").toEqual([undefined, true]);
		expect(of(world, family, from), "rule 3: none of its names reaches the interceptor").toEqual([]);
	});

	it.each([4, 6])("rule 13: IPv%i redirected: a name whose cut is in the memory doesn't reach the interceptor", async (family) => {
		const world = await network({ present: [family] });
		const first = await look(world, only(family));
		expect(answered(first)).toBeDefined();
		world.redirect(family, "aa");
		await look(world, "www.example.org.");
		expect(status(world).redirected).toEqual([family]);

		const from = world.exchange.calls.length;
		const name = family === 4 ? "nas.lan.example.com." : "mail.example.net.";
		const alone = await look(world, name);
		expect([alone.value, alone.error !== undefined]).toEqual([undefined, true]);
		expect(of(world, family, from), "rule 13: not asked").toEqual([]);
	});

	it("rule 13: looks up no A record of a name server while IPv4 is shut", async () => {
		const world = await network();
		world.redirect(4, "ra");
		await look(world, "www.example.org.");
		// Its one known server refuses, so the walk asks for more servers: only an A record could give one.
		const refused = (query) => packet(query, { rcode: 5, aa: false });
		world.real.udp.answer(EXAMPLE_NET, refused);
		const from = world.exchange.calls.length;
		const lookup = await look(world, "www.example.net.");
		expect([lookup.value, lookup.error !== undefined]).toEqual([undefined, true]);
		expect(
			lines(world, from).filter((line) => line.includes("servers.net.")),
			"rule 13: no lookup for an address that can't be asked"
		).toEqual([]);
	});

	it("rule 13: a family shut while a lookup runs: the name server's other address is looked up then, and answers", async () => {
		// The referral has only the A record of the name server. Its AAAA record stands in a zone of its own.
		const servers = "servers.org. NS b.servers.org.\nb.servers.org. A 203.0.113.40\nb.servers.org. AAAA 2001:db8:1::40";
		const zones = {
			...ZONES,
			"org.": { at: ORG, zone: `example.org. NS a.servers.org.\na.servers.org. A ${EXAMPLE_ORG[0]}\n${servers}` },
			"servers.org.": { at: ["203.0.113.40", "2001:db8:1::40"], zone: `a A ${EXAMPLE_ORG[0]}\na AAAA ${EXAMPLE_ORG[1]}` }
		};
		const world = await network({ zones });
		// The question has to be put once more, over TCP, and by then the family is shut.
		world.real.udp.answer(EXAMPLE_ORG[0], (query) => packet(query, { tc: true }));
		const slow = world.real.hold(EXAMPLE_ORG[0]);
		const lookup = world.find("www.example.org.");
		await world.clock.run(0);
		expect(lines(world).at(-1)).toBe(`${EXAMPLE_ORG[0]} www.example.org. A`);
		world.redirect(4, "ra");
		await look(world, "www.example.com.");
		expect(status(world).redirected).toEqual([4]);
		const from = world.exchange.calls.length;
		slow.release();
		await done(world, lookup);
		expect(answered(lookup), "rule 13: answered over IPv6").toEqual(["203.0.113.85"]);
		expect(of(world, 4, from), "rule 13: nothing over IPv4").toEqual([]);
	});

	it("rule 5: `. NS` dropped over IPv4 and names answered there: IPv4 is silent and stays shut", async () => {
		const world = await network();
		world.redirect(4, "ra", { drop: true });
		const lookup = await look(world, "www.example.org.");
		expect(answered(lookup)).toEqual(["203.0.113.85"]);
		await world.clock.run(3_000);
		expect(status(world)).toMatchObject({ intercepted: false, redirected: [] });
		expect(world.root.family.shut(4), "rule 5: IPv6's good reply doesn't open a family with signs of its own").toBe(true);
		expect(of(world, 4)).toEqual([...times(2, "R4 org. A"), ...times(4, "R4 . NS")]);
		expect(of(world, 6).sort()).toEqual(
			[...times(2, "R6 . NS"), "R6 org. A", `${ORG[1]} example.org. A`, `${EXAMPLE_ORG[1]} www.example.org. A`].sort()
		);
		await world.clock.run(10_000);
		expect([world.root.family.shut(4), status(world).redirected]).toEqual([true, []]);
	});

	it("rule 3: ten minutes later still, one check a minute; repaired, it opens within a minute", async () => {
		const world = await network();
		world.redirect(4, "ra");
		await look(world, "www.example.org.");
		let from = world.exchange.calls.length;
		await world.clock.run(600_000);
		expect(lines(world, from), "rule 7: a check of two each minute").toEqual(times(20, "R4 . NS"));
		expect(status(world).redirected).toEqual([4]);

		world.redirect(4, null);
		from = world.exchange.calls.length;
		await world.clock.run(61_000);
		expect([world.root.family.shut(4), status(world).redirected], "rule 7: open within a minute").toEqual([false, []]);
		expect(lines(world, from)).toEqual(times(2, "R4 . NS"));
		expect(answered(await look(world, "www.example.com."))).toEqual(["203.0.113.80"]);
	});

	it("rule 12: a cut isn't noted as silent while one of its families is shut", async () => {
		const world = await network();
		world.redirect(4, "ra");
		await look(world, "www.example.net.");
		world.real.silent(EXAMPLE_ORG[1]);
		for (const name of ["www.example.org.", "mail.example.org."]) {
			const lookup = await look(world, name);
			expect(lookup.value, name).toBeUndefined();
		}
		world.redirect(4, null);
		const probe = watch(world.root.probe(4));
		await world.clock.run(0);
		expect(probe.value).toBe(true);
		const lookup = await look(world, "docs.example.org.");
		expect(answered(lookup), "rule 12: the zone didn't rest meanwhile").toEqual(["203.0.113.87"]);
	});
});

describe("both families", () => {
	it("rule 6: both redirected: intercepted, no name goes out, a route is still asked, and one genuine reply ends it", async () => {
		const world = await network();
		world.redirect(4, "ra");
		await look(world, "www.example.org.");
		world.redirect(6, "ra");
		let from = world.exchange.calls.length;
		const at = world.clock.wall();
		const lookup = await look(world, "www.example.net.");
		expect(lookup.value).toBeUndefined();
		expect(listed(world, from), "rule 6: nothing but `. NS` after the second sign").toEqual(
			[...times(2, "R6 net. A"), ...times(2, "R6 . NS")].sort()
		);
		expect(status(world), "rule 6").toEqual({ ready: false, intercepted: true, since: at, redirected: [4, 6] });

		from = world.exchange.calls.length;
		const next = await look(world, "www.example.com.");
		expect(next.error?.code, "rule 6: unready at once").toBe("unready");
		expect(lines(world, from)).toEqual([]);

		const own = await look(world, "nas.home.example.com.", { start: house() });
		expect(answered(own), "rule 1: a server in the house is asked").toEqual(["10.0.10.20"]);
		expect(lines(world, from)).toEqual(["10.0.10.53 nas.home.example.com. A"]);

		world.redirect(6, null);
		from = world.exchange.calls.length;
		await world.clock.run(61_000);
		expect(status(world), "rule 6: one reply over IPv6").toEqual({ ready: true, intercepted: false, since: null, redirected: [4] });
		expect(listed(world, from), "rule 7: the checks, and a round at once").toEqual([...times(2, "R4 . NS"), ...times(3, "R6 . NS")].sort());
	});

	it.each(["gone", "silent"])("rule 4: IPv4 redirected and IPv6 %s: intercepted; repaired, both open", async (how) => {
		const world = await network();
		world.redirect(4, "ra");
		world.redirect(6, how);
		const lookup = await look(world, "www.example.org.");
		expect(lookup.value).toBeUndefined();
		await world.clock.run(10_000);
		expect(status(world), "rule 4: the other family was checked too").toMatchObject({ intercepted: true, redirected: [4] });
		expect(of(world, 4)).toEqual([...times(2, "R4 org. A"), ...times(2, "R4 . NS")]);
		expect(of(world, 6).filter((line) => line !== "R6 org. A" && line !== "R6 . NS")).toEqual([]);

		world.redirect(4, null);
		await world.clock.run(61_000);
		expect([world.root.family.shut(4), world.root.family.shut(6)], "rule 5: nothing speaks against IPv6").toEqual([false, false]);
		expect(status(world)).toEqual({ ready: true, intercepted: false, since: null, redirected: [] });
		const from = world.exchange.calls.length;
		await world.clock.run(600_000);
		expect(lines(world, from), "rule 7: no check runs any more").toEqual([]);
	});

	it("rule 7: an outage in which the router answers: intercepted, and both are back within 8 s", async () => {
		const world = await network();
		world.redirect(4, "silent");
		world.redirect(6, "silent");
		world.router("router.");
		const lookup = await look(world, "router.");
		expect(lookup.value).toBeUndefined();
		await world.clock.run(3_000);
		expect(status(world)).toMatchObject({ intercepted: true, redirected: [] });
		expect(listed(world)).toEqual(
			[...times(2, "R4 router. A"), ...times(2, "R6 router. A"), ...times(4, "R4 . NS"), ...times(4, "R6 . NS")].sort()
		);

		await world.clock.run(30_000);
		world.redirect(4, null);
		world.redirect(6, null);
		world.router(null);
		await world.clock.run(8_000);
		expect([world.root.family.shut(4), world.root.family.shut(6)], "rule 7: back within seconds").toEqual([false, false]);
		expect(status(world)).toMatchObject({ intercepted: false, redirected: [] });
	});

	it("the setting off: IPv4 redirected is intercepted, and nothing goes over IPv6", async () => {
		const world = await network({ ipv6: "off" });
		world.redirect(4, "ra");
		const lookup = await look(world, "www.example.org.");
		expect(lookup.value).toBeUndefined();
		expect(status(world)).toMatchObject({ intercepted: true, redirected: [4] });
		expect(lines(world)).toEqual([...times(2, "R4 org. A"), ...times(2, "R4 . NS")]);
	});
});

describe("a router that answers for a name of its own", () => {
	const questions = [
		...times(2, "R4 router. A"),
		...times(2, "R4 . NS"),
		...times(2, "R6 router. A"),
		...times(2, "R6 . NS")
	].sort();

	it("rule 11: costs two questions to the root of each family and one check, and interrupts nothing", async () => {
		const world = await network();
		world.router("router.");
		const before = status(world);
		const lookup = await look(world, "router.");
		expect([lookup.value, lookup.error?.code === "unready"]).toEqual([undefined, false]);
		expect(listed(world), "rule 11: two of each family").toEqual(questions);
		expect(status(world)).toEqual(before);
	});

	it("rule 2: ten lookups, two for the router's name: the others end as without it", async () => {
		const world = await network();
		world.router("router.");
		const before = status(world);
		const others = [
			["www.example.com.", "203.0.113.80"],
			["mail.example.com.", "203.0.113.81"],
			["nas.lan.example.com.", "203.0.113.83"],
			["www.example.net.", "203.0.113.82"],
			["mail.example.net.", "203.0.113.84"],
			["www.example.org.", "203.0.113.85"],
			["mail.example.org.", "203.0.113.86"],
			["docs.example.org.", "203.0.113.87"]
		];
		const own = [world.find("router."), world.find("router.")];
		const running = others.map(([name]) => world.find(name));
		for (const lookup of [...own, ...running]) await done(world, lookup);
		expect(running.map(answered)).toEqual(others.map(([, address]) => [address]));
		expect(own.map((lookup) => [lookup.value, lookup.error?.code === "unready"])).toEqual([
			[undefined, false],
			[undefined, false]
		]);
		expect(status(world), "rule 2: never the state").toEqual(before);
		expect(lines(world).filter((line) => line.includes("router.")).length).toBeLessThanOrEqual(8);
	});

	it("rule 2: fifty lookups of it one after another never make it intercepted", async () => {
		const world = await network();
		world.router("router.");
		for (let i = 0; i < 50; i++) {
			const lookup = await look(world, "router.");
			expect(lookup.error?.code === "unready", `lookup ${i}`).toBe(false);
			expect(status(world), `lookup ${i}`).toMatchObject({ intercepted: false, since: null, redirected: [] });
		}
	});
});

describe("whole names", () => {
	/** The cut of a zone as the memory has it. */
	const cutOf = (world, zone) => world.store.entries().find((entry) => entry.kind === "cut" && entry.value.zone === zone)?.value;
	const dropped = (addresses, above) => ({ drop: addresses.map((at) => ({ at, above })) });

	it("rule 14: never notes com. as wanting whole names", async () => {
		const world = await network({ tree: dropped(COM, "www.example.com.") });
		expect(answered(await look(world, "www.example.com."))).toEqual(["203.0.113.80"]);
		expect(lines(world).filter((line) => line.endsWith(" www.example.com. A")).length, "rule 14: the whole name, at once").toBe(2);
		expect(cutOf(world, "com.")?.whole, "rule 14: com. isn't noted").toBe(false);
		// The cut below has run out, the one of com. has not.
		world.clock.advance(301_000);
		const from = world.exchange.calls.length;
		await look(world, "mail.example.com.");
		expect(lines(world, from)[0], "rule 14: two labels to com. again").toBe(`${COM[0]} example.com. A`);
	});

	it("rule 14: notes example.org. as before", async () => {
		const world = await network({ tree: dropped(EXAMPLE_ORG, "a.b.example.org.") });
		expect(answered(await look(world, "a.b.example.org."))).toEqual(["203.0.113.88"]);
		expect(cutOf(world, "example.org.")?.whole).toBe(true);
	});
});

describe("a good network", () => {
	const ROOT = "R4";
	const NET = "198.51.100.2";
	const EXAMPLE = "203.0.113.5";
	/** The tree of the walking rows, with the real root in front of it. */
	const walking = (more, tree) => network({ zones: basic(more), tree });

	it("asks what the walk asked before: down the referrals, and again from the memory", async () => {
		const world = await walking({ example: "mail A 203.0.113.81" });
		await look(world, "www.example.net.");
		expect(lines(world)).toEqual([`${ROOT} net. A`, `${NET} example.net. A`, `${EXAMPLE} www.example.net. A`]);
		const from = world.exchange.calls.length;
		await look(world, "mail.example.net.");
		expect(lines(world, from)).toEqual([`${EXAMPLE} mail.example.net. A`]);
	});

	it("asks what the walk asked before: the whole name after a silent shortened one, and whole names from then on", async () => {
		const world = await walking({ example: "a.b A 203.0.113.80\nc.d A 203.0.113.80" }, { drop: [{ at: EXAMPLE, above: "a.b.example.net." }] });
		await look(world, "a.b.example.net.");
		expect(lines(world).slice(2)).toEqual([`${EXAMPLE} b.example.net. A`, `${EXAMPLE} a.b.example.net. A`]);
		const from = world.exchange.calls.length;
		await look(world, "c.d.example.net.");
		expect(lines(world, from)).toEqual([`${EXAMPLE} c.d.example.net. A`]);
	});

	it("asks what the walk asked before: the server of a route alone", async () => {
		const world = await network({ zones: ZONES });
		await look(world, "nas.home.example.com.", { start: house() });
		expect(lines(world)).toEqual(["10.0.10.53 nas.home.example.com. A"]);
	});
});
