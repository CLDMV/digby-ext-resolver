/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/proof-answer.test.vitest.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview Whole questions answered from kept proofs (design 9.11): which names ask nobody, and which still do. "Asked" is a
 * packet to any server.
 */

import { describe, expect, it } from "vitest";
import { optionsFor, world as walking } from "./helpers/answering.mjs";
import { asked, came, ended, signedWorld, unsigned } from "./helpers/answering-signed.mjs";
import { settle } from "./helpers/asking.mjs";
import { wire } from "./helpers/codec.mjs";
import { came as given, createOwned, EXAMPLE, PUBLISHED, RECORDS, SIGN, signedTree, STUB } from "./helpers/owned.mjs";
import { proofs } from "./helpers/proving.mjs";
import { chain, COM, delegate, ROOT, type, wrong } from "./helpers/trusting.mjs";
import { createEngine } from "./helpers/zones.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const NX = "nx.example.com.";
const NY = "ny.example.com.";
const WWW = "www.example.com.";
const OTHER = "203.0.113.55";
const PRIVATE = "10.0.20.60";
const NSEC3 = { denial: { salt: new Uint8Array([1]), iterations: 1 } };
const OPTOUT = { denial: { salt: new Uint8Array([1]), iterations: 0, optout: true } };

const world = ({ sign, more = {}, at, ...options } = {}) => signedWorld(chain({ sign, more, at }), { proofs, ...options });
/** `example.com.` with further lines. */
const zoneWith = (lines, options = {}) => world({ more: { [EXAMPLE_ZONE]: lines }, ...options });

/** One question with what was asked for it. */
async function put(where, name, options) {
	where.forget();
	const out = await where.ask(name, options);
	return { out, sent: where.asked() };
}
/** Nobody is asked, and this is what comes. */
async function fromProof(where, name, expected, options) {
	const { out, sent } = await put(where, name, options);
	expect([came(out), sent], name).toEqual([expected, []]);
	return out.value;
}
/** This name goes to this server. */
async function fromServer(where, name, address = EXAMPLE, options = {}) {
	const { out, sent } = await put(where, name, options);
	expect(sent, name).toContain(`${address} ${name} ${options.type ?? "A"}`);
	return out;
}
const records = (value) => value.authorities.map((record) => `${record.name.toLowerCase()} ${wire.type.mnemonic(record.type)}`).sort();
const ttls = (value) => [...new Set(value.authorities.map((record) => record.ttl))];
const zones = (where) => where.proofs.status().zones;

describe("a name that a kept proof denies", () => {
	it.each([
		["N1: the root", ".", "foo.", ["bar.foo.", "goo."]],
		["N1: a signed zone", EXAMPLE_ZONE, NX, ["bar.nx.example.com.", NY]]
	])("%s: nobody is asked for it or for another in its stretch", async (_, zone, name, others) => {
		const where = await world();
		const first = await where.ask(name, { wanted: true });
		expect(came(first)).toEqual([3, true]);
		for (const each of [name, ...others]) {
			expect(records(await fromProof(where, each, [3, true], { wanted: true }))).toEqual(records(first.value));
			expect(records(await fromProof(where, each, [3, true]))).toEqual([`${zone} SOA`]);
		}
		// It counts as nothing but this.
		expect(where.proofs.status().proven).toEqual({ inside: 6, outside: 0 });
	});

	it("N1b: a CNAME that leads to it asks one question, for the CNAME", async () => {
		const where = await world({ more: { [SUB_ZONE]: "alias CNAME nx.example.com." } });
		await where.ask(NX);
		await where.ask("www.sub.example.com.");
		const { out, sent } = await put(where, "alias.sub.example.com.");
		expect([came(out), sent]).toEqual([[3, true], ["203.0.113.6 alias.sub.example.com. A"]]);
		expect(out.value.answers.map((record) => record.data.target)).toEqual([NX]);
	});

	it("N13: is asked for in permissive, which only keeps the proof", async () => {
		const where = await world();
		const resolve = where.resolver({ validation: "permissive" });
		await where.ask(NX, { resolve });
		await fromServer(where, NY, EXAMPLE, { resolve });
		await fromProof(where, "nz.example.com.", [3, true]);
	});

	it("N11: is asked for at the root and at com. when the cuts are gone, and not at its zone", async () => {
		const where = await world();
		await where.ask(NX);
		where.store.clear({ kinds: ["cut"] });
		const { out, sent } = await put(where, NY);
		expect([came(out), sent]).toEqual([[3, true], [`${ROOT} ${NY} A`, `${COM} ${NY} A`]]);
	});
});

describe("what is not proven", () => {
	it("N2: a stretch that is kept without the wildcard's", async () => {
		const where = await world();
		await where.ask("ftp.example.com.", { type: "AAAA" });
		expect(came(await fromServer(where, NX))).toEqual([3, true]);
		await fromProof(where, NY, [3, true]);
	});

	it("N2: a wildcard that has the type is asked for, and one without it gives a proven NODATA", async () => {
		const where = await zoneWith("* A 10.0.10.4");
		await where.ask("*.example.com.", { type: "AAAA" });
		await where.ask("ftp.example.com.", { type: "AAAA" });
		const out = await fromServer(where, NX);
		expect([came(out), out.value?.answers[0].data.address]).toEqual([[0, true], "10.0.10.4"]);
		await fromProof(where, NX, [0, true], { type: "AAAA" });
	});

	it.each([
		["N3: NSEC3", NSEC3],
		["N3: NSEC3 with opt-out", OPTOUT]
	])("%s: nothing is kept", async (_, sign) => {
		const where = await world({ sign: { [EXAMPLE_ZONE]: sign } });
		for (let i = 0; i < 2; i++) {
			const out = await fromServer(where, NX);
			expect(out.value?.rcode).toBe(3);
		}
		expect(zones(where)).toEqual({ inside: 0, outside: 0 });
	});

	const N4 = `a A 10.0.10.1\na.b A 10.0.10.2\nc CNAME www\nd DNAME example.net.\n${delegate("kid", "ns1.kid", "203.0.113.8")}`;

	it("N4: a name that only has names below it has no data", async () => {
		const where = await zoneWith(N4);
		await where.ask("a.example.com.", { type: "AAAA" });
		await fromProof(where, "b.example.com.", [0, true]);
	});

	it.each([
		["a signed delegation", "suz.example.com.", "sux.example.com.", "x.sub.example.com."],
		["an unsigned delegation", "kie.example.com.", "kif.example.com.", "x.kid.example.com."],
		["a DNAME", "dz.example.com.", "dzz.example.com.", "x.d.example.com."],
		["a name that has a CNAME", "cz.example.com.", "czz.example.com.", "c.example.com."]
	])("N4: %s is asked for, though its record is kept", async (_, first, beside, name) => {
		const where = await zoneWith(N4);
		expect(came(await where.ask(first))).toEqual([3, true]);
		await fromProof(where, beside, [3, true]);
		await fromServer(where, name);
	});

	it("N4b: DS is asked for, and ANY only where the name is there", async () => {
		const where = await world();
		await where.ask(NX);
		await where.ask(WWW, { type: "AAAA" });
		await fromProof(where, NY, [3, true], { type: "ANY" });
		await fromServer(where, NY, EXAMPLE, { type: "DS" });
		await fromServer(where, WWW, EXAMPLE, { type: "ANY" });
	});
});

describe("how long, and what may change it", () => {
	it("N5: what is left of the time is on every record, and then the server is asked", async () => {
		const where = await world();
		await where.ask(NX, { wanted: true });
		await where.clock.run(199_500);
		expect(ttls(await fromProof(where, NY, [3, true], { wanted: true }))).toEqual([100]);
		await where.clock.run(101_000);
		await fromServer(where, NY);
	});

	const soaUnsigned = (each) => !(each.type === type.RRSIG && each.data.typeCovered === type.SOA);
	const spoilt = (each) => (each.type === type.RRSIG && each.data.typeCovered === type.NSEC ? wrong(each, 1) : [each]);

	it.each([
		// Without a signature the name could be a zone of its own, and its DS is asked for. That proof is unsigned too, so the cuts on the
		// way are dropped, as one of them may be forged. The parents are asked for them again, and the zone itself isn't.
		["an unsigned denial", (list) => unsigned(list), [`${ROOT} nz.example.com. A`, `${COM} nz.example.com. A`]],
		["a bogus one", (list) => list.flatMap(spoilt), []],
		["good records with an unsigned SOA", (list) => list.filter(soaUnsigned), []]
	])("N5c: %s neither prolongs nor changes what is kept", async (_, edit, parents) => {
		let on = false;
		const change = (message, about) =>
			on && message.flags.aa && asked(about) === NY ? { ...message, authorities: edit(message.authorities) } : message;
		const where = await world({ tree: { change } });
		const first = await where.ask(NX, { wanted: true });
		await where.clock.run(4_500);
		on = true;
		expect((await where.ask(NY, { fresh: true })).error?.code).toBe("bogus");
		const { out, sent } = await put(where, "nz.example.com.", { wanted: true });
		expect([came(out), sent]).toEqual([[3, true], parents]);
		expect([ttls(out.value), records(out.value)]).toEqual([[295], records(first.value)]);
	});

	it.each([
		["CD", { unchecked: true }],
		["an isolated call", { isolated: true }],
		["a question for servers only", { fresh: true }],
		["validation off", { off: true }]
	])("N9b: %s is asked though a proof is kept", async (_, { off, ...options }) => {
		const where = await world();
		await where.ask(NX);
		await fromProof(where, NY, [3, true]);
		await fromServer(where, NY, EXAMPLE, { ...options, ...(off && { resolve: where.resolver({ validation: "off" }) }) });
	});

	it("N9b: a question for servers only keeps what it learns", async () => {
		const where = await world();
		await where.ask(NX);
		await where.clock.run(100_000);
		await fromServer(where, NY, EXAMPLE, { fresh: true });
		// 200 s would be left of the first one.
		expect(ttls(await fromProof(where, NX, [3, true]))[0]).toBeGreaterThan(290);
	});

	it.each([
		["CD", { unchecked: true }],
		["an isolated call", { isolated: true }],
		["validation off", { off: true }]
	])("N9: %s keeps nothing", async (_, { off, ...options }) => {
		const where = await world();
		await where.ask(NX, { ...options, ...(off && { resolve: where.resolver({ validation: "off" }) }) });
		expect(zones(where)).toEqual({ inside: 0, outside: 0 });
		await where.ask(NX);
		expect(zones(where)).toEqual({ inside: 1, outside: 0 });
	});

	it("N9c: the second try after a failed check goes to a server, though another call has kept a proof by then", async () => {
		let count = 0;
		const change = (message, about) => {
			if (!message.flags.aa || asked(about) !== NY) return message;
			count++;
			if (count === 1) return null;
			return count === 2 ? { ...message, authorities: message.authorities.flatMap(spoilt) } : message;
		};
		const where = await world({
			at: { [EXAMPLE_ZONE]: [EXAMPLE, OTHER] },
			more: { "com.": `example.com. 86400 NS ns2.example.com.\nns2.example.com. 86400 A ${OTHER}` },
			tree: { change }
		});
		await where.ask(WWW);
		where.forget();
		const question = { name: NY, type: type.A, class: 1 };
		const first = where.resolve(question, optionsFor({ dnssec: { wanted: false, unchecked: false } }));
		// Waited for below.
		first.catch(() => {});
		await where.clock.run(0);
		expect(came(await where.ask(NX))).toEqual([3, true]);
		expect(came(await ended(where, first))).toEqual([3, true]);
		expect(where.asked().filter((line) => line.includes(` ${NY} `)).length).toBe(3);
	});
});

describe("sides, and names that are ours", () => {
	it.each([
		["inside, then outside", true],
		["outside, then inside", false]
	])("N6: %s: a proof of one side is not read on the other", async (_, lan) => {
		const where = await world();
		await where.ask(NX, { lan });
		await fromProof(where, NY, [3, true], { lan });
		await fromServer(where, NY, EXAMPLE, { lan: !lan });
	});

	it("N6f: a proof isn't used once a name server's name on the way to it has become ours", async () => {
		const where = await world();
		await where.ask(NX);
		await fromProof(where, NY, [3, true]);
		const address = (host) => (host.toLowerCase() === "ns1.example.com." ? { addresses: [EXAMPLE] } : null);
		await fromServer(where, NY, EXAMPLE, { address });
	});

	it.each([
		["a forward zone", "forward", "public"],
		["a forward zone that only signs", "forward", "signed"],
		["a stub zone", "stub", "public"],
		["a stub zone that only signs", "stub", "signed"]
	])("N6a: %s keeps nothing, and reads nothing for a target outside it", async (_, kind, above) => {
		const tree = signedTree({ parent: "ds", more: `away CNAME ${NX}` });
		const zones = [{ name: "lan.example.com.", kind, to: [STUB], above }];
		const site = await createOwned({ zones, tree, proofs });
		for (let i = 0; i < 2; i++) {
			const mark = site.mark();
			expect((await site.question("nx.lan.example.com.")).value?.rcode).toBe(3);
			expect(site.all(mark)).toContain(`${STUB} nx.lan.example.com. A`);
		}
		expect((await site.question("away.lan.example.com.")).value?.rcode).toBe(3);
		expect(site.proofs.status().zones).toEqual({ inside: 0, outside: 0 });
		await site.question(NX);
		expect(site.proofs.status().zones).toEqual({ inside: 1, outside: 0 });
		const mark = site.mark();
		expect((await site.question("away.lan.example.com.")).value?.rcode).toBe(3);
		expect(site.all(mark)).toContain(`${EXAMPLE} ${NX} A`);
	});

	const NAS = "nas.corp.example.com.";
	const corp = () =>
		signedTree({
			others: {
				"corp.example.com.": { at: PRIVATE, zone: "nas A 10.0.30.20" },
				"example.org.": { at: PUBLISHED, zone: `go CNAME ${NAS}`, sign: SIGN }
			}
		});

	it.each([
		["a forward zone", [{ name: "corp.example.com.", kind: "forward", to: [PRIVATE] }]],
		["a stub zone", [{ name: "corp.example.com.", kind: "stub", to: [PRIVATE] }]],
		[
			"a delegated zone",
			[
				{ name: "example.com.", kind: "hosted", records: [`ns1.corp A ${PRIVATE}`] },
				{ name: "corp.example.com.", kind: "delegation", servers: ["ns1.corp.example.com."] }
			]
		],
		["a hosted zone", [{ name: "corp.example.com.", kind: "hosted", records: ["nas A 10.0.30.20"] }]]
	])("N6b: %s added after a public proof denies its name: ours answers", async (what, added) => {
		const site = await createOwned({ zones: [], tree: corp(), proofs });
		expect((await site.question(NAS)).value?.rcode).toBe(3);
		const mark = site.mark();
		expect([(await site.question(NAS)).value?.rcode, site.all(mark)]).toEqual([3, []]);
		expect((await site.question("go.example.org.")).value?.rcode).toBe(3);

		Object.assign(site.engine, createEngine(added));
		// The engine answers a hosted name itself: the resolver only meets it as a target.
		if (what !== "a hosted zone") expect(given(await site.question(NAS))).toEqual([["10.0.30.20"], false]);
		const out = await site.question("go.example.org.");
		expect([out.value?.rcode, out.value?.next]).toEqual([0, NAS]);
	});

	it("N7: a hidden name in a denied stretch ends with `address` outside", async () => {
		const zones = [{ name: "secret.example.com.", kind: "hosted", hidden: true }];
		const site = await createOwned({ zones, proofs });
		await site.question(NX, { client: "outside" });
		const mark = site.mark();
		const hidden = await site.question("x.secret.example.com.", { client: "outside" });
		expect([hidden.error?.code, site.all(mark)]).toEqual(["address", []]);
		const other = await site.question(NY, { client: "outside" });
		expect([other.value?.rcode, other.value?.authenticated, site.all(mark)]).toEqual([3, true, []]);
	});

	it("N7: a proof whose record has a hidden owner goes out without that record", async () => {
		const zone = { at: EXAMPLE, zone: "h A 203.0.113.9\nwww A 203.0.113.80", sign: SIGN };
		const zones = [{ name: "h.example.com.", kind: "hosted", hidden: true }];
		const site = await createOwned({ zones, tree: signedTree({ others: { [EXAMPLE_ZONE]: zone } }), proofs });
		await site.question("k.example.com.", { client: "outside" });
		const mark = site.mark();
		const out = await site.question("j.example.com.", { client: "outside" });
		expect([out.value?.rcode, out.value?.authenticated, site.all(mark)]).toEqual([3, true, []]);
		const owners = out.value.authorities.map((record) => record.name.toLowerCase());
		expect([owners.includes(EXAMPLE_ZONE), owners.includes("h.example.com.")]).toEqual([true, false]);
	});

	it("N7b: the same name inside, where it is ours, is answered by ours", async () => {
		const tree = signedTree({ others: { "secret.example.com.": { at: PRIVATE, zone: "x A 10.0.30.21" } } });
		const zones = [{ name: "secret.example.com.", kind: "forward", hidden: true, to: [PRIVATE] }];
		const site = await createOwned({ zones, tree, proofs });
		await site.question(NX);
		const mark = site.mark();
		expect([(await site.question(NY)).value?.rcode, site.all(mark)]).toEqual([3, []]);
		expect(given(await site.question("x.secret.example.com."))).toEqual([["10.0.30.21"], false]);
	});
});

describe("when the keys go", () => {
	/** The zone gets new keys, and what was learnt is old enough to be asked for again. */
	async function rolled(where, zone, tree) {
		await where.clock.run(20_000);
		tree.roll(zone);
	}

	it("N10: the proofs go with them", async () => {
		const where = await world();
		await where.ask(NX);
		await rolled(where, EXAMPLE_ZONE, where.tree);
		expect(came(await where.ask(WWW))).toEqual([0, true]);
		await fromServer(where, NY);
	});

	it("N10: the other side's stay", async () => {
		const where = await world();
		await where.ask(NX);
		await where.ask(WWW, { lan: false });
		await rolled(where, EXAMPLE_ZONE, where.tree);
		expect(came(await where.ask(WWW, { lan: false }))).toEqual([0, true]);
		await fromProof(where, NY, [3, true]);
	});

	it("N10: a call with a route takes no public proof away", async () => {
		const lan = { at: ["203.0.113.77", STUB], zone: RECORDS, sign: { ...SIGN, ds: [2] } };
		const tree = signedTree({ parent: "ds", others: { "lan.example.com.": lan } });
		const site = await createOwned({ zones: [], tree, claim: "public", proofs });
		expect((await site.question("nx.lan.example.com.")).value?.rcode).toBe(3);

		Object.assign(site.engine, createEngine([{ name: "lan.example.com.", kind: "stub", to: [STUB] }]));
		expect(given(await site.question("www.lan.example.com."))).toEqual([["10.0.30.7"], true]);
		await rolled(site, "lan.example.com.", site);
		expect(given(await site.question("www.lan.example.com."))).toEqual([["10.0.30.7"], true]);

		Object.assign(site.engine, createEngine([]));
		const mark = site.mark();
		expect([(await site.question("ny.lan.example.com.")).value?.rcode, site.all(mark)]).toEqual([3, []]);
	});
});

describe("the walk", () => {
	const kept = { zone: ".", verdict: "nxdomain", records: [] };
	const find = (where, known) =>
		settle(
			where,
			where.walk.run({ lan: true, address: () => null }, (call) =>
				where.walk.find(call, { name: "www.example.net.", type: type.A, known })
			)
		);

	it("N12: says unready as before while somebody answers for the root", async () => {
		const where = walking();
		where.rootState.intercepted = true;
		const out = await find(where, async () => kept);
		expect([out.error?.code, where.exchange.calls.length]).toEqual(["unready", 0]);
	});

	it("N12: says it also when that begins while the proofs are looked at", async () => {
		const where = walking();
		const out = await find(where, async () => {
			where.rootState.intercepted = true;
			return null;
		});
		expect([out.error?.code, where.exchange.calls.length]).toEqual(["unready", 0]);
	});
});
