/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/tree.test.vitest.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The tree of name servers: what each kind of server says, asked with the stand-in exchange and the real codec.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./codec.mjs";
import { createTree } from "./tree.mjs";

const types = wire.constants.type();
const rcodes = wire.constants.rcode();

const ROOT = "198.51.100.1";
const COM = "198.51.100.2";
const EXAMPLE = "203.0.113.5";
const OTHER = "203.0.113.6";

const ZONES = {
	".": { at: ROOT, zone: "com. NS a.gtld.example.\na.gtld.example. A 198.51.100.2" },
	"com.": {
		at: COM,
		zone: "example.com. NS ns1.example.com.\nexample.com. DS 12345 13 2 " + "ab".repeat(32) + "\nns1.example.com. A 203.0.113.5"
	},
	"example.com.": {
		at: [EXAMPLE, OTHER],
		zone: [
			"www A 203.0.113.80",
			"www AAAA 2001:db8::80",
			"a.ent A 203.0.113.81",
			"alias CNAME www",
			"out CNAME www.example.net.",
			"*.wild A 203.0.113.82",
			"old DNAME new.example.net.",
			"inside DNAME ent",
			"sub NS ns.sub",
			"ns.sub A 203.0.113.7"
		].join("\n")
	}
};

/** One question to one server of a tree. */
async function ask(tree, address, name, type, { edns = true, transport = "udp" } = {}) {
	const data = wire.encode({
		id: 7,
		flags: { rd: false },
		questions: [{ name, type, class: 1 }],
		edns: edns ? { udpSize: 1232, version: 0, dnssecOk: false, options: [] } : null
	});
	let outcome = null;
	const sent = tree.exchange[transport]({ entry: "recursion", to: { address, port: 53 }, data, timeout: 1000, match: () => true }).then(
		(reply) => (outcome = { message: wire.decode(reply.data) }),
		(err) => (outcome = { code: err.code })
	);
	await tree.clock.run(1000);
	await sent;
	return outcome.message ?? outcome.code;
}

const owners = (records) => records.map((each) => `${each.name} ${each.type}`);

describe("the tree of name servers", () => {
	it("refers to the zone below with its NS, its glue and no AA", async () => {
		const tree = createTree(ZONES);
		const reply = await ask(tree, ROOT, "www.example.com.", types.A);
		expect(reply.flags.aa).toBe(false);
		expect(reply.rcode).toBe(rcodes.NOERROR);
		expect(reply.answers).toEqual([]);
		expect(owners(reply.authorities)).toEqual([`com. ${types.NS}`]);
		expect(reply.additionals.map((each) => each.data.address)).toEqual(["198.51.100.2"]);
	});

	it("sends the DS records with a referral, and answers DS at the cut itself", async () => {
		const tree = createTree(ZONES);
		const referred = await ask(tree, COM, "www.example.com.", types.A);
		expect(owners(referred.authorities)).toEqual([`example.com. ${types.NS}`, `example.com. ${types.DS}`]);
		const direct = await ask(tree, COM, "example.com.", types.DS);
		expect([direct.flags.aa, owners(direct.answers)]).toEqual([true, [`example.com. ${types.DS}`]]);
	});

	it("answers with AA and the name's letters as asked", async () => {
		const tree = createTree(ZONES);
		const reply = await ask(tree, EXAMPLE, "WwW.example.com.", types.A);
		expect(reply.flags.aa).toBe(true);
		expect(reply.answers.map((each) => [each.name, each.data.address])).toEqual([["WwW.example.com.", "203.0.113.80"]]);
		expect(await ask(tree, OTHER, "www.example.com.", types.AAAA)).toMatchObject({ answers: [{ data: { address: "2001:db8::80" } }] });
	});

	it("says NODATA and NXDOMAIN with a SOA made up, and knows empty non-terminals", async () => {
		const tree = createTree(ZONES);
		for (const [name, type, rcode] of [
			["www.example.com.", types.TXT, rcodes.NOERROR],
			["ent.example.com.", types.A, rcodes.NOERROR],
			["no.example.com.", types.A, rcodes.NXDOMAIN]
		]) {
			const reply = await ask(tree, EXAMPLE, name, type);
			expect([reply.rcode, reply.answers.length, owners(reply.authorities)], name).toEqual([rcode, 0, [`example.com. ${types.SOA}`]]);
		}
	});

	it("follows a CNAME inside its zone and not out of it", async () => {
		const tree = createTree(ZONES);
		const inside = await ask(tree, EXAMPLE, "alias.example.com.", types.A);
		expect(owners(inside.answers)).toEqual([`alias.example.com. ${types.CNAME}`, `www.example.com. ${types.A}`]);
		const outside = await ask(tree, EXAMPLE, "out.example.com.", types.A);
		expect(owners(outside.answers)).toEqual([`out.example.com. ${types.CNAME}`]);
	});

	it("makes the records of a wildcard with the name asked", async () => {
		const tree = createTree(ZONES);
		const reply = await ask(tree, EXAMPLE, "x.wild.example.com.", types.A);
		expect(reply.answers.map((each) => [each.name, each.data.address])).toEqual([["x.wild.example.com.", "203.0.113.82"]]);
	});

	it("sends a DNAME with the CNAME it makes", async () => {
		const tree = createTree(ZONES);
		const out = await ask(tree, EXAMPLE, "a.old.example.com.", types.A);
		expect(owners(out.answers)).toEqual([`old.example.com. ${types.DNAME}`, `a.old.example.com. ${types.CNAME}`]);
		expect(out.answers[1].data.target).toBe("a.new.example.net.");
		const inside = await ask(tree, EXAMPLE, "a.inside.example.com.", types.A);
		expect(owners(inside.answers)).toEqual([
			`inside.example.com. ${types.DNAME}`,
			`a.inside.example.com. ${types.CNAME}`,
			`a.ent.example.com. ${types.A}`
		]);
	});

	it("answers . NS with the root's addresses", async () => {
		const tree = createTree(ZONES);
		const reply = await ask(tree, ROOT, ".", types.NS);
		expect(reply.answers.map((each) => each.data.target)).toEqual(["a.root-servers.net."]);
		expect(reply.additionals.map((each) => each.data.address)).toEqual([ROOT]);
	});

	it("refuses when lame and what it doesn't hold", async () => {
		const tree = createTree(ZONES, { lame: [OTHER] });
		expect((await ask(tree, OTHER, "www.example.com.", types.A)).rcode).toBe(rcodes.REFUSED);
		expect((await ask(tree, COM, "www.example.net.", types.A)).rcode).toBe(rcodes.REFUSED);
	});

	it("stays silent for a whole server, for one type and for shortened names", async () => {
		const tree = createTree(ZONES, {
			drop: [ROOT, { at: COM, type: "AAAA" }, { at: EXAMPLE, above: "a.ent.example.com." }]
		});
		expect(await ask(tree, ROOT, "com.", types.A)).toBe("timeout");
		expect(await ask(tree, COM, "example.com.", types.AAAA)).toBe("timeout");
		expect((await ask(tree, COM, "example.com.", types.A)).rcode).toBe(rcodes.NOERROR);
		expect(await ask(tree, EXAMPLE, "ent.example.com.", types.A)).toBe("timeout");
		expect((await ask(tree, EXAMPLE, "a.ent.example.com.", types.A)).answers).toHaveLength(1);
		expect(await ask(tree, ROOT, "com.", types.A, { transport: "tcp" })).toBe("timeout");
	});

	it("gives `change` the name in small letters, and the reply those of the question", async () => {
		const seen = [];
		const change = (message, { address, name, type, transport }) => {
			seen.push([address, name, type, transport]);
			return message;
		};
		const reply = await ask(createTree(ZONES, { change }), EXAMPLE, "wWw.eXample.com.", types.A);
		expect(seen).toEqual([[EXAMPLE, "www.example.com.", types.A, "udp"]]);
		expect([reply.questions[0].name, reply.answers[0].name]).toEqual(["wWw.eXample.com.", "wWw.eXample.com."]);
	});

	it("stays silent to mixed case, and says FORMERR to EDNS", async () => {
		const tree = createTree(ZONES, { uppercase: [EXAMPLE], noedns: [OTHER] });
		expect(await ask(tree, EXAMPLE, "wWw.example.com.", types.A)).toBe("timeout");
		expect((await ask(tree, EXAMPLE, "www.example.com.", types.A)).answers).toHaveLength(1);
		const refused = await ask(tree, OTHER, "www.example.com.", types.A);
		expect([refused.rcode, refused.edns]).toEqual([rcodes.FORMERR, null]);
		expect((await ask(tree, OTHER, "www.example.com.", types.A, { edns: false })).answers).toHaveLength(1);
	});
});
