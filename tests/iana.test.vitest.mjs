/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/iana.test.vitest.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The reader of IANA's file (CLDMV/digby#109): what of it counts, what is passed over, and which files are refused whole.
 * The files are written by hand in the form of RFC 9718, with keys of the test's own.
 */

import { describe, expect, it } from "vitest";
import { read } from "../src/lib/iana.mjs";
import "./helpers/codec.mjs";
import { createClock } from "./helpers/clock.mjs";
import { createSigner } from "./helpers/sign.mjs";
import { document, entry } from "./helpers/iana.mjs";

const AT = 1_800_000_000;
const clock = createClock({ wall: AT });
const one = createSigner({ zone: ".", algorithm: 8, clock, id: "." });
const two = createSigner({ zone: ".", algorithm: 13, clock, id: "two" });
const tags = (text) => read(text, AT).map((record) => record.data.keyTag);
/** The same, or "refused". */
const got = (text) => {
	try {
		return tags(text);
	} catch {
		return "refused";
	}
};
const tag = (signer) => signer.ds(2).data.keyTag;
const good = document(entry(one));

describe("K34: what of the file counts", () => {
	it("takes an entry that is in its dates, with and without the key, and by either digest", () => {
		expect(tags(good)).toEqual([tag(one)]);
		expect(tags(document(entry(one, { key: true }), entry(two, { digest: 4, key: true })))).toEqual([tag(one), tag(two)]);
		expect(tags(document(entry(one, { until: "2030-01-01T00:00:00+00:00" })))).toEqual([tag(one)]);
	});

	it.each([
		["has ended", { until: "2026-01-01T00:00:00+00:00" }],
		["ends at this moment", { until: "2027-01-15T08:00:00+00:00" }],
		["begins tomorrow", { from: "2027-01-16T00:00:00+00:00" }],
		["has a key that doesn't fit its digest", { key: true, wrong: true }],
		["has an algorithm that isn't supported", { algorithm: 253 }]
	])("leaves out an entry that %s, and takes the good one beside it", (_name, more) => {
		expect(tags(document(entry(one, more)))).toEqual([]);
		expect(tags(document(entry(one, more), entry(two)))).toEqual([tag(two)]);
	});

	it("gives the SHA-256 record of a key that stands there, whatever digest the entry has", () => {
		expect(read(document(entry(one, { digest: 4, key: true })), AT).map((record) => record.data.digestType)).toEqual([2]);
		expect(read(document(entry(one, { digest: 4 })), AT).map((record) => record.data.digestType)).toEqual([4]);
	});

	it("takes nothing of the file of another zone", () => {
		expect(tags(good.replace("<Zone>.</Zone>", "<Zone>example.com.</Zone>"))).toEqual([]);
	});

	it("reads comments and either quote", () => {
		expect(tags(good.replace("<Zone>", "<!-- a <note> --><Zone>"))).toEqual([tag(one)]);
		expect(tags(good.replace('source="https://example.com/a.xml"', "source='https://example.com/a.xml'"))).toEqual([tag(one)]);
	});

	it("passes over elements and attributes that the form may gain", () => {
		const added = '<x:Note xml:lang="en">see <More/> <b>there</b></x:Note>';
		expect(got(good.replace("<Zone>", `${added}<Zone>`))).toEqual([tag(one)]);
		expect(got(good.replace("<KeyTag>", `${added}<KeyTag>`))).toEqual([tag(one)]);
		expect(got(good.replace('<TrustAnchor id="A"', '<TrustAnchor xmlns:x="https://example.com/x" id="A"'))).toEqual([tag(one)]);
		expect(got(good.replace("<Zone>", '<Zone lang="en">'))).toEqual([tag(one)]);
	});

	it("takes no entry that stands in an element it doesn't know", () => {
		expect(got(document(entry(one), `<Former>${entry(two)}</Former>`))).toEqual([tag(one)]);
	});

	it("reads a date without a zone as UTC", () => {
		expect(got(document(entry(one, { from: "2027-01-15T08:00:00" })))).toEqual([tag(one)]);
		expect(got(document(entry(one, { from: "2027-01-15T08:00:01" })))).toEqual([]);
	});

	it.each([
		["is nothing", () => ""],
		["is another page", () => "<html><body>no</body></html>"],
		["has no end", (text) => text.replace("</TrustAnchor>", "")],
		["has a document type", (text) => text.replace("<TrustAnchor", '<!DOCTYPE TrustAnchor SYSTEM "a.dtd"><TrustAnchor')],
		["has an entity", (text) => text.replace("<Zone>.</Zone>", "<Zone>&#46;</Zone>")],
		["has CDATA", (text) => text.replace("<Zone>.</Zone>", "<Zone><![CDATA[.]]></Zone>")],
		["has another element in a field", (text) => text.replace("<Zone>.</Zone>", "<Zone>.<Note>x</Note></Zone>")],
		["has an element in the wrong place", (text) => text.replace("<Zone>", "<KeyTag>1</KeyTag><Zone>")],
		["has an element without its end", (text) => text.replace("<Zone>", "<Note>x<Zone>")],
		["has an attribute twice", (text) => text.replace('<TrustAnchor id="A"', '<TrustAnchor id="A" id="B"')],
		["names the zone twice", (text) => text.replace("<Zone>.</Zone>", "<Zone>.</Zone><Zone>.</Zone>")],
		["has two tags in one entry", (text) => text.replace("<Algorithm>", "<KeyTag>1</KeyTag><Algorithm>")],
		["has an entry without a digest", (text) => text.replace(/<Digest>[0-9A-F]+<\/Digest>/, "")],
		["has no entry", () => document()],
		["has a date that isn't one", (text) => text.replace(/validFrom="[^"]+"/, 'validFrom="yesterday"')],
		["has a tag that is no number", (text) => text.replace(/<KeyTag>(\d+)<\/KeyTag>/, "<KeyTag>$1 8</KeyTag>")],
		["has a digest that isn't hex", (text) => text.replace(/<Digest>[0-9A-F]+<\/Digest>/, "<Digest>xy</Digest>")],
		["has flags without a key", (text) => text.replace("</KeyDigest>", "<Flags>257</Flags></KeyDigest>")],
		["has a key without flags", (text) => text.replace("</KeyDigest>", "<PublicKey>AwEA</PublicKey></KeyDigest>")],
		["has text beside the elements", (text) => text.replace("<Zone>", "more<Zone>")],
		["has a second document", (text) => text + "<TrustAnchor></TrustAnchor>"]
	])("refuses a file that %s", (_name, change) => {
		expect(() => read(change(good), AT)).toThrow();
	});
});
