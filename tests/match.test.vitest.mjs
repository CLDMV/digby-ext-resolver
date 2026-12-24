/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/match.test.vitest.mjs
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
 * @fileoverview `match`: which packets count as a reply (design 4.3), and that no octets make it throw.
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { createRandom } from "./helpers/random.mjs";
import { answer, reply } from "./helpers/asking.mjs";
import { match } from "../src/lib/ask.mjs";

const query = wire.encode({ id: 4242, flags: {}, questions: [{ name: "wWw.ExAmple.com.", type: 1, class: 1 }] });
/** Where the question section ends: the header, the name and four octets. */
const end = 12 + 17 + 4;
const good = answer(query);
const changed = (at, value) => {
	const packet = new Uint8Array(good);
	packet[at] = value;
	return packet;
};

describe("match", () => {
	it("takes the reply with the id and the question as sent", () => {
		expect(match(good, query)).toBe("match");
	});

	it("turns down another id, a question, another opcode, two questions and a cut packet", () => {
		const got = [
			match(changed(0, good[0] ^ 1), query),
			match(changed(1, good[1] ^ 1), query),
			match(changed(2, good[2] & 0x7f), query),
			match(changed(2, good[2] | 0x08), query),
			match(changed(5, 2), query),
			match(good.subarray(0, end - 1), query),
			match(good.subarray(0, 11), query)
		];
		expect(got).toEqual([null, null, null, null, null, null, null]);
	});

	it("tells a changed case of letters from any other change of the name", () => {
		expect(match(reply(query, { lower: true }), query)).toBe("case");
		// A length octet, a type and a class are never letters.
		expect([match(changed(12, good[12] ^ 0x20), query), match(changed(end - 3, good[end - 3] ^ 0x20), query)]).toEqual([null, null]);
		expect(match(changed(13, good[13] ^ 1), query)).toBeNull();
	});

	it("takes a reply without a question only with FORMERR or NOTIMP", () => {
		const got = [1, 4, 0, 2, 3, 5].map((rcode) => match(reply(query, { bare: true, rcode }), query));
		expect(got).toEqual(["bare", "bare", null, null, null, null]);
	});

	it("never throws, whatever it is given", () => {
		const odd = [undefined, null, 7, "packet", {}, [], new Uint8Array(0), new Uint8Array(12), new Uint8Array(3)];
		expect(odd.map((data) => match(data, query))).toEqual(odd.map(() => null));
		expect(odd.map((sent) => match(good, sent))).toEqual(odd.map(() => null));
		// A question that claims a label longer than itself.
		const broken = new Uint8Array(query.subarray(0, 14));
		broken[12] = 63;
		expect(() => match(good, broken)).not.toThrow();
	});

	it("passes none of 5,000 random packets but those built to pass", () => {
		const random = createRandom({ seed: 31 });
		const wrong = [];
		const seen = new Set();
		const counts = { built: 0, id: 0, name: 0, header: 0, count: 0, cut: 0, noise: 0 };
		const ways = Object.keys(counts);
		for (let i = 0; i < 5_000; i++) {
			const way = ways[random.int(ways.length)];
			counts[way]++;
			let packet = new Uint8Array([...good.subarray(0, end), ...random.bytes(random.int(40))]);
			if (way === "built") packet[3] = random.int(256);
			if (way === "id") packet[random.int(2)] ^= 1 + random.int(255);
			// Any change to the question but the case of a letter.
			if (way === "name") packet[12 + random.int(end - 12)] ^= [1, 2, 4, 8, 16, 64, 128][random.int(7)];
			if (way === "header") packet[2] = random.int(2) === 0 ? packet[2] & 0x7f : packet[2] | ((1 + random.int(15)) << 3);
			if (way === "count") packet[5] = 2 + random.int(250);
			if (way === "cut") packet = packet.slice(0, random.int(end));
			if (way === "noise") {
				packet = random.bytes(random.int(64));
				if (packet.length > 1) packet[0] = good[0] ^ 0xff;
			}
			seen.add(packet.join(","));
			if ((match(packet, query) !== null) !== (way === "built")) wrong.push([way, i]);
		}
		console.log("match: packets of each way", counts, "different", seen.size);
		expect(wrong).toEqual([]);
		expect(Object.values(counts).every((count) => count > 500)).toBe(true);
		expect(seen.size).toBeGreaterThan(3_500);
	});
});
