/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/shown.test.vitest.mjs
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
 * @fileoverview Which name is shown next (RFC 9156 2.3), and the names a walk then sends (design 5.3).
 */

import { describe, expect, it } from "vitest";
import { wire } from "./helpers/codec.mjs";
import { answered, asked, createWorld, look, route } from "./helpers/walking.mjs";
import { shown } from "../src/lib/iterate.mjs";

/** The names one walk would show, when every one of them is answered. */
function sequence(name) {
	const out = [];
	let known = 0;
	for (let step = 0; known < wire.domain.count(name); step++) {
		const next = shown(name, known, step);
		out.push(next);
		known = wire.domain.count(next);
	}
	return out;
}
const counts = (name) => sequence(name).map((each) => wire.domain.count(each));
/** `count` labels, the last one "example". */
const deep = (count) => `${Array.from({ length: count - 1 }, (_, i) => `l${i}`).join(".")}.example.`;
const names = (world) => world.exchange.calls.map((call) => wire.decode(call.data).questions[0].name.toLowerCase());

describe("the next name", () => {
	it("W2: adds one label for each of the first four steps, and spreads 18 labels as 1,1,1,1,2,2,2,2,3,3", () => {
		expect(counts(deep(6))).toEqual([1, 2, 3, 4, 5, 6]);
		expect(counts(deep(18))).toEqual([1, 2, 3, 4, 6, 8, 10, 12, 15, 18]);
		expect(counts(deep(30))).toEqual([1, 2, 3, 4, 8, 12, 16, 20, 25, 30]);
		expect(sequence("www.example.org.")).toEqual(["org.", "example.org.", "www.example.org."]);
	});

	it("rule 4: shows a run of labels that begin with an underscore in one step", () => {
		expect(sequence("_25._tcp.mail.example.org.")).toEqual(["org.", "example.org.", "mail.example.org.", "_25._tcp.mail.example.org."]);
		expect(sequence("_25._tcp.example.org.")).toEqual(["org.", "example.org.", "_25._tcp.example.org."]);
		expect(sequence("www._tcp.example.org.")).toEqual(["org.", "example.org.", "_tcp.example.org.", "www._tcp.example.org."]);
	});

	it("gives the whole name once every label is done with, and after the last step", () => {
		expect(shown("www.example.org.", 3, 1)).toBe("www.example.org.");
		expect(shown(deep(30), 4, 10)).toBe(deep(30));
		expect(shown(".", 0, 0)).toBe(".");
	});
});

/** The root and one zone that holds everything below example. */
const flat = (line) => ({
	".": { at: "198.51.100.1", zone: "example. NS ns.example.\nns.example. A 203.0.113.5" },
	"example.": { at: "203.0.113.5", zone: line }
});

describe("through a walk", () => {
	it("W2: sends 6 labels one at a time, and 18 labels in ten questions", async () => {
		for (const count of [6, 18]) {
			const name = deep(count);
			const world = createWorld(flat(`${name} A 203.0.113.80`));
			const out = await look(world, name);
			expect(answered(out), `${count}`).toEqual(["203.0.113.80"]);
			expect(names(world), `${count}`).toEqual(sequence(name));
		}
	});

	it("W2: sends the labels that begin with an underscore together, the earlier ones as type A", async () => {
		const name = "_25._tcp.mail.example.org.";
		const world = createWorld({
			".": { at: "198.51.100.1", zone: "org. NS ns.org.\nns.org. A 198.51.100.2" },
			"org.": { at: "198.51.100.2", zone: `${name} TXT "x"` }
		});
		const out = await look(world, name, { type: "TXT" });
		expect(out.value?.reply.kind).toBe("answer");
		expect(asked(world)).toEqual([
			"198.51.100.1 org. A",
			"198.51.100.2 example.org. A",
			"198.51.100.2 mail.example.org. A",
			`198.51.100.2 ${name} TXT`
		]);
	});

	it("W2b: finds a name five labels below a stub zone with one server", async () => {
		const name = "a.b.c.d.e.corp.example.";
		const world = createWorld({
			".": { at: "198.51.100.1", zone: "" },
			"corp.example.": { at: "10.0.10.53", zone: `${name} A 10.0.10.80` }
		});
		const out = await look(world, name, { start: route("10.0.10.53", "corp.example.") });
		expect(answered(out)).toEqual(["10.0.10.80"]);
		expect(names(world)).toEqual(sequence(name).slice(2));
	});

	it("W2b: finds a reverse IPv6 name of 34 labels in ten questions", async () => {
		const nibbles = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2";
		const name = `${nibbles}.ip6.arpa.`;
		const world = createWorld({
			".": { at: "198.51.100.1", zone: "ip6.arpa. NS ns.example.\nns.example. A 198.51.100.2" },
			"ip6.arpa.": { at: "198.51.100.2", zone: `${name} PTR www.example.com.` }
		});
		const out = await look(world, name, { type: "PTR" });
		expect(out.value?.reply.kind).toBe("answer");
		expect(names(world)).toEqual(sequence(name));
		expect(names(world)).toHaveLength(10);
	});
});
