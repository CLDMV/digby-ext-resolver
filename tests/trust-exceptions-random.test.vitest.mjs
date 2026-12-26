/**
 * @fileoverview Random entries over the signed tree, with right and wrong keys and broken zones, against a model that goes by whole
 * labels (CLDMV/digby#118).
 */

import { describe, expect, it } from "vitest";
import { createRandom } from "./helpers/random.mjs";
import { another, excepting, off, own, said } from "./helpers/excepting.mjs";

/** The names asked: each with its zone, its address, and whether its own A set has a good signature. */
const NAMES = {
	"www.broken.com.": ["broken.com.", "203.0.113.101", true],
	"mail.broken.com.": ["broken.com.", "203.0.113.102", true],
	"www.notbroken.com.": ["notbroken.com.", "203.0.113.111", true],
	"www.other.com.": ["other.com.", "203.0.113.121", true],
	"host.other.com.": ["other.com.", "203.0.113.122", false],
	"bad.other.com.": ["other.com.", "203.0.113.123", false],
	"long.other.com.": ["other.com.", "203.0.113.124", true],
	"www.sub.broken.com.": ["sub.broken.com.", "203.0.113.131", true],
	"bad.sub.broken.com.": ["sub.broken.com.", "203.0.113.132", false],
	"www.plain.com.": ["plain.com.", "203.0.113.81", true]
};
/** Zones whose every signature but the DNSKEY's is wrong. */
const BROKEN = ["broken.com.", "notbroken.com."];
const ENTRIES = [
	"com.",
	"broken.com.",
	"sub.broken.com.",
	"notbroken.com.",
	"other.com.",
	"www.other.com.",
	"host.other.com.",
	"plain.com."
];

const labels = (name) => name.split(".").filter(Boolean);
/** Is `name` at or below `top`, by whole labels? */
const under = (name, top) => labels(name).slice(-labels(top).length).join(".") === labels(top).join(".");
/** The same by the end of the text: the fault that the rows must be able to see. */
const endsIn = (name, top) => name.endsWith(top);

/** The zones from `top` down to `zone`. */
const down = (top, zone) => {
	const list = labels(zone);
	const out = [];
	for (let i = list.length - labels(top).length; i >= 0; i--) out.push(`${list.slice(i).join(".")}.`);
	return out;
};

/** What the model says of a name under these entries, `plain` being what comes without any. */
function expected(name, entries, plain, holds = under) {
	const [entry] = entries.filter((each) => holds(name, each.name)).sort((a, b) => labels(b.name).length - labels(a.name).length);
	if (entry === undefined) return plain;
	const [zone, address, signed] = NAMES[name];
	if (entry.kind === "off") return [[address], false, [entry.name]];
	// Keys: the right ones of a zone, or everything below fails.
	if (!entry.right) return ["bogus"];
	if (!under(zone, entry.name)) return ["bogus"];
	const chain = down(entry.name, zone);
	const unsigned = chain.includes("plain.com.") && entry.name !== "plain.com.";
	// Each step down needs the DS set the zone above signed.
	for (let i = 1; i < chain.length; i++) if (BROKEN.includes(chain[i - 1])) return ["bogus"];
	if (unsigned) return [[address], false, []];
	return BROKEN.includes(zone) || !signed ? ["bogus"] : [[address], true, []];
}

describe("random entries", () => {
	it("say for each name what the model says", async () => {
		const world = await excepting();
		const apex = Object.keys(world.ds);
		const plain = {};
		for (const name of Object.keys(NAMES)) plain[name] = said(await world.question(name));
		expect(plain["www.other.com."]).toEqual([["203.0.113.121"], true, []]);
		expect(plain["www.broken.com."]).toEqual(["bogus"]);

		const counts = { as: 0, off: 0, secure: 0, bogus: 0 };
		const cases = new Set();
		let fault = 0;
		for (let seed = 1; seed <= 300; seed++) {
			const random = createRandom({ seed });
			const pool = [...ENTRIES];
			const entries = Array.from({ length: 1 + random.int(3) }, () => {
				const [name] = pool.splice(random.int(pool.length), 1);
				const kind = random.int(2) === 0 ? "off" : "keys";
				return { name, kind, right: kind === "keys" && apex.includes(name) && random.int(4) !== 0 };
			});
			cases.add(JSON.stringify([...entries].sort((a, b) => (a.name < b.name ? -1 : 1))));
			await world.entries(
				entries.map(({ name, kind, right }) =>
					kind === "off" ? off(name, { from: Math.floor(world.clock.wall()), until: Math.floor(world.clock.wall()) + 3600 }) : own(name, [world.line(name, right ? world.ds[name] : another(name))])
				)
			);
			for (const name of Object.keys(NAMES)) {
				const model = expected(name, entries, plain[name]);
				if (JSON.stringify(expected(name, entries, plain[name], endsIn)) !== JSON.stringify(model)) fault++;
				const since = world.mark();
				const out = said(await world.question(name));
				const what = `seed ${seed} ${name} ${JSON.stringify(entries)}`;
				expect(out, what).toEqual(model);
				if (out.length === 3 && out[2].length > 0) expect(out[1], what).toBe(false);
				const [entry] = entries.filter((each) => under(name, each.name)).sort((a, b) => labels(b.name).length - labels(a.name).length);
				if (entry?.kind === "keys") {
					const above = down("com.", entry.name).map((zone) => ` ${zone} DS`);
					expect(world.sent(since).filter((each) => above.some((question) => each.endsWith(question))), what).toEqual([]);
				}
				counts[entry === undefined ? "as" : entry.kind === "off" ? "off" : out[0] === "bogus" ? "bogus" : "secure"]++;
			}
		}
		console.log(`entries: ${cases.size} different sets; names ${JSON.stringify(counts)}; the fault shows ${fault} times`);
		expect(cases.size).toBeGreaterThan(150);
		for (const count of Object.values(counts)) expect(count).toBeGreaterThan(50);
		expect(fault).toBeGreaterThan(0);
	}, 600_000);
});
