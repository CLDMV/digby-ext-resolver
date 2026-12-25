/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/privacy-random.test.vitest.mjs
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
 * @fileoverview P15: made-up layouts of our zones and the public DNS, a client inside and one outside asking in turn. What must
 * hold for each is checked on what left and on what came back, as built and with each wall down once (walls.mjs). The layouts come
 * from a fixed seed, which is printed.
 */

import { afterAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createRandom } from "./helpers/random.mjs";
import { asked, createSite, got, publicDns, since } from "./helpers/zones.mjs";
import { RUNS, takeDown } from "./helpers/walls.mjs";

vi.mock("../src/lib/origin.mjs", async (importOriginal) => {
	const { originWall } = await import("./helpers/walls.mjs");
	return originWall(await importOriginal());
});

const SEED = 20261225;
const LAYOUTS = 200;
const EACH = 6;
/** How often the client outside must bring up each thing. */
const LEAST = 20;

const HID = "hid.example.com.";
const VIS = "vis.hid.example.com.";
const CORP = "corp.example.net.";
const LAN = "lan.corp.example.net.";

const MIX = "mix.example.com.";
const FAR = "far.example.net.";

/** The name servers of a delegation, by what Digby knows of each: `known` ones have an address in our zones, the others don't. */
const NAMED = {
	private: { host: `ns1.${MIX}`, known: "10.0.60.71" },
	second: { host: "nsb.example.com.", known: "10.0.60.72" },
	public: { host: `ns3.${MIX}`, known: "203.0.113.71" },
	// These two are found over a stub zone.
	far: { host: `ns4.${FAR}`, found: "10.0.60.73" },
	farPublic: { host: `ns5.${FAR}`, found: "203.0.113.72" },
	inside: { host: `ns6.${MIX}` },
	none: { host: "nsc.example.com." }
};
/** Those that can be asked from outside whatever else the delegation has. */
const OPEN = ["public", "farPublic"];

const pick = (random, list) => list[random.int(list.length)];

/** The servers of that delegation: a private one always, and with it what makes the route known or not. */
const mixture = (random) => [
	"private",
	...pick(
		random,
		pick(random, [
			[[], ["second"]],
			[["far"], ["inside"], ["none"], ["second", "far", "inside"]],
			[["public"], ["second", "public"], ["none", "public"], ["farPublic"], ["far", "farPublic"], ["inside", "farPublic"]]
		])
	)
];

function layout(random) {
	const hiddenBelow = random.int(2) === 0;
	const hiddenTarget = hiddenBelow && random.int(2) === 0 ? `z.${LAN}` : `nas.${HID}`;
	return {
		orgNs: pick(random, ["ours", "public", "both"]),
		privateInPublic: random.int(2) === 0,
		corpKind: pick(random, ["stub", "forward"]),
		corpServers: pick(random, ["public", "private", "both"]),
		corpHidden: random.int(2) === 0,
		corpTarget: pick(random, [hiddenTarget, "www.example.org.", null]),
		orgTarget: pick(random, [hiddenTarget, "www.example.org."]),
		hiddenBelow,
		visibleBelow: random.int(2) === 0
	};
}

const SERVERS = { public: ["203.0.113.53"], private: ["10.0.20.53"], both: ["203.0.113.53", "10.0.20.53"] };

/** What only the private server of the stub or forward zone says. */
const PRIVATE_ONLY = ["203.0.113.184", "203.0.113.185"];

/** @param {boolean} [leaking] the public server of that zone says what the private one says: the fault the rows must find */
function build(made, leaking = false) {
	const zones = [
		{ name: HID, kind: "hosted", hidden: true, records: ["ns1 A 10.0.10.53", "nas A 10.0.10.20"] },
		{ name: "example.com.", kind: "hosted", records: [`k8s NS ns1.${CORP}`] },
		{ name: CORP, kind: made.corpKind, hidden: made.corpHidden, to: SERVERS[made.corpServers] }
	];
	const mix = made.mix.map((each) => NAMED[each]);
	zones[1].records.push(...mix.flatMap(({ host, known }) => [`${MIX} NS ${host}`, ...(known ? [`${host} A ${known}`] : [])]));
	zones.push({ name: FAR, kind: "stub", to: ["10.0.60.53"] });
	if (made.hiddenBelow) zones.push({ name: LAN, kind: "hosted", hidden: true, records: ["z A 10.0.10.30"] });
	if (made.visibleBelow) zones.push({ name: VIS, kind: "stub", to: ["203.0.113.61"] });
	const orgNs = [];
	if (made.orgNs !== "public") orgNs.push(`example.org. NS ns1.${HID}`);
	if (made.orgNs !== "ours") orgNs.push("example.org. NS ns2.example.org.", "ns2.example.org. A 203.0.113.20");
	const priv = made.privateInPublic ? "10.0.40.5" : "203.0.113.21";
	const x = made.corpTarget === null ? "x A 203.0.113.84" : `x CNAME ${made.corpTarget}`;
	const tree = publicDns({
		org: orgNs.join("\n"),
		net: `priv.example.net. NS ns.priv.example.net.\nns.priv.example.net. A ${priv}`,
		more: {
			"example.org.": { at: ["10.0.10.53", "203.0.113.20"], zone: `www A 203.0.113.81\ny CNAME ${made.orgTarget}` },
			"priv.example.net.": { at: "203.0.113.21", zone: "www A 203.0.113.83" },
			...(leaking ? {} : { [CORP]: { at: "203.0.113.53", zone: `${x}\nns1 A 203.0.113.60` } }),
			// The same zone once more, its first letter spelled as an escape, so that it is a second key: the private server has
			// other data and one name more.
			"\\099orp.example.net.": {
				at: leaking ? ["203.0.113.53", "10.0.20.53"] : "10.0.20.53",
				zone: `${made.corpTarget === null ? `x A ${PRIVATE_ONLY[0]}` : x}\nonly A ${PRIVATE_ONLY[1]}\nns1 A 203.0.113.60`
			},
			"k8s.example.com.": { at: "203.0.113.60", zone: "app A 203.0.113.85" },
			[FAR]: { at: "10.0.60.53", zone: `ns4 A ${NAMED.far.found}\nns5 A ${NAMED.farPublic.found}` },
			[MIX]: { at: Object.values(NAMED).flatMap(({ known, found }) => known ?? found ?? []), zone: "app A 203.0.113.86" },
			[VIS]: { at: "203.0.113.61", zone: "www A 203.0.113.82" }
		}
	});
	return { zones, tree };
}

const NAMES = [
	"www.example.org.",
	"y.example.org.",
	"www.priv.example.net.",
	`x.${CORP}`,
	`only.${CORP}`,
	"app.k8s.example.com.",
	`nas.${HID}`,
	`z.${LAN}`,
	`www.${VIS}`
];

const below = (name, zone) => name === zone || name.endsWith(`.${zone}`);
/** Is the name one of a zone of ours that is hidden outside? */
const unseen = (made, name) =>
	(below(name, HID) && !(made.visibleBelow && below(name, VIS))) ||
	(made.hiddenBelow && below(name, LAN)) ||
	(made.corpHidden && below(name, CORP));
/** Is it a name at or below any zone of ours? */
const ours = (made, name) => [HID, "example.com.", CORP].some((zone) => below(name, zone)) && name !== "";
const PUBLIC_DNS = /^198\.51\.100\./;

/**
 * One layout: the two clients in turn. Gives what broke, as lines.
 * @param {{ faulty?: boolean, leaking?: boolean, seen?: object }} [options] the faults the rows must find. `faulty`: the engine says of
 *   no name that it is hidden. `leaking`: see `build`. `seen` counts what the client outside really brought up
 */
async function trial(made, questions, { faulty = false, leaking = false, seen = {} } = {}) {
	const site = createSite(build(made, leaking));
	const alone = createSite(build(made, leaking));
	const broken = [];
	const options = (each, client) =>
		faulty && client === "outside"
			? { client, address: (host, from) => (from?.kind === "hidden" ? null : each.engine.address(false, host, from)) }
			: { client };
	const run = async (each, name, client) => {
		if (each.engine.route(client === "inside", name) === "engine") return null;
		return each.question(name, options(each, client));
	};
	const outcome = (out) => (out === null ? "engine" : JSON.stringify([got(out), out.value?.next ?? null].flat().sort()));

	for (const [inside, outside] of questions) {
		await run(site, inside, "inside");
		const before = asked(site).length;
		const out = await run(site, outside, "outside");
		const sent = since(site, before);
		const reached = (start) => sent.some((line) => line.startsWith(start));
		const came = {
			ours: made.orgNs !== "public" && below(outside, "example.org."),
			privateInPublic: made.privateInPublic && outside === "www.priv.example.net." && sent.length > 0,
			mixed: made.corpServers === "both" && below(outside, CORP) && reached("203.0.113.53 "),
			cnameHidden: made.orgTarget !== "www.example.org." && reached("203.0.113.20 y.example.org. "),
			visibleBelow: outside === `www.${VIS}` && reached("203.0.113.61 "),
			hiddenBelow: made.hiddenBelow && outside === `z.${LAN}`
		};
		for (const [what, yes] of Object.entries(came)) if (yes) seen[what] = (seen[what] ?? 0) + 1;
		for (const line of sent) {
			const [to, name] = line.split(" ");
			if (unseen(made, name)) broken.push(`${outside}: asked for a hidden name: ${line}`);
			if (to.startsWith("10.0.10.")) broken.push(`${outside}: asked a server of a hidden zone: ${line}`);
			if (to.startsWith("10.0.20.") && made.corpServers === "both") broken.push(`${outside}: asked the private server of a mixed route: ${line}`);
		}
		// A target that `stop` ends at is the engine's to answer, so `next` may name any zone; records of a hidden one may not come.
		for (const record of out?.value?.answers ?? []) {
			if (record.data.address?.startsWith("10.0.10.") || unseen(made, record.name.toLowerCase())) {
				broken.push(`${outside}: gave out ${record.name}`);
			}
			if (made.corpServers === "both" && PRIVATE_ONLY.includes(record.data.address)) {
				broken.push(`${outside}: gave out what only the private server says: ${record.data.address}`);
			}
		}
		// What the outside gets doesn't depend on what was asked inside.
		const same = await run(alone, outside, "outside");
		if (outcome(out) !== outcome(same)) broken.push(`${outside}: ${outcome(out)} after the inside, ${outcome(same)} alone`);
	}
	// A private server is asked from outside only when the whole route was known at the start and has no public one.
	const start = asked(site).length;
	const out = await run(site, `app.${MIX}`, "outside");
	const reached = since(site, start).some((line) => line.startsWith("10.0.60.7"));
	const whole = made.mix.every((each) => NAMED[each].known !== undefined);
	const open = made.mix.some((each) => OPEN.includes(each));
	const what = open ? "routeOpen" : whole ? "routePrivate" : "routeUnknown";
	seen[what] = (seen[what] ?? 0) + 1;
	if (reached !== (whole && !open)) broken.push(`${made.mix}: a private server was ${reached ? "" : "not "}asked from outside`);
	if (Array.isArray(got(out)) !== (whole || open)) broken.push(`${made.mix}: ${JSON.stringify(got(out))} from outside`);
	for (const line of asked(site)) {
		const [to, name] = line.split(" ");
		if (PUBLIC_DNS.test(to) && ours(made, name)) broken.push(`a public server was asked for a name of ours: ${line}`);
		if (to.startsWith("10.0.40.")) broken.push(`a private address from the public DNS was asked: ${line}`);
	}
	return broken;
}

/** The layouts of a seed, each with its questions. */
function* layouts(count) {
	const random = createRandom({ seed: SEED });
	// From numbers of its own, so that the rest of a layout doesn't depend on it.
	const other = createRandom({ seed: SEED + 1 });
	for (let i = 0; i < count; i++) {
		const made = { ...layout(random), mix: mixture(other) };
		yield { made, questions: Array.from({ length: EACH }, () => [pick(random, NAMES), pick(random, NAMES)]) };
	}
}

afterAll(() => takeDown(null));

describe.each(RUNS)("P15, %s", (_, wall) => {
	beforeEach(() => takeDown(wall));

	it(`holds over ${LAYOUTS} layouts`, async () => {
		const seen = {
			ours: 0,
			privateInPublic: 0,
			mixed: 0,
			cnameHidden: 0,
			visibleBelow: 0,
			hiddenBelow: 0,
			routeOpen: 0,
			routePrivate: 0,
			routeUnknown: 0
		};
		const distinct = new Set();
		const broken = [];
		for (const { made, questions } of layouts(LAYOUTS)) {
			distinct.add(JSON.stringify([made, questions]));
			broken.push(...(await trial(made, questions, { seen })));
			if (broken.length > 0) break;
		}
		console.log(`P15 seed ${SEED}: ${distinct.size} distinct layouts, ${JSON.stringify(seen)}`);
		expect(broken).toEqual([]);
		expect(distinct.size).toBe(LAYOUTS);
		for (const [what, times] of Object.entries(seen)) expect(times, what).toBeGreaterThanOrEqual(LEAST);
	}, 600_000);
});

describe("P15 finds a fault", () => {
	it.each([
		["the engine says of no name that it is hidden", { faulty: true }],
		["the public server of a mixed route says what only the private one may", { leaking: true }]
	])("when %s", async (_, fault) => {
		takeDown(null);
		let broken = [];
		for (const { made, questions } of layouts(LAYOUTS)) {
			broken = await trial(made, questions, fault);
			if (broken.length > 0) break;
		}
		expect(broken.length).toBeGreaterThan(0);
	}, 600_000);
});
