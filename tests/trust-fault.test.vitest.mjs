/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/trust-fault.test.vitest.mjs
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
 * @fileoverview Whose fault it is that something is bogus (trust.mjs, `FAULTS`): which zone is named, whether another server can help
 * (`final`), whether the zone rests as bad, and what is looked at once more. One row for each way a failure reaches a zone.
 */

import { describe, expect, it } from "vitest";
import { COM, EXAMPLE, SUB, chain, createTrustWorld, delegate, said, signs, type, wrong } from "./helpers/trusting.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const VICTIM = "victim.example.com.";
const WWW = "www.sub.example.com.";
const MAIL = "mail.sub.example.com.";
const WILD = "a.wild.example.com.";
const OTHER = "203.0.113.7";

const asksFor = (world, kind, name) => world.asked().filter((line) => line.endsWith(` ${name} ${kind}`));
const badOnes = (world) => world.kept("bad").map((entry) => entry.key);
/** The entries of one kind and name that are still in date, by their origin. */
const live = (world, kind, name) =>
	world.kept(kind).flatMap((entry) => (entry.key === name && entry.end > world.clock.now() ? [entry.origin] : []));
const verdict = (out) => [said(out), out.value?.final, out.value?.zone];
const unsigned = (records) => records.filter((each) => each.type !== type.RRSIG);
/** The NSEC signatures of a reply made wrong. */
const spoilt = (records) => records.flatMap((each) => (each.type === type.RRSIG && each.data.typeCovered === type.NSEC ? wrong(each, 1) : [each]));

/** The chain with an unsigned zone beside sub.example.com., on a server of its own or on its parent's. */
function withVictim({ at = OTHER, more = "", ...options } = {}) {
	const zones = chain({ ...options, more: { [EXAMPLE_ZONE]: `${delegate("victim", "ns1.victim", at)}\n*.wild A 10.0.10.4${more}` } });
	zones[VICTIM] = { at, zone: "www A 10.0.10.2" };
	return zones;
}

/**
 * example.com.'s keys are kept and older than ten seconds. From then on its denials come with wrong signatures, so its keys are
 * fetched again, and it turns out bogus (its DNSKEY set has no signature any more) or unsigned (its DS is gone).
 */
async function falling(turns) {
	const now = { on: false };
	const change = (message, { address, type: asked, name }) => {
		if (!now.on || address !== EXAMPLE) return message;
		if (asked === type.DNSKEY && name === EXAMPLE_ZONE && turns === "bogus") return { ...message, answers: unsigned(message.answers) };
		return { ...message, authorities: spoilt(message.authorities) };
	};
	const ds = (signer) => (now.on && turns === "insecure" ? [] : [signer.ds(2)]);
	const world = await createTrustWorld(withVictim({ sign: { [EXAMPLE_ZONE]: { ds } } }), { tree: { change } });
	expect(said(await world.zone(EXAMPLE_ZONE))).toBe("secure null");
	await world.clock.run(20_000);
	now.on = true;
	// No zone of this name: every zone keeps its key and is signed again, now with the DS sets as they are.
	world.tree.roll("none.");
	world.forget();
	return world;
}

describe("a zone above that turns out otherwise while a proof is checked", () => {
	it("is the one that failed, not the unsigned zone whose DS it denies", async () => {
		const world = await falling("bogus");
		expect(verdict(await world.zone(VICTIM))).toEqual(["bogus missing", true, EXAMPLE_ZONE]);
		expect(badOnes(world)).toEqual([EXAMPLE_ZONE]);
	});

	it("makes the zone below unsigned when it is unsigned now", async () => {
		const world = await falling("insecure");
		expect(said(await world.zone(VICTIM))).toBe("insecure null");
		expect(badOnes(world)).toEqual([]);
	});

	it.each([
		["bogus", ["bogus missing", true, EXAMPLE_ZONE]],
		["insecure", ["insecure null", false, EXAMPLE_ZONE]]
	])("says so for a wildcard answer's proof too: %s", async (turns, expected) => {
		const world = await falling(turns);
		const out = await world.run(async (work, call) => {
			const { zone, labels, found } = await world.judge(work, call, WILD);
			return world.trust.wildcard(work, { name: WILD, labels, zone, found });
		});
		expect(verdict(out)).toEqual(expected);
	});
});

describe("a zone above that failed before", () => {
	it("is named for the zones below it, which don't rest", async () => {
		const after = (records) => records.filter((each) => !signs(each, type.DNSKEY, EXAMPLE_ZONE));
		const world = await createTrustWorld(chain({ sign: { [EXAMPLE_ZONE]: { after } } }));
		expect(verdict(await world.look(WWW))).toEqual(["bogus missing", true, EXAMPLE_ZONE]);
		// Now from the memory.
		expect(verdict(await world.look(MAIL))).toEqual(["bogus signature", true, EXAMPLE_ZONE]);
		expect(badOnes(world)).toEqual([EXAMPLE_ZONE]);
	});
});

describe("a name that is no zone", () => {
	const DEEP = "www.y.sub.example.com.";
	const NONE = "y.sub.example.com.";

	it("never rests, so another server is worth asking each time, and its DS is asked again only after a while", async () => {
		const after = (records) => records.map((each) => (signs(each, type.A, DEEP) ? { ...each, data: { ...each.data, signerName: NONE } } : each));
		const world = await createTrustWorld(chain({ more: { [SUB_ZONE]: "www.y A 10.0.10.7" }, sign: { [SUB_ZONE]: { after } } }));
		expect(verdict(await world.look(DEEP))).toEqual(["bogus denial", false, NONE]);
		world.forget();
		expect(verdict(await world.look(DEEP))).toEqual(["bogus denial", false, NONE]);
		expect(asksFor(world, "DS", NONE)).toEqual([]);
		await world.clock.run(20_000);
		world.forget();
		expect(verdict(await world.look(DEEP))).toEqual(["bogus denial", false, NONE]);
		expect(asksFor(world, "DS", NONE)).toEqual([`${SUB} ${NONE} DS`]);
		expect(badOnes(world)).toEqual([]);
	});

	it("doesn't rest when its parent proves that nothing is there at all", async () => {
		const world = await createTrustWorld(chain());
		expect(verdict(await world.zone("nx.example.com."))).toEqual(["bogus denial", false, "nx.example.com."]);
		expect(badOnes(world)).toEqual([]);
	});
});

describe("a zone in between whose own DS fails", () => {
	it("rests, and is asked about no more while it does", async () => {
		const name = "www.mid.sub.example.com.";
		const mid = "mid.sub.example.com.";
		const zones = chain({
			more: { [SUB_ZONE]: delegate("mid", "ns1.mid", SUB) },
			sign: { [SUB_ZONE]: { after: (records) => records.flatMap((each) => (signs(each, type.DS, mid) ? wrong(each, 1) : [each])) } }
		});
		zones[mid] = { at: SUB, zone: "www A 10.0.10.3", sign: { algorithm: 13, after: (records) => records.filter((each) => !signs(each, type.A, name)) } };
		const world = await createTrustWorld(zones);
		expect(verdict(await world.look(name))).toEqual(["bogus signature", true, mid]);
		expect(badOnes(world)).toEqual([mid]);
		world.forget();
		expect(verdict(await world.look(name))).toEqual(["bogus signature", true, mid]);
		expect(world.asked()).toEqual([`${SUB} ${name} A`]);
	});
});

describe("something unsigned, where the memory says that it should be signed", () => {
	it("is excused when the zone is unsigned now", async () => {
		const now = { on: false };
		const change = (message, { address }) =>
			now.on && address === SUB ? { ...message, answers: unsigned(message.answers), authorities: unsigned(message.authorities) } : message;
		const ds = (signer) => (now.on ? [] : [signer.ds(2)]);
		const world = await createTrustWorld(chain({ sign: { [SUB_ZONE]: { ds } } }), { tree: { change } });
		expect(said(await world.look(WWW))).toBe("secure null");
		await world.clock.run(20_000);
		now.on = true;
		world.tree.roll("none.");
		world.forget();
		expect(said(await world.look(MAIL))).toBe("insecure null");
		expect(asksFor(world, "DS", SUB_ZONE)).toEqual([`${EXAMPLE} ${SUB_ZONE} DS`]);
	});

	it.each([
		["a moment ago: that counts", 0, "bogus missing", 0],
		["a while ago: it is asked for again", 20_000, "insecure null", 1]
	])("with a note that no zone begins there from %s", async (_, age, expected, asked) => {
		const world = await createTrustWorld(withVictim({ at: EXAMPLE }));
		world.store.for(true).put("whole", VICTIM, { origin: "public", value: { at: world.time.now() }, ttl: 3_600 });
		await world.clock.run(age);
		expect(said(await world.look(`www.${VICTIM}`))).toBe(expected);
		expect(asksFor(world, "DS", VICTIM).filter((line) => line.startsWith(EXAMPLE))).toHaveLength(asked);
	});
});

describe("a CNAME made from a wildcard in answer to a DS question", () => {
	it("says nothing about an unsigned zone without its proof, and nothing is remembered of it", async () => {
		let world;
		const now = { on: true };
		const change = (message, { address, type: asked, name }) => {
			if (!now.on || address !== EXAMPLE || asked !== type.DS || name !== VICTIM) return message;
			const star = "*.example.com.";
			const records = world.tree.signed(EXAMPLE_ZONE).filter((each) => each.name === star && (each.type === type.CNAME || signs(each, type.CNAME, star)));
			return { ...message, answers: records.map((each) => ({ ...each, name: VICTIM })), authorities: [] };
		};
		world = await createTrustWorld(withVictim({ at: EXAMPLE, more: "\n* CNAME www.example.net." }), { tree: { change } });
		expect(said(await world.look(`www.${VICTIM}`))).toBe("bogus denial");
		expect(live(world, "whole", VICTIM)).toEqual([]);
		now.on = false;
		// Past the pause.
		await world.clock.run(6_000);
		expect(said(await world.look(`www.${VICTIM}`))).toBe("insecure null");
	});

	it.each([
		["shows with its proof that no zone begins there", "nsec", "bogus denial", ["public"]],
		["shows nothing where opt-out may have passed over a zone", { salt: new Uint8Array([1]), iterations: 0, optout: true }, "insecure null", []]
	])("%s", async (_, denial, expected, kept) => {
		const zones = chain({ more: { [EXAMPLE_ZONE]: "* CNAME www.example.net." }, sign: { [EXAMPLE_ZONE]: { denial } } });
		const world = await createTrustWorld(zones);
		expect(said(await world.zone("q.example.com."))).toBe(expected);
		expect(live(world, "whole", "q.example.com.")).toEqual(kept);
	});
});

describe("what a verdict rests on, when it is filed", () => {
	/** Every DNSKEY reply of example.com. comes, from some moment on, from a server whose word isn't kept. */
	const ownKeys = (now) => (request, found) => (now.on && request.name === EXAMPLE_ZONE && request.type === type.DNSKEY ? { ...found, origin: "none" } : found);

	it("notes no public zone as bad for a DS without a signature, where its parent's keys came from a server of ours", async () => {
		const after = (records) => records.filter((each) => !signs(each, type.DS, SUB_ZONE));
		const zones = () => chain({ sign: { [EXAMPLE_ZONE]: { after } } });
		const ours = await createTrustWorld(zones(), { seenAs: ownKeys({ on: true }) });
		expect(verdict(await ours.zone(SUB_ZONE))).toEqual(["bogus missing", true, SUB_ZONE]);
		expect(badOnes(ours)).toEqual([]);
		const theirs = await createTrustWorld(zones());
		await theirs.zone(SUB_ZONE);
		expect(badOnes(theirs)).toEqual([SUB_ZONE]);
	});

	it("keeps no denial that only holds with new keys from a server of ours", async () => {
		const now = { on: false };
		const world = await createTrustWorld(withVictim(), { seenAs: ownKeys(now) });
		await world.zone(EXAMPLE_ZONE);
		expect(live(world, "keys", EXAMPLE_ZONE)).toEqual(["public"]);
		world.tree.roll(EXAMPLE_ZONE);
		await world.clock.run(20_000);
		now.on = true;
		world.forget();
		expect(said(await world.zone(VICTIM))).toBe("insecure null");
		expect(asksFor(world, "DS", EXAMPLE_ZONE)).toEqual([`${COM} ${EXAMPLE_ZONE} DS`]);
		expect(live(world, "ds", VICTIM)).toEqual([]);
	});
});
