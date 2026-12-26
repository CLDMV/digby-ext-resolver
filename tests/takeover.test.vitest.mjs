/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/takeover.test.vitest.mjs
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
 * @fileoverview IANA's file for a Digby that slept through a change of the root's keys (CLDMV/digby#109), through the resolver: when
 * it is asked for, what is taken from it, and the one name that needs no check meanwhile. `web` is always the stand-in: no request
 * leaves these rows. The machine's clock and its uptime are moved apart from the clock the timers run on.
 */

import { describe, expect, it } from "vitest";
import { createFollow } from "../src/lib/follow.mjs";
import { createKeys } from "../src/lib/keys.mjs";
import { createResolver } from "../src/lib/resolver.mjs";
import { FLOOR } from "../src/lib/time.mjs";
import { createMemory, DAY } from "./helpers/anchors.mjs";
import { wire } from "./helpers/codec.mjs";
import { document, entry } from "./helpers/iana.mjs";
import { ORG, SIGN } from "./helpers/owned.mjs";
import { createSigner, keyTag } from "./helpers/sign.mjs";
import { delegate } from "./helpers/trusting.mjs";
import { behind, came, createWorld, INTERFACES, LISTENERS, policy, REAL, ROOT, tree, watched } from "./helpers/resolving.mjs";

const SOURCE = "https://data.iana.org/root-anchors/root-anchors.xml";
const IANA = "203.0.113.20";
const zones = {
	"org.": { at: ORG, zone: delegate("iana.org.", "ns1.iana.org.", IANA), sign: SIGN },
	"iana.org.": { at: IANA, zone: "data CNAME edge.iana.org.\nedge A 203.0.113.90\nwww A 203.0.113.91\nbelow.data A 203.0.113.92", sign: SIGN }
};
const MINUTE = 60_000;
const FWD = "10.0.10.1";
const hex = (ds) => Buffer.from(ds.data.digest).toString("hex");

/**
 * The root's set is the tree's own key alone (`genuine`), or that key and a new one, signed by the new one alone: the old key is the
 * only one that is built in. `signers` changes who signs it, `keys` what it holds.
 */
function setup({ wall = REAL, roots = [ROOT, "198.51.100.9"] } = {}) {
	const root = { genuine: false, keys: null, by: null, dates: undefined };
	const signers = {};
	const change = (message, about) => {
		if (root.genuine || signers.old === undefined || about.name !== "." || about.type !== wire.type.parse("DNSKEY")) return message;
		const records = (root.keys ?? [signers.old, signers.fresh]).map((each) => ({ ...each.key, ttl: 172_800 }));
		return { ...message, answers: [...records, ...(root.by ?? [signers.fresh]).map((each) => each.sign(records, root.dates))] };
	};
	// `lost` takes two addresses, when Digby asks the root itself.
	const world = createWorld({ wall, roots, texts: behind(tree(zones), FWD), tree: { change } });
	const signer = (id) => createSigner({ zone: ".", algorithm: 8, clock: world.clock, id });
	signers.old = signer(".");
	signers.fresh = signer("second");
	signers.third = signer("third");

	const kept = createMemory(world.clock);
	/** Seconds the machine has been up beyond what the timers ran. */
	const away = { seconds: 0 };
	const { uptime, read } = kept;
	kept.uptime = () => uptime() + away.seconds;
	const reading = { now: read };
	kept.read = () => reading.now();

	/** What `web` does, and what it was asked. */
	const web = { calls: [], answer: null };
	const fetch = (url, options) => {
		web.calls.push({ url, ...options });
		return web.answer(url, options);
	};
	const file = (...entries) => {
		web.answer = async () => new Response(document(...entries), { status: 200 });
	};
	file(entry(signers.fresh, { key: true }));

	let resolver = null;
	const apply = (more) => resolver.apply({ policy: policy(more), ranges: ["10.0.0.0/8"], interfaces: INTERFACES });
	/** Let what needs no timer happen, the streams of a response too. */
	const settle = async () => {
		for (let i = 0; i < 20; i++) {
			await world.clock.run(0);
			await new Promise((resolve) => setImmediate(resolve));
		}
	};
	const run = async (ms) => {
		await world.clock.run(ms);
		await settle();
	};
	/** A resolver that begins on this memory: the one before is stopped, as when Digby restarts. */
	async function begin({ without = false, settings } = {}) {
		resolver?.stop();
		resolver = createResolver({ ...world.options, memory: { ...world.memory, anchors: kept }, ...(!without && { web: fetch }) });
		resolver.listeners({ listeners: LISTENERS });
		apply(settings);
		await run(1_000);
		return resolver;
	}
	/** A new set of parts: the next round fetches the root's keys anew. */
	async function renew() {
		resolver.flush();
		await run(1_000);
	}
	const status = () => resolver.status();
	const state = () => status().anchors.state;
	const reason = () => status().takeover?.reason ?? null;
	/** The states of the keys, by signer. */
	const held = (signer) => status().anchors.anchors.find((each) => each.tag === keyTag(signer.key.data))?.state;
	const ask = (name, more) => watched(resolver.resolve({ name, type: 1, class: 1 }, world.asking(name, more)));
	const works = async () => {
		const out = ask("www.example.com.");
		await run(1_000);
		return came(out.done)[0].length === 1;
	};
	const press = async () => {
		const out = watched(resolver.fetch());
		await settle();
		return out.done?.value;
	};
	/** A press that isn't waited for. */
	const pressed = () => watched(resolver.fetch());
	const parts = { world, signers, root, kept, away, web, reading, broken: () => (reading.now = () => Promise.reject(new Error("stand-in"))) };
	return { ...parts, begin, renew, run, settle, apply, file, status, state, reason, held, ask, works, press, pressed };
}

/** The first run saw the root's keys as they are built in; from then on the root has the new one alone. */
async function changed(options) {
	const s = setup(options);
	s.root.genuine = true;
	await s.begin();
	s.root.genuine = false;
	return s;
}

describe("K30: a Digby that was off for the whole change", () => {
	it("asks IANA once, takes the key and keeps it over a restart", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		await s.begin();
		expect(s.web.calls.map(({ url, redirect }) => [url, redirect])).toEqual([[SOURCE, "error"]]);
		expect(s.status().anchors.taken).toMatchObject({ tag: keyTag(s.signers.fresh.key.data), by: "iana" });
		expect([s.state(), s.reason(), await s.works()]).toEqual(["known", null, true]);
		await s.begin();
		await s.run(10 * MINUTE);
		expect([s.state(), s.web.calls.length]).toEqual(["known", 1]);
	});
});

describe("K31: a Digby that saw the root's keys not long ago", () => {
	it("asks nothing for 60 days, by itself or by hand, and then once", async () => {
		const s = await changed();
		s.away.seconds = 59 * DAY;
		await s.renew();
		expect([s.state(), s.web.calls.length, s.reason()]).toEqual(["lost", 0, "early"]);
		expect(await s.press()).toEqual({ taken: null, reason: "early" });
		expect(s.web.calls.length).toBe(0);
		s.away.seconds = 61 * DAY;
		await s.run(2 * MINUTE);
		expect([s.web.calls.length, s.state()]).toEqual([1, "known"]);
	});

	it("K31b: counts by the uptime, whatever the machine's clock says, over a restart of Digby too", async () => {
		const s = await changed();
		s.world.clock.shift(61 * DAY);
		await s.renew();
		expect([s.state(), s.web.calls.length, s.reason()]).toEqual(["lost", 0, "early"]);
		await s.begin();
		await s.run(10 * MINUTE);
		expect([s.state(), s.web.calls.length]).toEqual(["lost", 0]);
	});

	it("K31e: a restart of the machine before doesn't bring the clock back into it", async () => {
		const s = setup();
		s.root.genuine = true;
		await s.begin();
		s.kept.reboot("boot-2");
		await s.begin();
		s.root.genuine = false;
		s.world.clock.shift(61 * DAY);
		await s.begin();
		await s.run(10 * MINUTE);
		expect([s.state(), s.web.calls.length]).toEqual(["lost", 0]);
	});

	it("K31c: after a restart of the machine the clock counts, and a certificate or a file that doesn't fit gives nothing", async () => {
		const s = await changed();
		s.world.clock.shift(61 * DAY);
		s.kept.reboot("boot-2");
		s.web.answer = async () => {
			throw new TypeError("fetch failed", { cause: { code: "CERT_HAS_EXPIRED" } });
		};
		await s.begin();
		expect([s.web.calls.length, s.reason(), s.state()]).toEqual([1, "expired", "lost"]);
		s.file(entry(s.signers.fresh, { until: "2027-02-01T00:00:00+00:00" }));
		await s.run(6 * MINUTE);
		expect([s.web.calls.length, s.reason(), s.state()]).toEqual([2, "none", "lost"]);
	});

	it("K31d: asks nothing while its clock is far behind, and does once it is right", async () => {
		const s = setup({ wall: FLOOR + 400 * DAY });
		const now = s.world.clock.wall();
		s.root.dates = { inception: now - 3600, expiration: now + 14 * DAY };
		s.world.clock.shift(-now);
		await s.begin();
		expect([s.state(), s.web.calls.length, s.reason()]).toEqual(["lost", 0, "clock"]);
		s.world.clock.shift(now);
		await s.run(2 * MINUTE);
		expect([s.web.calls.length, s.state()]).toEqual([1, "known"]);
	});

	it.each([
		["can't be read", (s) => s.broken(), 0, "unread"],
		["is damaged", (s) => (s.kept.value = { junk: true }), 1, null]
	])("K31f: what is stored %s", async (_name, spoil, calls, reason) => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		spoil(s);
		await s.begin();
		await s.run(10_000);
		expect([s.web.calls.length, s.reason()]).toEqual([calls, reason]);
	});
});

describe("K32: a key of the file that the root's set doesn't vouch for", () => {
	it.each([
		["isn't in the set", (s) => s.file(entry(s.signers.third)), "absent"],
		["is in it and didn't sign it", (s) => (s.root.keys = [s.signers.old, s.signers.fresh, s.signers.third]) && s.file(entry(s.signers.third)), "unsigned"]
	])("isn't taken when it %s", async (_name, arrange, reason) => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		arrange(s);
		await s.begin();
		expect([s.web.calls.length, s.reason(), s.state(), s.held(s.signers.third), s.status().anchors.taken]).toEqual([1, reason, "lost", undefined, null]);
	});
});

describe("K33: a key that waits its 30 days, and a Digby that didn't sleep", () => {
	/** A memory in which the new key waits since 20 days. */
	function waiting(s) {
		const digest = hex(s.signers.fresh.ds(2));
		const by = [hex(s.signers.old.ds(2))];
		const first = { at: REAL - 20 * DAY, start: REAL - 20 * DAY, ttl: 172_800, by };
		const fresh = { tag: keyTag(s.signers.fresh.key.data), algorithm: 8, digest, state: "pending", since: REAL - 20 * DAY, first };
		s.kept.value = { version: 1, seen: { start: null, boot: null, uptime: null }, keys: [fresh] };
		s.root.keys = [s.signers.old, s.signers.fresh, s.signers.third];
		s.root.by = [s.signers.fresh, s.signers.third];
	}

	it.each([
		["has it", ["fresh"], null],
		["has another one only", ["third"], "none"],
		["has both", ["fresh", "third"], null]
	])("takes it when the file %s, and no other", async (_name, listed, reason) => {
		const s = setup();
		waiting(s);
		s.file(...listed.map((id) => entry(s.signers[id])));
		await s.begin();
		await s.run(2_000);
		expect([s.web.calls.length, s.reason()]).toEqual([1, reason]);
		expect(s.held(s.signers.fresh)).toBe(reason === null ? "valid" : "pending");
		expect(s.status().anchors.taken?.tag).not.toBe(keyTag(s.signers.third.key.data));
		// The other one is new to it, and waits like any.
		expect(s.held(s.signers.third)).not.toBe("valid");
	});

	it("takes it too when the stored value that names it is damaged, and no other", async () => {
		const s = setup();
		waiting(s);
		s.kept.value.version = 2;
		s.file(entry(s.signers.fresh), entry(s.signers.third));
		await s.begin();
		await s.run(2_000);
		expect([s.web.calls.length, s.reason(), s.state(), s.held(s.signers.fresh)]).toEqual([1, null, "known", "valid"]);
		expect(s.status().anchors.taken?.tag).toBe(keyTag(s.signers.fresh.key.data));
		expect(s.held(s.signers.third)).not.toBe("valid");
	});
});

describe("the button while Digby knows the root's keys", () => {
	it("asks nothing, although a key is waiting", async () => {
		const s = setup();
		const digest = hex(s.signers.fresh.ds(2));
		const first = { at: REAL - DAY, start: REAL - DAY, ttl: 172_800, by: [hex(s.signers.old.ds(2))] };
		const fresh = { tag: keyTag(s.signers.fresh.key.data), algorithm: 8, digest, state: "pending", since: REAL - DAY, first };
		s.kept.value = { version: 1, seen: { start: null, boot: null, uptime: null }, keys: [fresh] };
		s.root.by = [s.signers.old];
		await s.begin();
		expect([s.state(), s.held(s.signers.fresh)]).toEqual(["known", "pending"]);
		expect(await s.press()).toEqual({ taken: null, reason: "known" });
		expect(s.web.calls.length).toBe(0);
	});
});

describe("a key of the file that has revoked itself", () => {
	it("is left out of the offer, so that the good one beside it is taken", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		const digest = hex(s.signers.third.ds(2));
		const third = { tag: keyTag(s.signers.third.key.data), algorithm: 8, digest, state: "revoked", since: REAL, first: null };
		s.kept.value = { version: 1, seen: { start: null, boot: null, uptime: null }, keys: [third] };
		s.file(entry(s.signers.third), entry(s.signers.fresh));
		await s.begin();
		expect([s.web.calls.length, s.reason(), s.held(s.signers.fresh)]).toEqual([1, null, "valid"]);
	});
});

describe("a good set that is older than the newest", () => {
	it("counts as seen all the same", async () => {
		let up = 1000;
		const keys = createKeys({});
		await keys.prove();
		const clock = { wall: () => REAL };
		const signer = createSigner({ zone: ".", algorithm: 8, clock, id: "." });
		const memory = { uptime: () => up, boot: () => "boot-1" };
		const follow = createFollow({ keys, verify: {}, time: clock, memory, ds: [signer.ds(2)], wall: () => REAL });
		await follow.load();
		const seen = (inception) => follow.seen({ records: [signer.key], signatures: [{ inception, originalTtl: 172_800 }], by: [hex(signer.ds(2))] });
		seen(REAL - 3600);
		up += 61 * DAY;
		expect(follow.slept()).toBe(true);
		seen(REAL - 7200);
		expect([follow.slept(), follow.sights()]).toEqual([false, 2]);
	});
});

describe("K34, K35: a request that brings nothing", () => {
	it("takes nothing of a file that is too long, although it says the right thing", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		const text = document(entry(s.signers.fresh)) + `<!--${"x".repeat(65_536)}-->`;
		s.web.answer = async () => new Response(text, { status: 200 });
		await s.begin();
		expect([s.web.calls.length, s.reason(), s.state()]).toEqual([1, "file", "lost"]);
	});

	it.each([
		["is no such file", async () => new Response("<html></html>", { status: 200 }), "file"],
		["answers 404", async () => new Response("", { status: 404 }), "unreachable"],
		["leads elsewhere", async () => Promise.reject(new TypeError("fetch failed", { cause: new Error("unexpected redirect") })), "unreachable"],
		["has a certificate that isn't valid yet", async () => Promise.reject(new TypeError("x", { cause: { code: "CERT_NOT_YET_VALID" } })), "soon"]
	])("says so when the page %s", async (_name, answer, reason) => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = answer;
		await s.begin();
		expect([s.web.calls.length, s.reason(), s.state(), s.status().takeover.running]).toEqual([1, reason, "lost", false]);
	});

	it("gives up after 20 seconds, and ends the request", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = () => new Promise(() => {});
		await s.begin();
		await s.run(18_000);
		// The rounds have gone on meanwhile, and none of them made a second request.
		expect([s.status().takeover.running, s.web.calls[0].signal.aborted, s.web.calls.length]).toEqual([true, false, 1]);
		await s.run(3_000);
		expect([s.status().takeover.running, s.web.calls[0].signal.aborted, s.reason()]).toEqual([false, true, "unreachable"]);
	});

	it("tries again after 5, 10 and 20 minutes", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = async () => Promise.reject(new Error("no way"));
		await s.begin();
		const counts = [];
		// Just before and just after each pause, with the rounds that call `look` a minute apart at most.
		for (const minutes of [4, 3, 7, 4, 15, 7]) {
			await s.run(minutes * MINUTE);
			counts.push(s.web.calls.length);
		}
		expect(counts).toEqual([1, 2, 2, 3, 3, 4]);
	});

	it("starts over with the pause only after a good set of the root", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = async () => Promise.reject(new Error("no way"));
		await s.begin();
		await s.run(7 * MINUTE);
		for (let i = 0; i < 3; i++) await s.renew();
		expect(s.web.calls.length).toBe(2);
	});

	it("asks again a minute after the last request when a good set of the root came in between", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = async () => Promise.reject(new Error("no way"));
		await s.begin();
		s.root.genuine = true;
		expect(s.reason()).toBe("unreachable");
		await s.renew();
		expect([s.state(), s.web.calls.length, s.reason()]).toEqual(["known", 1, null]);
		s.away.seconds += 61 * DAY;
		s.root.genuine = false;
		await s.renew();
		expect([s.state(), s.web.calls.length]).toEqual(["lost", 1]);
		// Without the good set it would be five minutes.
		await s.run(2 * MINUTE);
		expect([s.state(), s.web.calls.length]).toEqual(["lost", 2]);
	});

	it("says that there is no way to ask, and sets no request up", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		await s.begin({ without: true });
		await s.run(10 * MINUTE);
		expect([s.web.calls.length, s.reason(), s.status().takeover.next, s.state()]).toEqual([0, "web", null, "lost"]);
		expect(await s.press()).toEqual({ taken: null, reason: "web" });
	});

	it("K35b: the button sends one request at a time and one a minute", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		let release;
		s.web.answer = () => new Promise((resolve, reject) => (release = () => reject(new Error("no way"))));
		await s.begin();
		const presses = [s.pressed(), s.pressed()];
		await s.settle();
		expect(s.web.calls.length).toBe(1);
		release();
		await s.settle();
		expect(presses.map((each) => each.done.value.reason)).toEqual(["unreachable", "unreachable"]);
		// Also with a page that answers at once: a press that sends then says so, and not "wait".
		s.web.answer = async () => Promise.reject(new Error("no way"));
		for (let i = 0; i < 10; i++) expect((await s.press()).reason).toBe("wait");
		expect(s.web.calls.length).toBe(1);
		await s.run(61_000);
		expect((await s.press()).reason).toBe("unreachable");
		expect(s.web.calls.length).toBe(2);
		// The press counts: the planned one moves to its pause from then, ten minutes.
		await s.run(8 * MINUTE);
		expect(s.web.calls.length).toBe(2);
		await s.run(4 * MINUTE);
		expect(s.web.calls.length).toBe(3);
	});
});

describe("K36: the name that needs no check", () => {
	async function during() {
		const s = setup({ wall: FLOOR + 90 * DAY });
		let release;
		s.web.answer = () => new Promise((resolve, reject) => (release = () => reject(new Error("no way"))));
		await s.begin();
		const get = async (name, more) => {
			const out = s.ask(name, more);
			await s.run(1_000);
			return came(out.done);
		};
		return { s, get, release: () => release() };
	}

	it("is answered while a request runs, without a check, for a minute at most, and nothing is kept", async () => {
		const { s, get, release } = await during();
		expect(s.status().takeover.running).toBe(true);
		const out = s.ask("data.iana.org.");
		await s.run(1_000);
		expect(came(out.done)).toEqual([["203.0.113.90"], false]);
		expect(out.done.value.answers.every((record) => record.ttl <= 60)).toBe(true);
		const mark = s.world.mark();
		expect(await get("DATA.IANA.ORG.")).toEqual([["203.0.113.90"], false]);
		expect(s.world.mark()).toBeGreaterThan(mark);
		release();
		await s.settle();
		expect(await get("data.iana.org.")).toEqual(["unready"]);
	});

	it.each(["edge.iana.org.", "www.iana.org.", "below.data.iana.org.", "iana.org."])("leaves %s as it was", async (name) => {
		const { get } = await during();
		expect(await get(name)).toEqual(["unready"]);
	});

	it("K36b: with checking turned off by the client the name is as every other, during a request and after", async () => {
		const { get, release, s } = await during();
		const cd = { dnssec: { wanted: true, unchecked: true } };
		const one = await get("data.iana.org.", cd);
		release();
		await s.settle();
		expect(await get("data.iana.org.", cd)).toEqual(one);
	});

	it("K36b: with validation off nothing is asked of IANA, and the name is answered", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		await s.begin({ settings: { validation: "off" } });
		const out = s.ask("data.iana.org.");
		await s.run(2 * MINUTE);
		expect([s.web.calls.length, came(out.done)]).toEqual([0, [["203.0.113.90"], false]]);
	});

	it("gives one outside nothing more", async () => {
		const { get } = await during();
		expect(await get("data.iana.org.", { client: "outside" })).toEqual(await get("www.iana.org.", { client: "outside" }));
	});
});

describe("K39, K44", () => {
	it("goes by the date of the built-in keys when what is stored is damaged", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.kept.value = { version: 1, seen: "junk", keys: [] };
		s.world.memory.clock.value = { start: FLOOR + 89 * DAY, end: FLOOR + 100 * DAY, uptime: 1000 };
		await s.begin();
		expect(s.web.calls.length).toBe(1);
	});

	it("K44: a stop ends a request, and nothing is taken", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		s.web.answer = () => new Promise(() => {});
		const resolver = await s.begin();
		resolver.stop();
		await s.settle();
		expect([s.web.calls[0].signal.aborted, resolver.status().takeover.running]).toEqual([true, false]);
		expect(resolver.status().anchors).toBeUndefined();
	});

	it("K44: a new set of parts during a request takes the key", async () => {
		const s = setup({ wall: FLOOR + 90 * DAY });
		let release;
		s.web.answer = () =>
			new Promise((resolve) => (release = () => resolve(new Response(document(entry(s.signers.fresh)), { status: 200 }))));
		await s.begin();
		s.apply({ timeout: 400 });
		await s.run(1_000);
		release();
		await s.run(1_000);
		expect([s.web.calls.length, s.state(), s.held(s.signers.fresh)]).toEqual([1, "known", "valid"]);
	});
});

describe("K37: with forwarders too", () => {
	it("gets through the forwarders what it takes from the file", async () => {
		// One forwarder is enough for `lost`. It serves the tree at its own address, which more than one root address would replace.
		const s = setup({ wall: FLOOR + 90 * DAY, roots: [ROOT] });
		await s.begin({ settings: { mode: "forward", forward: { to: [{ address: FWD }], fallback: false } } });
		await s.run(2 * MINUTE);
		expect([s.web.calls.length, s.status().anchors.taken?.by]).toEqual([1, "iana"]);
	});
});
