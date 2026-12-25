/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/anchors.test.vitest.mjs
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
 * @fileoverview The root's keys: what is trusted, what is asked and when, and when the root is taken to have other keys. The keys
 * are made at run time; everything under `anchors.mjs` is real.
 */

import { getEventListeners } from "node:events";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { createAnchorWorld, createMemory, direct, DAY, HOUR, REAL } from "./helpers/anchors.mjs";
import { hijacked, packet, watch } from "./helpers/root.mjs";
import { type } from "./helpers/sign.mjs";
import { decode } from "./helpers/asking.mjs";
import { builtIn } from "../src/lib/anchors.mjs";
import { limits } from "../src/lib/limits.mjs";
import { FLOOR } from "../src/lib/time.mjs";

/** The DNSKEY questions, one for each time something went out. */
const keyAsks = (world) => world.asked(type.DNSKEY);
const state = (world) => {
	const { state, reason } = world.made.anchors.status();
	return [state, reason];
};
const ready = (world) => watch(world.made.anchors.ready({ deadline: world.clock.now() + 1000 * HOUR }));
const quiet = (query, { type: asked }) => (asked === type.DNSKEY ? packet(query) : undefined);

describe("the join of R4q and R8", () => {
	it("keeps the limits both lines rely on and names every leaf once", () => {
		expect(limits.call.time).toBe(4_000);
		expect(limits.wait.most).toBe(1_500);
		expect(limits.wait.tcp).toBe(2);
		expect(limits.health).toBeDefined();
		expect(limits.rest.cut.most).toBe(60_000);
		for (const group of ["memory", "cost", "referral", "prime"]) expect(limits[group], group).toBeDefined();
		// The largest public exponent taken, in octets of RFC 3110's form.
		expect(limits.rsa.exponent).toBe(5);
		expect(limits.check.covers).toBe(4);
		const source = readFileSync(new URL("../src/lib/codec.mjs", import.meta.url), "utf8");
		const leaves = [.../const REQUIRED = \[([^\]]*)\]/.exec(source)[1].matchAll(/"([^"]+)"/g)].map((found) => found[1]);
		expect(leaves.length).toBeGreaterThan(20);
		expect(leaves.filter((leaf, i) => leaves.indexOf(leaf) !== i)).toEqual([]);
	});
});

describe("what is built in", () => {
	it("is the two keys the root publishes, as DS records", () => {
		const records = builtIn();
		expect(records.map(({ name, data }) => [name, data.keyTag, data.algorithm, data.digestType, data.digest.length])).toEqual([
			[".", 20326, 8, 2, 32],
			[".", 38696, 8, 2, 32]
		]);
	});
});

describe("a round", () => {
	it("K1: asks for the keys over TCP and for the SOA over UDP, once each, at different addresses", async () => {
		const world = createAnchorWorld();
		await world.start();
		const [keys, soa] = [keyAsks(world), world.asked(type.SOA)];
		expect(keys.map((each) => each.transport), "K1: the keys").toEqual(["tcp"]);
		expect(soa.map((each) => each.transport), "K1: the SOA").toEqual(["udp"]);
		expect(soa[0].address, "K1: the next address").not.toBe(keys[0].address);
		expect(state(world)).toEqual(["known", null]);
		const set = await world.made.anchors.ready();
		expect([set.keys.length, set.end]).toEqual([1, REAL + 14 * DAY]);
		expect(world.made.anchors.status().anchors.map((each) => each.signed)).toEqual([true]);
		expect(world.made.time.status()).toEqual({ state: "right", root: REAL - 3600 });
	});

	it("K1b: asks once over UDP with the larger size when TCP brings nothing", async () => {
		const world = createAnchorWorld();
		world.zone.answer = (query, { transport }) => (transport === "tcp" ? null : undefined);
		await world.start(undefined, 60_000);
		const udp = keyAsks(world).filter((each) => each.transport === "udp");
		expect(udp.map((each) => decode(each.data).edns.udpSize), "K1b").toEqual([limits.edns.large]);
		expect(keyAsks(world).filter((each) => each.transport === "tcp").length, "K1b: TCP first").toBe(limits.anchors.tries);
		expect(state(world)).toEqual(["known", null]);
	});

	const both = ({ a, b }) => [a.ds(2), b.ds(2)];

	it("K4: takes the set that the other key signed when one is revoked", async () => {
		const world = createAnchorWorld({ ds: both });
		const { a, b } = world.signers;
		world.zone.keys = [{ ...a.key, data: { ...a.key.data, flags: a.key.data.flags | 0x80 } }, b.key];
		world.zone.signers = [b];
		await world.start();
		expect(state(world), "K4").toEqual(["known", null]);
		expect(world.made.anchors.status().anchors.map((each) => each.signed), "K4").toEqual([false, true]);
	});

	it("K5: takes the set when only the second key is in it", async () => {
		const world = createAnchorWorld({ ds: both });
		world.zone.keys = [world.signers.b.key];
		world.zone.signers = [world.signers.b];
		await world.start();
		expect(state(world), "K5").toEqual(["known", null]);
		expect(world.made.anchors.status().anchors.map((each) => each.signed), "K5").toEqual([false, true]);
	});

	it("K5b: says lost after a second address when no built-in key fits, and then refuses at once", async () => {
		const world = createAnchorWorld();
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		world.build();
		world.root.start();
		world.made.anchors.start();
		const waiting = ready(world);
		await world.clock.run(0);
		expect(new Set(keyAsks(world).map((each) => each.address)).size, "K5b: two addresses").toBe(2);
		expect(keyAsks(world).length).toBe(2);
		expect(state(world), "K5b").toEqual(["lost", "unmatched"]);
		expect(waiting.error?.code, "K5b: who waited").toBe("unready");
		const after = ready(world);
		await world.clock.run(0);
		expect(after.error?.code, "K5b: at once").toBe("unready");
	});

	it("stays lost when only one address answers afterwards", async () => {
		const world = createAnchorWorld();
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		await world.start();
		expect(state(world)[0]).toBe("lost");
		let answered = false;
		world.zone.answer = (query, { type: asked }) => {
			if (asked !== type.DNSKEY) return undefined;
			if (answered) return null;
			answered = true;
			return undefined;
		};
		await world.clock.run(20_000);
		expect(answered, "one address answered").toBe(true);
		expect(state(world), "still lost").toEqual(["lost", "unmatched"]);
	});

	/** Let exactly the next round run to its end: it is over when the one after it is planned. */
	async function oneRound(world) {
		const before = world.counts.scheduled;
		for (let i = 0; i < 1000 && world.counts.scheduled === before; i++) await world.clock.run(250);
		expect(world.counts.scheduled, "one more round").toBe(before + 1);
	}

	it("ends lost by a good key set and by no other round", async () => {
		const world = createAnchorWorld();
		const { c } = world.signers;
		const unknown = (query) => world.keyReply(query, { keys: [c.key], by: [c] });
		world.zone.keys = [c.key];
		world.zone.signers = [c];
		await world.start();
		expect(state(world)).toEqual(["lost", "unmatched"]);
		world.zone.keys = [world.signers.a.key];
		world.zone.signers = [world.signers.a];
		let asked = 0;
		/** What a round finds, as the answer to its DNSKEY questions; `undefined` leaves them to the zone. */
		const rounds = [
			["silence", () => null],
			["an unknown key at one address", (query) => (asked++ === 0 ? unknown(query) : null)],
			["an unknown key at two addresses", unknown],
			[
				"a built-in key with a broken signature",
				(query) => {
					world.zone.forged = true;
					const reply = world.keyReply(query);
					world.zone.forged = false;
					return reply;
				}
			],
			["a built-in key with an ended signature", (query) => world.keyReply(query, { dates: { inception: REAL - 400 * DAY, expiration: REAL - 365 * DAY } })],
			["a good set", () => undefined]
		];
		for (const [name, keys] of rounds) {
			world.zone.answer = (query, { type: wanted }) => (wanted === type.DNSKEY ? keys(query) : undefined);
			await oneRound(world);
			const after = ready(world);
			await world.clock.run(0);
			if (name === "a good set") {
				expect(state(world), name).toEqual(["known", null]);
				expect(after.value?.keys.length, name).toBe(1);
			} else {
				expect(state(world), name).toEqual(["lost", "unmatched"]);
				expect(after.error?.code, `${name}: ready refuses at once`).toBe("unready");
			}
		}
	});

	it("never says lost on the word of one address", async () => {
		const world = createAnchorWorld();
		let first = null;
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		world.zone.answer = (query, { address, type: asked }) => {
			if (asked !== type.DNSKEY) return undefined;
			first ??= address;
			return address === first ? undefined : null;
		};
		// The first round only: a later one may not reach the address that answers.
		await world.start(undefined, 6_000);
		expect(state(world), "one address alone").toEqual(["none", "unmatched"]);
	});

	it("never says lost for a signature that is wrong", async () => {
		const world = createAnchorWorld();
		world.zone.forged = true;
		await world.start();
		expect(state(world), "wrong signature").toEqual(["none", "signature"]);
	});

	it("never says lost for silence", async () => {
		const world = createAnchorWorld();
		world.zone.answer = (query, { type: asked }) => (asked === type.DNSKEY ? null : undefined);
		await world.start(undefined, 20_000);
		expect(state(world), "silence").toEqual(["none", "unanswered"]);
	});

	it("takes a good set from the second address after an ended one from the first", async () => {
		const world = createAnchorWorld();
		let asked = 0;
		world.zone.answer = (query, { type: wanted }) => {
			if (wanted !== type.DNSKEY || asked++ > 0) return undefined;
			return world.keyReply(query, { dates: { inception: world.real() - 400 * DAY, expiration: world.real() - 365 * DAY } });
		};
		await world.start();
		expect(state(world), "ended first").toEqual(["known", null]);
		expect(new Set(keyAsks(world).map((each) => each.address)).size).toBe(2);
	});

	it.each([
		["33 keys", (world) => ({ keys: Array.from({ length: 33 }, (_, i) => ({ ...world.signers.a.key, data: { ...world.signers.a.key.data, publicKey: Uint8Array.from(world.signers.a.key.data.publicKey, (octet, at) => (at === 0 ? i : octet)) } })) })],
		["9 signatures", (world) => ({ by: Array.from({ length: 9 }, () => world.signers.a) })]
	])("does nothing with a reply of %s and goes to the next address", async (_name, over) => {
		const world = createAnchorWorld();
		let asked = 0;
		let checksAtSecond = null;
		world.zone.answer = (query, { type: wanted }) => {
			if (wanted !== type.DNSKEY) return undefined;
			if (asked++ === 0) return world.keyReply(query, over(world));
			checksAtSecond = [world.counts.loaded.length, world.counts.checks];
			return undefined;
		};
		await world.start();
		expect(checksAtSecond, "nothing loaded and nothing checked").toEqual([0, 0]);
		expect(state(world)).toEqual(["known", null]);
	});

	it("finds the keys over IPv6 when IPv4 is redirected", async () => {
		const hosts = [1, 2, 3, 4, 5].map((i) => ({ host: `ns${i}.example.net.`, addresses: [`203.0.113.${i}`, `2001:db8:1::${i}`] }));
		const world = createAnchorWorld({ hosts });
		world.zone.answer = (query, { address }) => (address.includes(":") ? undefined : hijacked(query));
		await world.start(undefined, 10_000);
		expect(world.root.status().redirected, "IPv4 is redirected").toEqual([4]);
		await world.clock.run(120_000);
		expect(state(world), "IPv6 brings the keys").toEqual(["known", null]);
	});
});

describe("an address that may not be asked", () => {
	it("is left out before the tries are counted", async () => {
		const hosts = [1, 2, 3, 4, 5].map((i) => ({ host: `ns${i}.example.net.`, addresses: [`203.0.113.${i}`, `2001:db8:1::${i}`] }));
		// IPv6 is off and the machine has only an IPv6 address: its addresses come first in the order, and none may be asked.
		const world = createAnchorWorld({ hosts, ipv6: "off" });
		world.servers.families.addresses(["2001:db8:ffff::2"]);
		await world.start(undefined, 60_000);
		expect(state(world), "barred addresses aren't tries").toEqual(["known", null]);
		expect(keyAsks(world).filter((each) => each.address.includes(":")), "none of them is asked").toEqual([]);
	});
});

describe("stopped in the middle of a round", () => {
	it("ends the exchange that was out", async () => {
		const world = createAnchorWorld();
		world.zone.answer = (query, { type: wanted }) => (wanted === type.DNSKEY ? null : undefined);
		await world.start();
		expect(keyAsks(world).length, "a question is out").toBe(1);
		const waiting = ready(world);
		world.stop();
		await world.clock.run(60_000);
		expect(waiting.error?.code).toBe("unready");
		expect([keyAsks(world).length, world.planned.size, world.clock.pending()]).toEqual([1, 0, 0]);
		expect(state(world)).toEqual(["none", null]);
	});

	it("ends the signature check that was running", async () => {
		const held = [];
		let holding = false;
		const run = (...args) => (holding ? held.push(args) : direct(...args));
		const world = createAnchorWorld({ run });
		world.zone.answer = (query, { type: wanted }) => {
			if (wanted === type.DNSKEY) holding = true;
			return undefined;
		};
		await world.start();
		expect(held.length, "a check is running").toBe(1);
		world.stop();
		await world.clock.run(60_000);
		for (const args of held) direct(...args);
		await world.clock.run(0);
		expect(world.made.verify.status()).toEqual({ running: 0, waiting: 0 });
		expect([world.asked(type.SOA).length, world.planned.size, world.clock.pending()]).toEqual([0, 0, 0]);
		expect([state(world), world.store.root.get()?.keys]).toEqual([["none", null], undefined]);
	});
});

describe("with TCP blocked", () => {
	/** Run until the first round has said something. */
	async function firstRound(world) {
		await world.start();
		for (let i = 0; i < 120 && state(world)[1] === null && state(world)[0] === "none"; i++) await world.clock.run(250);
		return keyAsks(world).filter((each) => each.transport === "udp");
	}

	it("says lost when two addresses over UDP agree", async () => {
		const world = createAnchorWorld();
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		world.zone.answer = (query, { transport }) => (transport === "tcp" ? null : undefined);
		const udp = await firstRound(world);
		expect(new Set(udp.map((each) => each.address)).size, "two addresses").toBe(2);
		expect(state(world), "TCP blocked, lost").toEqual(["lost", "unmatched"]);
	});

	it("takes the second address's set when the first one's doesn't fit", async () => {
		const world = createAnchorWorld();
		let asked = 0;
		world.zone.answer = (query, { transport, type: wanted }) => {
			if (transport === "tcp") return null;
			if (wanted !== type.DNSKEY || asked++ > 0) return undefined;
			return world.keyReply(query, { keys: [world.signers.c.key], by: [world.signers.c] });
		};
		const udp = await firstRound(world);
		expect(udp.length, "a second address").toBe(2);
		expect(state(world)).toEqual(["known", null]);
	});

	it("asks no second address when the first doesn't answer", async () => {
		const world = createAnchorWorld();
		world.zone.answer = (query, { transport, type: wanted }) => (transport === "tcp" || wanted === type.DNSKEY ? null : undefined);
		const udp = await firstRound(world);
		expect(udp.length, "one address").toBe(1);
		expect(state(world)).toEqual(["none", "unanswered"]);
	});
});

describe("a set that has ended", () => {
	/** A world with a set whose signature, the grace of the dates counted, ends after ten minutes. */
	async function ending() {
		const world = createAnchorWorld();
		const fresh = world.zone.keyDates;
		world.zone.keyDates = () => ({ inception: REAL - 3600, expiration: REAL + 600 - limits.check.tolerance });
		await world.start();
		world.zone.keyDates = fresh;
		await world.clock.run(11 * 60_000);
		expect(keyAsks(world).length, "no round of its own yet").toBe(1);
		return world;
	}

	it("is fetched at once when somebody asks, in one round for 50 askers", async () => {
		const world = await ending();
		const askers = Array.from({ length: 50 }, () => ready(world));
		await world.clock.run(0);
		expect(keyAsks(world).length, "one round").toBe(2);
		expect(askers.filter((each) => each.value?.keys.length === 1).length, "all of them").toBe(50);
	});

	it("is tried again after 5 seconds when that round fails", async () => {
		const world = await ending();
		world.zone.answer = quiet;
		ready(world);
		await world.clock.run(0);
		const rounds = () => [...new Set(keyAsks(world).map((each) => each.at))];
		expect(rounds().length, "the round at once").toBe(2);
		await world.clock.run(5_000);
		expect(rounds().length, "after 5 s").toBe(3);
		expect(rounds()[2] - rounds()[1]).toBe(5_000);
	});

	it("is fetched at once when the machine's clock jumps past its end", async () => {
		const world = createAnchorWorld();
		await world.start();
		world.pause(20 * DAY);
		world.clock.shift(20 * DAY);
		const waiting = ready(world);
		await world.clock.run(0);
		expect(keyAsks(world).length, "a round at once").toBe(2);
		expect(waiting.value?.keys.length).toBe(1);
	});

	it("is handed to who waits when the clock comes back, even by a round that failed", async () => {
		const world = createAnchorWorld();
		await world.start();
		world.zone.answer = quiet;
		world.clock.shift(20 * DAY);
		const waiting = ready(world);
		await world.clock.run(0);
		expect([state(world)[0], waiting.done]).toEqual(["none", false]);
		world.clock.shift(-20 * DAY);
		await world.clock.run(5_000);
		expect(waiting.value?.keys.length, "who waited").toBe(1);
	});

	it("starts no round while lost and none after stop", async () => {
		const world = createAnchorWorld();
		world.zone.keys = [world.signers.c.key];
		world.zone.signers = [world.signers.c];
		await world.start();
		expect(state(world)[0]).toBe("lost");
		const asked = keyAsks(world).length;
		ready(world);
		await world.clock.run(0);
		expect(keyAsks(world).length, "lost").toBe(asked);
		world.stop();
		ready(world);
		await world.clock.run(0);
		expect(keyAsks(world).length, "stopped").toBe(asked);
	});
});

describe("before the algorithms are proven", () => {
	it("asks nothing and lets who asks wait", async () => {
		const world = createAnchorWorld();
		let release;
		const held = new Promise((resolve) => (release = resolve));
		await world.start({ prove: (keys) => held.then(() => keys.prove()) });
		const waiting = ready(world);
		await world.clock.run(0);
		expect(keyAsks(world), "nothing asked").toEqual([]);
		expect(state(world), "nothing known").toEqual(["none", null]);
		expect(waiting.done).toBe(false);
		release();
		await world.clock.run(0);
		expect(state(world)).toEqual(["known", null]);
		expect(waiting.value?.keys.length).toBe(1);
	});

	it("never says lost when the algorithm of the built-in keys can't be checked", async () => {
		const noRsa = (hash, data, options, signature, done) => (hash === "sha256" && options.key.asymmetricKeyType === "rsa" ? done(null, false) : direct(hash, data, options, signature, done));
		const world = createAnchorWorld({ ds: null, run: noRsa });
		await world.start(undefined, 200_000);
		expect(state(world)).toEqual(["none", "algorithm"]);
		expect(keyAsks(world)).toEqual([]);
	});
});

describe("Digby's time and the keys", () => {
	it("K12: finds the keys on a machine five years behind, and judges every date by the root", async () => {
		const world = createAnchorWorld({ off: -5 * 365 * DAY });
		world.zone.soaDates = () => ({ inception: REAL - DAY, expiration: REAL + 13 * DAY });
		world.zone.keyDates = () => ({ inception: REAL - 2 * DAY, expiration: REAL + 12 * DAY });
		await world.start();
		expect(keyAsks(world).length, "K12: the first address").toBe(1);
		expect(state(world), "K12").toEqual(["known", null]);
		expect(world.made.time.status(), "K12: the line starts with the SOA").toEqual({ state: "root", root: REAL - DAY });
		expect(world.made.time.wall()).toBe(REAL - DAY);
		const [key] = world.made.keys.load([world.signers.a.key]);
		const signed = (inception) => world.made.verify.check({}, { owner: ".", type: type.SOA, ...signedSoa(world, inception), zone: ".", key });
		expect((await signed(REAL - 2 * DAY)).reason).toBe(null);
		expect((await signed(REAL - 3600)).reason).toBe("early");
	});

	it("K13b: moves nothing by a genuine key set of next quarter", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = () => ({ inception: REAL + 80 * DAY, expiration: REAL + 94 * DAY });
		await world.start();
		expect(world.made.time.status(), "K13b").toEqual({ state: "right", root: null });
		expect(world.made.time.wall()).toBe(world.clock.wall());
		expect(state(world)).toEqual(["none", "early"]);
	});

	it("takes no time from an SOA signed when the key set had ended", async () => {
		const world = createAnchorWorld();
		world.zone.keyDates = () => ({ inception: REAL - 60 * DAY, expiration: REAL - 30 * DAY });
		await world.start();
		expect(world.made.time.status().root, "key set ended before the SOA began").toBe(null);
		expect(state(world)).toEqual(["none", "expired"]);
	});

	it("moves no line by an SOA that only the keys of a rejected set signed", async () => {
		const world = createAnchorWorld();
		const { a, b } = world.signers;
		let [keys, soas] = [0, 0];
		world.zone.answer = (query, { type: wanted }) => {
			if (wanted === type.DNSKEY && keys++ === 0) {
				const dates = { inception: REAL - 400 * DAY, expiration: REAL - 365 * DAY };
				return world.keyReply(query, { keys: [a.key, b.key], by: [a], dates });
			}
			if (wanted === type.SOA && soas++ === 0) return world.soaReply(query, { by: b, dates: { inception: REAL + 3 * DAY, expiration: REAL + 14 * DAY } });
			return undefined;
		};
		await world.start();
		expect(world.made.time.status().root, "an SOA no current key signed").toBe(REAL - 3600);
		expect(state(world)).toEqual(["known", null]);
	});

	it("moves nothing by an SOA with a wrong signature", async () => {
		const world = createAnchorWorld();
		world.zone.answer = (query, { type: wanted }) => {
			if (wanted !== type.SOA) return undefined;
			world.zone.forged = true;
			const reply = world.soaReply(query);
			world.zone.forged = false;
			return reply;
		};
		await world.start();
		expect(world.asked(type.SOA).length, "it was asked for").toBeGreaterThan(0);
		expect(world.made.time.status().root, "a forged SOA").toBe(null);
		expect(state(world), "the keys are used all the same").toEqual(["known", null]);
	});

	it("reads no date of the next century on a machine 75 years ahead, and is right once the machine is", async () => {
		const off = 75 * 365 * DAY;
		const world = createAnchorWorld({ off });
		await world.start();
		expect(world.made.time.status(), "75 years ahead").toEqual({ state: "wrong", root: REAL - 3600 });
		world.clock.shift(-off);
		await world.clock.run(5_000);
		expect(world.made.time.wall()).toBe(world.clock.wall());
		expect(state(world)).toEqual(["known", null]);
	});

	it("K21: stays at the floor when a machine at 1970 is shown root records of a year ago", async () => {
		const world = createAnchorWorld({ off: -REAL });
		const old = { inception: REAL - 365 * DAY, expiration: REAL - 351 * DAY };
		world.zone.keyDates = () => old;
		world.zone.soaDates = () => old;
		await world.start();
		expect(world.made.time.wall(), "K21: the floor").toBe(FLOOR);
		expect(state(world)).toEqual(["none", "expired"]);
	});

	it("K23: is never wrong on a right clock that had no internet for 20 days, and fetches the keys when it's back", async () => {
		const world = createAnchorWorld();
		await world.start();
		let off = false;
		world.zone.answer = () => (off ? null : undefined);
		off = true;
		await world.clock.run(3 * HOUR);
		expect(world.made.time.status().state, "K23: hours without an SOA").toBe("right");
		world.pause(20 * DAY);
		world.clock.shift(20 * DAY);
		await world.clock.run(HOUR);
		expect(world.made.time.status().state, "K23: 20 days later").toBe("right");
		expect(world.made.anchors.status().state, "K23: the keys have ended").toBe("none");
		const waiting = ready(world);
		await world.clock.run(0);
		expect(waiting.done, "K23: ended keys aren't handed out").toBe(false);
		off = false;
		await world.clock.run(2 * HOUR);
		expect(state(world), "K23: back").toEqual(["known", null]);
		expect(waiting.value?.end).toBeGreaterThan(REAL + 20 * DAY);
	});

	it("K23: is right after a restart too", async () => {
		const world = createAnchorWorld();
		const memory = createMemory(world.clock);
		await world.start({ memory });
		world.made.anchors.stop();
		world.pause(20 * DAY);
		world.clock.shift(20 * DAY);
		world.build({ memory });
		world.made.anchors.start();
		await world.clock.run(0);
		expect(world.made.time.status().state).toBe("right");
		expect(state(world)).toEqual(["known", null]);
	});

	it("K24: moves the line within the hour after a pause of three days", async () => {
		const world = createAnchorWorld();
		await world.start();
		const before = world.made.time.status().root;
		world.pause(3 * DAY);
		await world.clock.run(HOUR);
		expect(world.made.time.status().root, "K24").toBeGreaterThan(before + 3 * DAY);
		expect(world.made.time.status().state).toBe("root");
		expect(world.made.time.wall()).toBeGreaterThanOrEqual(world.real() - 3600);
	});
});

/** An SOA record set of the root and its signature by key A, begun at `inception`. */
function signedSoa(world, inception) {
	const data = { mname: "a.root.example.", rname: "admin.example.", serial: 1, refresh: 1800, retry: 900, expire: 604_800, minimum: DAY };
	const soa = { name: ".", type: type.SOA, class: 1, ttl: DAY, data };
	return { records: [soa], signature: world.signers.a.sign([soa], { inception, expiration: inception + 14 * DAY }) };
}

describe("when the next round comes", () => {
	/** The seconds from the first DNSKEY question to the second. */
	async function after(world, hours) {
		const [first] = keyAsks(world);
		for (let i = 0; i < hours && keyAsks(world).length < 2; i++) await world.clock.run(HOUR);
		const second = keyAsks(world)[1];
		return second === undefined ? null : (second.at - first.at) / 1000;
	}

	it.each([
		["a TTL of 0: an hour", 0, 400 * DAY, 3_600],
		["a TTL of two days: one day", 172_800, 400 * DAY, 86_400],
		["a TTL of a year: 15 days", 365 * DAY, 400 * DAY, 1_296_000],
		["a signature that ends in 10 minutes: an hour", 172_800, 600, 3_600],
		["a signature with 40 days left: 15 days", 365 * DAY, 40 * DAY, 1_296_000]
	])("after a good round, %s", async (_name, ttl, left, expected) => {
		const world = createAnchorWorld({ nsTtl: 30 * DAY });
		world.zone.ttl = ttl;
		const expiration = REAL + left;
		world.zone.keyDates = () => ({ inception: REAL - 3600, expiration });
		world.zone.soaDates = () => ({ inception: world.real() - 3600, expiration: world.real() + 14 * DAY });
		await world.start();
		expect(await after(world, 400)).toBe(expected);
	}, 120_000);

	it.each([
		["a TTL of 0: an hour", 0, 400 * DAY, 3_600],
		["a TTL of two days: a tenth of it", 172_800, 400 * DAY, 17_280],
		["a TTL of a year and 40 days left: a day", 365 * DAY, 40 * DAY, 86_400]
	])("after a failed round with a set in hand, %s", async (_name, ttl, left, expected) => {
		const world = createAnchorWorld({ nsTtl: 30 * DAY });
		world.zone.ttl = ttl;
		const expiration = REAL + left;
		world.zone.keyDates = () => ({ inception: REAL - 3600, expiration });
		await world.start();
		world.zone.answer = quiet;
		const [, second] = await twoFailures(world);
		expect(second).toBe(expected);
		expect(state(world), "a failed round changes nothing").toEqual(["known", null]);
	}, 120_000);

	/** The seconds to the first failed round, and from it to the next. */
	async function twoFailures(world) {
		const rounds = () => [...new Set(keyAsks(world).map((each) => each.at))];
		for (let i = 0; i < 1000 && rounds().length < 3; i++) await world.clock.run(HOUR);
		const [first, second, third] = rounds();
		return [(second - first) / 1000, (third - second) / 1000];
	}

	it("without a set: 5 seconds, doubled up to a minute, for ever", async () => {
		const world = createAnchorWorld();
		world.zone.answer = quiet;
		await world.start();
		await world.clock.run(195_000);
		const rounds = [...new Set(keyAsks(world).map((each) => each.at))];
		expect(rounds.slice(1).map((at, i) => (at - rounds[i]) / 1000)).toEqual([5, 10, 20, 40, 60, 60]);
		expect(world.asked(type.SOA), "no SOA without a set").toEqual([]);
	});
});

describe("what is kept and let go", () => {
	it("keeps the keys beside the root's own names, whichever was written last", async () => {
		const world = createAnchorWorld({ nsTtl: 3600 });
		await world.start();
		expect(world.store.root.get().cut, "the cut survives the keys").toBeDefined();
		const asks = world.asked(type.NS).length;
		await world.clock.run(2 * HOUR);
		expect(world.asked(type.NS).length, "the root was asked again").toBeGreaterThan(asks);
		expect(world.store.root.get().keys.keys.length, "the keys survive the cut").toBe(1);
	});

	it("leaves no timer, no listener and no check behind, and starting or stopping twice does nothing", async () => {
		const world = createAnchorWorld();
		world.zone.answer = quiet;
		await world.start();
		const controller = new AbortController();
		const idle = world.clock.pending();
		const aborted = watch(world.made.anchors.ready({ signal: controller.signal, deadline: world.clock.now() + HOUR }));
		const timed = watch(world.made.anchors.ready({ signal: controller.signal, deadline: world.clock.now() + 1000 }));
		await world.clock.run(1000);
		expect(timed.error?.code).toBe("unready");
		expect(getEventListeners(controller.signal, "abort").length, "the ended wait's listener").toBe(1);
		controller.abort();
		await world.clock.run(0);
		expect(aborted.error?.code).toBe("unready");
		expect(getEventListeners(controller.signal, "abort").length).toBe(0);
		expect(world.clock.pending(), "no timer of a waiter").toBeLessThanOrEqual(idle);
		const last = watch(world.made.anchors.ready({ deadline: world.clock.now() + HOUR }));
		world.made.anchors.start();
		world.stop();
		world.stop();
		await world.clock.run(0);
		expect(last.error?.code).toBe("unready");
		expect([world.planned.size, world.clock.pending()]).toEqual([0, 0]);
		expect(world.made.verify.status()).toEqual({ running: 0, waiting: 0 });
		const after = watch(world.made.anchors.ready());
		await world.clock.run(0);
		expect(after.error?.code, "after stop").toBe("unready");
	});

	it("starts again after a stop and hands out the keys it kept", async () => {
		const world = createAnchorWorld();
		await world.start();
		world.made.anchors.stop();
		world.made.anchors.start();
		await world.clock.run(0);
		expect((await world.made.anchors.ready()).keys.length).toBe(1);
		world.stop();
	});
});
