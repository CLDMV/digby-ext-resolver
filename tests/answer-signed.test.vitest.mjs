/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/answer-signed.test.vitest.mjs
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
 * @fileoverview Only genuine answers go out: positive answers, the chain, the second try, permissive and off, TTLs and the list of
 * names that failed (answer.mjs over trust.mjs).
 */

import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { lines, optionsFor, stopper, ttls } from "./helpers/answering.mjs";
import { asked, came, ended, signedWorld, spoilt, unsigned } from "./helpers/answering-signed.mjs";
import { direct } from "./helpers/anchors.mjs";
import { wire } from "./helpers/codec.mjs";
import { REAL, EXAMPLE, SUB, chain, delegate, signs, type, wrong } from "./helpers/trusting.mjs";

const EXAMPLE_ZONE = "example.com.";
const SUB_ZONE = "sub.example.com.";
const WWW = "www.sub.example.com.";
const WILD = "a.wild.example.com.";
const SECOND = "203.0.113.16";
const MORE = [
	"*.wild A 10.0.10.4",
	"*.wc CNAME www.sub.example.com.",
	"alias CNAME www.sub.example.com.",
	"moved DNAME sub.example.com.",
	"one CNAME two.example.com.",
	"two CNAME www.sub.example.com."
].join("\n");

const world = (options = {}, zones = {}) => signedWorld(chain({ ...zones, more: { [EXAMPLE_ZONE]: MORE, ...zones.more } }), options);
/** The questions that went to these servers for a name and type: referrals on the way name it too. */
const times = (where, name, kind, at = [EXAMPLE, SUB, SECOND]) =>
	where.asked().filter((line) => at.some((address) => line === `${address} ${name} ${kind}`)).length;
const proofs = (value) => value.authorities.filter((record) => record.type === type.NSEC || record.type === type.NSEC3);
/** A zone's own replies changed for one name and type, on every server or as `when` says. Referrals pass as they are. */
const changing = (name, kind, edit, when = () => true) => ({
	tree: {
		change: (message, about) =>
			message.flags.aa && asked(about) === name && about.type === kind && when(about) ? edit(message, about) : message
	}
});
const answers = (edit) => (message) => ({ ...message, answers: edit(message.answers) });
const badA = answers((records) => spoilt(records, type.A, WWW));
const ANY = 255;
/** A signature over a type, MX by default, that the reply it is put into doesn't have. */
const stray = (name, covered = 15) => ({
	name,
	type: type.RRSIG,
	class: 1,
	ttl: 300,
	data: {
		typeCovered: covered,
		algorithm: 13,
		labels: name.split(".").length - 1,
		originalTtl: 300,
		expiration: REAL + 3_600,
		inception: REAL - 3_600,
		keyTag: 1,
		signerName: SUB_ZONE,
		signature: new Uint8Array(64)
	}
});
const onlyStray = changing(WWW, ANY, (message) => ({ ...message, rcode: 0, answers: [stray(WWW)], authorities: [] }));
const bareA = answers(unsigned);

/** The sub zone on two servers. */
const two = (options) =>
	signedWorld(
		chain({ at: { [SUB_ZONE]: [SUB, SECOND] }, more: { [EXAMPLE_ZONE]: `sub 86400 NS ns2.sub\nns2.sub 86400 A ${SECOND}` } }),
		options
	);
/** `edit` for the server that is asked first, `other` for any other one. */
function split(edit, other = (message) => message) {
	let first = null;
	return changing(WWW, type.A, (message, about) => ((first ??= about.address) === about.address ? edit(message) : other(message)));
}

describe("a genuine answer", () => {
	it("goes out authenticated from a cold start four zones down, two name servers of one zone without glue", async () => {
		const zones = chain();
		zones["."].zone += `\n${delegate("org.", "a.nic.org.", "198.51.100.3")}`;
		zones["com."].zone = "example 86400 NS ns1.example.org.\nexample 86400 NS ns2.example.org.";
		zones["org."] = { at: "198.51.100.3", zone: `ns1.example A ${EXAMPLE}\nns2.example A ${EXAMPLE}`, sign: { algorithm: 13 } };
		const where = await signedWorld(zones);
		const out = await where.ask(WWW);
		expect(came(out)).toEqual([0, true]);
		expect(lines(out.value.answers)).toEqual([`${WWW} A 203.0.113.82`]);
		expect(where.asked().length).toBeLessThan(80);
	});

	it("hands out the signatures with DO and none without, authenticated both times", async () => {
		const where = await world();
		const bare = await where.ask(WWW);
		const full = await where.ask(WWW, { wanted: true });
		expect([came(bare), came(full)]).toEqual([
			[0, true],
			[0, true]
		]);
		expect(lines(full.value.answers)).toEqual([`${WWW} A 203.0.113.82`, `${WWW} RRSIG A`]);
		expect(lines(bare.value.answers)).toEqual([`${WWW} A 203.0.113.82`]);
	});

	it("hands out every signature over a set as it came", async () => {
		const twice = (each) => (each.type === type.RRSIG ? [...wrong(each, 1), each] : [each]);
		const where = await world(changing(WWW, type.A, answers((records) => records.flatMap(twice))));
		const out = await where.ask(WWW, { wanted: true });
		expect(came(out)).toEqual([0, true]);
		expect(lines(out.value.answers)).toEqual([`${WWW} A 203.0.113.82`, `${WWW} RRSIG A`, `${WWW} RRSIG A`]);
	});

	it.each([
		["cname", "alias.example.com.", true],
		["wildcard CNAME", "a.wc.example.com.", false],
		["signed DNAME", "www.moved.example.com.", false]
	])("is authenticated to the end of a chain, and where the chain is stopped unless it rests on an expansion: %s", async (_, name, stopped) => {
		const where = await world();
		const through = await where.ask(name, { wanted: true });
		expect(came(through)).toEqual([0, true]);
		expect(proofs(through.value).length > 0).toBe(name === "a.wc.example.com.");
		const cut = await where.ask(name, { wanted: true, stop: stopper(WWW) });
		expect(came(cut)).toEqual([0, stopped]);
		expect([cut.value.next, proofs(cut.value)]).toEqual([WWW, []]);
	});

	it("comes with the proof of a wildcard when the client wants it, and not otherwise", async () => {
		const where = await world();
		const full = await where.ask(WILD, { wanted: true });
		const bare = await where.ask(WILD);
		expect([came(full), came(bare)]).toEqual([
			[0, true],
			[0, true]
		]);
		expect(proofs(full.value).length).toBeGreaterThan(0);
		expect(bare.value.authorities).toEqual([]);
	});

	it("needs no proof for the wildcard's own name", async () => {
		const where = await world();
		const out = await where.ask("*.wild.example.com.", { wanted: true });
		expect([came(out), proofs(out.value)]).toEqual([[0, true], []]);
	});
});

describe("a wildcard answer without its proof", () => {
	it("is refused after one second try", async () => {
		const where = await world(changing(WILD, type.A, (message) => ({ ...message, authorities: [] })));
		expect(came(await where.ask(WILD))).toEqual(["bogus", "denial"]);
		expect(times(where, WILD, "A", [EXAMPLE])).toBe(2);
	});
});

describe("TTLs", () => {
	const resigned = (more) => ({
		sign: {
			[SUB_ZONE]: {
				after: (records, signer) => {
					const rest = records.filter((each) => !(each.type === type.RRSIG && each.name === WWW && each.data.typeCovered === type.A));
					return [...rest, signer.sign(records.filter((each) => each.name === WWW && each.type === type.A), more)];
				}
			}
		}
	});
	const both = (out) => [...new Set(ttls(out.value.answers))];

	it("are no longer than what was signed, whatever the reply says", async () => {
		const where = await world(changing(WWW, type.A, answers((records) => records.map((each) => ({ ...each, ttl: 9_000 })))));
		expect(both(await where.ask(WWW, { wanted: true }))).toEqual([300]);
	});

	it("are no longer than the signature record's own", async () => {
		const short = (each) => (each.type === type.RRSIG ? { ...each, ttl: 50 } : each);
		const where = await world(changing(WWW, type.A, answers((records) => records.map(short))));
		expect(both(await where.ask(WWW, { wanted: true }))).toEqual([50]);
	});

	it.each([
		["ends in 30 seconds", 30, 28, 30],
		["ended two minutes ago", -120, 0, 0]
	])("are what is left of a signature that %s", async (_, left, least, most) => {
		const where = await world({}, resigned({ expiration: REAL + left }));
		const out = await where.ask(WWW, { wanted: true });
		const [first, ...rest] = both(out);
		expect([came(out), rest]).toEqual([[0, true], []]);
		expect(first).toBeGreaterThanOrEqual(least);
		expect(first).toBeLessThanOrEqual(most);
	});
});

describe("a chain with one set that doesn't hold", () => {
	it.each([
		["the first link", "one.example.com.", type.CNAME, []],
		["the second link", "two.example.com.", type.CNAME, ["two.example.com."]],
		["the end", WWW, type.A, ["two.example.com.", WWW]]
	])("is refused, and nothing is asked about what follows an unproven CNAME: %s", async (_, name, kind, stops) => {
		const edit = answers((records) => spoilt(records, kind, name));
		const where = await world({
			tree: { change: (message) => edit(message) }
		});
		const stop = stopper();
		const out = await where.ask("one.example.com.", { stop });
		expect([came(out), stop.calls]).toEqual([["bogus", "signature"], stops]);
	});

	const MOVED = "www.moved.example.com.";
	/** A CNAME's signature put together from the DNAME's, which the reply has. */
	const over = (records, more = {}) => {
		const own = records.find((each) => each.type === type.RRSIG && each.data.typeCovered === type.DNAME);
		return { ...own, name: MOVED, data: { ...own.data, typeCovered: type.CNAME, ...more } };
	};

	it.each([
		["with a signature that is wrong", (records) => [...records, over(records)]],
		["signed by a zone whose DS nobody answers for", (records) => [...records, over(records, { signerName: MOVED })]],
		[
			"signed as it should be",
			(records, world) => [...records, world.tree.signers[EXAMPLE_ZONE].sign(records.filter((each) => each.type === type.CNAME))]
		],
		["with a TTL of its own", (records) => records.map((each) => (each.type === type.CNAME ? { ...each, ttl: 9_000 } : each))]
	])("hands out the made CNAME, and waits for nothing, whatever comes beside a genuine DNAME: %s", async (_, sent) => {
		let where;
		where = await world({
			tree: {
				change: (message, about) => {
					if (!message.flags.aa || asked(about) !== MOVED) return message;
					return about.type === type.DS ? null : { ...message, answers: sent(message.answers, where) };
				}
			}
		});
		const out = await where.ask(MOVED, { wanted: true });
		expect(came(out)).toEqual([0, true]);
		const answers = lines(out.value.answers);
		expect(answers.filter((line) => line.endsWith("RRSIG CNAME") && line.startsWith(MOVED))).toEqual([]);
		expect(answers).toContain("moved.example.com. RRSIG DNAME");
		expect([out.value.answers.find((record) => record.type === type.CNAME).ttl, times(where, MOVED, "DS")]).toEqual([300, 0]);
	});

	/** With a label in front of it, longer than a name may be. */
	const FAR = `${[63, 63, 63, 48].map((length) => "x".repeat(length)).join(".")}.example.com.`;

	it("asks once more for a DNAME that was changed to lead to a name that is too long", async () => {
		const name = "www.moved.example.com.";
		const far = answers((records) => records.map((each) => (each.type === type.DNAME ? { ...each, data: { target: FAR } } : each)));
		const where = await world(changing(name, type.A, far, (about) => about.transport === "udp"));
		expect(came(await where.ask(name))).toEqual([0, true]);
	});

	it("fails without a second try where a genuine DNAME leads to a name that is too long", async () => {
		const name = "www.far.example.com.";
		const plain = changing(name, type.A, (message) => ({ ...message, rcode: 0 }));
		const where = await world(plain, { more: { [EXAMPLE_ZONE]: `far DNAME ${FAR}` } });
		expect(came(await where.ask(name))).toEqual(["failed", undefined]);
		expect(times(where, name, "A", [EXAMPLE])).toBe(1);
	});

	it("refuses a DNAME whose signature is wrong", async () => {
		const name = "www.moved.example.com.";
		const where = await world(changing(name, type.A, answers((records) => spoilt(records, type.DNAME, "moved.example.com."))));
		expect(came(await where.ask(name))).toEqual(["bogus", "signature"]);
	});

	it.each([
		[8, [0, true]],
		[9, ["limit", undefined]]
	])("checks no more than eight types of an ANY answer: %i", async (count, expected) => {
		// Types the signer can write. The tree answers ANY without the NSEC record.
		const key = Buffer.alloc(64, 1).toString("base64");
		const records = [
			"A 10.0.10.1",
			"AAAA 2001:db8::1",
			"MX 10 www.example.com.",
			'TXT "one"',
			"SRV 0 0 80 www.example.com.",
			"DNAME sub.example.com.",
			"NSEC3PARAM 1 0 0 -",
			`DNSKEY 256 3 13 ${key}`,
			`DS 1 13 2 ${"ab".repeat(32)}`
		].slice(0, count);
		const zone = records.map((line) => `many ${line}`).join("\n");
		const many = "many.example.com.";
		const beside = changing(many, ANY, answers((list) => [...list, stray(many, 13)]));
		const where = await world(beside, { more: { [EXAMPLE_ZONE]: zone } });
		expect(came(await where.ask(many, { type: "ANY" }))).toEqual(expected);
	});
});

describe("a signature that covers nothing in the reply", () => {
	it("alone, from a signed zone, is refused like a reply without records, after the second try", async () => {
		const where = await world(onlyStray);
		expect(came(await where.ask(WWW, { type: "ANY" }))).toEqual(["bogus", "missing"]);
		expect(times(where, WWW, "ANY", [SUB])).toBe(2);
	});

	it("alone, from a zone that isn't signed, is no data", async () => {
		const where = await world(onlyStray, { sign: { [SUB_ZONE]: null } });
		const out = await where.ask(WWW, { type: "ANY", wanted: true });
		expect([came(out), out.value.answers, out.value.authorities]).toEqual([[0, false], [], []]);
	});

	it("isn't handed out under ANY when nothing is checked", async () => {
		const where = await world(changing(WWW, ANY, answers((list) => [...list, stray(WWW)])));
		const out = await where.ask(WWW, { type: "ANY", wanted: true, unchecked: true });
		expect(lines(out.value.answers)).toEqual([`${WWW} A 203.0.113.82`, `${WWW} RRSIG A`]);
	});

	it("is handed out to a question for RRSIG, not authenticated", async () => {
		let where;
		const forged = (message) => ({
			...message,
			rcode: 0,
			answers: where.tree.signed(SUB_ZONE).filter((each) => signs(each, type.A, WWW)),
			authorities: []
		});
		where = await world(changing(WWW, type.RRSIG, forged));
		const out = await where.ask(WWW, { type: "RRSIG" });
		expect([came(out), lines(out.value.answers)]).toEqual([[0, false], [`${WWW} RRSIG A`]]);
	});
});

describe("a reply that doesn't hold is asked for once more", () => {
	it("is answered by the second server, at the cost of one question", async () => {
		const good = await two();
		await good.ask(WWW);
		const where = await two(split(badA));
		const out = await where.ask(WWW);
		expect(came(out)).toEqual([0, true]);
		expect(lines(out.value.answers)).toEqual([`${WWW} A 203.0.113.82`]);
		expect(where.asked().length).toBe(good.asked().length + 1);
	});

	it("is asked over TCP where there is one server", async () => {
		const where = await world(changing(WILD, type.A, (message) => ({ ...message, authorities: [] }), (about) => about.transport === "udp"));
		expect(came(await where.ask(WILD))).toEqual([0, true]);
		expect(where.calls().filter((call) => call.transport === "tcp").length).toBe(1);
	});

	it("fails with the first reason when both are wrong", async () => {
		const where = await two(split(bareA, badA));
		expect(came(await where.ask(WWW))).toEqual(["bogus", "missing"]);
		expect(times(where, WWW, "A", [SUB, SECOND])).toBe(2);
	});

	it("fails with the first reason when the second try gets no reply", async () => {
		let replies = 0;
		const where = await world(changing(WWW, type.A, (message) => (replies++ === 0 ? badA(message) : null)));
		const out = await where.ask(WWW);
		expect([came(out), out.error.zone]).toEqual([["bogus", "signature"], SUB_ZONE]);
	});

	it("is not tried again for a zone that failed: another server can't help", async () => {
		const where = await world({}, { sign: { [SUB_ZONE]: { after: (records) => spoilt(records, type.DNSKEY, SUB_ZONE) } } });
		expect(came(await where.ask(WWW))[0]).toBe("bogus");
		expect(times(where, WWW, "A", [SUB])).toBe(1);
	});
});

describe("permissive, off and CD", () => {
	const quiet = () => null;
	const soaOnly = (message) => ({ ...message, authorities: unsigned(message.authorities).filter((each) => each.type === type.SOA) });
	const CASES = [
		["a wrong signature", WWW, changing(WWW, type.A, badA), ["bogus", "signature"]],
		["missing signatures", WWW, changing(WWW, type.A, bareA), ["bogus", "missing"]],
		["a denial without proof", "nx.sub.example.com.", changing("nx.sub.example.com.", type.A, soaOnly), ["bogus", "missing"]],
		["a DNSKEY question that times out", WWW, changing(SUB_ZONE, type.DNSKEY, quiet), ["timeout", undefined]]
	];

	it.each(CASES)("refuses %s", async (_, name, options, expected) => {
		const where = await world(options);
		expect(came(await where.ask(name)).slice(0, expected.length)).toEqual(expected);
	});

	it.each(CASES)("lets %s through in permissive, not authenticated", async (_, name, options) => {
		const where = await world(options);
		const out = await where.ask(name, { resolve: where.resolver({ validation: "permissive" }) });
		expect(out.value?.authenticated).toBe(false);
	});

	it.each(CASES)("checks nothing of %s when the client has set CD", async (_, name, options) => {
		const where = await world(options);
		const out = await where.ask(name, { unchecked: true });
		expect(out.value?.authenticated).toBe(false);
		expect(times(where, SUB_ZONE, "DNSKEY")).toBe(0);
	});

	it.each([
		["off and no DO", { validation: "off" }, false, false],
		["off and DO", { validation: "off" }, true, true],
		["on and no DO", {}, false, true]
	])("asks for what it needs: %s", async (_, resolver, wanted, bit) => {
		const where = await world();
		await where.ask(WWW, { wanted, resolve: where.resolver(resolver) });
		const out = where.calls().filter((call) => wire.decode(call.data).questions[0].name.toLowerCase() === WWW);
		expect(out.map((call) => wire.decode(call.data).edns.dnssecOk)).toEqual(out.map(() => bit));
		expect(times(where, SUB_ZONE, "DNSKEY")).toBe(resolver.validation === "off" ? 0 : 1);
	});

	it("doesn't let an ended call through", async () => {
		const held = [];
		const gate = { shut: false };
		const run = (...args) => (gate.shut ? held.push(args) : direct(...args));
		const where = await world({ run });
		gate.shut = true;
		const stop = new AbortController();
		const pending = where.ask(WWW, { signal: stop.signal, resolve: where.resolver({ validation: "permissive" }) });
		await where.clock.run(100);
		expect(held.length).toBeGreaterThan(0);
		const before = where.calls().length;
		stop.abort();
		gate.shut = false;
		for (const args of held.splice(0)) direct(...args);
		const out = await pending;
		expect([out.value, out.error?.cause?.aborted]).toEqual([undefined, true]);
		await where.clock.run(5_000);
		expect(where.calls().length).toBe(before);
	});
});

describe("a call that was ended", () => {
	it("leaves nothing that holds its options", async () => {
		setFlagsFromString("--expose-gc");
		const collect = runInNewContext("gc");
		const where = await world();
		const kept = [];
		/**
		 * A call that is ended while it runs. Its options and its error, whose stack leads back to the call, are held in here alone,
		 * unless `keep` says so.
		 */
		async function call(keep = false) {
			const stop = new AbortController();
			const options = optionsFor({ signal: stop.signal, dnssec: { wanted: false, unchecked: false } });
			const pending = ended(where, where.resolve({ name: WWW, type: type.A, class: 1 }, options));
			stop.abort();
			expect((await pending).error?.cause?.aborted).toBe(true);
			if (keep) kept.push(options);
			return new WeakRef(options);
		}
		const held = await call();
		const control = await call(true);
		await new Promise((resolve) => setImmediate(resolve));
		collect();
		expect(control.deref()).toBe(kept[0]);
		expect(held.deref()).toBeUndefined();
	});
});

describe("the list of names that failed", () => {
	const broken = (names) =>
		signedWorld(chain({ more: { [EXAMPLE_ZONE]: names.map((name) => `${name} A 10.0.10.1`).join("\n") } }), {
			tree: {
				change: (message, about) =>
					about.type === type.A && asked(about).startsWith("bad") ? { ...message, answers: unsigned(message.answers) } : message
			}
		});
	const names = Array.from({ length: 21 }, (_, i) => `bad${i}`);
	const full = (name) => `${name}.example.com.`;

	it("has the newest first, a name that fails again moved up and in one place", async () => {
		const where = await broken(names);
		for (const name of ["bad0", "bad1", "bad0"]) await where.ask(full(name));
		const list = where.resolve.bogus();
		expect(list.map((each) => each.name)).toEqual([full("bad0"), full("bad1")]);
		expect([list[0].zone, list[0].reason, list[0].at >= REAL]).toEqual([EXAMPLE_ZONE, "missing", true]);
		expect([Object.isFrozen(list), Object.isFrozen(list[0])]).toEqual([true, true]);
	});

	it("keeps twenty", async () => {
		const where = await broken(names);
		for (const name of names) await where.ask(full(name));
		const list = where.resolve.bogus();
		expect([list.length, list[0].name, list.at(-1).name]).toEqual([20, full("bad20"), full("bad1")]);
	});

	it.each([
		["permissive", { validation: "permissive" }, {}, 1],
		["an isolated call", {}, { isolated: true }, 0],
		["off", { validation: "off" }, {}, 0],
		["CD", {}, { unchecked: true }, 0]
	])("after %s", async (_, resolver, options, length) => {
		const where = await broken(names);
		const resolve = where.resolver(resolver);
		await where.ask(full("bad0"), { resolve, ...options });
		expect(resolve.bogus().length).toBe(length);
	});
});

describe("behind a route", () => {
	it("is checked by nobody yet", async () => {
		const where = await world();
		const begin = { kind: "stub" };
		const walk = { ...where.walk, find: (call, request) => where.walk.find(call, { ...request, start: null }) };
		const routed = where.resolver({ start: () => ({ start: begin, apart: false }), walk });
		const out = await where.ask(WWW, { resolve: routed });
		expect([came(out), times(where, SUB_ZONE, "DNSKEY")]).toEqual([[0, false], 0]);
	});
});
