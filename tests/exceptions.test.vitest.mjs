/**
 * @fileoverview An administrator's entries for one domain (src/lib/exceptions.mjs): which are good, and which counts for a name.
 */

import { describe, expect, it } from "vitest";
import "./helpers/codec.mjs";
import { createSigner } from "./helpers/sign.mjs";
import { createExceptions, readEntry, TEXTS } from "../src/lib/exceptions.mjs";
import { limits } from "../src/lib/limits.mjs";

const NOW = 1_798_000_000;
const DAY = 86_400;
const clock = { wall: () => NOW };

const hex = (octets) => Buffer.from(octets).toString("hex");
const base64 = (octets) => Buffer.from(octets).toString("base64");
const signer = createSigner({ zone: "corp.example.", algorithm: 13, clock });
const ds = signer.ds(2).data;
/** The three forms of one key. */
const SHORT = `${ds.keyTag} ${ds.algorithm} ${ds.digestType} ${hex(ds.digest)}`;
const WHOLE_DS = `corp.example. 3600 IN DS ${SHORT}`;
const WHOLE_KEY = `corp.example. IN DNSKEY 257 3 13 ${base64(signer.key.data.publicKey)}`;

const off = (more = {}) => ({ name: "broken.example.", kind: "unchecked", from: NOW, until: NOW + DAY, sample: null, note: "", ...more });
const own = (more = {}) => ({ name: "corp.example.", kind: "keys", keys: [SHORT], note: "", ...more });
const wrong = (record, now = NOW) => {
	const read = readEntry(record, now);
	return read.entry === undefined ? [read.field, read.reason] : "taken";
};
/** The one set over some records, with a time that can be moved. */
const set = (rows, time = { at: NOW, wall: () => time.at }) => ({ time, exceptions: createExceptions({ rows, time }) });
const said = (entry) => (entry === null ? null : [entry.name, entry.kind, entry.records.length]);

describe("one entry", () => {
	it("is taken whole, frozen, with its names folded", () => {
		const { entry } = readEntry(off({ name: "Broken.Example.", sample: "WWW.broken.example.", id: "x", rowVersion: 3 }), NOW);
		expect(entry).toEqual({ name: "broken.example.", kind: "unchecked", from: NOW, until: NOW + DAY, sample: "www.broken.example.", note: "", records: [] });
		expect(Object.isFrozen(entry)).toBe(true);
		expect(Object.isFrozen(entry.records)).toBe(true);
	});

	it("takes a DS line, a whole DS record and a whole DNSKEY record as the same DS record", () => {
		for (const line of [SHORT, `  ${SHORT}  `, WHOLE_DS, WHOLE_KEY, WHOLE_DS.replace("corp.example.", "CORP.example.")]) {
			const { entry } = readEntry(own({ keys: [line] }), NOW);
			expect(entry?.records.map(({ name, type, class: cls, data }) => [name, type, cls, data.keyTag, data.algorithm, data.digestType, hex(data.digest)]), line).toEqual([
				["corp.example.", 43, 1, ds.keyTag, 13, 2, hex(ds.digest)]
			]);
		}
		// The published DS record of the root's key, digest type 2, under another name: only its shape is read here.
		expect(wrong(own({ keys: [`20326 8 2 ${"ab".repeat(32)}`, `1 15 4 ${"cd".repeat(48)}`] }))).toBe("taken");
	});

	it("refuses a line it can't use", () => {
		const bad = [
			`${ds.keyTag} 5 2 ${hex(ds.digest)}`,
			`${ds.keyTag} 13 1 ${"ab".repeat(20)}`,
			`${ds.keyTag} 13 2 ${"ab".repeat(48)}`,
			`${ds.keyTag} 13 2 nothex`,
			WHOLE_DS.replace("corp.example.", "other.example."),
			WHOLE_KEY.replace("corp.example.", "other.example."),
			WHOLE_KEY.replace(" 257 ", " 385 "),
			WHOLE_KEY.replace(" 257 ", " 1 "),
			WHOLE_KEY.replace(" 257 3 ", " 257 2 "),
			WHOLE_DS.replace(" IN ", " CH "),
			"corp.example. IN A 10.0.10.1",
			`${SHORT}\n${SHORT}`,
			"",
			5
		];
		for (const line of bad) expect(wrong(own({ keys: [SHORT, line] })), String(line)).toEqual(["keys.1", "line"]);
		for (const keys of [[], Array(limits.trust.lines + 1).fill(SHORT), "x", null, undefined]) expect(wrong(own({ keys }))).toEqual(["keys", "value"]);
		expect(wrong(own({ keys: Array(limits.trust.lines).fill(SHORT) }))).toBe("taken");
	});

	it("refuses a name, a time, a kind or a field that isn't right", () => {
		for (const name of [".", "relative.example", "", 4, undefined]) expect(wrong(off({ name })), String(name)).toEqual(["name", "value"]);
		for (const kind of ["none", undefined, ["keys"]]) expect(wrong(off({ kind }))).toEqual(["kind", "value"]);
		expect(wrong(off({ until: undefined }))).toEqual(["until", "value"]);
		expect(wrong(off({ until: NOW }))).toEqual(["until", "value"]);
		expect(wrong(off({ until: NOW + 1.5 }))).toEqual(["until", "value"]);
		expect(wrong(off({ until: NOW + 8 * DAY }))).toEqual(["until", "long"]);
		expect(wrong(off({ until: NOW + limits.trust.longest }))).toBe("taken");
		expect(wrong(off({ from: undefined }))).toEqual(["from", "value"]);
		expect(wrong(off({ from: NOW + limits.check.tolerance + 1, until: NOW + DAY }))).toEqual(["from", "value"]);
		expect(wrong(off({ from: NOW + limits.check.tolerance }))).toBe("taken");
		expect(wrong(off({ sample: "www.other.example." }))).toEqual(["sample", "value"]);
		expect(wrong(off({ sample: "notbroken.example." }))).toEqual(["sample", "value"]);
		expect(wrong(off({ sample: "broken.example." }))).toBe("taken");
		expect(wrong(off({ note: 3 }))).toEqual(["note", "value"]);
		expect(wrong(off({ keys: [SHORT] }))).toEqual(["keys", "unknown"]);
		expect(wrong(own({ until: NOW + DAY }))).toEqual(["until", "unknown"]);
		expect(wrong(off({ extra: 1 }))).toEqual(["extra", "unknown"]);
		expect(wrong(own({ extra: null }))).toEqual(["extra", "unknown"]);
		expect(wrong(own({ from: null, until: null, sample: null }))).toBe("taken");
		expect(wrong(off({ keys: null }))).toBe("taken");
		for (const reason of ["value", "unknown", "long", "line", "many", "twice", "stopped"]) expect(typeof TEXTS[reason]).toBe("string");
	});

	it("D3c: measures how long a check is off from when it was switched off, not from now", () => {
		const record = off({ from: NOW, until: NOW + 30 * DAY });
		expect(wrong(record)).toEqual(["until", "long"]);
		expect(wrong(record, NOW + 25 * DAY)).toEqual(["until", "long"]);
		for (const at of [NOW, NOW + 25 * DAY]) {
			const { exceptions } = set([record], { wall: () => at });
			expect(exceptions.closest("broken.example.")).toBe(null);
			expect(exceptions.damaged).toEqual([{ name: "broken.example.", reason: "long" }]);
		}
	});
});

describe("which entry counts for a name", () => {
	it("D1: the one at the name or the nearest above, by whole labels", () => {
		const { exceptions } = set([off(), own({ name: "sub.broken.example.", keys: [SHORT] })]);
		const at = (name) => said(exceptions.closest(name));
		expect(at("broken.example.")).toEqual(["broken.example.", "unchecked", 0]);
		expect(at("WWW.Broken.Example.")).toEqual(["broken.example.", "unchecked", 0]);
		expect(at("sub.broken.example.")?.[0]).toBe("sub.broken.example.");
		expect(at("a.sub.broken.example.")?.[0]).toBe("sub.broken.example.");
		expect(at("xsub.broken.example.")?.[0]).toBe("broken.example.");
		for (const name of ["notbroken.example.", "example.", "."]) expect(at(name), name).toBe(null);
	});

	it("leaves out a check that is off when asked strictly, and one whose time is over", () => {
		const rows = [own({ name: "example.", keys: [`7 13 2 ${"ab".repeat(32)}`] }), off()];
		const { exceptions, time } = set(rows);
		expect(exceptions.closest("www.broken.example.").name).toBe("broken.example.");
		expect(exceptions.closest("www.broken.example.", { strict: true }).name).toBe("example.");
		expect(exceptions.ends).toBe(NOW + DAY);
		time.at = NOW + DAY - 1;
		expect(exceptions.closest("www.broken.example.").name).toBe("broken.example.");
		expect([exceptions.left("broken.example."), exceptions.left("example."), exceptions.left("other.")]).toEqual([1, 0, 0]);
		time.at = NOW + DAY;
		expect(exceptions.closest("www.broken.example.").name).toBe("example.");
		expect(set([off()]).exceptions.ends).toBe(NOW + DAY);
		expect(set([off({ from: NOW - 2 * DAY, until: NOW - DAY }), own()]).exceptions.ends).toBe(Infinity);
		expect(set([off({ until: NOW + 2 * DAY }), off({ name: "other.example." })]).exceptions.ends).toBe(NOW + DAY);
	});

	it("keeps out a check that had ended when it was made, though the time goes back", () => {
		const time = { at: NOW + DAY, wall: () => time.at };
		const { exceptions } = set([off()], time);
		time.at = NOW + DAY - 100;
		expect([exceptions.closest("www.broken.example."), exceptions.left("broken.example.")]).toEqual([null, 0]);
	});

	it("D8: an entry that can't be read makes things stricter, never looser", () => {
		const cases = {
			"a check off with a bad time": [off({ until: "soon" }), null],
			"a key that can't be used": [own({ name: "broken.example.", keys: ["1 5 2 ab"] }), "keys"],
			"a kind of its own": [off({ kind: "loose" }), "keys"],
			"an unknown field on a check off": [off({ extra: 1 }), null],
			"an unreadable name": [own({ name: "no dot" }), null],
			"the root": [own({ name: "." }), null]
		};
		for (const [what, [record, kind]] of Object.entries(cases)) {
			const { exceptions } = set([record]);
			const found = exceptions.closest("www.broken.example.");
			expect(found === null ? null : [found.kind, found.records.length], what).toEqual(kind === null ? null : [kind, 0]);
			expect(exceptions.damaged, what).toHaveLength(1);
		}
		const twice = set([off(), off({ name: "BROKEN.example." })]).exceptions;
		expect(twice.closest("broken.example.")).toBe(null);
		expect(twice.damaged).toEqual([
			{ name: "broken.example.", reason: "twice" },
			{ name: "broken.example.", reason: "twice" }
		]);
		const either = set([off(), own({ name: "broken.example." })]).exceptions;
		expect(said(either.closest("broken.example."))).toEqual(["broken.example.", "keys", 0]);
		expect(either.damaged).toHaveLength(2);
		expect(set([null, 5]).exceptions.damaged).toHaveLength(2);
	});

	it("says the entries in force as one text, the same whatever doesn't change an answer", () => {
		const text = (rows) => set(rows).exceptions.text;
		const two = `8 13 2 ${"cd".repeat(32)}`;
		const base = text([off(), own({ keys: [SHORT, two] })]);
		expect(text([own({ keys: [two, WHOLE_KEY], note: "new" }), off({ note: "n", sample: "a.broken.example.", from: NOW - 5 })])).toBe(base);
		expect(text([off({ until: NOW + DAY + 1 }), own({ keys: [SHORT, two] })])).not.toBe(base);
		expect(text([off(), own({ keys: [SHORT] })])).not.toBe(base);
		expect(text([own({ keys: [SHORT, two] })])).not.toBe(base);
		expect(text([off({ from: NOW - 2 * DAY, until: NOW - DAY })])).toBe(text([]));
	});
});
