/**
 * @fileoverview The composed `resolver-trust` record (CLDMV/digby#118): who may save and take away an entry, and what is saved.
 */

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { self } from "@cldmv/rummage/runtime";
import { UUID } from "@cldmv/rummage/uuid";
import { ADMIN, compose, PERSON } from "./helpers/composed.mjs";

const DAY = 86_400;
const now = () => Math.floor(Date.now() / 1000);
const off = (more = {}) => ({ name: "broken.example.", kind: "unchecked", until: now() + DAY, ...more });
const own = (more = {}) => ({ name: "corp.example.", kind: "keys", keys: [`12345 13 2 ${"ab".repeat(32)}`], ...more });

describe("D5, D9: an entry and who may write it", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
		await t.started();
	}, 300_000);
	afterAll(() => t?.close());

	const save = (fields, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-trust", op: "create", id: UUID.TB().toString(), fields });
	const change = (id, fields, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-trust", op: "update", id, fields });
	const remove = (id, who = ADMIN) => t.as(who).invoke("records.apply", { recordType: "resolver-trust", op: "delete", id });
	const rows = () =>
		t.storage.raw
			.prepare("SELECT id, data FROM store__records WHERE record_type = 'resolver-trust' AND deleted_at IS NULL")
			.all()
			.map((row) => ({ id: row.id, ...JSON.parse(row.data) }));
	const clear = async () => {
		for (const row of rows()) await remove(row.id);
	};

	it("refuses a person without the permission, nobody, and another package", async () => {
		for (const who of [PERSON, null]) await expect(save(off(), who)).rejects.toThrow();
		expect(rows()).toEqual([]);
		await save(off());
		const [row] = rows();
		// An administrator's key that may only read.
		await expect(change(row.id, { note: "x" }, { ...ADMIN, readOnly: true })).rejects.toThrow();
		for (const who of [PERSON, null]) {
			await expect(change(row.id, { note: "x" }, who)).rejects.toThrow();
			await expect(remove(row.id, who)).rejects.toThrow();
		}
		await expect(t.run(() => self.host.records.apply({ recordType: "resolver-trust", op: "delete", id: row.id }))).rejects.toThrow();
		expect(rows()).toHaveLength(1);
		await remove(row.id);
		expect(rows()).toEqual([]);
	});

	it("refuses what isn't a good entry, naming the field", async () => {
		const bad = [
			[off({ until: undefined }), "until", "value"],
			[off({ until: now() + 8 * DAY }), "until", "long"],
			[off({ name: "." }), "name", "value"],
			[off({ sample: "www.other.example." }), "sample", "value"],
			[off({ extra: 1 }), "extra", "unknown"],
			[own({ keys: Array(9).fill(`1 13 2 ${"ab".repeat(32)}`) }), "keys", "value"],
			[own({ keys: [`1 5 2 ${"ab".repeat(32)}`] }), "keys.0", "line"],
			[own({ keys: [`1 13 1 ${"ab".repeat(20)}`] }), "keys.0", "line"],
			[own({ keys: [`other.example. 3600 IN DS 1 13 2 ${"ab".repeat(32)}`] }), "keys.0", "line"]
		];
		for (const [fields, field, code] of bad) await expect(save(fields), `${code} ${field}`).rejects.toMatchObject({ code, field });
		expect(rows()).toEqual([]);
	});

	it("sets the time a check was switched off itself, and keeps one entry per name", async () => {
		const before = now();
		const first = save(off({ name: "Broken.Example.", from: 5, sample: "www.broken.example." }));
		await expect(first.then(() => "saved")).resolves.toBe("saved");
		const [row] = rows();
		expect(row.name).toBe("broken.example.");
		expect(row.from).toBeGreaterThanOrEqual(before - 1);
		expect(row.from).toBeLessThanOrEqual(now() + 1);
		await expect(save(off())).rejects.toThrow();
		await expect(save(own({ name: "BROKEN.example." }))).rejects.toThrow();
		await change(row.id, { from: 5, note: "again" });
		expect(rows()[0]).toMatchObject({ note: "again", name: "broken.example." });
		expect(rows()[0].from).toBeGreaterThanOrEqual(before - 1);
		await expect(change(row.id, { until: now() + 9 * DAY })).rejects.toMatchObject({ code: "long", field: "until" });
		await clear();
	});

	it("turns a check that is off into keys once the other fields are emptied", async () => {
		await save(off());
		const [row] = rows();
		const keys = own().keys;
		await expect(change(row.id, { kind: "keys", keys })).rejects.toMatchObject({ code: "unknown" });
		await change(row.id, { kind: "keys", keys, from: null, until: null });
		expect(rows()[0]).toMatchObject({ kind: "keys", keys });
		await clear();
	});

	it("refuses one entry too many", async () => {
		for (let i = 0; i < 64; i++) await save(off({ name: `n${i}.example.` }));
		await expect(save(off({ name: "last.example." }))).rejects.toMatchObject({ code: "many" });
		const [row] = rows();
		await change(row.id, { note: "still writable" });
		await clear();
	}, 120_000);

	it("refuses a write while no resolver runs", async () => {
		const held = await t.live(({ peek }) => peek());
		await t.live(({ hold }) => hold(null));
		try {
			await expect(save(off())).rejects.toMatchObject({ code: "stopped" });
		} finally {
			await t.live(({ hold }) => hold(held));
		}
		expect(rows()).toEqual([]);
	});
});
