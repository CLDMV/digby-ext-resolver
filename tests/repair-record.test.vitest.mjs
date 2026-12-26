/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/repair-record.test.vitest.mjs
 *	@Date: 2026-12-25T21:00:00-08:00 (1798261200)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T21:00:00-08:00 (1798261200)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The composed leaves and the job about single domains (CLDMV/digby#16): the package's own delete, the test of keys,
 * the following and the status.
 */

import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { self } from "@cldmv/rummage/runtime";
import { UUID } from "@cldmv/rummage/uuid";
import { ADMIN, compose, FWD, PERSON } from "./helpers/composed.mjs";
import { view } from "../src/lib/view.mjs";

const now = () => Math.floor(Date.now() / 1000);
const LINE = `12345 13 2 ${"ab".repeat(32)}`;

describe("the composed package", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
		await t.started();
	}, 300_000);
	afterAll(() => t?.close());

	const save = (fields) => t.as(ADMIN).invoke("records.apply", { recordType: "resolver-trust", op: "create", id: UUID.TB().toString(), fields });
	const change = (id, fields) => t.as(ADMIN).invoke("records.apply", { recordType: "resolver-trust", op: "update", id, fields });
	const rows = () =>
		t.storage.raw
			.prepare("SELECT id, data FROM store__records WHERE record_type = 'resolver-trust' AND deleted_at IS NULL")
			.all()
			.map((row) => ({ id: row.id, ...JSON.parse(row.data) }));
	/** The stored rows as the job holds them: the fields, the id and the revision. */
	const read = () =>
		t.storage.raw
			.prepare("SELECT id, data, row_version FROM store__records WHERE record_type = 'resolver-trust' AND deleted_at IS NULL")
			.all()
			.map((row) => ({ id: row.id, rowVersion: row.row_version, ...JSON.parse(row.data) }));
	const off = (more = {}) => ({ name: "broken.example.", kind: "unchecked", until: now() + 100, ...more });

	it("D4d: takes an entry away whose time is over", async () => {
		await save(off());
		// Before the date of the built-in root file, so it has certainly passed, whatever the machine's clock says.
		const over = 1_790_000_000;
		t.storage.raw
			.prepare("UPDATE store__records SET data = json_set(data, '$.from', ?, '$.until', ?) WHERE record_type = 'resolver-trust'")
			.run(over, over + 100);
		expect(rows()).toMatchObject([{ from: over, until: over + 100 }]);
		await t.live(({ running }) => running().mark("exceptions"));
		await t.tick();
		await vi.waitFor(() => expect(rows()).toEqual([]), { timeout: 10_000 });
		await t.tick();
	});

	it("D4b: leaves one that was saved again since it was read", async () => {
		await save(off());
		const [before] = read();
		await change(before.id, { note: "renewed" });
		await expect(t.live(({ peek }) => peek().remove(before))).rejects.toThrow();
		expect(rows()).toHaveLength(1);
		const [after] = read();
		await t.live(({ peek }) => peek().remove(after));
		expect(rows()).toEqual([]);
		await t.tick();
	});

	it("D11: tries keys for a person with the permission only", async () => {
		const tried = (args, who) => t.actions.act("resolver.trust.test", [args], who);
		// By a route, as the server gives it: the stand-in has nobody at the real root's addresses. Whoever is let through gets a result, so
		// the refusals below are the permission's.
		const route = { kind: "stub", id: `stub#example.com.#${FWD}`, zone: "example.com.", to: [FWD] };
		const args = { name: "example.com.", keys: [LINE], route };
		for (const who of [PERSON, null]) await expect(tried(args, who)).rejects.toThrow();
		await expect(tried(args, { ...ADMIN, readOnly: true })).rejects.toMatchObject({ code: "read-only" });
		await expect(tried({ ...args, keys: ["nonsense"] }, ADMIN)).rejects.toMatchObject({ code: "line", field: "keys.0" });
		expect(await tried(args, ADMIN)).toEqual({ ok: false, reason: "key" });
		await expect(t.run(() => self.resolver.trust.test(args))).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
	});

	it("D12: tells the server, which alone may follow", async () => {
		await expect(t.run(() => self.resolver.trust.follow(() => {}))).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
		const told = [];
		const end = await t.api.resolver.trust.follow(({ names }) => told.push(...names));
		await save(off());
		await t.tick();
		await vi.waitFor(() => expect(told).toEqual(["broken.example."]));
		end();
		const [row] = rows();
		await t.as(ADMIN).invoke("records.apply", { recordType: "resolver-trust", op: "delete", id: row.id });
		await t.tick();
		expect(told).toEqual(["broken.example."]);
	});

	it("D13: lists the entries for the health extension and who may change them, not for everybody", async () => {
		await save(off());
		await t.tick();
		expect((await t.status(ADMIN)).trust).toMatchObject([{ name: "broken.example.", kind: "unchecked", damaged: null }]);
		expect((await t.status(PERSON)).trust).toBeUndefined();
		const full = { trust: [{ name: "a.example.", kind: "keys", until: null, damaged: null }] };
		const beside = { problem: null, stale: false };
		expect(["everybody", "health", "admin"].map((who) => view(full, beside, who).trust)).toEqual([undefined, full.trust, full.trust]);
	});
});
