/**
 * @fileoverview The composed resolver with its record, its permission and its leaves (CLDMV/digby#16, #121).
 */

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { self } from "@cldmv/rummage/runtime";
import { scratchDir } from "@cldmv/rummage/testing";
import { rmSync } from "node:fs";
import { asksBack } from "./helpers/resolving.mjs";
import { ADMIN, compose, DEFAULTS, FWD, JOB, LISTEN, OWN_SERVERS, PERSON, standIn } from "./helpers/composed.mjs";

/** A forwarder's policy with checking off: the built-in anchors don't sign the tree of the stand-in. */
const forward = (address = FWD, more = {}) => ({ mode: "forward", forward: { to: [{ address }] }, validation: "off", ...more });

describe("who may do what, and what is saved", () => {
	let t;
	let exchange;
	beforeAll(async () => {
		t = await compose();
		exchange = await t.started();
	}, 300_000);
	afterAll(() => t?.close());
	afterEach(() => vi.restoreAllMocks());

	it("V1: runs the defaults where there is no record", async () => {
		expect(await t.status()).toMatchObject({ mode: "recursive", reason: null });
	});

	it("V3: refuses a person without the permission, and nobody", async () => {
		await expect(t.save({ timeout: 400 }, PERSON)).rejects.toThrow();
		for (const who of [PERSON, null]) {
			await expect(t.actions.act("resolver.flush", [], who)).rejects.toThrow();
			await expect(t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], who)).rejects.toThrow();
		}
		// An administrator's key that may only read: neither writes anything, so rummage itself wouldn't refuse them.
		const reader = { ...ADMIN, readOnly: true };
		await expect(t.actions.act("resolver.flush", [], reader)).rejects.toMatchObject({ code: "read-only" });
		await expect(t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], reader)).rejects.toMatchObject({ code: "read-only" });
		await expect(t.save({ timeout: 400 }, null)).rejects.toThrow();
		expect(t.rows()).toEqual([]);
		await t.actions.act("resolver.flush", [], ADMIN);
		await t.save({ timeout: 400 });
		const [row] = t.rows();
		for (const who of [PERSON, null]) await expect(t.remove(row.id, who)).rejects.toThrow();
		expect(t.rows()).toHaveLength(1);
		await t.remove(row.id);
		expect(t.rows()).toEqual([]);
	});

	it("F9: saves forwarders only once they passed the test", async () => {
		await expect(t.save(forward())).rejects.toMatchObject({ code: "untested", field: "forward.to" });
		const [tried] = await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		expect(tried).toMatchObject({ address: FWD, port: 53, reached: true, loop: false });
		await t.save(forward());
		const [row] = t.rows();
		await t.tick();
		expect(await t.status()).toMatchObject({ mode: "forward", clock: { state: "unused" } });

		// Eleven minutes later what was tested is old: that matters only when the list, the mode or the checking changes.
		const date = Date.now.bind(Date);
		const steady = performance.now.bind(performance);
		vi.spyOn(Date, "now").mockImplementation(() => date() + 660_000);
		vi.spyOn(performance, "now").mockImplementation(() => steady() + 660_000);
		await t.change(row.id, { minimise: false });
		await expect(t.change(row.id, { validation: "permissive" })).rejects.toMatchObject({ code: "old" });
		vi.restoreAllMocks();

		// The stand-in's proofs don't chain to the built-in anchors: with checking on it can't be used.
		await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		await expect(t.change(row.id, { validation: "on" })).rejects.toMatchObject({ code: "unsigned" });
		await t.remove(row.id);
		await t.tick();
		expect(await t.status()).toMatchObject({ mode: "recursive" });
	});

	it("F9: refuses a list that can't be asked, and a server that became one of ours after its test", async () => {
		await expect(t.actions.act("resolver.forward.test", [{ to: [] }], ADMIN)).rejects.toMatchObject({ code: "empty" });
		await expect(t.actions.act("resolver.forward.test", [{ to: [null] }], ADMIN)).rejects.toMatchObject({ code: "value" });
		await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		await t.api.resolver.listeners.set({ listeners: [{ address: LISTEN, port: 53 }, { address: FWD, port: 53 }] });
		await expect(t.save(forward())).rejects.toMatchObject({ code: "own", field: "forward.to" });
		await t.api.resolver.listeners.set({ listeners: [{ address: LISTEN, port: 53 }] });
		expect(t.rows()).toEqual([]);
	});

	it("V4: what gets past validate is judged again before the first question", async () => {
		await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		await t.save(forward());
		const [row] = t.rows();
		t.storage.raw.prepare("UPDATE store__records SET data = ? WHERE id = ?").run(JSON.stringify({ key: "default", colour: 1 }), row.id);
		await t.live(({ running }) => running().mark("policy"));
		await t.tick();
		expect(await t.status()).toMatchObject({ ready: false, reason: "policy" });
		t.storage.raw.prepare("DELETE FROM store__records WHERE id = ?").run(row.id);
		await t.live(({ running }) => running().mark("policy"));
		await t.tick();
		expect(await t.status()).toMatchObject({ mode: "recursive", reason: null });
	});

	it("V8: shows the person with the permission more than everybody", async () => {
		const some = await t.status(PERSON);
		const all = await t.status(ADMIN);
		expect(Object.keys(some)).not.toContain("bogus");
		expect(Object.keys(some)).not.toContain("forward");
		const basic = ["anchors", "clock", "intercepted", "mode", "ready", "reason", "redirected", "root"];
		const more = ["algorithms", "bogus", "families", "fault", "forward", "hidden", "keys", "memory", "ranges", "running", "time"];
		expect(Object.keys(some).sort()).toEqual(basic);
		expect(Object.keys(all).sort()).toEqual([...basic, ...more].sort());
	});

	it("V9: refuses another extension's call of the server's leaves", async () => {
		await expect(t.run(() => self.resolver.resolve({ name: "www.example.com.", type: 1, class: 1 }, {}))).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
		await expect(t.run(() => self.resolver.listeners.own(new Uint8Array(12), { address: LISTEN }))).rejects.toMatchObject({ code: "PERMISSION_DENIED" });
		expect(await t.api.resolver.listeners.own(new Uint8Array(12), { address: LISTEN })).toBe(false);
		expect(exchange.calls.length).toBeGreaterThan(0);
	});

	it("V7: leaves nothing behind when it is switched off, and starts anew when it is switched on", async () => {
		expect(t.scheduler.has(JOB)).toBe(true);
		const held = await t.live(({ running }) => running().resolver);
		expect(await t.setEnabled("digby.resolver", false)).toMatchObject({ ok: true });
		expect(t.scheduler.has(JOB)).toBe(false);
		expect(held.status()).toMatchObject({ ready: false, reason: "stopped" });
		expect(await t.live(({ peek }) => peek())).toBeNull();
		expect(await t.setEnabled("digby.resolver", true)).toMatchObject({ ok: true, activated: true });
		await t.tick();
		// Nothing is left of the way to send that the first one had.
		expect(await t.status(ADMIN)).toMatchObject({ mode: "recursive", ready: false, reason: "network" });
	}, 120_000);
});

describe("V10: without a way to send", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
		await t.api.resolver.listeners.set({ listeners: [{ address: LISTEN, port: 53 }] });
		await t.tick();
	}, 300_000);
	afterAll(() => t?.close());

	it("says why it isn't ready and refuses a test", async () => {
		expect(await t.status()).toMatchObject({ ready: false, reason: "network" });
		await expect(t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN)).rejects.toMatchObject({ code: "unready" });
		await expect(t.save(forward())).rejects.toMatchObject({ code: "network" });
		await expect(t.api.resolver.resolve({ name: "www.example.com.", type: 1, class: 1 }, {})).rejects.toMatchObject({ code: "unready" });
		await t.started(standIn());
		expect(await t.status()).toMatchObject({ reason: null });
	});
});

describe("a server that asks Digby itself", () => {
	let t;
	beforeAll(async () => {
		t = await compose();
		await t.started();
		const held = await t.live(({ peek }) => peek());
		const asking = asksBack(FWD)(standIn(), { resolver: held.resolver });
		await t.live(({ use }) => use(asking));
	}, 300_000);
	afterAll(() => t?.close());

	it("F9: is refused after its test", async () => {
		const [tried] = await t.actions.act("resolver.forward.test", [{ to: [{ address: FWD }] }], ADMIN);
		expect(tried).toMatchObject({ loop: true });
		await expect(t.save(forward())).rejects.toMatchObject({ code: "loop", field: "forward.to" });
	});

	it("V4: is known before the first question where the record got past validate", async () => {
		await t.save({ timeout: 400 });
		const [row] = t.rows();
		t.storage.raw.prepare("UPDATE store__records SET data = ? WHERE id = ?").run(JSON.stringify({ key: "default", ...forward() }), row.id);
		await t.live(({ running }) => running().mark("policy"));
		await t.tick();
		await vi.waitFor(async () => expect((await t.status(ADMIN)).forward.servers[0]).toMatchObject({ address: FWD, back: true }));
	});
});

describe("K14d: the time servers", () => {
	let t;
	afterEach(async () => {
		await t?.close();
		t = undefined;
	});

	it("are the defaults after a start with nobody signed in, and the administrator's after time.set", async () => {
		t = await compose();
		await vi.waitFor(() => expect(t.api.host.time.servers()).toEqual(DEFAULTS));
		expect((await t.status(ADMIN)).time).toEqual({ problem: null });
		for (const who of [PERSON, { ...ADMIN, readOnly: true }]) {
			await expect(t.actions.act("resolver.time.set", [{ servers: [...OWN_SERVERS] }], who)).rejects.toThrow();
		}
		await expect(t.actions.act("resolver.time.set", [{ servers: ["not a name"] }], ADMIN)).rejects.toThrow();
		await expect(t.actions.act("resolver.time.set", [{ interval: "1h" }], ADMIN)).rejects.toMatchObject({ code: "value" });
		expect(t.api.host.time.servers()).toEqual(DEFAULTS);
		await t.actions.act("resolver.time.set", [{ servers: [...OWN_SERVERS], interval: "1h" }], ADMIN);
		expect(t.api.host.time.servers()).toEqual(OWN_SERVERS);
		await t.actions.act("resolver.time.set", [{ servers: [] }], ADMIN);
		expect(t.api.host.time.servers()).toEqual([]);
	}, 300_000);

	it("stay off after a restart where they were switched off", async () => {
		const dir = scratchDir("resolver-time-");
		try {
			// The app names servers of its own, so an empty list is what the stored one said.
			const app = { storage: { dir }, time: { servers: [...DEFAULTS] } };
			t = await compose(app);
			await t.actions.act("resolver.time.set", [{ servers: [] }], ADMIN);
			await t.close();
			t = await compose(app);
			await vi.waitFor(() => expect(t.api.host.time.servers()).toEqual([]));
			expect((await t.status(ADMIN)).time).toEqual({ problem: null });
		} finally {
			await t?.close();
			t = undefined;
			rmSync(dir, { recursive: true, force: true });
		}
	}, 300_000);

	it("K14e: stay off where they were off and the new ones can't be stored", async () => {
		const dir = scratchDir("resolver-time-");
		try {
			t = await compose({ storage: { dir } });
			await t.actions.act("resolver.time.set", [{ servers: [] }], ADMIN);
			expect(t.storage.raw.prepare("UPDATE _kv SET value = ? WHERE key = 'servers'").run(JSON.stringify("junk")).changes).toBe(1);
			await t.close();
			t = await compose({ storage: { dir } });
			await vi.waitFor(async () => expect((await t.status(ADMIN)).time).toEqual({ problem: "unreadable" }));
			expect(t.api.host.time.servers()).toEqual([]);
			t.storage.raw
				.prepare("CREATE TRIGGER full BEFORE INSERT ON _kv WHEN NEW.key = 'servers' BEGIN SELECT RAISE(ABORT, 'storage stand-in'); END")
				.run();
			await expect(t.actions.act("resolver.time.set", [{ servers: [...OWN_SERVERS] }], ADMIN)).rejects.toThrow();
			expect(t.api.host.time.servers()).toEqual([]);
			expect((await t.status(ADMIN)).time).toEqual({ problem: "unreadable" });
		} finally {
			await t?.close();
			t = undefined;
			rmSync(dir, { recursive: true, force: true });
		}
	}, 300_000);

	it("can't be set where the app names nobody, and the extension starts all the same", async () => {
		t = await compose({ grant: false, time: { servers: [...DEFAULTS] } });
		await expect(t.actions.act("resolver.time.set", [{ servers: [...OWN_SERVERS] }], ADMIN)).rejects.toThrow();
		expect(await t.status(ADMIN)).toMatchObject({ time: { problem: "refused" } });
	}, 300_000);
});
