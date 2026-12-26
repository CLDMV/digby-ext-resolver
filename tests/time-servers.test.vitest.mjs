/**
 * @fileoverview The time servers: stored here, asked by rummage (CLDMV/digby#16).
 */

import { describe, expect, it } from "vitest";
import { createTimeServers, DEFAULT_SERVERS } from "../src/lib/memory.mjs";

const OWN = { servers: ["ntp.example.com"], interval: "1h" };
const NEXT = { servers: ["ntp.example.net"] };
const OTHER = { servers: ["ntp.example.org"], interval: "2h" };

/** A turn of the event loop: every promise that can finish does. */
const turn = () => new Promise((resolve) => setImmediate(resolve));

/**
 * Time servers over a stored value the test sets, with every value rummage was told. As rummage does, the stand-in gives the list in
 * use, its public servers for a value without one, and never the interval. `fails.write` may be "once".
 */
function world({ stored = null, fails = {}, rummage = true } = {}) {
	const state = { stored, told: [], servers: [], fails: { ...fails } };
	const configure = async (value) => {
		if (state.fails.configure) throw new Error("configure stand-in");
		state.told.push(value);
		state.servers = value.servers ?? DEFAULT_SERVERS.servers;
	};
	const times = createTimeServers({
		get: async () => {
			await turn();
			if (state.fails.get) throw new Error("get stand-in");
			return state.stored;
		},
		write: async (key, value) => {
			await turn();
			const fails = state.fails.write;
			if (fails === "once") state.fails.write = false;
			if (fails) throw new Error("write stand-in");
			state.stored = value;
		},
		configure: rummage ? configure : undefined,
		servers: rummage ? () => state.servers : undefined
	});
	return { state, times, configure };
}

describe("the time servers", () => {
	it("tells rummage the stored ones once, or the defaults where none are stored", async () => {
		for (const [stored, told] of [
			[null, DEFAULT_SERVERS],
			[OWN, OWN],
			[{ servers: [], interval: "6h" }, { servers: [], interval: "6h" }]
		]) {
			const { state, times } = world({ stored });
			await times.start();
			expect([state.told, times.problem()]).toEqual([[told], null]);
		}
	});

	it("tells nothing, not the defaults, where the stored value can't be read", async () => {
		for (const options of [{ fails: { get: true } }, { stored: "junk" }, { stored: { interval: "6h" } }]) {
			const { state, times } = world(options);
			await times.start();
			expect([state.told, times.problem()]).toEqual([[], "unreadable"]);
		}
	});

	it("says so where rummage refuses, or has no time service", async () => {
		const refused = world({ fails: { configure: true } });
		await refused.times.start();
		expect(refused.times.problem()).toBe("refused");
		const missing = world({ rummage: false });
		await missing.times.start();
		expect(missing.times.problem()).toBe("missing");
	});

	it("stores what rummage took, and nothing that it refused", async () => {
		const { state, times, configure } = world({ stored: OWN });
		await times.start();
		state.fails.configure = true;
		await expect(times.set(NEXT, configure)).rejects.toThrow("configure stand-in");
		expect(state.stored).toEqual(OWN);
		state.fails.configure = false;
		await times.set(NEXT, configure);
		expect([state.stored, state.told.at(-1)]).toEqual([NEXT, NEXT]);
	});

	it("lets a set wait for the start, which would overwrite it", async () => {
		const { state, times, configure } = world({ stored: OWN });
		const started = times.start();
		await Promise.all([started, times.set(NEXT, configure)]);
		expect(state.told).toEqual([OWN, NEXT]);
	});

	it("puts rummage back to what it had when storing fails", async () => {
		for (const [stored, other, old] of [
			[OWN, null, OWN],
			// Never told anything by this package: its servers are off, and stay off.
			["junk", null, { servers: [] }],
			// Another extension has changed them since. Its interval can't be known.
			[OWN, OTHER, { servers: OTHER.servers }]
		]) {
			const { state, times, configure } = world({ stored });
			await times.start();
			if (other !== null) await configure(other);
			state.fails.write = true;
			// Twice: the second time from what the first one put back.
			for (let i = 0; i < 2; i++) {
				await expect(times.set(NEXT, configure)).rejects.toThrow("write stand-in");
				expect([state.told.at(-1), state.servers, state.stored]).toEqual([old, old.servers, stored]);
			}
		}
	});

	it("does one set after the other, so that putting back doesn't undo the next", async () => {
		const { state, times, configure } = world({ stored: OWN, fails: { write: "once" } });
		await times.start();
		const out = await Promise.allSettled([times.set(NEXT, configure), times.set(OTHER, configure)]);
		expect(out.map((each) => each.status)).toEqual(["rejected", "fulfilled"]);
		expect(state.told).toEqual([OWN, NEXT, OWN, OTHER]);
		expect([state.stored, times.problem()]).toEqual([OTHER, null]);
	});

	it("says so where rummage can't be put back, until a set works", async () => {
		const { state, times, configure } = world({ stored: OWN, fails: { write: "once" } });
		await times.start();
		let asked = 0;
		const once = async (value) => {
			if (asked++ > 0) throw new Error("configure stand-in");
			await configure(value);
		};
		await expect(times.set(NEXT, once)).rejects.toThrow("write stand-in");
		expect([state.servers, state.stored, times.problem()]).toEqual([NEXT.servers, OWN, "unsaved"]);
		await times.set(OTHER, configure);
		expect([state.stored, times.problem()]).toEqual([OTHER, null]);
	});
});
