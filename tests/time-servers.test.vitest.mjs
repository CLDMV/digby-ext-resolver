/**
 * @fileoverview The time servers: stored here, asked by rummage (CLDMV/digby#16).
 */

import { describe, expect, it } from "vitest";
import { createTimeServers, DEFAULT_SERVERS } from "../src/lib/memory.mjs";

const OWN = { servers: ["ntp.example.com"], interval: "1h" };
const NEXT = { servers: ["ntp.example.net"] };

/** Time servers over a stored value the test sets, with every value rummage was told. */
function world({ stored = null, fails = {}, rummage = true } = {}) {
	const state = { stored, told: [], fails: { ...fails } };
	const configure = async (value) => {
		if (state.fails.configure) throw new Error("configure stand-in");
		state.told.push(value);
	};
	const times = createTimeServers({
		get: async () => {
			if (state.fails.get) throw new Error("get stand-in");
			return state.stored;
		},
		write: async (key, value) => {
			if (state.fails.write) throw new Error("write stand-in");
			state.stored = value;
		},
		configure: rummage ? configure : undefined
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

	it("puts rummage back when storing fails", async () => {
		for (const [stored, old] of [
			[OWN, OWN],
			["junk", {}]
		]) {
			const { state, times, configure } = world({ stored });
			await times.start();
			state.fails.write = true;
			await expect(times.set(NEXT, configure)).rejects.toThrow("write stand-in");
			expect([state.told.at(-1), state.stored]).toEqual([old, stored]);
		}
	});
});
