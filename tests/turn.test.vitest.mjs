/**
 * @fileoverview The job's work: what is read, when, and what the resolver is told.
 */

import { describe, expect, it } from "vitest";
import { createTurn } from "../src/lib/turn.mjs";
import { read } from "../src/lib/policy.mjs";

const HOME = [{ address: "10.0.10.53", prefix: 24 }];
const DEFAULT = read(null).policy;

/** A turn over things the test sets, with what the resolver was told. */
function world() {
	const state = { rows: [], fails: false, blind: false, reads: 0, ranges: ["10.0.0.0/8"], interfaces: HOME, now: 0, told: [], looks: 0 };
	const turn = createTurn({
		resolver: { apply: (wanted) => state.told.push(wanted), look: () => state.looks++ },
		record: async () => {
			state.reads++;
			if (state.fails) throw new Error("read stand-in");
			return state.rows;
		},
		ranges: async () => {
			if (state.blind) throw new Error("setting stand-in");
			return state.ranges;
		},
		interfaces: () => state.interfaces,
		now: () => state.now
	});
	/** The policy the resolver was last told. */
	const policy = () => state.told.at(-1).policy;
	return { state, turn, policy };
}

describe("the job", () => {
	it("tells the defaults where there is no record, the record where there is one, and nothing usable where it can't be", async () => {
		const { state, turn, policy } = world();
		await turn.run();
		expect(state.told).toEqual([{ policy: DEFAULT, ranges: state.ranges, interfaces: HOME }]);
		for (const [rows, expected] of [
			[[{ id: "a", rowVersion: 1, timeout: 400 }], { ...DEFAULT, timeout: 400 }],
			[[{ id: "a", colour: 1 }], null],
			[[{ id: "a" }, { id: "b" }], null],
			[[], DEFAULT]
		]) {
			state.rows = rows;
			turn.mark("policy");
			await turn.run();
			expect(policy(), JSON.stringify(rows)).toEqual(expected);
		}
	});

	it("reads nothing that nobody marked, and looks at the clock at every turn", async () => {
		const { state, turn } = world();
		await turn.run();
		await turn.run();
		await turn.run();
		expect([state.reads, state.told.length, state.looks]).toEqual([1, 1, 3]);
	});

	it("keeps the last policy when the record can't be read, and reads again after 5 seconds, doubling to a minute", async () => {
		const { state, turn, policy } = world();
		state.rows = [{ id: "a", timeout: 400 }];
		await turn.run();
		state.fails = true;
		turn.mark("policy");
		await turn.run();
		expect([turn.stale(), policy()?.timeout]).toEqual([true, 400]);
		for (const pause of [5_000, 10_000, 20_000, 40_000, 60_000, 60_000]) {
			const before = state.reads;
			state.now += pause - 1;
			await turn.run();
			expect(state.reads, `early after ${pause}`).toBe(before);
			state.now += 1;
			await turn.run();
			expect(state.reads, `due after ${pause}`).toBe(before + 1);
		}
		state.fails = false;
		state.rows = [{ id: "a", timeout: 500 }];
		state.now += 60_000;
		await turn.run();
		expect([turn.stale(), policy().timeout]).toEqual([false, 500]);
	});

	it("keeps the private ranges when the setting can't be read, and reads it again, the record not", async () => {
		const { state, turn } = world();
		const ranges = () => state.told.at(-1).ranges;
		await turn.run();
		state.blind = true;
		state.ranges = ["203.0.113.0/24"];
		turn.mark("ranges");
		await turn.run();
		expect([turn.stale(), ranges()]).toEqual([true, ["10.0.0.0/8"]]);
		state.blind = false;
		state.now += 4_999;
		await turn.run();
		expect(ranges()).toEqual(["10.0.0.0/8"]);
		state.now += 1;
		await turn.run();
		expect([turn.stale(), ranges(), state.reads]).toEqual([false, ["203.0.113.0/24"], 1]);
	});

	it("has no policy when the record was never read", async () => {
		const { state, turn, policy } = world();
		state.fails = true;
		await turn.run();
		expect([turn.stale(), policy()]).toEqual([true, null]);
	});

	it("runs once where two jobs come at the same time, and tells nothing after stop", async () => {
		const { state, turn } = world();
		await Promise.all([turn.run(), turn.run()]);
		expect([state.reads, state.told.length]).toEqual([1, 1]);
		turn.mark("policy");
		const under = turn.run();
		turn.stop();
		await under;
		expect(state.told.length).toBe(1);
	});
});
