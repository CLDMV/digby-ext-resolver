/**
 * @fileoverview rummage's time servers reach the resolver, which answers their names the late way (CLDMV/digby#16).
 */

import { describe, expect, it, vi } from "vitest";
import { ADMIN, compose, DEFAULTS, OWN_SERVERS } from "./helpers/composed.mjs";

/** The lists the resolver was handed. */
const told = vi.hoisted(() => []);

vi.mock("../src/lib/resolver.mjs", async (original) => {
	const real = await original();
	return {
		...real,
		createResolver: (options) => {
			const resolver = real.createResolver(options);
			const measured = (got) => {
				told.push(got.servers);
				resolver.measured(got);
			};
			return Object.freeze({ ...resolver, measured });
		}
	};
});

describe("rummage's time servers", () => {
	it("are what the resolver takes for the listed names", async () => {
		const t = await compose();
		try {
			await t.started();
			expect(told.at(-1)).toEqual(DEFAULTS);
			await t.actions.act("resolver.time.set", [{ servers: [...OWN_SERVERS] }], ADMIN);
			await t.tick();
			expect(told.at(-1)).toEqual(OWN_SERVERS);
		} finally {
			await t.close();
		}
	}, 300_000);
});
