/**
 * @fileoverview The `resolver-trust` validate leaf's one way past the permission: this package's own work taking an entry away. The
 * runtime is a stand-in here: no suite can start work as the package itself.
 */

import { describe, expect, it, vi } from "vitest";

const host = vi.hoisted(() => ({ by: null }));
vi.mock("@cldmv/rummage/runtime", () => ({
	self: {
		host: {
			principal: () => host.by,
			permissions: {
				require: async () => {
					throw new Error("refused");
				}
			},
			edit: { allowed: async () => false }
		}
	}
}));

const { validate } = await import("../src/api/records/resolver-trust/validate.mjs");

const as = (by, op) => {
	host.by = by;
	return validate({ op, id: "x", fields: {} }, { id: "x" });
};

describe("D9: who may write without the permission", () => {
	it("is this package's own work, taking an entry away, and nobody else", async () => {
		const own = { kind: "extension", module: "@cldmv/digby-ext-resolver" };
		await expect(as(own, "delete")).resolves.toBeUndefined();
		for (const op of ["create", "update"]) await expect(as(own, op), op).rejects.toThrow("refused");
		for (const by of [null, { kind: "user", module: own.module }, { kind: "extension", module: "@cldmv/digby-ext-health" }, { kind: "local" }]) {
			await expect(as(by, "delete")).rejects.toThrow("refused");
		}
	});
});
