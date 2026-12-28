/**
 * @fileoverview The composed package answers names from the root down with checking on (CLDMV/digby#16): it asks a stand-in for the
 * real root's addresses, over the signed tree, so no packet leaves. The built-in keys stay as they are. The tree's root key is put
 * where Digby stores the keys it has come to trust, as if a rollover had brought it, and the first row shows that nothing is trusted
 * without it.
 */

import { rmSync } from "node:fs";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { scratchDir } from "@cldmv/rummage/testing";
import { HINTS } from "../src/lib/hints.mjs";
import { ADMIN, compose } from "./helpers/composed.mjs";
import { EXAMPLE, SIGN } from "./helpers/owned.mjs";
import { COM, tree, WWW } from "./helpers/resolving.mjs";
import { createTree } from "./helpers/tree.mjs";
import { spoil } from "./helpers/trusting.mjs";

const ROOTS = HINTS.flatMap((hint) => hint.addresses);
/** What the server gives with a question of somebody inside. `address` says null: none of its own zones holds the name server. */
const ASKING = Object.freeze({
	lan: true,
	route: null,
	address: () => null,
	stop: () => false,
	dnssec: { wanted: true, unchecked: false }
});
const WAIT = { timeout: 30_000, interval: 100 };

/** The tree with its root at the real root's addresses. `bad.example.com.` has a wrong signature, all else a good one. */
function network() {
	const texts = tree({
		"example.com.": {
			at: EXAMPLE,
			zone: `www A ${WWW}\nbad A 203.0.113.81`,
			sign: { ...SIGN, after: spoil(["bad.example.com."], 1) }
		}
	});
	const clock = {
		now: () => performance.now(),
		wall: () => Math.floor(Date.now() / 1000),
		timers: { set: (fn, ms) => setTimeout(fn, ms), clear: (timer) => clearTimeout(timer) }
	};
	return createTree({ ...texts, ".": { ...texts["."], at: ROOTS } }, { clock });
}

const resolve = (t, name) => t.api.resolver.resolve({ name, type: 1, class: 1 }, ASKING);
const said = ({ answers, authenticated }) => [answers.filter((each) => each.type === 1).map((each) => each.data.address), authenticated];
const READY = { mode: "recursive", ready: true, root: { state: "known" } };
const ready = (t) => vi.waitFor(async () => expect(await t.status()).toMatchObject(READY), WAIT);

/** The stored keys of the root, or null. */
function stored(t) {
	const row = t.storage.raw.prepare("SELECT value FROM _kv WHERE key = 'anchors'").get();
	return row === undefined ? null : JSON.parse(row.value);
}

/** Store this key of the root as trusted, before the resolver first reads what is stored. */
async function trust(t, { data }) {
	// Any stored value of the package names its owner: here the time servers, of which there are none.
	await t.actions.act("resolver.time.set", [{ servers: [] }], ADMIN);
	const digest = Buffer.from(data.digest).toString("hex");
	const key = { tag: data.keyTag, algorithm: data.algorithm, digest, state: "valid", since: null, first: null };
	const value = { version: 1, seen: { start: null, boot: null, uptime: null }, keys: [key] };
	const put = "INSERT INTO _kv (ext_id, key, value, updated) SELECT ext_id, 'anchors', ?, updated FROM _kv WHERE key = 'servers'";
	expect(t.storage.raw.prepare(put).run(JSON.stringify(value)).changes).toBe(1);
	return digest;
}

describe("the composed package without the tree's key", () => {
	it("trusts nothing of the tree: the built-in keys are the real root's", async () => {
		const t = await compose();
		try {
			await t.started(network().exchange);
			await vi.waitFor(async () => expect((await t.status()).root).toMatchObject({ state: "lost", reason: "unmatched" }), WAIT);
			expect((await t.status()).ready).toBe(false);
			await expect(resolve(t, "www.example.com.")).rejects.toMatchObject({ code: "unready" });
		} finally {
			await t.close();
		}
	}, 300_000);
});

describe("the composed package with checking on", () => {
	let t;
	let dir;
	let net;
	let digest;
	beforeAll(async () => {
		dir = scratchDir("resolver-answer-");
		net = network();
		t = await compose({ storage: { dir } });
		digest = await trust(t, net.root.keys[0]);
		await t.started(net.exchange);
		await ready(t);
	}, 300_000);
	afterAll(async () => {
		await t?.close();
		if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
	});

	it("answers a signed name from the root down and marks it as checked", async () => {
		expect(said(await resolve(t, "www.example.com."))).toEqual([[WWW], true]);
		const asked = new Set(net.exchange.calls.map((call) => call.to.address));
		expect([ROOTS.some((address) => asked.has(address)), asked.has(COM), asked.has(EXAMPLE)]).toEqual([true, true, true]);
	});

	it("refuses a name whose signature is wrong, and says so", async () => {
		await expect(resolve(t, "bad.example.com.")).rejects.toMatchObject({ code: "bogus", reason: "signature", zone: "example.com." });
	});

	it("answers after a restart from the keys it stored itself", async () => {
		// Digby's own value by now: the start of the root's set, the tree's key still trusted, the built-in ones not in that set.
		await vi.waitFor(() => expect(stored(t)?.seen.start).toEqual(expect.any(Number)), WAIT);
		const { keys } = stored(t);
		expect(keys.filter((key) => key.state === "valid").map((key) => key.digest)).toEqual([digest]);
		expect(new Set(keys.filter((key) => key.digest !== digest).map((key) => key.state))).toEqual(new Set(["missing"]));

		await t.close();
		t = undefined;
		t = await compose({ storage: { dir } });
		const before = net.exchange.calls.length;
		await t.started(net.exchange);
		await ready(t);
		expect(said(await resolve(t, "www.example.com."))).toEqual([[WWW], true]);
		expect(net.exchange.calls.slice(before).some((call) => call.to.address === EXAMPLE)).toBe(true);
	}, 300_000);
});
