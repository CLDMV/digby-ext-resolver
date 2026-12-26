/**
 * @fileoverview The mark `extend: false` through the whole app (CLDMV/digby#165): the composed resolver and server, the machine's
 * clock 20 days ahead, a listed time server's name answered, the network cut, and 61 seconds later SERVFAIL, not the old address.
 * The tree stands in for the network, so no packet leaves. It needs the server's part beside this package.
 */

import { afterAll, describe, expect, it, vi } from "vitest";
import { HINTS } from "../src/lib/hints.mjs";
import { container } from "../../digby-ext-server/tests/helpers/snapshots.mjs";
import { lan, shown, sides } from "../../digby-ext-server/tests/helpers/s7b-env.mjs";
import { createTransport } from "../../digby-ext-server/tests/helpers/transport.mjs";
import { wire } from "../../digby-ext-server/tests/helpers/codec.mjs";
import { ADMIN, compose, DEFAULTS, JOB } from "./helpers/composed.mjs";
import { DAY } from "./helpers/anchors.mjs";
import { tree } from "./helpers/resolving.mjs";
import { createTree } from "./helpers/tree.mjs";

const SERVER = new URL("../../digby-ext-server/", import.meta.url);
const NAME = "www.example.com.";
const ADDRESS = "203.0.113.80";
const LISTEN = "10.0.10.250";

/** The machine's time, in seconds, as it was 20 days ago: when the tree was signed. */
const then = () => Math.floor(Date.now() / 1000) - 20 * DAY;

vi.mock("../src/lib/anchors.mjs", async (original) => {
	const real = await original();
	const { createSigner } = await import("./helpers/sign.mjs");
	return { ...real, builtIn: () => [createSigner({ zone: ".", algorithm: 8, clock: { wall: () => Math.floor(Date.now() / 1000) }, id: "." }).ds(2)] };
});

/** The tree, its root at the built-in root's addresses too, and every address it answers at. */
function network() {
	const texts = tree();
	texts["."] = { ...texts["."], at: [texts["."].at, ...HINTS.flatMap((hint) => hint.addresses)].flat() };
	const clock = { now: () => performance.now(), wall: then, timers: { set: (fn, ms) => setTimeout(fn, ms), clear: (timer) => clearTimeout(timer) } };
	const { exchange } = createTree(texts, { clock });
	return { exchange, addresses: [...new Set(Object.values(texts).flatMap((each) => each.at))] };
}

let t;
afterAll(() => t?.close());

describe("a listed name with the clock 20 days ahead, through the server", () => {
	it("is answered, and 61 seconds after the network is cut it is SERVFAIL", async () => {
		t = await compose({
			packages: [SERVER, "@cldmv/rummage-ext-store", "@cldmv/rummage-ext-store-driver-sqlite"],
			clock: { timers: { setTimeout: () => ({ unref() {} }), clearTimeout() {} }, known: [...DEFAULTS, "www.example.com"] }
		});
		const { exchange, addresses } = network();
		const upstream = (await import("../../digby-ext-server/src/lib/upstream.mjs")).peek();
		const engine = (await import("../../digby-ext-server/src/lib/running.mjs")).running();
		await t.api.server.snapshot.set("views", sides(undefined, 1));
		await t.api.server.snapshot.zones.set(container({ zones: [], version: 2 }));
		await t.live(({ use }) => use(exchange));
		await upstream.listeners([{ address: LISTEN, port: 53 }]);
		await t.actions.act("resolver.time.set", [{ servers: ["www.example.com"] }], ADMIN);
		await t.actions.idle();
		await t.scheduler.run(JOB);
		await t.scheduler.run(JOB);

		let id = 0;
		const ask = async () => {
			const channel = createTransport(engine).udp();
			const flags = { qr: false, opcode: 0, rd: true };
			const edns = { udpSize: 1232, version: 0, dnssecOk: false, z: 0, options: [] };
			await channel.raw(wire.encode({ id: ++id, flags, rcode: 0, questions: [{ name: NAME, type: 1, class: 1 }], edns }), lan());
			return channel.sent.length === 0 ? null : shown(channel.sent[0].bytes);
		};
		// the resolver fetches the root's keys by itself after its start
		let reply = null;
		await vi.waitFor(
			async () => {
				reply = await ask();
				expect(reply.rcode).toBe(0);
			},
			{ timeout: 30_000, interval: 1000 }
		);
		expect([reply.ad, reply.answers.length]).toEqual([false, 1]);
		expect(reply.answers[0].endsWith(` A ${ADDRESS}`)).toBe(true);
		expect(Number(reply.answers[0].split(" ")[1])).toBeLessThanOrEqual(60);
		expect((await t.status(ADMIN)).clock.rescued.map((each) => each.name)).toContain(NAME);

		for (const address of addresses) exchange.refuse(address);
		const date = Date.now.bind(Date);
		const steady = performance.now.bind(performance);
		vi.spyOn(Date, "now").mockImplementation(() => date() + 61_000);
		vi.spyOn(performance, "now").mockImplementation(() => steady() + 61_000);
		try {
			const after = await ask();
			expect([after.rcode, after.answers]).toEqual([2, []]);
		} finally {
			vi.restoreAllMocks();
		}
	}, 300_000);
});
