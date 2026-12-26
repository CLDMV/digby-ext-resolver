/**
 * @fileoverview The stored states of the root's keys in the resolver (CLDMV/digby#16): one follower for all sets, a read that failed
 * leads to no write, and what was stored counts after a restart.
 */

import { describe, expect, it } from "vitest";
import { createMemory } from "./helpers/anchors.mjs";
import { createWorld, INTERFACES, LISTENERS, POLICY, policy } from "./helpers/resolving.mjs";
import { wire } from "./helpers/codec.mjs";
import { createSigner, keyTag } from "./helpers/sign.mjs";
import { createResolver } from "../src/lib/resolver.mjs";

/** The key with the REVOKE bit. */
const revoked = (signer) => ({ ...signer.key, data: { ...signer.key.data, flags: signer.key.data.flags | 0x80 } });

/**
 * A root with two trusted keys, A (the tree's own) and B. While `revoking`, it serves A with the REVOKE bit, signed by both.
 */
function setup() {
	const state = { revoking: false, keys: null };
	const change = (message, about) => {
		if (state.keys === null || about.name !== "." || about.type !== wire.type.parse("DNSKEY")) return message;
		const { a, b } = state.keys;
		const records = [state.revoking ? revoked(a) : a.key, b.key].map((record) => ({ ...record, ttl: 172_800 }));
		const signatures = [b.sign(records)];
		signatures.push(state.revoking ? a.sign(records, { tag: keyTag(revoked(a).data) }) : a.sign(records));
		return { ...message, answers: [...records, ...signatures] };
	};
	const world = createWorld({ tree: { change } });
	const signer = (id) => createSigner({ zone: ".", algorithm: 8, clock: world.clock, id });
	state.keys = { a: signer("."), b: signer("second") };
	const kept = createMemory(world.clock);
	const options = { ...world.options, memory: { ...world.memory, anchors: kept }, ds: [state.keys.a.ds(2), state.keys.b.ds(2)] };

	/** A resolver that runs on this memory. */
	async function start() {
		const resolver = createResolver(options);
		resolver.listeners({ listeners: LISTENERS });
		resolver.apply({ policy: POLICY, ranges: ["10.0.0.0/8"], interfaces: INTERFACES });
		await world.clock.run(0);
		return resolver;
	}
	const tag = keyTag(state.keys.a.key.data);
	/** The state of key A as the status has it. */
	const ofA = (resolver) => resolver.status().anchors.anchors.find((each) => each.tag === tag)?.state;
	return { world, state, kept, start, ofA };
}

describe("the states of the root's keys", () => {
	it("keep a revocation that a replaced set learnt, also before it is written", async () => {
		const { world, state, kept, start, ofA } = setup();
		let release;
		const gate = new Promise((resolve) => (release = resolve));
		const write = kept.write;
		kept.write = async (value) => {
			await gate;
			await write(value);
		};
		state.revoking = true;
		const resolver = await start();
		expect([ofA(resolver), kept.value]).toEqual(["revoked", null]);

		// The root takes the revocation back, which changes nothing, and a setting changes: a new set.
		state.revoking = false;
		resolver.apply({ policy: policy({ timeout: 400 }), ranges: ["10.0.0.0/8"], interfaces: INTERFACES });
		await world.clock.run(0);
		expect(ofA(resolver)).toBe("revoked");

		release();
		await world.clock.run(7_200_000);
		expect(kept.value.keys.map((each) => each.state).sort()).toEqual(["revoked", "valid"]);
		resolver.stop();
	});

	it.each([
		["fails", () => Promise.reject(new Error("read stand-in"))],
		["never answers", () => new Promise(() => {})]
	])("writes nothing while the read %s, and reads again", async (_name, broken) => {
		const { world, kept, start } = setup();
		// The resolver keeps the function it was given: what it does is switched behind it.
		const { read } = kept;
		let now = broken;
		kept.read = () => now();
		const resolver = await start();
		await world.clock.run(3_000);
		expect([kept.writes.length, resolver.status().anchors.stored, resolver.status().anchors.state]).toEqual([0, "unreadable", "known"]);

		now = read;
		await world.clock.run(7_200_000);
		expect([kept.writes.length > 0, resolver.status().anchors.stored]).toEqual([true, null]);
		resolver.stop();
	});

	it("count after a restart", async () => {
		const { state, kept, start, ofA } = setup();
		state.revoking = true;
		const first = await start();
		expect(ofA(first)).toBe("revoked");
		first.stop();
		expect(kept.value?.keys.map((each) => each.state).sort()).toEqual(["revoked", "valid"]);

		state.revoking = false;
		expect(ofA(await start())).toBe("revoked");
	});
});
