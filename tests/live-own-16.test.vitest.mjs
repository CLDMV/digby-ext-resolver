/**
 * @fileoverview The function that knows Digby's own packets (CLDMV/digby#16) is another one after each start, so the server sees by it
 * that the resolver was started anew.
 */

import { afterEach, describe, expect, it } from "vitest";
import { hold, own } from "../src/lib/live.mjs";

const PACKET = new Uint8Array(12);
const FROM = { address: "10.0.10.99" };
/** A resolver that says `said` of every packet. */
const saying = (said) => ({ resolver: { own: (bytes, from) => (bytes === PACKET && from === FROM ? said : "wrong") } });

afterEach(() => hold(null));

describe("the function that knows our own packets", () => {
	it("is the same while one resolver runs, and another one after each start", () => {
		hold(null);
		const none = own();
		hold(saying("back"));
		const first = own();
		expect(own()).toBe(first);
		hold(null);
		hold(saying(true));
		const second = own();
		expect(new Set([none, first, second]).size).toBe(3);
		expect([none, first, second].map((fn) => fn(PACKET, FROM))).toEqual([false, "back", true]);
	});
});
