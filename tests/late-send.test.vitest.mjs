/**
 * @fileoverview A connection that is still being set up when its network turns out to redirect DNS (CLDMV/digby#137): the question
 * isn't written. The stand-in here is in front of rummage's: it holds an exchange before its first byte, and takes it back when the
 * exchange's `unsent` is raised, or, as an old adapter, never looks at it.
 */

import { describe, expect, it } from "vitest";
import { decode, held, record, types } from "./helpers/asking.mjs";
import { createWorld, ROOT, tree } from "./helpers/resolving.mjs";
import { createRootWorld, hijacked, HINTED4, HINTED6, packet, primingReply, rootServer, serveAll, watch } from "./helpers/root.mjs";

const NAME = "www.example.net.";
const SERVER = { address: "203.0.113.200", port: 53, origin: "public", route: null };
const SIX = { address: "2001:db8::200", port: 53, origin: "public", route: null };
const HOME = { address: "10.0.10.1", port: 53, origin: "route#f", route: "forward" };
const [ONE, TWO] = HINTED4;
const SHUT = { next: "off", shut: true };

/**
 * Holds the exchanges to the addresses of `delay` for so many milliseconds before anything is written. `seen`: the options of every
 * exchange; `written`: the addresses something was written to, held or not. `deaf`: `unsent` isn't looked at. `late`: so many
 * milliseconds pass before the exchange says that it is held, as when another process does the writing.
 */
function connecting(exchange, clock, { delay = {}, deaf = false, late = 0 } = {}) {
	const seen = [];
	const written = [];
	const wrapped = {};
	for (const transport of ["udp", "tcp"]) {
		const real = exchange[transport];
		wrapped[transport] = Object.assign((options) => {
			const { address } = options.to;
			seen.push({ transport, address, options });
			const write = () => {
				written.push(address);
				return real(options);
			};
			const ms = delay[`${transport} ${address}`] ?? delay[address];
			if (ms === undefined) return write();
			return new Promise((resolve, reject) => {
				const unsent = deaf ? undefined : options.unsent;
				const held = () => {
					if (late === 0) return end("held");
					clock.timers.clear(timer);
					timer = clock.timers.set(() => end("held"), late);
				};
				const aborted = () => end("aborted");
				let timer = null;
				const done = () => {
					clock.timers.clear(timer);
					unsent?.removeEventListener("abort", held);
					options.signal?.removeEventListener("abort", aborted);
				};
				function end(code) {
					done();
					reject(Object.assign(new Error(`exchange: ${code}`), { code }));
				}
				unsent?.addEventListener("abort", held, { once: true });
				options.signal?.addEventListener("abort", aborted, { once: true });
				timer = clock.timers.set(
					() => {
						if (ms >= options.timeout) return end("timeout");
						// Once more, right before writing.
						if (unsent?.aborted) return end("held");
						done();
						write().then(resolve, reject);
					},
					Math.min(ms, options.timeout)
				);
			});
		}, real);
	}
	return { wrapped, seen, written };
}

/** A root world with a server of each family that answers, behind the stand-in that connects slowly. */
function setup(options) {
	const world = createRootWorld();
	const answer = (query) => packet(query, { answers: [record(decode(query).questions[0].name, types.A, { address: "203.0.113.80" })] });
	for (const to of [SERVER, SIX, HOME]) serveAll(world, [to.address], answer);
	serveAll(world, HINTED6, primingReply);
	const line = connecting(world.exchange, world.clock, options);
	Object.assign(world.exchange, line.wrapped);
	return { ...world, seen: line.seen, written: line.written };
}

const ask = (world, server, { call = world.call(), transport = "tcp" } = {}) =>
	watch(world.ask.one(call, { name: NAME, type: types.A, server, cut: ".", transport }));

/** Two root addresses answer in the network's place, to clients and to the check: IPv4 is found redirected. */
async function redirect(world) {
	serveAll(world, HINTED4, hijacked);
	for (const address of [ONE, TWO]) world.ask.one(world.call(), { name: NAME, type: types.A, server: rootServer(address), cut: "." });
	await world.clock.run(1);
}

/** How many places the server has free. */
const places = (world, server) => {
	let count = 0;
	while (world.servers.place(server) !== null) count++;
	return count;
};

const to = (list, server) => list.filter((each) => (each.address ?? each) === server.address);

describe("a connection that is still being set up", () => {
	it("L1: isn't written to once its family is found redirected, and the call has at once what a new question gets", async () => {
		const world = setup({ delay: { [SERVER.address]: 500 } });
		const out = ask(world, SERVER);
		await world.clock.run(10);
		await redirect(world);
		expect(world.root.family.shut(4)).toBe(true);
		expect(out.done).toBe(true);
		const fresh = ask(world, SERVER);
		await world.clock.run(1000);
		expect([out.value, fresh.value]).toEqual([SHUT, SHUT]);
		expect(to(world.written, SERVER)).toEqual([]);
	});

	it("L2: says nothing about the server, and gives back the place, the exchange and the try", async () => {
		const world = setup({ delay: { [SERVER.address]: 500 } });
		const call = world.call();
		ask(world, SERVER, { call });
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		const noted = world.store.entries().filter((entry) => JSON.stringify(entry).includes(SERVER.address));
		expect([noted, call.silent.size, call.exchanges, [...call.repeats.values()].filter((n) => n !== 0)]).toEqual([[], 0, 0, []]);
		expect(places(world, SERVER)).toBe(50);
	});

	it("L3: hears the reply to a question that was written before", async () => {
		const world = setup();
		world.exchange.delay(SERVER, 500);
		const out = ask(world, SERVER);
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect(out.value?.reply?.rcode).toBe(0);
		expect(to(world.written, SERVER)).toHaveLength(1);
	});

	it("L4: leaves the other family's connections alone", async () => {
		const world = setup({ delay: { [SIX.address]: 500 } });
		const out = ask(world, SIX);
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect([world.root.family.shut(6), out.value?.reply?.rcode]).toEqual([false, 0]);
	});

	it("L5: leaves a server of a route and the root's own question alone", async () => {
		const world = setup({ delay: { [HOME.address]: 500, [`tcp ${HINTED4[2]}`]: 500 } });
		const home = ask(world, HOME);
		const own = watch(
			world.ask.one(world.call({ through: true }), {
				name: ".",
				type: types.NS,
				server: rootServer(HINTED4[2]),
				cut: ".",
				transport: "tcp"
			})
		);
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect([home.value?.reply?.rcode, own.done, own.value?.next === "off"]).toEqual([0, true, false]);
		expect([to(world.seen, HOME)[0].options.unsent, to(world.seen, rootServer(HINTED4[2]))[0].options.unsent]).toEqual([
			undefined,
			undefined
		]);
	});

	it("L6: goes on as before over an adapter that never looks", async () => {
		const world = setup({ delay: { [SERVER.address]: 500 }, deaf: true });
		const out = ask(world, SERVER);
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect([out.value?.reply?.rcode, out.error, to(world.written, SERVER).length]).toEqual([0, undefined, 1]);
	});

	it("L7: gives a family that opened again a signal that isn't raised", async () => {
		const world = setup({ delay: { [SERVER.address]: 500 } });
		await redirect(world);
		serveAll(world, HINTED4, primingReply);
		const probe = watch(world.root.probe(4));
		await world.clock.run(1000);
		expect([probe.value, world.root.family.shut(4)]).toEqual([true, false]);
		const out = ask(world, SERVER);
		await world.clock.run(1000);
		expect(out.value?.reply?.rcode).toBe(0);
		expect(to(world.seen, SERVER)[0].options.unsent?.aborted).toBe(false);
	});

	it("L8: ends a shared exchange for every call that joined it", async () => {
		const world = setup({ delay: { [SERVER.address]: 500 } });
		const calls = [world.call(), world.call()];
		const out = calls.map((call) => ask(world, SERVER, { call }));
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect(out.map((each) => each.value)).toEqual([SHUT, SHUT]);
		expect([to(world.seen, SERVER).length, to(world.written, SERVER).length]).toEqual([1, 0]);
		expect(calls.map((call) => call.exchanges)).toEqual([0, 0]);
	});

	it("L9: goes on to a server of the other family, over UDP as over TCP", async () => {
		for (const transport of ["udp", "tcp"]) {
			const world = setup({ delay: { [`${transport} ${SERVER.address}`]: 500 } });
			// Over TCP after a truncated reply, which was written before.
			if (transport === "tcp") {
				world.exchange.udp.answer({ address: SERVER.address, port: 53 }, (query) => packet(query, { tc: true }));
			}
			const further = [[SIX]];
			const more = async () => further.shift() ?? null;
			const out = watch(world.ask.cut(world.call(), { name: NAME, type: types.A, list: [SERVER], cut: ".", more }));
			await world.clock.run(10);
			await redirect(world);
			await world.clock.run(1000);
			expect(out.value?.server.address, transport).toBe(SIX.address);
			const tried = to(world.seen, SERVER).map((each) => each.transport);
			expect(tried, transport).toEqual(transport === "tcp" ? ["udp", "tcp"] : ["udp"]);
			expect([to(world.written, SERVER).length, to(world.written, SIX).length], transport).toEqual([tried.length - 1, 1]);
		}
	});

	it("L10: writes while a check only holds the family", async () => {
		const world = setup({ delay: { [SERVER.address]: 100 } });
		serveAll(world, HINTED4, (query) => (decode(query).questions[0].name === "." ? null : hijacked(query)));
		const out = ask(world, SERVER);
		for (const address of [ONE, TWO]) world.ask.one(world.call(), { name: NAME, type: types.A, server: rootServer(address), cut: "." });
		await world.clock.run(10);
		expect([world.root.family.held(4), world.root.family.shut(4)]).toEqual([true, false]);
		await world.clock.run(200);
		expect([out.value?.reply?.rcode, to(world.written, SERVER).length]).toEqual([0, 1]);
	});

	it("L11: is taken back too when the check ends in silence", async () => {
		const world = setup({ delay: { [SERVER.address]: 3000 } });
		serveAll(world, HINTED4, (query) => (decode(query).questions[0].name === "." ? null : hijacked(query)));
		const call = world.call({ wait: 5000, deadline: world.clock.now() + 10_000 });
		const out = ask(world, SERVER, { call });
		for (const address of [ONE, TWO]) world.ask.one(world.call(), { name: NAME, type: types.A, server: rootServer(address), cut: "." });
		await world.clock.run(6000);
		expect([world.root.family.shut(4), out.value]).toEqual([true, SHUT]);
		expect(to(world.written, SERVER)).toEqual([]);
	});

	it("L12: keeps the exchange that was written, and gives back the one over TCP after a truncated reply", async () => {
		const world = setup({ delay: { [`tcp ${SERVER.address}`]: 500 } });
		world.exchange.udp.answer({ address: SERVER.address, port: 53 }, (query) => packet(query, { tc: true }));
		const call = world.call();
		const out = ask(world, SERVER, { call, transport: "udp" });
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		expect([out.value, call.exchanges, to(world.written, SERVER).length]).toEqual([SHUT, 1, 1]);
	});

	it("L14: gives back the trial of a server that has rested", async () => {
		const world = setup({ delay: { [`udp ${SERVER.address}`]: 100 } });
		const before = world.call();
		for (const name of ["a.example.net.", "b.example.net.", "c.example.net."]) world.servers.silent(before, SERVER, name);
		await world.clock.run(61_000);
		const out = ask(world, SERVER, { transport: "udp" });
		await world.clock.run(10);
		await redirect(world);
		await world.clock.run(1000);
		const noted = held(world, SERVER);
		expect([out.value, noted?.names.length, noted?.trial]).toEqual([SHUT, 3, false]);
	});

	it("L15: leaves the rest that another question's silence started meanwhile", async () => {
		const delay = {};
		const world = setup({ delay });
		serveAll(world, [SERVER.address], () => null);
		const before = world.call();
		for (const name of ["a.example.net.", "b.example.net.", "c.example.net."]) world.servers.silent(before, SERVER, name);
		await world.clock.run(59_900);
		// Written while the server still rests, so it takes no trial.
		ask(world, SERVER, { transport: "udp" });
		await world.clock.run(200);
		delay[`udp ${SERVER.address}`] = 700;
		const out = watch(world.ask.one(world.call(), { name: "d.example.net.", type: types.A, server: SERVER, cut: "." }));
		await world.clock.run(650);
		await redirect(world);
		await world.clock.run(1000);
		const noted = held(world, SERVER);
		expect([out.value, noted?.trial]).toEqual([SHUT, false]);
		expect(noted.until - world.clock.now()).toBeGreaterThan(100_000);
	});

	it("L16: is asked anew when its family is open again by the time the exchange says that it is held", async () => {
		const delay = { [SERVER.address]: 500 };
		const world = setup({ delay, late: 1200 });
		const calls = [world.call(), world.call()];
		const out = calls.map((call) => ask(world, SERVER, { call }));
		await world.clock.run(10);
		await redirect(world);
		serveAll(world, HINTED4, primingReply);
		world.root.probe(4);
		await world.clock.run(1000);
		expect([world.root.family.shut(4), ...out.map((each) => each.done)]).toEqual([false, false, false]);
		delete delay[SERVER.address];
		await world.clock.run(1500);
		expect(out.map((each) => each.value?.reply?.rcode)).toEqual([0, 0]);
		expect([to(world.seen, SERVER).length, to(world.written, SERVER).length]).toEqual([2, 1]);
		expect(calls.map((call) => call.exchanges)).toEqual([1, 1]);
	});

	it("L17: takes `held` without a raised signal as a fault of this machine", async () => {
		for (const server of [SERVER, HOME]) {
			const world = setup();
			const real = world.exchange.tcp;
			let left = 3;
			world.exchange.tcp = Object.assign(async (options) => {
				if (left-- > 0) throw Object.assign(new Error("exchange: held"), { code: "held" });
				return real(options);
			}, real);
			const out = ask(world, server);
			await world.clock.run(1000);
			expect([out.error?.code, left], server.address).toEqual(["failed", 2]);
		}
	});

	it("L13: the resolver itself hands the signal to every question to a server of the internet, but the root's own", async () => {
		let line = null;
		const world = createWorld({
			texts: tree(),
			exchange: (stand, made) => {
				line = connecting(stand, made.clock);
				return line.wrapped;
			}
		});
		await world.start();
		await world.question("www.plain.com.");
		const own = (each) => {
			const [question] = decode(each.options.data).questions;
			return each.address === ROOT && question.name === "." && question.type === types.NS;
		};
		const others = line.seen.filter((each) => !own(each));
		expect(others.length).toBeGreaterThan(1);
		expect(others.filter((each) => !(each.options.unsent instanceof AbortSignal))).toEqual([]);
		expect(line.seen.filter((each) => own(each) && each.options.unsent !== undefined)).toEqual([]);
	});
});
