/**
 * @fileoverview A network for the rows about each address family: the tree of name servers from zone texts with the real codec,
 * store, servers, ask, root, ranges, cuts and walk, wired the way the resolver will wire them. Somebody else can be put in front of
 * every internet address of a family, or in front of one name, while the clock runs. Nothing here waits for a real time.
 *
 * What the interceptor does (`how`):
 *   ra      recursion offered without authority, with an address, for every question, `. NS` too
 *   aa      authority set on everything: an address for every question, `. NS` too
 *   bare    the same, but `. NS` gets an empty answer
 *   silent  nothing comes back
 *   gone    the address can't be reached
 * With `drop` the question `. NS` gets no reply at all.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";
import { createRandom } from "./random.mjs";
import { createTree } from "./tree.mjs";
import { decode, record, types } from "./asking.mjs";
import { packet, watch } from "./root.mjs";
import { route } from "./walking.mjs";
import { createAsk } from "../../src/lib/ask.mjs";
import { createCuts } from "../../src/lib/cut.mjs";
import { createRoot, genuine } from "../../src/lib/hints.mjs";
import { createWalk } from "../../src/lib/iterate.mjs";
import { createRanges } from "../../src/lib/ranges.mjs";
import { createServers, familyOf } from "../../src/lib/servers.mjs";
import { createStore } from "../../src/lib/store.mjs";

export const ROOT4 = [1, 2, 3, 4].map((i) => `198.51.100.${i}`);
export const ROOT6 = [1, 2, 3, 4].map((i) => `2001:db8::${i}`);
export const COM = ["198.51.100.10", "2001:db8::10"];
export const NET = ["198.51.100.11", "2001:db8::11"];
export const ORG = ["198.51.100.12", "2001:db8::12"];
/** example.com. has IPv4 only, example.net. IPv6 only, example.org. both. */
export const EXAMPLE_COM = "203.0.113.10";
export const EXAMPLE_NET = "2001:db8:1::20";
export const EXAMPLE_ORG = ["203.0.113.30", "2001:db8:1::30"];
export const HOUSE = "10.0.10.53";

/** The root's set: four hosts, each with an address of both families, as the real root's have. */
const ROOT_HOSTS = ROOT4.map((address, i) => {
	const host = `${"abcd"[i]}.root-servers.net.`;
	return `. NS ${host}\n${host} A ${address}\n${host} AAAA ${ROOT6[i]}`;
}).join("\n");

export const ZONES = {
	".": {
		at: [...ROOT4, ...ROOT6],
		zone: `${ROOT_HOSTS}
			com. 86400 NS ns.nic.com.
			ns.nic.com. A ${COM[0]}
			ns.nic.com. AAAA ${COM[1]}
			net. 86400 NS ns.nic.net.
			ns.nic.net. A ${NET[0]}
			ns.nic.net. AAAA ${NET[1]}
			org. 86400 NS ns.nic.org.
			ns.nic.org. A ${ORG[0]}
			ns.nic.org. AAAA ${ORG[1]}`
	},
	"com.": { at: COM, zone: `example.com. NS a.servers.com.\na.servers.com. A ${EXAMPLE_COM}` },
	"net.": { at: NET, zone: `example.net. NS a.servers.net.\na.servers.net. AAAA ${EXAMPLE_NET}` },
	"org.": { at: ORG, zone: `example.org. NS a.servers.org.\na.servers.org. A ${EXAMPLE_ORG[0]}\na.servers.org. AAAA ${EXAMPLE_ORG[1]}` },
	"example.com.": { at: EXAMPLE_COM, zone: "www A 203.0.113.80\nmail A 203.0.113.81\nnas.lan A 203.0.113.83" },
	"example.net.": { at: EXAMPLE_NET, zone: "www A 203.0.113.82\nmail A 203.0.113.84" },
	"example.org.": { at: EXAMPLE_ORG, zone: "www A 203.0.113.85\nmail A 203.0.113.86\ndocs A 203.0.113.87\na.b A 203.0.113.88" },
	"home.example.com.": { at: HOUSE, zone: "nas A 10.0.10.20" }
};

/** The address that only the interceptor gives. */
export const FORGED = "10.0.10.1";

/** A route to the server in the house. */
export const house = () => route(HOUSE, "home.example.com.");

/** A reply of somebody who is not the server that was asked. */
function forged(query, how) {
	const { name, type } = decode(query).questions[0];
	const answers = how === "bare" && name === "." && type === types.NS ? [] : [record(name, types.A, { address: FORGED })];
	return packet(query, { aa: how !== "ra", ra: how === "ra", answers });
}

const addressesOf = (zones) => [...new Set(Object.values(zones).flatMap((zone) => [zone.at].flat()))];

/**
 * @param {object} [options] `present` are the families the machine has an address of, the better ranked first choice of the calls;
 *   `ipv6` is the setting; `gate` replaces the root's, to build a fault in; `tree` are the tree's options
 */
export function createNetwork({ seed = 1, zones = ZONES, present = [4], ipv6, gate, tree = {}, start = true } = {}) {
	const clock = createClock();
	const random = createRandom({ seed });
	const real = createTree(zones, { clock, ...tree }).exchange;
	const other = createExchange({ clock });
	const mute = createExchange({ clock });
	const gone = createExchange({ clock });
	const addresses = addressesOf(zones);
	const roots = [zones["."].at].flat();
	const line = { 4: { how: null, drop: false }, 6: { how: null, drop: false } };
	let routed = null;
	for (const address of addresses) {
		const fn = (query) => forged(query, decode(query).questions[0].name.toLowerCase() === routed ? "aa" : line[familyOf(address)].how);
		other.udp.answer(address, fn);
		other.tcp.answer(address, fn);
		mute.silent(address);
	}

	/** Every packet that went out, in order. */
	const calls = [];
	/** Who hears of each packet and of each reply the root is shown: the model of the random run. */
	const hooks = { packet: null, notice: null };
	function choose(options) {
		const { address } = options.to;
		if (address.startsWith("10.")) return real;
		const { name, type } = decode(options.data).questions[0];
		if (routed !== null && name.toLowerCase() === routed) return other;
		const { how, drop } = line[familyOf(address)];
		if (how === "silent") return mute;
		if (how === "gone") return gone;
		if (how === null) return real;
		return drop && name === "." && type === types.NS ? mute : other;
	}
	const send = (transport) => (options) => {
		const sent = { transport, to: options.to, data: new Uint8Array(options.data), at: clock.now() };
		calls.push(sent);
		hooks.packet?.(sent);
		return choose(options)[transport](options);
	};
	const exchange = { udp: send("udp"), tcp: send("tcp"), calls };

	const store = createStore({ clock, size: 8_000_000 });
	let root;
	const servers = createServers({ clock, random, store, probe: (family) => root.probe(family) });
	/** How often a lookup was held up by a check. */
	const count = { waited: 0 };
	const own = {
		shut: (family) => root.family.shut(family),
		held: (family) => root.family.held(family),
		settled: (family, options) => {
			count.waited++;
			return root.family.settled(family, options);
		}
	};
	const ask = createAsk({
		exchange,
		clock,
		random,
		servers,
		may: () => true,
		notice: (info, call) => {
			hooks.notice?.(info, call, genuine(info));
			return root.notice(info, call);
		},
		gate: gate ?? own
	});
	const ranges = createRanges({ own: [] });
	const cuts = createCuts({ ranges, clock, random });
	const hints = roots.map((address, i) => ({ host: `${String.fromCharCode(97 + i)}.root-servers.net.`, addresses: [address] }));
	root = createRoot({ ask, clock, random, store, cuts, hints, ipv6 });
	const walk = createWalk({ ask, cuts, ranges, root, clock, random, store });

	const world = {
		roots,
		clock,
		random,
		exchange,
		real,
		other,
		mute,
		store,
		servers,
		ask,
		cuts,
		root,
		walk,
		line,
		hooks,
		count,
		running: () => real.running() + other.running() + mute.running() + gone.running(),
		/** Put somebody in front of every internet address of a family, or with null take them away. */
		redirect(family, how, { drop = false } = {}) {
			line[family] = { how, drop };
		},
		/** Somebody answers for this one name only, on every address. */
		router(name) {
			routed = name;
		},
		/** A call as a client's lookup begins one. */
		call: (options = {}) => ask.begin({ lan: true, checking: true, ipv6, ...options }),
		/** One lookup, watched. It never waits. */
		find(name, { type = "A", start: from, ...options } = {}) {
			const running = walk.run({ lan: true, address: () => null, ipv6, ...options }, (call) =>
				walk.find(call, { name, type: wire.constants.type()[type], start: from })
			);
			const lookup = watch(running);
			const ended = () => (lookup.at = clock.now());
			running.then(ended, ended);
			return lookup;
		},
		/** The setup: the machine's addresses, the first round, and an empty list of packets. */
		async start() {
			const own = { 4: "10.0.10.2", 6: "2001:db8:ffff::2" };
			servers.families.addresses(present.map((family) => own[family]));
			await clock.run(0);
			root.start();
			await clock.run(0);
			calls.length = 0;
		}
	};
	if (!start) world.start = async () => {};
	return world;
}

/** Run the fake clock until the lookup has ended. */
export async function done(world, lookup) {
	await world.clock.run(0);
	while (!lookup.done && world.clock.pending() > 0) await world.clock.run(10);
	return lookup;
}

/** One lookup, run to its end. */
export const look = (world, name, options) => done(world, world.find(name, options));

/** The addresses in a lookup's answer, or undefined. */
export const answered = (lookup) => lookup.value?.reply.message.answers.filter((each) => each.data.address).map((each) => each.data.address);

/** Every packet from the index `from` on, as "address name TYPE". A root address shows as R4 or R6: which one was drawn is chance. */
export const lines = (world, from = 0) =>
	world.exchange.calls.slice(from).map((call) => {
		const { name, type } = decode(call.data).questions[0];
		const { address } = call.to;
		const tag = world.roots.includes(address) ? `R${familyOf(address)}` : address;
		return `${tag} ${name.toLowerCase()} ${wire.type.mnemonic(type)}`;
	});

/** The same, sorted: for packets whose order among each other is not promised. */
export const listed = (world, from = 0) => lines(world, from).sort();

/** Those of one family, the server in the house left out. */
export const of = (world, family, from = 0) => {
	const all = lines(world, from);
	return world.exchange.calls.slice(from).flatMap((call, i) => (call.to.address.startsWith("10.") || familyOf(call.to.address) !== family ? [] : [all[i]]));
};

export const times = (count, text) => Array.from({ length: count }, () => text);
