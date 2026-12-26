/**
 * @fileoverview What is stored beside the policy record, in the package's key and value store: when the root's newest signature began
 * (`clock`), the states of the root's keys (`anchors`, follow.mjs) and the time servers (`servers`).
 */

import { limits } from "./limits.mjs";

/**
 * A read of the store that ends: it rejects when the read fails or takes too long. It gives null only where nothing is stored, since a
 * value that is "not there" gets written over.
 * @param {(...args: unknown[]) => Promise<unknown>} read
 * @param {{ set: Function, clear: Function }} timers
 */
export function within(read, timers) {
	return (...args) =>
		new Promise((resolve, reject) => {
			const id = timers.set(() => reject(new Error("the read took too long")), limits.memory.read);
			Promise.resolve()
				.then(() => read(...args))
				.then((value) => resolve(value ?? null), reject)
				.finally(() => timers.clear(id));
		});
}

/** The time servers when none are stored (rummage's own defaults). */
export const DEFAULT_SERVERS = Object.freeze({ servers: Object.freeze(["time.cloudflare.com", "time.google.com", "time.nist.gov"]), interval: "6h" });

/** A call of `configure` that leaves everything out: what rummage had before this package first told it anything. */
const NONE = Object.freeze({});

/**
 * @param {object} options `get(key)` and `write(key, value)` of the store, `write` in an action of its own; `uptime()` and `boot()` of
 *   the machine
 * @returns {object} the memory createResolver takes
 */
export function createMemory({ get, write, uptime, boot }) {
	const stored = (key) => ({ read: () => get(key), write: (value) => write(key, value) });
	return Object.freeze({
		clock: Object.freeze({ ...stored("clock"), uptime, boot }),
		anchors: Object.freeze({ ...stored("anchors"), uptime, boot })
	});
}

/** A stored value that says which servers: anything else is as unreadable as a failed read, since `[]` may stand there. */
const usable = (value) => value !== null && typeof value === "object" && Array.isArray(value.servers);

/**
 * The time servers: rummage asks them, this package only stores the list and tells rummage.
 * @param {object} options `get(key)` and `write(key, value)` as above; `configure` is `self.host.time.configure` as captured at
 *   `activate`, or undefined where rummage has none
 */
export function createTimeServers({ get, write, configure }) {
	/** What rummage was told last, by this package. */
	let told = NONE;
	/** Why the stored servers aren't in use, or null: `missing`, `unreadable`, `refused`. */
	let problem = null;
	/** The start, which a `set` waits for: it would be overwritten by the older stored value. */
	let starting = Promise.resolve();

	async function begin() {
		if (typeof configure !== "function") {
			problem = "missing";
			return;
		}
		let value;
		try {
			value = (await get("servers")) ?? DEFAULT_SERVERS;
		} catch {
			value = null;
		}
		if (!usable(value)) {
			problem = "unreadable";
			return;
		}
		try {
			await configure(value);
			told = value;
		} catch {
			problem = "refused";
		}
	}

	return Object.freeze({
		/** Once, at `activate`. Never rejects. */
		start() {
			starting = begin();
			return starting;
		},

		/**
		 * By `time.set`, with rummage's leaf in the caller's own request: what it throws goes to the caller and nothing is stored.
		 * @param {{ servers: string[], interval?: string|number }} value
		 * @param {(value: object) => Promise<void>} ask
		 */
		async set(value, ask) {
			await starting;
			await ask(value);
			try {
				await write("servers", value);
			} catch (err) {
				await ask(told);
				throw err;
			}
			told = value;
			problem = null;
		},

		problem: () => problem
	});
}
