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

/**
 * Does this value say which servers? Anything else that is stored is as unreadable as a failed read, since `[]` may stand there, and
 * rummage would take it for its own three public servers.
 */
export const usable = (value) => value !== null && typeof value === "object" && Array.isArray(value.servers);

/**
 * The time servers: rummage asks them, this package only stores the list and tells rummage.
 * @param {object} options `get(key)` and `write(key, value)` as above; `configure` and `servers` are those of `self.host.time` as
 *   captured at `activate`, or undefined where rummage has none
 */
export function createTimeServers({ get, write, configure, servers }) {
	/** `{ interval, list }`: the interval rummage was told last by this package, and its list right after. Null before. */
	let told = null;
	/** Why the stored servers aren't in use, or null: `missing`, `unreadable`, `refused`, `unsaved`. */
	let problem = null;
	/** The start and every `set`, one after the other: what one puts back would undo what another has just told. */
	let last = Promise.resolve();

	/** Run `work` when all before it is over, however that ended. It runs in the request of whoever calls this. */
	function queued(work) {
		const done = last.then(work);
		last = done.catch(() => {});
		return done;
	}

	async function tell(value, ask) {
		await ask(value);
		told = { interval: value.interval, list: String(servers()) };
	}

	/**
	 * What would bring rummage back to where it is now. It gives its list but not its interval: that is what this package told it, or
	 * the app's own, which it takes where none is given. When another extension has told it other servers since, only the list is sure.
	 */
	function standing() {
		const list = servers();
		const interval = told?.list === String(list) ? told.interval : undefined;
		return { servers: [...list], ...(interval === undefined ? {} : { interval }) };
	}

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
			await tell(value, configure);
		} catch {
			problem = "refused";
		}
	}

	return Object.freeze({
		/** Once, at `activate`. Never rejects. */
		start: () => queued(begin),

		/**
		 * By `time.set`, with rummage's leaf in the caller's own request: what it throws goes to the caller and nothing is stored. When
		 * storing fails, rummage is put back to what it had.
		 * @param {{ servers: string[], interval?: string|number }} value one that is `usable`
		 * @param {(value: object) => Promise<void>} ask
		 */
		set: (value, ask) =>
			queued(async () => {
				const before = standing();
				const held = told;
				await tell(value, ask);
				try {
					await write("servers", value);
				} catch (err) {
					try {
						await ask(before);
						told = held;
					} catch {
						// What is in use isn't what is stored. The caller hears why it couldn't be stored.
						problem = "unsaved";
					}
					throw err;
				}
				problem = null;
			}),

		problem: () => problem
	});
}
