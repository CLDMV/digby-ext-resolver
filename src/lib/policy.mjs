/**
 * @fileoverview The policy record (design 11.1): what it may hold, and the texts a person gets when it isn't saved. `read` is the one
 * answer to "is this policy valid", for the validate leaf and for the record when it is read.
 */

import { isIP } from "node:net";

const freeze = (value) => {
	if (value !== null && typeof value === "object") {
		for (const each of Object.values(value)) freeze(each);
		Object.freeze(value);
	}
	return value;
};

const DEFAULTS = freeze({
	key: "default",
	mode: "recursive",
	forward: { to: [], fallback: false },
	validation: "on",
	minimise: true,
	ipv6: "auto",
	timeout: 1500,
	reachable: [],
	limit: { total: 1500, memory: 33_554_432 }
});

/** What the store adds to a record. */
const STORED = ["id", "rowVersion"];

/** A refused field and why. */
class Refused extends Error {
	constructor(field, reason) {
		super(field);
		this.field = field;
		this.reason = reason;
	}
}

const plain = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const demand = (ok, field, reason = "value") => {
	if (!ok) throw new Refused(field, reason);
};
const within = (value, least, most) => Number.isInteger(value) && value >= least && value <= most;
const oneOf = (...list) => (value) => list.includes(value);

/** Every key of `value` is one of `shape`'s, each read by its function; a missing one gets its default. */
function object(value, field, shape, defaults) {
	demand(plain(value), field);
	for (const key of Object.keys(value)) demand(Object.hasOwn(shape, key), field ? `${field}.${key}` : key, "unknown");
	const out = {};
	for (const [key, check] of Object.entries(shape)) {
		const path = field ? `${field}.${key}` : key;
		out[key] = value[key] === undefined ? structuredClone(defaults[key]) : check(value[key], path);
	}
	return out;
}

const taken = (test) => (value, field) => {
	demand(test(value), field);
	return value;
};

/** A forwarder, only for its shape: whether it can be used, `forward.wrong` says. */
function forwarder(value, field) {
	demand(plain(value) && typeof value.address === "string", field);
	const { address, port, outside, tls, ...rest } = value;
	for (const key of Object.keys(rest)) demand(false, `${field}.${key}`, "unknown");
	demand(port === undefined || within(port, 1, 65535), `${field}.port`);
	demand(outside === undefined || typeof outside === "boolean", `${field}.outside`);
	demand(tls === undefined || tls === null || plain(tls), `${field}.tls`);
	return structuredClone(value);
}

const list = (most, each) => (value, field) => {
	demand(Array.isArray(value) && value.length <= most, field);
	return value.map((entry, i) => each(entry, `${field}.${i}`));
};

const SHAPE = {
	key: taken(oneOf("default")),
	mode: taken(oneOf("recursive", "forward")),
	forward: (value, field) =>
		object(
			value,
			field,
			{
				to: list(Infinity, forwarder),
				fallback: (fallback, path) => {
					demand(fallback === false, path, "fallback");
					return fallback;
				}
			},
			DEFAULTS.forward
		),
	validation: taken(oneOf("on", "permissive", "off")),
	minimise: taken((value) => typeof value === "boolean"),
	ipv6: taken(oneOf("auto", "on", "off")),
	timeout: taken((value) => within(value, 200, 4000)),
	reachable: list(16, taken((value) => typeof value === "string" && isIP(value) !== 0)),
	limit: (value, field) =>
		object(
			value,
			field,
			{ total: taken((total) => within(total, 100, 1500)), memory: taken((octets) => within(octets, 8 * 2 ** 20, 512 * 2 ** 20)) },
			DEFAULTS.limit
		)
};

/**
 * @param {object|null} record a stored record, or what it would be after a write. null: there is none, which means the defaults
 * @returns {{ policy: object } | { field: string, reason: "value" | "unknown" | "fallback" }} the policy is whole and frozen
 */
export function read(record) {
	try {
		const fields = Object.fromEntries(Object.entries(record ?? {}).filter(([key]) => !STORED.includes(key)));
		return { policy: freeze(object(fields, "", SHAPE, DEFAULTS)) };
	} catch (err) {
		if (!(err instanceof Refused)) throw err;
		return { field: err.field, reason: err.reason };
	}
}

const NOT_RUNNING = "The resolver isn't running yet.";

/** What a person reads when a write is refused, by its reason. */
export const TEXTS = Object.freeze({
	value: "This setting isn't valid.",
	unknown: "This setting isn't known.",
	fallback: "Going on without the forwarders isn't built yet.",
	loop: "This server asks Digby itself, so no name on the internet would work. Choose a public DNS server, or let Digby find names by itself.",
	unsigned:
		"This server leaves out the data that proves answers are genuine. With checking on, no name would work. Choose another server, or switch checking off.",
	silent: "This server didn't answer a test name.",
	untested: "Test the server first.",
	old: "Test the server first.",
	empty: "Add a server.",
	many: "There are too many servers.",
	address: "This address can't be asked.",
	port: "This port isn't valid.",
	twice: "A server is listed twice.",
	own: "This address is one of this server's own.",
	mixed: "Either every server is encrypted or none is.",
	encrypted: "Encrypted servers aren't built yet.",
	stopped: NOT_RUNNING,
	network: NOT_RUNNING,
	listeners: NOT_RUNNING,
	addresses: NOT_RUNNING,
	policy: NOT_RUNNING
});
