/**
 * @fileoverview For the rows about an administrator's entries for one domain: the whole resolver over a signed tree with broken and
 * sound zones, and the key lines of each zone.
 *
 * `broken.com.` and `notbroken.com.` have a wrong signature over every set but their DNSKEY. `other.com.` is sound but for two of
 * its A sets. `sub.broken.com.` is sound, below a broken zone. `corp.home.` is a zone of our own behind a stub route, signed, with
 * no DS anywhere.
 */

import { createSigner } from "./sign.mjs";
import { createWorld, INTERFACES, policy, tree } from "./resolving.mjs";
import { delegate, REAL, signs, type, wrong } from "./trusting.mjs";

export const DAY = 86_400;
export const BROKEN = "203.0.113.20";
export const NOTBROKEN = "203.0.113.21";
export const OTHER = "203.0.113.22";
export const SUB = "203.0.113.23";
export const CORP = "10.0.30.53";

const PLAIN = "203.0.113.9";
const EXAMPLE = "203.0.113.5";

/** The DS record of a key that no zone has. */
export const another = (zone) => createSigner({ zone, algorithm: 13, clock: { wall: () => REAL } }).ds(2);

/** Every signature but those over the DNSKEY set is wrong. */
const broken = (records) => records.flatMap((each) => (each.type === type.RRSIG && each.data.typeCovered !== type.DNSKEY ? wrong(each, 1) : [each]));
/** The A sets of these names have a wrong signature. */
const spoiled =
	(...names) =>
	(records) =>
		records.flatMap((each) => (names.some((name) => signs(each, type.A, name)) ? wrong(each, 1) : [each]));

/**
 * @param {object} [options] `parent`: the zones whose parent holds the DS record of another key; the rest goes to createWorld
 * @returns {Promise<object>} the world, started, with `ds` (the DS record of each zone's key), `line(zone)` and `entries(rows)`
 */
export async function excepting({ parent = [], ...more } = {}) {
	const ds = {};
	/** Signed; its DS record is kept here, and goes into the zone above unless `give` is false. */
	const sign = (zone, { give = true, ...rest } = {}) => ({
		algorithm: 13,
		ds: (signer) => {
			ds[zone] = signer.ds(2);
			return give ? [parent.includes(zone) ? another(zone) : ds[zone]] : [];
		},
		...rest
	});
	const com = [
		delegate("example.com.", "ns1.example.com.", EXAMPLE),
		delegate("plain.com.", "ns1.plain.com.", PLAIN),
		delegate("broken.com.", "ns1.broken.com.", BROKEN),
		delegate("notbroken.com.", "ns1.notbroken.com.", NOTBROKEN),
		delegate("other.com.", "ns1.other.com.", OTHER)
	].join("\n");
	const texts = tree({
		"com.": { at: "198.51.100.2", zone: com, sign: sign("com.") },
		"broken.com.": {
			at: BROKEN,
			zone: `${delegate("sub.broken.com.", "ns1.sub.broken.com.", SUB)}\nwww A 203.0.113.101\nmail A 203.0.113.102\n*.wild A 203.0.113.103\nlong 86400 A 203.0.113.104\nx 86400 A 203.0.113.105\nback 86400 CNAME www.other.com.\nhop 86400 CNAME x.notbroken.com.`,
			sign: sign("broken.com.", { after: broken })
		},
		"notbroken.com.": { at: NOTBROKEN, zone: "www A 203.0.113.111\nx 86400 A 203.0.113.112", sign: sign("notbroken.com.", { after: broken }) },
		"other.com.": {
			at: OTHER,
			zone: "www A 203.0.113.121\nhost A 203.0.113.122\nbad A 203.0.113.123\nlong 86400 A 203.0.113.124\ntobroken 86400 CNAME x.broken.com.",
			sign: sign("other.com.", { after: spoiled("host.other.com.", "bad.other.com.") })
		},
		"sub.broken.com.": { at: SUB, zone: "www A 203.0.113.131\nbad A 203.0.113.132", sign: sign("sub.broken.com.", { after: spoiled("bad.sub.broken.com.") }) },
		"corp.home.": { at: CORP, zone: "www A 10.0.34.1", sign: sign("corp.home.", { give: false }) }
	});
	const world = await createWorld({ ...more, texts }).start();
	world.ds = ds;
	/** A key line of an entry: the DS record of a zone's key. */
	world.line = (zone, record = ds[zone]) => {
		const { keyTag, algorithm, digestType, digest } = record.data;
		return `${keyTag} ${algorithm} ${digestType} ${Buffer.from(digest).toString("hex")}`;
	};
	/** These entries from now on, as the turn hands them in. */
	world.entries = async (rows, how = {}) => {
		world.resolver.apply({ policy: policy(how), ranges: ["10.0.0.0/8"], interfaces: INTERFACES, exceptions: rows });
		await world.clock.run(0);
	};
	return world;
}

/** A check switched off for a name, for an hour more unless said. */
export const off = (name, more = {}) => ({ name, kind: "unchecked", from: REAL, until: REAL + 3600, sample: null, note: "", ...more });
/** Own keys for a name. */
export const own = (name, keys, more = {}) => ({ name, kind: "keys", keys, note: "", ...more });

/** `[addresses, authenticated, unchecked]`, or the code of the rejection. */
export const said = (out) =>
	out.error !== undefined
		? [out.error.code]
		: [out.value.answers.filter((record) => record.data.address).map((record) => record.data.address), out.value.authenticated, out.value.unchecked ?? []];
