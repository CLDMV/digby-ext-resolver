/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/tree.mjs
 *	@Date: 2026-12-24T02:52:53-08:00 (1798109573)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-24T02:52:53-08:00 (1798109573)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview A tree of name servers from zone texts, on top of the stand-in exchange: each server answers as a real one does (AA,
 * referral with NS and glue, NODATA and NXDOMAIN with SOA, empty non-terminals, CNAME, wildcard, DNAME). It uses the real codec and
 * none of the resolver.
 *
 * A zone with `sign: { algorithm, denial, ds, as, after }` is signed at the start with sign.mjs. The zone above it gets its DS set
 * (`ds`: digest types, by default [2]; false for none; or a function of the signer giving the records). To a question with DO its
 * replies carry the RRSIGs, and the proof sets with a denial, a wildcard answer and a referral without DS. `denial` is "nsec" (the
 * default) or what signZone takes for NSEC3. `as` writes another algorithm number over every record that names one, which makes a
 * zone nobody can check. `after(records, signer)` may change the signed zone before it is served.
 *
 * A zone's text has one record a line, `owner [ttl] [IN] type rdata`; names without a final dot lie below the zone. A SOA is made up
 * where the text has none. DNAME's rdata is the target name itself, since the codec knows its text only in the generic form.
 *
 * Options, each by server address:
 *   lame       REFUSED to everything
 *   drop       an address: silent. `{ at, type }`: silent to that type. `{ at, above }`: silent to every name strictly above the
 *              full name `above`, which is to shortened names of it
 *   uppercase  silent to a question whose name has a capital letter
 *   noedns     FORMERR to a question with EDNS
 * `change(message, { address, name, type, transport })` sees every reply before it is encoded and may give another one, or null
 * for silence. `name` is the question's in small letters, since the resolver mixes them at random; the reply keeps them as they came.
 */

import { wire } from "./codec.mjs";
import { createClock } from "./clock.mjs";
import { createExchange } from "./exchange.mjs";
import { createSigner, prove, signZone, type as signing } from "./sign.mjs";

const types = wire.constants.type();
const rcodes = wire.constants.rcode();
const { domain } = wire;
const TTL = 300;
const LINKS = 8;

const record = (name, type, data, ttl = TTL) => ({ name, type, class: 1, ttl, data });

/** One line of a zone's text. */
function line(text, zone) {
	const found = /^(\S+)\s+(?:(\d+)\s+)?(?:IN\s+)?([A-Za-z][A-Za-z0-9-]*)\s+(.+?)\s*$/.exec(text);
	if (found === null) throw new Error(`createTree: can't read the line "${text}" of ${zone}`);
	const [, owner, ttl, mnemonic, rdata] = found;
	const type = wire.type.parse(mnemonic);
	const data = type === types.DNAME ? { target: domain.canonical(rdata, zone) } : wire.rdata.parse(type, rdata, zone);
	return record(domain.canonical(owner, zone), type, data, ttl === undefined ? TTL : Number(ttl));
}

/** The addresses records of the names an NS set points at, as far as the zone's text has them. */
const addressesOf = (zone, nameServers) =>
	nameServers.flatMap((ns) =>
		zone.records.filter((each) => (each.type === types.A || each.type === types.AAAA) && domain.equal(each.name, ns.data.target))
	);

const at = (zone, name, type) => zone.records.filter((each) => domain.equal(each.name, name) && (type === undefined || each.type === type));
/** A name exists when it has records or records lie below it (an empty non-terminal). The apex always does. */
const exists = (zone, name) => domain.equal(name, zone.name) || zone.records.some((each) => domain.within(each.name, name));

function soaOf(zone) {
	const [own] = at(zone, zone.name, types.SOA);
	if (own !== undefined) return own;
	const below = zone.name === "." ? "" : zone.name;
	const data = { mname: `ns.${below}`, rname: `hostmaster.${below}`, serial: 1, refresh: 3600, retry: 600, expire: 86400, minimum: TTL };
	return record(zone.name, types.SOA, data);
}

/** The root's NS and addresses, from where the root is served, for a root text that has none. */
function primed(zone, out) {
	zone.addresses.forEach((address, i) => {
		const host = `${String.fromCharCode(97 + i)}.root-servers.net.`;
		out.answers.push(record(".", types.NS, { target: host }));
		out.additionals.push(record(host, address.includes(":") ? types.AAAA : types.A, { address }));
	});
}

/** What a server of `zone` says about a name, into `out`. */
function resolve(zone, name, type, out, links = 0) {
	/** What a signed zone adds: the proof about `of`. */
	const proof = (of, kind) => out.proofs.push([zone, of, kind]);
	const apex = domain.count(zone.name);
	const count = domain.count(name);
	for (let i = apex; i <= count; i++) {
		const node = domain.last(name, i);
		const nameServers = i > apex ? at(zone, node, types.NS) : [];
		// A DS at the cut itself is the parent's to answer.
		if (nameServers.length > 0 && !(i === count && type === types.DS)) {
			if (out.answers.length === 0) out.aa = false;
			const ds = at(zone, node, types.DS);
			out.authorities.push(...nameServers, ...ds);
			if (ds.length === 0) proof(node, types.DS);
			out.additionals.push(...addressesOf(zone, nameServers));
			return;
		}
		if (i < count) {
			const [dname] = at(zone, node, types.DNAME);
			if (dname === undefined) continue;
			const target = domain.rebase(name, node, dname.data.target);
			out.answers.push(dname);
			if (target === null) {
				out.rcode = rcodes.YXDOMAIN;
				return;
			}
			out.answers.push(record(name, types.CNAME, { target }, dname.ttl));
			if (links < LINKS && domain.within(target, zone.name)) resolve(zone, target, type, out, links + 1);
			return;
		}
	}

	let records = at(zone, name);
	if (!exists(zone, name)) {
		let closest = count - 1;
		while (closest > apex && !exists(zone, domain.last(name, closest))) closest--;
		const encloser = domain.last(name, closest);
		const star = encloser === "." ? "*." : `*.${encloser}`;
		records = at(zone, star).map((each) => ({ ...each, name }));
		if (records.length === 0) {
			out.rcode = rcodes.NXDOMAIN;
			out.authorities.push(soaOf(zone));
			proof(name, type);
			return;
		}
		out.wild.set(name, star);
		proof(name, type);
	}
	records = records.map((each) => ({ ...each, name }));
	const matched = type === types.ANY ? records : records.filter((each) => each.type === type);
	if (matched.length > 0) {
		out.answers.push(...matched);
		if (type === types.NS) out.additionals.push(...addressesOf(zone, matched));
		return;
	}
	if (zone.name === "." && name === "." && type === types.NS) return primed(zone, out);
	const [cname] = records.filter((each) => each.type === types.CNAME);
	if (cname !== undefined && type !== types.CNAME) {
		out.answers.push(cname);
		if (links < LINKS && domain.within(cname.data.target, zone.name)) resolve(zone, cname.data.target, type, out, links + 1);
		return;
	}
	out.authorities.push(soaOf(zone));
	proof(name, type);
}

/** The RRSIGs and proof sets of a reply from signed zones, added to it. */
function dress(served, out) {
	const signed = served.filter((zone) => zone.signed !== undefined);
	const signatureOf = (name, type) => {
		for (const zone of signed) {
			const star = out.wild.get(name);
			const found = zone.signed.filter(
				(each) => each.type === signing.RRSIG && each.data.typeCovered === type && domain.equal(each.name, star ?? name)
			);
			if (found.length > 0) return found.map((each) => ({ ...each, name }));
		}
		return [];
	};
	const dressed = (records) => {
		const sets = new Map(records.map((each) => [`${domain.key(each.name)} ${each.type}`, each]));
		return [...records, ...[...sets.values()].flatMap((each) => signatureOf(each.name, each.type))];
	};
	out.answers = dressed(out.answers);
	out.authorities = dressed(out.authorities);
	const sent = new Set();
	for (const [zone, name, type] of out.proofs) {
		if (zone.signed === undefined) continue;
		for (const set of prove(zone.signed, name, type)) {
			if (sent.has(set.name)) continue;
			sent.add(set.name);
			out.authorities.push(...set.records, set.signature);
		}
	}
}

/** The algorithm number written over every record that names one. */
const renumbered = (records, algorithm) =>
	records.map((each) =>
		[signing.DNSKEY, signing.DS, signing.RRSIG].includes(each.type) ? { ...each, data: { ...each.data, algorithm } } : each
	);

/**
 * Sign the zones that ask for it, each from its text. Every signer is made first, since a zone's records hold the DS sets of the
 * zones below. A signer that is there already is kept.
 * @param {Record<string, object>} signers by zone, filled in
 */
function signAll(zones, clock, signers) {
	for (const zone of zones) {
		zone.records = [...zone.text];
		if (zone.sign === undefined) continue;
		signers[zone.name] ??= createSigner({ zone: zone.name, algorithm: zone.sign.algorithm, clock, id: zone.name });
		const signer = signers[zone.name];
		zone.records.push(signer.key);
		if (at(zone, zone.name, types.SOA).length === 0) zone.records.push(soaOf(zone));
	}
	for (const child of zones) {
		const { sign, name } = child;
		if (sign === undefined || sign.ds === false) continue;
		const [above] = zones
			.filter((zone) => !domain.equal(zone.name, name) && domain.within(name, zone.name))
			.sort((a, b) => domain.count(b.name) - domain.count(a.name));
		if (above === undefined) continue;
		const signer = signers[name];
		const records = typeof sign.ds === "function" ? sign.ds(signer) : (sign.ds ?? [2]).map((each) => signer.ds(each));
		above.records.push(...(sign.as === undefined ? records : renumbered(records, sign.as)));
	}
	for (const zone of zones) {
		if (zone.sign === undefined) continue;
		const { denial = "nsec", as, after } = zone.sign;
		let records = signZone(zone.records, { signer: signers[zone.name], denial });
		if (as !== undefined) records = renumbered(records, as);
		zone.signed = after === undefined ? records : after(records, signers[zone.name]);
		// What is served beside the signatures: a row's `after` may take a record away or add one.
		zone.records = zone.signed.filter((each) => ![signing.RRSIG, signing.NSEC, signing.NSEC3].includes(each.type));
	}
}

/** The zone of a server that speaks about a name: the deepest one that holds it, for DS at its apex the one above. */
function zoneFor(served, name, type) {
	const holding = served.filter((zone) => domain.within(name, zone.name)).sort((a, b) => domain.count(b.name) - domain.count(a.name));
	if (type === types.DS && holding.length > 1 && domain.equal(holding[0].name, name)) return holding[1];
	return holding[0];
}

/**
 * @param {Record<string, { at: string | string[], zone: string, sign?: object }>} texts the zones, by name
 * @param {{ clock?: object, lame?: string[], drop?: (string | object)[], uppercase?: string[], noedns?: string[] }} [options]
 * @returns {{ exchange: object, clock: object, signers: Record<string, object>, root: { keys: object[] },
 *   signed: (name: string) => object[], roll: (name: string) => void }} `signers` of the signed zones by name; `root.keys` are the DS
 *   records that anchors.mjs trusts, when the root is signed; `signed` is what a zone serves, signatures and denials included;
 *   `roll` gives a zone a new key and signs everything again
 */
export function createTree(texts, { clock = createClock(), lame = [], drop = [], uppercase = [], noedns = [], change } = {}) {
	const zones = Object.entries(texts).map(([name, { at: where, zone, sign }]) => {
		const apex = domain.canonical(name);
		const lines = zone.split("\n").map((each) => each.trim());
		return {
			sign,
			name: apex,
			addresses: Array.isArray(where) ? where : [where],
			text: lines.filter((each) => each !== "" && !each.startsWith(";")).map((each) => line(each, apex))
		};
	});
	const signers = {};
	signAll(zones, clock, signers);
	const exchange = createExchange({ clock });

	/** What a server does with one question: the reply's octets, or null for silence. */
	function serve(address, served, bytes, { transport }) {
		const query = wire.decode(bytes);
		const { name, type } = query.questions[0];
		const out = { rcode: rcodes.NOERROR, aa: true, answers: [], authorities: [], additionals: [], proofs: [], wild: new Map() };
		const withEdns = query.edns !== null;
		const encoded = (message) => {
			const changed = change === undefined ? message : change(message, { address, name: name.toLowerCase(), type, transport });
			return changed === null ? null : wire.encode(changed);
		};
		const reply = (more = {}) =>
			encoded({
				id: query.id,
				flags: { qr: true, aa: out.aa, tc: false, rd: query.flags.rd, ra: false },
				rcode: out.rcode,
				questions: query.questions,
				answers: out.answers,
				authorities: out.authorities,
				additionals: out.additionals,
				edns: withEdns && !more.formerr ? { udpSize: 1232, version: 0, dnssecOk: query.edns.dnssecOk, options: [] } : null
			});
		const dropped = drop.some(
			(each) =>
				typeof each === "object" &&
				each.at === address &&
				((each.type !== undefined && wire.type.parse(each.type) === type) ||
					(each.above !== undefined && domain.within(each.above, name) && !domain.equal(each.above, name)))
		);
		if (dropped || (uppercase.includes(address) && /[A-Z]/.test(name))) return null;
		if (noedns.includes(address) && withEdns) {
			out.rcode = rcodes.FORMERR;
			out.aa = false;
			return reply({ formerr: true });
		}
		const zone = zoneFor(served, name, type);
		if (lame.includes(address) || zone === undefined) {
			out.rcode = rcodes.REFUSED;
			out.aa = false;
		} else {
			resolve(zone, name, type, out);
			if (query.edns?.dnssecOk === true) dress(served, out);
		}
		return reply();
	}

	for (const address of new Set(zones.flatMap((zone) => zone.addresses))) {
		const served = zones.filter((zone) => zone.addresses.includes(address));
		const answer = (bytes, info) => serve(address, served, bytes, info);
		exchange.udp.answer(address, answer);
		exchange.tcp.answer(address, answer);
		if (drop.includes(address)) exchange.silent(address);
	}
	const root = { keys: signers["."] === undefined ? [] : [signers["."].ds(2)] };
	const signed = (name) => zones.find((zone) => zone.name === name).signed;
	const roll = (name) => {
		delete signers[name];
		signAll(zones, clock, signers);
	};
	return { exchange, clock, signers, root, signed, roll };
}
