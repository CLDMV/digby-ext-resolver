/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/iana.mjs
 *	@Date: 2026-12-26T03:00:00-08:00 (1798282800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-26T03:00:00-08:00 (1798282800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview IANA's file of the root's trust anchors (RFC 9718 2), read by a small strict reader: the XML line, comments, and the
 * elements and attributes of that document. One of them in the wrong place, or twice where one may be, and the whole file is refused,
 * and so it is for a document type, an entity or CDATA. Elements and attributes with other names are passed over with all that is in
 * them: the form grows (RFC 9718 itself added two elements), and the Digby that needs this file is one that has slept for long. No key
 * is trusted for standing here, so nothing is lost by it.
 */

import { wire } from "./codec.mjs";
import { dsOf } from "./exceptions.mjs";
import { digestOf } from "./keys.mjs";

/** What an element holds: the elements in it, `true` for those of which there may be more than one, and those that must be there. */
const SHAPE = Object.freeze({
	TrustAnchor: { within: { Zone: false, KeyDigest: true }, needs: ["Zone", "KeyDigest"] },
	KeyDigest: {
		within: { KeyTag: false, Algorithm: false, DigestType: false, Digest: false, PublicKey: false, Flags: false },
		needs: ["KeyTag", "Algorithm", "DigestType", "Digest"]
	},
	Zone: {},
	KeyTag: {},
	Algorithm: {},
	DigestType: {},
	Digest: {},
	PublicKey: {},
	Flags: {}
});

const unknown = () => new Error("IANA's file isn't in the form that is known");

/** A start tag: its name, its attributes, and a slash where it ends at once. */
const TAG = /^<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"<&]*"|'[^'<&]*'))*)\s*(\/?)>/;

/** The document as `{ name, attributes, children, text }`, without what has another name (`aside`). */
function parse(text) {
	let rest = text.replace(/^\uFEFF/, "").replace(/^<\?xml\s[^<>]*\?>/, "");
	const top = { children: [] };
	const open = [top];
	while (rest !== "") {
		const parent = open.at(-1);
		let found;
		if ((found = /^<!--[\s\S]*?-->/.exec(rest))) {
			// A comment says nothing.
		} else if ((found = /^<\/([A-Za-z_][\w.:-]*)\s*>/.exec(rest))) {
			if (open.length === 1 || parent.name !== found[1]) throw unknown();
			open.pop();
		} else if ((found = TAG.exec(rest))) {
			const [, name, given, closed] = found;
			const holds = parent.aside ? undefined : SHAPE[parent.name]?.within;
			const aside = parent.aside || (holds !== undefined && !Object.hasOwn(SHAPE, name));
			if (!aside) {
				const allowed = open.length === 1 ? name === "TrustAnchor" : Object.hasOwn(holds ?? {}, name);
				if (!allowed) throw unknown();
				if (holds?.[name] !== true && parent.children.some((child) => child.name === name)) throw unknown();
			}
			const attributes = new Map();
			for (const [, key, double, single] of given.matchAll(/([\w.:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
				if (attributes.has(key)) throw unknown();
				attributes.set(key, double ?? single);
			}
			const element = { name, attributes, children: [], text: "", aside };
			if (!aside) parent.children.push(element);
			if (closed === "") open.push(element);
		} else if ((found = /^[^<&]+/.exec(rest))) {
			// Text stands only in an element that holds no others.
			if (!parent.aside && found[0].trim() !== "") {
				if (open.length === 1 || SHAPE[parent.name].within) throw unknown();
				parent.text += found[0];
			}
		} else throw unknown();
		rest = rest.slice(found[0].length);
	}
	if (open.length !== 1 || top.children.length !== 1) throw unknown();
	const check = (element) => {
		for (const needed of SHAPE[element.name].needs ?? []) if (!element.children.some((child) => child.name === needed)) throw unknown();
		element.children.forEach(check);
	};
	check(top.children[0]);
	return top.children[0];
}

/** An xsd:dateTime in Unix seconds. It may leave its zone out, and is UTC then. */
function moment(value) {
	const found = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(Z|[+-]\d\d:\d\d)?$/.exec(value ?? "");
	const at = found === null ? NaN : Date.parse(found[1] === undefined ? `${value}Z` : value);
	if (Number.isNaN(at)) throw unknown();
	return at / 1000;
}

/** What each field of an entry is written as, once the white space is out. */
const FORM = Object.freeze({
	KeyTag: /^\d+$/,
	Algorithm: /^\d+$/,
	DigestType: /^\d+$/,
	Digest: /^[0-9a-f]+$/i,
	PublicKey: /^[0-9a-z+/]+=*$/i,
	Flags: /^\d+$/
});

/** The fields of an entry. The key and its flags come together or not at all. */
function fields(children) {
	const out = {};
	for (const { name, text } of children) {
		const value = name === "PublicKey" || name === "Digest" ? text.replace(/\s+/g, "") : text.trim();
		if (!FORM[name].test(value)) throw unknown();
		out[name] = value;
	}
	if ((out.PublicKey === undefined) !== (out.Flags === undefined)) throw unknown();
	return out;
}

/**
 * The record of the key that stands in the entry, when it gives the entry's digest, or null. It is the one with a SHA-256 digest,
 * whatever digest the entry has: what Digby holds of a key is told by that.
 */
function ofKey(record, { Flags: flags, PublicKey: key }) {
	try {
		const line = `. DNSKEY ${flags} 3 ${record.data.algorithm} ${key}`;
		const { data } = wire().record.parse(line, { ttl: 0 });
		return Buffer.from(digestOf(".", data, record.data.digestType)).equals(Buffer.from(record.data.digest)) ? dsOf(".", line) : null;
	} catch {
		return null;
	}
}

/**
 * @param {string} text the file
 * @param {number} at Unix seconds: the time an entry has to count at
 * @returns {object[]} the DS records of the root that count: algorithm and digest type are supported, `at` lies in the entry's dates,
 *   and a key that stands there gives the digest
 * @throws for a file that isn't known
 */
export function read(text, at) {
	const out = [];
	const [zone, ...entries] = (() => {
		const { children } = parse(text);
		return [children.find((child) => child.name === "Zone"), ...children.filter((child) => child.name === "KeyDigest")];
	})();
	if (zone.text.trim() !== ".") return out;
	for (const { attributes, children } of entries) {
		const field = fields(children);
		const from = moment(attributes.get("validFrom"));
		const until = attributes.has("validUntil") ? moment(attributes.get("validUntil")) : Infinity;
		if (at < from || at >= until) continue;
		const record = dsOf(".", `${field.KeyTag} ${field.Algorithm} ${field.DigestType} ${field.Digest}`);
		if (record === null) continue;
		const whole = field.PublicKey === undefined ? record : ofKey(record, field);
		if (whole !== null) out.push(whole);
	}
	return out;
}
