/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/shape.mjs
 *	@Date: 2026-12-25T09:34:00-08:00 (1798220040)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T09:34:00-08:00 (1798220040)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The engine's checks of what the resolver gives, copied as they are from digby-ext-server at commit
 * 8c1f631d2ba743ea901e5544a372933a2e2144dd: `fold`, `ancestors`, `signed`, `chained` and `wellFormed` from
 * `src/lib/engine/miss.mjs`, `showsSigned` from `src/lib/engine/answer.mjs`. Only the constants above them are written here. The proof
 * run compares each function line by line with the package beside this one.
 */

const TYPE_CNAME = 5;
const TYPE_SOA = 6;
const TYPE_DNAME = 39;
const TYPE_DS = 43;
const TYPE_RRSIG = 46;
const TYPE_ANY = 255;
const NOERROR = 0;

function fold(name) {
	return name.toLowerCase();
}

function ancestors(names) {
	const above = new Set();
	for (const name of names) {
		if (name === ".") continue;
		above.add(".");
		for (let i = 0; i < name.length - 1; i++) {
			if (name[i] === "\\") i++; // an escaped character ends no label; of a `\DDD` the two digits that follow aren't dots either
			else if (name[i] === ".") above.add(name.slice(i + 1));
		}
	}
	return above;
}

function signed(answers, chain, end, type) {
	const above = new Set();
	const over = answers.some((record) => record.type === TYPE_DNAME) ? ancestors(chain) : above;
	for (const record of answers) {
		if (record.type !== TYPE_DNAME) continue;
		const owner = fold(record.name);
		if ((type === TYPE_DNAME && owner === end) || over.has(owner)) above.add(owner);
		else return false;
	}
	return answers.every((record) => record.type !== TYPE_RRSIG || chain.has(fold(record.name)) || above.has(fold(record.name)));
}

function chained(answers, name, next, type) {
	let current = fold(name);
	const seen = new Set([current]);
	let links = 0;
	for (const record of answers) {
		if (typeof record.name !== "string") return false;
		if (record.type !== TYPE_CNAME) continue;
		if (fold(record.name) !== current) return false;
		const target = fold(record.data.target);
		if (seen.has(target)) return false;
		seen.add(target);
		current = target;
		links++;
	}
	if (next !== null && next !== undefined) {
		if (typeof next !== "string" || links === 0 || fold(next) !== current) return false;
		// a part that goes on holds only the chain and its signatures (section 3.3)
		return answers.every((record) => record.type === TYPE_CNAME || record.type === TYPE_RRSIG || record.type === TYPE_DNAME) && signed(answers, seen, current, type);
	}
	for (const record of answers) {
		if (record.type === TYPE_CNAME || record.type === TYPE_RRSIG || record.type === TYPE_DNAME) continue;
		if (fold(record.name) !== current) return false;
	}
	return signed(answers, seen, current, type);
}

function wellFormed(answer, question) {
	if (answer === null || typeof answer !== "object") return false;
	const { rcode, answers, authorities, next } = answer;
	if (!Number.isInteger(rcode) || rcode < 0 || rcode > 4095) return false;
	if (!Array.isArray(answers) || !Array.isArray(authorities)) return false;
	for (const list of [answers, authorities]) {
		for (const record of list) {
			if (record === null || typeof record !== "object" || !Number.isInteger(record.type)) return false;
			if (!Number.isFinite(record.ttl) || record.ttl < 0) return false;
			if (record.type === TYPE_SOA) {
				const minimum = record.data?.minimum;
				if (!Number.isFinite(minimum) || minimum < 0) return false;
			}
			if (record.type === TYPE_CNAME) {
				if (record.data === null || typeof record.data !== "object" || typeof record.data.target !== "string") return false;
			}
		}
	}
	// an error reply is a failure whatever its records say, so a badly ordered chain in one is no fault
	if (rcode !== 0 && rcode !== 3) return true;
	if (question.type !== TYPE_CNAME && question.type !== TYPE_ANY) return chained(answers, question.name, next, question.type);
	// a CNAME or ANY question is about the records at the name itself: nothing is followed, so there is no next and nothing else is owned
	if (next !== null && next !== undefined) return false;
	// still nothing is followed, but the DNAME a made-up CNAME came from, and its RRSIG, are sent beside it (RFC 6672 section 3.2): a
	// DNAME at a strict ancestor of the name asked, and an RRSIG over type DNAME at such an owner, with the CNAME at the name itself
	const own = fold(question.name);
	const over = ancestors([own]);
	const above = new Set();
	let alias = false;
	for (const record of answers) {
		if (typeof record.name !== "string") return false;
		const owner = fold(record.name);
		if (owner === own) alias ||= record.type === TYPE_CNAME;
		else if (record.type === TYPE_DNAME && over.has(owner)) above.add(owner);
	}
	if (above.size > 0 && !alias) return false;
	return answers.every((record) => {
		const owner = fold(record.name);
		if (owner === own) return true;
		return above.has(owner) && (record.type === TYPE_DNAME || (record.type === TYPE_RRSIG && record.data?.typeCovered === TYPE_DNAME));
	});
}

function showsSigned(part, zone) {
	if (part.rcode !== NOERROR || part.answers.some((record) => record.type === TYPE_DS)) return false;
	return part.authorities.some((record) => record.type === TYPE_RRSIG && typeof record.data?.signerName === "string" && fold(record.data.signerName) === zone);
}

export { fold, showsSigned, wellFormed };
