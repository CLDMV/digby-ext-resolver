/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/iana.mjs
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
 * @fileoverview IANA's file for the rows, written by hand in the form of RFC 9718, with keys made by sign.mjs.
 */

const base64 = (octets) => Buffer.from(octets).toString("base64");

/** One `KeyDigest`. `key` puts the key in too, `wrong` another digest. */
export function entry(signer, { from = "2024-07-18T00:00:00+00:00", until, digest = 2, key = false, wrong = false, algorithm } = {}) {
	const { data } = signer.ds(digest);
	let hex = Buffer.from(data.digest).toString("hex").toUpperCase();
	if (wrong) hex = (hex.startsWith("0") ? "1" : "0") + hex.slice(1);
	const { publicKey, flags } = signer.key.data;
	return [
		`<KeyDigest id="K" validFrom="${from}"${until === undefined ? "" : ` validUntil="${until}"`}>`,
		`<KeyTag>${data.keyTag}</KeyTag>`,
		`<Algorithm>${algorithm ?? data.algorithm}</Algorithm>`,
		`<DigestType>${data.digestType}</DigestType>`,
		`<Digest>${hex}</Digest>`,
		key ? `<PublicKey>${base64(publicKey)}</PublicKey>\n<Flags>${flags}</Flags>` : "",
		"</KeyDigest>"
	].join("\n");
}

export const document = (...entries) =>
	[
		'<?xml version="1.0" encoding="UTF-8"?>',
		'<TrustAnchor id="A" source="https://example.com/a.xml">',
		"<Zone>.</Zone>",
		...entries,
		"</TrustAnchor>",
		""
	].join("\n");
