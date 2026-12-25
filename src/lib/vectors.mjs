/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: src/lib/vectors.mjs
 *	@Date: 2026-12-23T21:20:20-08:00 (1798089620)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-23T21:20:20-08:00 (1798089620)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview One published signature for each algorithm we check, as the RFCs print them (their names and addresses
 * are the RFCs' own). keys.prove() runs each through the real check. The signatures printed in RFC 8080 section 6 are
 * wrong; these are the ones of its verified erratum 4935.
 */

/** @returns {Uint8Array} */
const octets = (base64) => new Uint8Array(Buffer.from(base64, "base64"));

const record = (name, type, data) => ({ name, type, class: 1, ttl: 3600, data });

export const vectors = Object.freeze([
	{
		// RFC 5702 section 6.1
		algorithm: 8,
		zone: "example.net.",
		key: record("example.net.", 48, { flags: 256, protocol: 3, algorithm: 8, publicKey: octets("AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36BponcwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=") }),
		records: [record("www.example.net.", 1, { address: "192.0.2.91" })],
		signature: record("www.example.net.", 46, {
			typeCovered: 1,
			algorithm: 8,
			labels: 3,
			originalTtl: 3600,
			expiration: 1893456000,
			inception: 946684800,
			keyTag: 9033,
			signerName: "example.net.",
			signature: octets("kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==")
		})
	},
	{
		// RFC 5702 section 6.2
		algorithm: 10,
		zone: "example.net.",
		key: record("example.net.", 48, { flags: 256, protocol: 3, algorithm: 10, publicKey: octets("AwEAAdHoNTOW+et86KuJOWRDp1pndvwb6Y83nSVXXyLA3DLroROUkN6X0O6pnWnjJQujX/AyhqFDxj13tOnD9u/1kTg7cV6rklMrZDtJCQ5PCl/D7QNPsgVsMu1J2Q8gpMpztNFLpPBz1bWXjDtaR7ZQBlZ3PFY12ZTSncorffcGmhOL") }),
		records: [record("www.example.net.", 1, { address: "192.0.2.91" })],
		signature: record("www.example.net.", 46, {
			typeCovered: 1,
			algorithm: 10,
			labels: 3,
			originalTtl: 3600,
			expiration: 1893456000,
			inception: 946684800,
			keyTag: 3740,
			signerName: "example.net.",
			signature: octets("tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=")
		})
	},
	{
		// RFC 6605 section 6.1
		algorithm: 13,
		zone: "example.net.",
		key: record("example.net.", 48, { flags: 257, protocol: 3, algorithm: 13, publicKey: octets("GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==") }),
		records: [record("www.example.net.", 1, { address: "192.0.2.1" })],
		signature: record("www.example.net.", 46, {
			typeCovered: 1,
			algorithm: 13,
			labels: 3,
			originalTtl: 3600,
			expiration: 1284026679,
			inception: 1281607479,
			keyTag: 55648,
			signerName: "example.net.",
			signature: octets("qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==")
		})
	},
	{
		// RFC 6605 section 6.2
		algorithm: 14,
		zone: "example.net.",
		key: record("example.net.", 48, { flags: 257, protocol: 3, algorithm: 14, publicKey: octets("xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40") }),
		records: [record("www.example.net.", 1, { address: "192.0.2.1" })],
		signature: record("www.example.net.", 46, {
			typeCovered: 1,
			algorithm: 14,
			labels: 3,
			originalTtl: 3600,
			expiration: 1284027625,
			inception: 1281608425,
			keyTag: 10771,
			signerName: "example.net.",
			signature: octets("/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm")
		})
	},
	{
		// RFC 8080 section 6.1 as verified erratum 4935 corrects it
		algorithm: 15,
		zone: "example.com.",
		key: record("example.com.", 48, { flags: 257, protocol: 3, algorithm: 15, publicKey: octets("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=") }),
		records: [record("example.com.", 15, { preference: 10, exchange: "mail.example.com." })],
		signature: record("example.com.", 46, {
			typeCovered: 15,
			algorithm: 15,
			labels: 2,
			originalTtl: 3600,
			expiration: 1440021600,
			inception: 1438207200,
			keyTag: 3613,
			signerName: "example.com.",
			signature: octets("oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==")
		})
	},
	{
		// RFC 8080 section 6.2 as verified erratum 4935 corrects it
		algorithm: 16,
		zone: "example.com.",
		key: record("example.com.", 48, { flags: 257, protocol: 3, algorithm: 16, publicKey: octets("3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA") }),
		records: [record("example.com.", 15, { preference: 10, exchange: "mail.example.com." })],
		signature: record("example.com.", 46, {
			typeCovered: 15,
			algorithm: 16,
			labels: 2,
			originalTtl: 3600,
			expiration: 1440021600,
			inception: 1438207200,
			keyTag: 9713,
			signerName: "example.com.",
			signature: octets("3cPAHkmlnxcDHMyg7vFC34l0blBhuG1qpwLmjInI8w1CMB29FkEAIJUA0amxWndkmnBZ6SKiwZSAxGILn/NBtOXft0+Gj7FSvOKxE/07+4RQvE581N3Aj/JtIyaiYVdnYtyMWbSNyGEY2213WKsJlwEA")
		})
	}
]);
