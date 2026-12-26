/**
 *
 *	@Project: @cldmv/digby-ext-resolver
 *	@Filename: tests/helpers/proving.mjs
 *	@Date: 2026-12-25T12:00:00-08:00 (1798228800)
 *	@Author: Nate Corcoran <CLDMV>
 *	@Email: <Shinrai@users.noreply.github.com>
 *	-----
 *	@Last modified by: Nate Corcoran <CLDMV> (Shinrai@users.noreply.github.com)
 *	@Last modified time: 2026-12-25T12:00:00-08:00 (1798228800)
 *	-----
 *	@Copyright: Copyright (c) 2013-2026 Catalyzed Motivation Inc. All rights reserved.
 *
 */

/**
 * @fileoverview The proof memory as the worlds of trusting.mjs and owned.mjs take it: they call it with their own clock.
 */

import { createDenial } from "../../src/lib/denial.mjs";
import { createProofs } from "../../src/lib/proof.mjs";

export const proofs = (clock) => createProofs({ clock, size: 1_000_000, denial: createDenial() });
