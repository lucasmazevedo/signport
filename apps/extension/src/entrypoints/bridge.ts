// SPDX-License-Identifier: GPL-3.0-or-later
// The content script that the worker registers for an approved origin (plan P3 §4, §5): a carrier and nothing else.
// It takes a request that this very document posted, hands it to the worker on a port of its own, and posts the one
// answer back to the exact origin. It decides nothing, reads nothing of the page and keeps nothing.

import { browser } from "wxt/browser";
import { defineUnlistedScript } from "wxt/utils/define-unlisted-script";
import { carry } from "../lib/carrier";
import { BRIDGE_PORT } from "../lib/config";

export default defineUnlistedScript(() => {
  carry(window, () => browser.runtime.connect({ name: BRIDGE_PORT }));
});
