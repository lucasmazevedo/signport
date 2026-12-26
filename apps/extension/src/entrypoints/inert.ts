// SPDX-License-Identifier: GPL-3.0-or-later
// The content script that the worker registers for an approved origin (plan P3 §4). In this stage it is INERT: it
// runs in the isolated world of the page, registers no listener, sends no message, reads nothing and answers nobody.
// A page can learn nothing from it. Page operations, and the checks that they need, come with P3-D4.

import { defineUnlistedScript } from "wxt/utils/define-unlisted-script";

export default defineUnlistedScript(() => {});
