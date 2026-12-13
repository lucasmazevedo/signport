// SPDX-License-Identifier: GPL-3.0-or-later
// Test driver of plan P2 D7, not the SignPort extension: no page bridge, no content script, no web origin.
const HOST = "org.signport.hardwareacceptance";

chrome.action.onClicked.addListener(() => chrome.tabs.create({ url: "page.html" }));

// A call from the worker gives the host no parent window (--parent-window=0); from the page it gives one.
chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id) {
    return false;
  }
  chrome.runtime.sendNativeMessage(HOST, message, (response) =>
    reply(response ?? { failed: chrome.runtime.lastError?.message }),
  );
  return true;
});
