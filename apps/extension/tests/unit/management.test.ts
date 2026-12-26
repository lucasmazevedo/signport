// SPDX-License-Identifier: GPL-3.0-or-later
// Who may ask the worker to approve, revoke or check a site (plan P3 §5, "Extension-internal senders"): the options page
// of this extension, in its top frame, as the browser reports it. Nothing else is answered, and nothing is read from the
// message beyond a type and one text.
import { describe, expect, it } from "vitest";
import { managementOperation, type Own, type Sender } from "../../src/lib/internal";

const own: Own = {
  id: "abcdefghijklmnopabcdefghijklmnop",
  popupUrl: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
  optionsUrl: "chrome-extension://abcdefghijklmnopabcdefghijklmnop/options.html",
  origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
};
const page: Sender = { id: own.id, url: own.optionsUrl, origin: own.origin, frameId: 0 };

describe("requests of the options page", () => {
  it.each([
    [{ type: "host" }, { type: "host" }],
    [{ type: "list" }, { type: "list" }],
    [
      { type: "check", origin: "https://a.example.invalid" },
      { type: "check", origin: "https://a.example.invalid" },
    ],
    [
      { type: "approve", origin: "https://a.example.invalid" },
      { type: "approve", origin: "https://a.example.invalid" },
    ],
    [
      { type: "revoke", origin: "https://a.example.invalid" },
      { type: "revoke", origin: "https://a.example.invalid" },
    ],
  ])("accepts %j from the options page", (message, expected) => {
    expect(managementOperation(message, page, own)).toEqual(expected);
  });

  it.each([
    ["another extension", { ...page, id: "ponmlkjihgfedcbaponmlkjihgfedcba" }],
    [
      "a page of the web",
      { id: undefined, url: "https://a.example.invalid/", origin: "https://a.example.invalid", frameId: 0 },
    ],
    [
      "a content script of an approved site",
      { id: own.id, url: "https://a.example.invalid/", origin: "https://a.example.invalid", frameId: 0 },
    ],
    ["the popup", { ...page, url: own.popupUrl }],
    ["the options page with a query", { ...page, url: `${own.optionsUrl}?x=1` }],
    ["the options page with a fragment", { ...page, url: `${own.optionsUrl}#x` }],
    ["a frame inside the options page", { ...page, frameId: 3 }],
    ["a sender without a frame", { id: own.id, url: own.optionsUrl, origin: own.origin }],
    ["a sender with another origin", { ...page, origin: "https://a.example.invalid" }],
    ["a sender without an origin", { id: own.id, url: own.optionsUrl, frameId: 0 }],
    ["a sender with nothing", {}],
  ])("ignores a request from %s", (_name, sender) => {
    expect(managementOperation({ type: "approve", origin: "https://a.example.invalid" }, sender, own)).toBeNull();
    expect(managementOperation({ type: "list" }, sender, own)).toBeNull();
  });

  it("answers nobody if the worker does not know its own options page", () => {
    expect(managementOperation({ type: "list" }, page, { id: own.id, popupUrl: own.popupUrl })).toBeNull();
  });

  it.each([
    ["an unknown type", { type: "enroll", origin: "https://a.example.invalid" }],
    ["a trust enrollment under another name", { type: "trust", action: "add", origin: "https://a.example.invalid" }],
    ["an extra member", { type: "list", origin: "https://a.example.invalid" }],
    ["an extra member on approve", { type: "approve", origin: "https://a.example.invalid", instanceId: "x" }],
    ["a member that carries the instance", { type: "revoke", origin: "https://a.example.invalid", instanceId: "x" }],
    ["a missing origin", { type: "approve" }],
    ["an origin that is not text", { type: "check", origin: 7 }],
    ["an origin that is an object", { type: "check", origin: { href: "https://a.example.invalid" } }],
    ["an origin that is too long", { type: "check", origin: `https://${"a".repeat(600)}.example` }],
    ["no type", { origin: "https://a.example.invalid" }],
    ["a type that is not text", { type: 1 }],
    ["a list", ["list"]],
    ["text", "list"],
    ["null", null],
    ["nothing", undefined],
  ])("ignores %s", (_name, message) => {
    expect(managementOperation(message, page, own)).toBeNull();
  });
});
