// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Lucas Azevedo

/** A full navigation, for the server-rendered pages outside the single-page app. */
export function openPage(path: string): void {
  window.location.assign(path);
}
