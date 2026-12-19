import { useState } from "react";

/** The token of an e-mail link: from the URL fragment on arrival, or from the server when it shows the form again. */
export function useFragmentToken(fromServer: string): string {
  const [token] = useState(() => fromServer || (new URLSearchParams(window.location.hash.slice(1)).get("token") ?? ""));
  return token;
}
