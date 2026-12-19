// The Console's one way to call its own JSON endpoints (credential creation and rotation). The answer carries a secret
// that must not enter Inertia's page props, which the browser keeps in its history, so these calls do not go through
// the router. The CSRF token is the one the server already put in a cookie readable by this page.
export type JsonResult<T> =
  | { status: "ok"; data: T }
  | { status: "invalid"; errors: Record<string, string> }
  | { status: "expired" }
  | { status: "limited" }
  | { status: "failed" };

function csrfToken(): string {
  for (const part of document.cookie.split("; ")) {
    if (part.startsWith("XSRF-TOKEN=")) return decodeURIComponent(part.slice("XSRF-TOKEN=".length));
  }
  return "";
}

export async function postJson<T>(url: string, body: Record<string, unknown>): Promise<JsonResult<T>> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json", "X-XSRF-TOKEN": csrfToken() },
      body: JSON.stringify(body),
      credentials: "same-origin",
      // A signed-out session answers with a redirect to the sign-in page, never with data.
      redirect: "manual",
      cache: "no-store",
    });
  } catch {
    return { status: "failed" };
  }
  if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400))
    return { status: "expired" };
  let payload: unknown = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  if (response.ok) return { status: "ok", data: payload as T };
  if (response.status === 401 || response.status === 419) return { status: "expired" };
  if (response.status === 429) return { status: "limited" };
  const errors = (payload as { errors?: Record<string, string> } | null)?.errors;
  if ((response.status === 422 || response.status === 409) && errors) return { status: "invalid", errors };
  return { status: "failed" };
}
