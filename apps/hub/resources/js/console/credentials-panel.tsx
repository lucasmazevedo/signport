import { router } from "@inertiajs/react";
import { KeyRound, RefreshCw } from "lucide-react";
import { useId, useState } from "react";
import { formatDate } from "@/console/format";
import { type JsonResult, postJson } from "@/console/json-post";
import { SecretReveal } from "@/console/secret-reveal";
import type { Credential } from "@/console/types";
import { t } from "@/i18n/pt-BR";
import { cn } from "@/lib/cn";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { EmptyState } from "@/ui/empty-state";
import { Field } from "@/ui/field";

type Issued = { credential: Credential; token: string };
const EXPIRY = [null, 30, 90, 180, 365] as const;

const stateStyle: Record<Credential["state"], string> = {
  active: "bg-success-soft text-success",
  expired: "bg-notice-soft text-notice",
  revoked: "bg-danger-soft text-danger",
};

/** Credentials of one application: list, create, rotate, revoke. The secret of a new one is held here, in memory only. */
export function CredentialsPanel({
  base,
  applicationId,
  credentials,
  scopes,
  usableLimit,
  disabled,
}: {
  base: string;
  applicationId: string;
  credentials: Credential[];
  scopes: string[];
  usableLimit: number;
  disabled: boolean;
}) {
  const url = `${base}/applications/${applicationId}/credentials`;
  const [secret, setSecret] = useState<{ token: string; label: string } | null>(null);
  const [label, setLabel] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [days, setDays] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const usable = credentials.filter((c) => c.state === "active").length;
  const full = usable >= usableLimit;
  const formId = useId();

  function settle(result: JsonResult<Issued>, reset: boolean) {
    setBusy(false);
    if (result.status === "ok") {
      setSecret({ token: result.data.token, label: result.data.credential.label });
      setErrors({});
      setMessage(null);
      if (reset) {
        setLabel("");
        setChosen([]);
        setDays("");
      }
      router.reload({ only: ["credentials", "application"] });
    } else if (result.status === "invalid") {
      setErrors(result.errors);
    } else if (result.status === "expired") {
      window.location.assign(`${base}/entrar`);
    } else if (result.status === "limited") {
      setMessage(t.errors.tooMany);
    } else {
      setMessage(t.console.creds.error);
    }
  }

  async function create() {
    setBusy(true);
    setMessage(null);
    setErrors({});
    settle(
      await postJson<Issued>(url, { label, scopes: chosen, expires_in_days: days === "" ? null : Number(days) }),
      true,
    );
  }

  async function rotate(id: string) {
    setBusy(true);
    setMessage(null);
    setErrors({});
    settle(await postJson<Issued>(`${url}/${id}/rotate`, { expires_in_days: null }), false);
  }

  function revoke(id: string) {
    setConfirming(null);
    router.post(`${url}/${id}/revoke`);
  }

  return (
    <section aria-labelledby="credenciais" className="space-y-5">
      <div>
        <h2 id="credenciais" className="text-lg font-semibold">
          {t.console.creds.title}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-ink-muted">{t.console.creds.body}</p>
      </div>

      {secret ? <SecretReveal token={secret.token} label={secret.label} onDone={() => setSecret(null)} /> : null}
      {message ? <Alert tone="danger">{message}</Alert> : null}
      {errors.credentials ? <Alert tone="danger">{errors.credentials}</Alert> : null}

      {credentials.length === 0 ? (
        <EmptyState icon={KeyRound} title={t.console.creds.title} body={t.console.creds.empty} />
      ) : (
        <div className="overflow-x-auto rounded-panel border border-line bg-surface">
          {/* Below md each row is a block of its own, so that every action stays on screen. */}
          <table className="w-full text-left text-sm max-md:block md:min-w-[40rem]">
            <caption className="sr-only">{t.console.creds.title}</caption>
            <thead className="border-b border-line text-xs uppercase tracking-wide text-ink-muted max-md:sr-only">
              <tr>
                <th scope="col" className="px-4 py-3 font-medium">
                  {t.console.creds.columns.name}
                </th>
                <th scope="col" className="px-4 py-3 font-medium">
                  {t.console.creds.columns.scopes}
                </th>
                <th scope="col" className="px-4 py-3 font-medium">
                  {t.console.creds.columns.state}
                </th>
                <th scope="col" className="px-4 py-3 font-medium">
                  {t.console.creds.columns.lastUse}
                </th>
                <th scope="col" className="px-4 py-3 text-right font-medium">
                  {t.console.creds.columns.actions}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line max-md:block">
              {credentials.map((c) => (
                <tr key={c.id} className="align-top max-md:block max-md:py-2">
                  <td className="px-4 py-3 max-md:block max-md:py-1">
                    <p className="font-medium">{c.label}</p>
                    <p className="mt-0.5 font-mono text-xs text-ink-muted">{c.public_id}</p>
                  </td>
                  <td className="px-4 py-3 text-ink-muted max-md:block max-md:py-1">
                    {c.scopes.map((s) => t.console.creds.scope[s]?.label ?? s).join(", ")}
                  </td>
                  <td className="px-4 py-3 max-md:block max-md:py-1">
                    <span className={cn("rounded-full px-2.5 py-0.5 text-xs font-medium", stateStyle[c.state])}>
                      {t.console.creds.state[c.state]}
                    </span>
                    {c.expires_at && c.state === "active" ? (
                      <p className="mt-1 text-xs text-ink-muted">{t.console.creds.expires(formatDate(c.expires_at))}</p>
                    ) : null}
                  </td>
                  <td className="px-4 py-3 text-ink-muted max-md:block max-md:py-1">
                    <span className="md:hidden">{t.console.creds.columns.lastUse}: </span>
                    {c.last_used_at ? formatDate(c.last_used_at) : t.console.creds.neverUsed}
                  </td>
                  <td className="px-4 py-3 max-md:block max-md:py-1">
                    {c.state === "active" && !disabled ? (
                      confirming === c.id ? (
                        <div
                          role="alertdialog"
                          aria-labelledby={`rev-${c.id}`}
                          className="ml-auto max-w-xs space-y-2 rounded-control border border-danger/30 bg-danger-soft p-3"
                        >
                          <p id={`rev-${c.id}`} className="font-medium">
                            {t.console.creds.revokeTitle}
                          </p>
                          <p className="text-xs text-ink-muted">{t.console.creds.revokeBody}</p>
                          <div className="flex gap-2">
                            {/* biome-ignore lint/a11y/noAutofocus: the confirmation opens on the safe choice */}
                            <Button autoFocus variant="secondary" onClick={() => setConfirming(null)}>
                              {t.console.creds.keep}
                            </Button>
                            <Button variant="danger" onClick={() => revoke(c.id)}>
                              {t.console.creds.revokeConfirm}
                            </Button>
                          </div>
                        </div>
                      ) : (
                        <div className="flex flex-wrap justify-end gap-2 max-md:justify-start">
                          <Button
                            variant="secondary"
                            disabled={busy || full}
                            title={full ? t.console.creds.limit : t.console.creds.rotateHint}
                            onClick={() => rotate(c.id)}
                          >
                            <RefreshCw aria-hidden className="size-4" />
                            {t.console.creds.rotate}
                          </Button>
                          <Button variant="danger" onClick={() => setConfirming(c.id)}>
                            {t.console.creds.revoke}
                          </Button>
                        </div>
                      )
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {disabled ? null : (
        <form
          id={formId}
          className="max-w-xl space-y-5 rounded-panel border border-line bg-surface p-5"
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          <h3 className="text-base font-semibold">{t.console.creds.create}</h3>
          <Field
            label={t.console.creds.label}
            hint={t.console.creds.labelHint}
            required
            maxLength={80}
            error={errors.label}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
          />
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">{t.console.creds.scopes}</legend>
            <p className="text-sm text-ink-muted">{t.console.creds.scopesHint}</p>
            {scopes.map((scope) => {
              const text = t.console.creds.scope[scope];
              const id = `${formId}-${scope}`;
              return (
                <div key={scope} className="flex items-start gap-2.5 py-1">
                  <input
                    id={id}
                    type="checkbox"
                    className="mt-1 size-4 accent-brand"
                    checked={chosen.includes(scope)}
                    onChange={(e) =>
                      setChosen(e.target.checked ? [...chosen, scope] : chosen.filter((s) => s !== scope))
                    }
                  />
                  <label htmlFor={id} className="text-sm">
                    <span className="font-medium">{text?.label ?? scope}</span>
                    <span className="block text-ink-muted">{text?.hint}</span>
                    <code className="text-xs text-ink-faint">{scope}</code>
                  </label>
                </div>
              );
            })}
            {errors.scopes ? <p className="text-sm text-danger">{errors.scopes}</p> : null}
          </fieldset>
          <div className="space-y-1.5">
            <label htmlFor={`${formId}-days`} className="block text-sm font-medium">
              {t.console.creds.expiry}
            </label>
            <select
              id={`${formId}-days`}
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className="block h-10 w-full rounded-control border border-line-strong bg-surface px-3"
            >
              {EXPIRY.map((d) => (
                <option key={String(d)} value={d === null ? "" : String(d)}>
                  {d === null ? t.console.creds.expiryNone : t.console.creds.expiryDays(d)}
                </option>
              ))}
            </select>
            {errors.expires_in_days ? <p className="text-sm text-danger">{errors.expires_in_days}</p> : null}
          </div>
          {full ? <Alert tone="notice">{t.console.creds.limit}</Alert> : null}
          <Button type="submit" disabled={busy || full || label.trim() === "" || chosen.length === 0}>
            {busy ? t.console.creds.creating : t.console.creds.create}
          </Button>
        </form>
      )}
    </section>
  );
}
