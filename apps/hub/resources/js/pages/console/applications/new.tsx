import { Link, useForm } from "@inertiajs/react";
import { t } from "@/i18n/pt-BR";
import { ConsoleLayout } from "@/layouts/console-layout";
import { useBase } from "@/lib/paths";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";

export default function NewApplication({ errors = {}, maxUrls }: { errors?: Record<string, string>; maxUrls: number }) {
  const base = useBase();
  const form = useForm({ name: "", description: "", return_urls: "" });
  const a = t.console.apps;
  return (
    <ConsoleLayout title={a.new}>
      <Link href={`${base}/applications`} className="text-sm font-medium text-brand hover:underline">
        {a.back}
      </Link>
      <h1 className="mb-8 mt-3 text-2xl font-semibold tracking-tight">{a.new}</h1>
      <p className="mb-6 max-w-xl rounded-control bg-notice-soft px-3.5 py-3 text-sm text-notice">
        {t.console.sandboxNote}
      </p>
      <form
        className="max-w-xl space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          form.post(`${base}/applications`);
        }}
      >
        <Field
          label={a.name}
          hint={a.nameHint}
          required
          maxLength={80}
          error={errors.name}
          value={form.data.name}
          onChange={(e) => form.setData("name", e.target.value)}
        />
        <Field
          label={a.description}
          hint={a.descriptionHint}
          maxLength={200}
          error={errors.description}
          value={form.data.description}
          onChange={(e) => form.setData("description", e.target.value)}
        />
        <div className="space-y-1.5">
          <label htmlFor="return-urls" className="block text-sm font-medium">
            {a.returnUrls}
          </label>
          <textarea
            id="return-urls"
            rows={4}
            spellCheck={false}
            aria-invalid={errors.return_urls ? true : undefined}
            aria-describedby="return-urls-hint"
            className="block w-full rounded-control border border-line-strong bg-surface px-3 py-2 font-mono text-sm"
            placeholder="Um endereço por linha"
            value={form.data.return_urls}
            onChange={(e) => form.setData("return_urls", e.target.value)}
          />
          <p id="return-urls-hint" className={errors.return_urls ? "text-sm text-danger" : "text-sm text-ink-muted"}>
            {errors.return_urls ?? `${a.returnUrlsHint} (máx. ${maxUrls})`}
          </p>
        </div>
        <div className="flex gap-3">
          <Button type="submit" disabled={form.processing}>
            {form.processing ? a.creating : a.create}
          </Button>
          <Button asChild variant="ghost">
            <Link href={`${base}/applications`}>{t.common.cancel}</Link>
          </Button>
        </div>
      </form>
    </ConsoleLayout>
  );
}
