import { createInertiaApp } from "@inertiajs/react";
import { createRoot } from "react-dom/client";
import "../css/app.css";

// Pages are bundled with the app: the CSP allows no script from anywhere else and no dynamic evaluation.
const pages = import.meta.glob("./pages/**/*.tsx", { eager: true }) as Record<string, { default: unknown }>;

createInertiaApp({
  resolve: (name) => {
    const page = pages[`./pages/${name}.tsx`];
    if (!page) throw new Error(`Unknown page: ${name}`);
    return page.default as never;
  },
  setup({ el, App, props }) {
    createRoot(el).render(<App {...props} />);
  },
  // The progress bar injects an inline <style>, which the CSP refuses.
  progress: false,
});
