import { createInertiaApp } from "@inertiajs/react";
import { createRoot } from "react-dom/client";
import "../css/app.css";

// One chunk per page, fetched from this origin only (CSP script-src 'self'), so a visitor of the sign-in page does not
// download the signed-in shell.
const pages = import.meta.glob<{ default: unknown }>("./pages/**/*.tsx");

createInertiaApp({
  resolve: async (name) => {
    const page = pages[`./pages/${name}.tsx`];
    if (!page) throw new Error(`Unknown page: ${name}`);
    return (await page()).default as never;
  },
  setup({ el, App, props }) {
    createRoot(el).render(<App {...props} />);
  },
  // The progress bar injects an inline <style>, which the CSP refuses.
  progress: false,
});
