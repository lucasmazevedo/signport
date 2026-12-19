import { Link } from "@inertiajs/react";
import type { ReactNode } from "react";

type Props = { href: string; external?: boolean; className?: string; children: ReactNode };

/** A link inside the surface goes through Inertia; one to another surface (another origin) is a normal navigation. */
export function SurfaceLink({ external = false, href, children, ...rest }: Props) {
  if (external) {
    return (
      <a href={href} {...rest}>
        {children}
      </a>
    );
  }
  return (
    <Link href={href} {...rest}>
      {children}
    </Link>
  );
}
