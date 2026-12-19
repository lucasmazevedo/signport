import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { FileText } from "lucide-react";
import { describe, expect, it, vi } from "vitest";
import { t } from "@/i18n/pt-BR";
import { Alert } from "@/ui/alert";
import { Button } from "@/ui/button";
import { DevBanner } from "@/ui/dev-banner";
import { EmptyState } from "@/ui/empty-state";
import { Field } from "@/ui/field";

describe("Field", () => {
  it("links the label, the hint and the error to the input", () => {
    render(<Field label="E-mail" hint="dica" error="inválido" />);
    const input = screen.getByLabelText("E-mail");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(input).toHaveAccessibleDescription("inválido");
    expect(screen.queryByText("dica")).toBeNull();
  });

  it("shows the hint when there is no error", () => {
    render(<Field label="Senha" hint="Use pelo menos 12 caracteres." />);
    expect(screen.getByLabelText("Senha")).toHaveAccessibleDescription("Use pelo menos 12 caracteres.");
  });
});

describe("Button", () => {
  it("is a real button, not submitting by default, and keyboard operable", async () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Ir</Button>);
    const button = screen.getByRole("button", { name: "Ir" });
    expect(button).toHaveAttribute("type", "button");
    button.focus();
    await userEvent.keyboard("{Enter}");
    expect(onClick).toHaveBeenCalledOnce();
  });

  it("does not fire when disabled", async () => {
    const onClick = vi.fn();
    render(
      <Button disabled onClick={onClick}>
        Ir
      </Button>,
    );
    await userEvent.click(screen.getByRole("button"));
    expect(onClick).not.toHaveBeenCalled();
  });
});

describe("states", () => {
  it("announces errors as alerts and successes as status", () => {
    render(
      <>
        <Alert tone="danger">falhou</Alert>
        <Alert tone="success">feito</Alert>
      </>,
    );
    expect(screen.getByRole("alert")).toHaveTextContent("falhou");
    expect(screen.getByRole("status")).toHaveTextContent("feito");
  });

  it("an empty state says the feature is not available, not that it is empty by chance", () => {
    render(
      <EmptyState icon={FileText} title={t.home.emptyTitle} body={t.home.emptyBody} status={t.home.emptyStatus} />,
    );
    expect(screen.getByText(t.home.emptyStatus)).toBeInTheDocument();
  });

  it("the development notice is always visible text", () => {
    render(<DevBanner />);
    expect(screen.getByRole("note")).toHaveTextContent(t.common.development);
  });
});
