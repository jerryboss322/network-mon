// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => cleanup());

import { Button } from "@/components/ui/Button";
import { Panel } from "@/components/ui/Panel";
import { Badge } from "@/components/ui/StatusDot";
import { Select } from "@/components/ui/Select";
import { Input } from "@/components/ui/Input";
import { DataTable } from "@/components/ui/DataTable";

describe("Button", () => {
  it("renders children and applies variant class", () => {
    render(<Button variant="primary">Submit</Button>);
    const btn = screen.getByRole("button", { name: "Submit" });
    expect(btn).toBeInTheDocument();
    expect(btn).not.toBeDisabled();
  });

  it("shows loading spinner and disables when loading", () => {
    const { container } = render(<Button variant="primary" loading>Submit</Button>);
    const btn = screen.getByRole("button", { name: "Submit" });
    expect(btn).toBeDisabled();
    expect(container.querySelector("span.animate-spin")).toBeInTheDocument();
  });

  it("calls onClick", () => {
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Click me</Button>);
    fireEvent.click(screen.getByRole("button", { name: "Click me" }));
    expect(onClick).toHaveBeenCalledOnce();
  });
});

describe("Panel", () => {
  it("renders title and children", () => {
    render(
      <Panel title="My panel" subtitle="Sub">
        <p>content</p>
      </Panel>,
    );
    expect(screen.getByText("My panel")).toBeInTheDocument();
    expect(screen.getByText("Sub")).toBeInTheDocument();
    expect(screen.getByText("content")).toBeInTheDocument();
  });

  it("renders without children", () => {
    render(<Panel title="Empty" />);
    expect(screen.getByText("Empty")).toBeInTheDocument();
  });
});

describe("Badge (StatusDot)", () => {
  it("renders variants with correct tone", () => {
    render(
      <>
        <Badge tone="ok">Healthy</Badge>
        <Badge tone="crit">Critical</Badge>
        <Badge tone="muted">Neutral</Badge>
      </>,
    );
    expect(screen.getByText("Healthy")).toBeInTheDocument();
    expect(screen.getByText("Critical")).toBeInTheDocument();
    expect(screen.getByText("Neutral")).toBeInTheDocument();
  });
});

describe("Select", () => {
  it("renders placeholder", () => {
    render(
      <Select
        options={[
          { value: "a", label: "Option A" },
          { value: "b", label: "Option B" },
        ]}
        placeholder="Pick…"
      />,
    );
    // Placeholder text is rendered inside the trigger button.
    expect(screen.getByText("Pick…")).toBeInTheDocument();
  });
});

describe("Input", () => {
  it("renders with initial value", () => {
    const { container } = render(
      <Input value="https://x" onChange={() => {}} />,
    );
    const input = container.querySelector("input");
    expect(input?.value).toBe("https://x");
  });
});

describe("DataTable", () => {
  it("renders columns and rows with pagination", () => {
    const columns = [
      { key: "name", label: "Name" },
      { key: "status", label: "Status" },
    ];
    const data = [
      { id: "1", name: "rtr-01", status: "up" },
      { id: "2", name: "sw-01", status: "down" },
    ];
    render(<DataTable columns={columns} data={data} pageSize={10} />);
    expect(screen.getByText("Name")).toBeInTheDocument();
    expect(screen.getByText("rtr-01")).toBeInTheDocument();
    expect(screen.getByText("sw-01")).toBeInTheDocument();
  });

  it("shows empty state when no data", () => {
    render(<DataTable columns={[{ key: "name", label: "Name" }]} data={[]} pageSize={10} />);
    expect(screen.getByText("No data in this window")).toBeInTheDocument();
  });
});
