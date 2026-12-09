// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it } from "vitest";

afterEach(() => cleanup());

import { Sparkline, Gauge } from "@/components/charts/Charts";

global.ResizeObserver = class {
  observe = () => {};
  unobserve = () => {};
  disconnect = () => {};
};

describe("Sparkline", () => {
  it("renders an svg path for values", () => {
    const { container } = render(<Sparkline values={[1, 2, 3, 4]} />);
    expect(container.querySelector("svg")).toBeInTheDocument();
  });

  it("renders empty div for too few values", () => {
    const { container } = render(<Sparkline values={[1]} />);
    expect(container.querySelector("svg")).not.toBeInTheDocument();
  });
});

describe("Gauge", () => {
  it("renders a gauge with value and tone", () => {
    const { container } = render(<Gauge value={75} label="Utilization" tone="ok" />);
    expect(container.querySelector("svg")).toBeInTheDocument();
    expect(screen.getByText("75%")).toBeInTheDocument();
    expect(screen.getByText("Utilization")).toBeInTheDocument();
  });

  it("renders a dash for null value", () => {
    const { container } = render(<Gauge value={null} label="N/A" />);
    expect(container.querySelector("svg")).toBeInTheDocument();
    expect(screen.getByText("—")).toBeInTheDocument();
  });
});
