// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it } from "vitest";

afterEach(() => cleanup());
import {
  FlowDiagram,
  layoutFlows,
} from "@/components/charts/FlowDiagram";
import { Heatmap } from "@/components/charts/Heatmap";
import { Histogram, buildHistogram } from "@/components/charts/Histogram";
import { MetricCard } from "@/components/charts/MetricCard";

describe("buildHistogram", () => {
  it("returns no buckets for an empty sample", () => {
    expect(buildHistogram([])).toEqual([]);
  });

  it("distributes values into equal-width buckets", () => {
    const buckets = buildHistogram([0, 1, 2, 3, 4, 5, 10], 5);
    expect(buckets).toHaveLength(5);
    expect(buckets.reduce((sum, bucket) => sum + bucket.count, 0)).toBe(7);
    expect(buckets[0].from).toBe(0);
    expect(buckets[4].to).toBe(10);
  });
});

describe("layoutFlows", () => {
  it("aggregates source and target totals", () => {
    const layout = layoutFlows([
      { source: "A", target: "X", value: 3 },
      { source: "A", target: "Y", value: 2 },
      { source: "B", target: "X", value: 1 },
    ]);
    expect(layout.sources).toEqual(["A", "B"]);
    expect(layout.targets).toEqual(["X", "Y"]);
    expect(layout.total).toBe(6);
    expect(layout.sourceTotals.get("A")).toBe(5);
    expect(layout.targetTotals.get("X")).toBe(4);
  });
});

describe("Heatmap", () => {
  it("renders cells with accessible labels", () => {
    render(
      <Heatmap
        rows={["r1"]}
        columns={["c1"]}
        cells={[{ row: "r1", column: "c1", value: 7 }]}
      />,
    );
    expect(screen.getByLabelText("r1 c1: 7")).toBeInTheDocument();
  });
});

describe("Histogram", () => {
  it("renders an empty state without samples", () => {
    render(<Histogram values={[]} />);
    expect(screen.getByText("No samples available")).toBeInTheDocument();
  });

  it("renders a chart with a label for samples", () => {
    render(<Histogram values={[1, 2, 3, 4]} label="Latency" />);
    expect(screen.getByRole("img", { name: "Latency" })).toBeInTheDocument();
  });
});

describe("FlowDiagram", () => {
  it("renders labelled source and target nodes", () => {
    render(
      <FlowDiagram
        links={[{ source: "edge-1", target: "core", value: 4 }]}
      />,
    );
    expect(screen.getByRole("img", { name: "Flow diagram" })).toBeInTheDocument();
    expect(screen.getByText("edge-1")).toBeInTheDocument();
    expect(screen.getByText("core")).toBeInTheDocument();
  });
});

describe("MetricCard", () => {
  it("renders value and positive delta", () => {
    render(
      <MetricCard
        label="Availability"
        value="99.9%"
        delta={0.4}
        deltaLabel="vs last week"
      />,
    );
    expect(screen.getByText("Availability")).toBeInTheDocument();
    expect(screen.getByText("99.9%")).toBeInTheDocument();
    expect(screen.getByText("+0.4%")).toBeInTheDocument();
  });
});
