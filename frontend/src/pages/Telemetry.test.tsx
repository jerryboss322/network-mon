// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

const lists: Record<string, unknown> = {
  "/alerting/alerts": [],
  "/devices": [],
  "/timeseries/metrics": [],
  "/automation/playbooks": [],
};
const objects: Record<string, unknown> = {
  "/topology/graph": { nodes: [], links: [], stats: { node_count: 0, link_count: 0 } },
  "/timeseries/status": {
    state: "operational",
    overall_availability_pct: 99.5,
    degraded_device_count: 0,
    degraded_devices: [],
  },
  "/timeseries/series": { points: [], bucket_count: 0, point_count: 0 },
  "/subnets": { items: [], meta: { total: 0 } },
  "/automation/compliance/posture": {
    compliance_pct: 100,
    total_devices: 0,
    compliant_devices: 0,
    non_compliant_devices: 0,
    policies: [],
  },
};

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path in lists) return Promise.resolve(lists[path]);
      if (path in objects) return Promise.resolve(objects[path]);
      return Promise.resolve({});
    }),
  },
  ApiError: class ApiError extends Error {},
}));

import Telemetry from "@/pages/Telemetry";

afterEach(() => cleanup());

describe("Telemetry page", () => {
  it("renders the metric series explorer and status panels", async () => {
    render(<Telemetry />);
    expect(await screen.findByText("Metric series")).toBeInTheDocument();
    expect(await screen.findByText("Fleet availability")).toBeInTheDocument();
    expect(await screen.findByText("Degraded devices")).toBeInTheDocument();
  });
});
