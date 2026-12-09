// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/automation/compliance/posture")
        return Promise.resolve({
          compliance_pct: 92.5,
          total_devices: 50,
          compliant_devices: 45,
          non_compliant_devices: 5,
          policies: [{ id: "p1", name: "CIS Baseline", framework: "CIS" }],
        });
      if (path === "/automation/compliance/policies")
        return Promise.resolve([
          { id: "p1", name: "CIS Baseline", slug: "cis-baseline", framework: "CIS", is_enabled: true, avg_score_pct: 92.5 },
        ]);
      if (path === "/automation/playbooks")
        return Promise.resolve([
          { id: "pb1", name: "Restart interfaces", slug: "restart-interfaces", trigger_type: "manual", is_enabled: true, run_count: 3, last_run_status: "success" },
        ]);
      return Promise.resolve({});
    }),
    post: vi.fn(() => Promise.resolve({})),
  },
  ApiError: class ApiError extends Error {},
}));

import { api } from "@/lib/api";
import Automation from "@/pages/Automation";
import { ToastProvider } from "@/components/ui/Toast";

beforeEach(() => {
  vi.clearAllMocks();
});

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => cleanup());

describe("Automation page", () => {
  it("renders compliance posture, policies and playbooks", async () => {
    render(
      <ToastProvider>
        <Automation />
      </ToastProvider>,
    );
    expect(await screen.findByText("Automation")).toBeInTheDocument();
    expect(await screen.findByText("Compliance posture")).toBeInTheDocument();
    expect(await screen.findByText("Compliant")).toBeInTheDocument();
    expect(await screen.findByText("Non-compliant")).toBeInTheDocument();
    expect(screen.getAllByText("Policies").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("Playbooks").length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText("CIS Baseline")).toBeInTheDocument();
    expect(await screen.findByText("Restart interfaces")).toBeInTheDocument();
  });

  it("executes a playbook", async () => {
    render(
      <ToastProvider>
        <Automation />
      </ToastProvider>,
    );
    await screen.findByText("Restart interfaces");
    fireEvent.click(screen.getByText("Execute"));
    expect(await screen.findByText("Execute playbook")).toBeInTheDocument();
    const dialog = screen.getByText("Execute playbook").closest('[role="dialog"]');
    fireEvent.click(within(dialog as HTMLElement).getByText("Execute"));
    expect(api.post).toHaveBeenCalledWith("/automation/playbooks/pb1/execute");
    expect(await screen.findByText(/Playbook .*Restart interfaces.*executed/)).toBeInTheDocument();
  });
});
