// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/api/v1/reports/templates")
        return Promise.resolve([
          { key: "inventory", name: "Inventory", description: "Device inventory report" },
          { key: "alerts", name: "Alerts", description: "Alert events report" },
        ]);
      if (path === "/automation/reports/schedules") return Promise.resolve([]);
      if (path === "/automation/reports") return Promise.resolve([]);
      return Promise.resolve({});
    }),
    post: vi.fn(() => Promise.resolve("col1,col2\na,b\n")),
  },
  ApiError: class ApiError extends Error {},
}));

import { api } from "@/lib/api";
import Reports from "@/pages/Reports";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("Reports page", () => {
  it("renders the report runner and schedules/artifacts panels", async () => {
    render(
      <ToastProvider>
        <Reports />
      </ToastProvider>,
    );
    expect(await screen.findByText("Reports")).toBeInTheDocument();
    expect(await screen.findByText("Run a report")).toBeInTheDocument();
    expect(await screen.findByText("Schedules")).toBeInTheDocument();
    expect(await screen.findByText("Generated reports")).toBeInTheDocument();
    expect(await screen.findByText("Template")).toBeInTheDocument();
    expect(await screen.findByText("Format")).toBeInTheDocument();
    expect(await screen.findByText("Render report")).toBeInTheDocument();
  });

  it("renders a report and shows the output", async () => {
    render(
      <ToastProvider>
        <Reports />
      </ToastProvider>,
    );
    await screen.findByText("Run a report");
    // Open the template select and pick "Inventory".
    fireEvent.click(screen.getByRole("button", { name: /^Select/ }));
    fireEvent.click(screen.getByText("Inventory"));
    fireEvent.click(screen.getByText("Render report"));
    expect(api.post).toHaveBeenCalledWith("/api/v1/reports/render", expect.objectContaining({ template_key: "inventory" }));
    expect(await screen.findByText(/col1,col2/)).toBeInTheDocument();
    expect(await screen.findByText("Report rendered")).toBeInTheDocument();
  });
});
