// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/reports/templates") {
        return Promise.resolve([
          {
            key: "inventory",
            title: "Device inventory",
            description: "Inventory export",
            columns: [],
            tags: ["inventory"],
          },
        ]);
      }
      if (path === "/reports/jobs") return Promise.resolve([]);
      return Promise.resolve([]);
    }),
    del: vi.fn(() => Promise.resolve(undefined)),
  },
  ApiError: class ApiError extends Error {},
}));

import ReportBuilder from "@/pages/ReportBuilder";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("ReportBuilder page", () => {
  it("renders the builder with loaded templates", async () => {
    render(
      <ToastProvider>
        <ReportBuilder />
      </ToastProvider>,
    );
    expect(screen.getByText("Reports")).toBeInTheDocument();
    expect(await screen.findByText("Inventory export")).toBeInTheDocument();
    expect(screen.getByText("Generate report")).toBeInTheDocument();
  });
});
