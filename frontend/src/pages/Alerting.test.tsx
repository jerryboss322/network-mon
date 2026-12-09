// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent, within } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/alerting/alerts")
        return Promise.resolve({
          items: [
            {
              id: "a1",
              title: "High CPU on rtr-01",
              message: "CPU above threshold",
              severity: "critical",
              status: "firing",
              device_id: "d1",
              triggered_at: "2026-12-03T10:00:00Z",
            },
          ],
          total: 1,
          page: 1,
          page_size: 100,
          total_pages: 1,
        });
      return Promise.resolve({});
    }),
    post: vi.fn(() => Promise.resolve({})),
  },
  ApiError: class ApiError extends Error {},
}));

import { api } from "@/lib/api";
import Alerting from "@/pages/Alerting";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("Alerting page", () => {
  it("renders severity cards and the alert table", async () => {
    render(
      <ToastProvider>
        <Alerting />
      </ToastProvider>,
    );
    expect(await screen.findByText("Alerting")).toBeInTheDocument();
    expect(await screen.findByText("critical")).toBeInTheDocument();
    expect(await screen.findByText("warning")).toBeInTheDocument();
    expect(await screen.findByText("info")).toBeInTheDocument();
    expect(await screen.findByText("Total alerts")).toBeInTheDocument();
    expect(await screen.findByText("Title")).toBeInTheDocument();
    expect(screen.getAllByText("Severity")).toHaveLength(2);
    expect(screen.getAllByText("Status")).toHaveLength(2);
    expect(await screen.findByText("High CPU on rtr-01")).toBeInTheDocument();
  });

  it("acknowledges an alert", async () => {
    render(
      <ToastProvider>
        <Alerting />
      </ToastProvider>,
    );
    await screen.findByText("High CPU on rtr-01");
    fireEvent.click(screen.getByText("Ack"));
    expect(await screen.findByText("Acknowledge alert")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Acknowledge"));
    expect(api.post).toHaveBeenCalledWith("/alerting/alerts/a1/acknowledge", { comment: undefined });
    expect(await screen.findByText("Alert acknowledged")).toBeInTheDocument();
  });

  it("resolves an alert", async () => {
    render(
      <ToastProvider>
        <Alerting />
      </ToastProvider>,
    );
    await screen.findByText("High CPU on rtr-01");
    fireEvent.click(screen.getByText("Resolve"));
    expect(await screen.findByText("Resolve alert")).toBeInTheDocument();
    const dialog = screen.getByText("Resolve alert").closest("[role='dialog']");
    fireEvent.click(within(dialog as HTMLElement).getByText("Resolve"));
    expect(api.post).toHaveBeenCalledWith("/alerting/alerts/a1/resolve", {
      comment: undefined,
      auto_resolved: false,
    });
    expect(await screen.findByText("Alert resolved")).toBeInTheDocument();
  });
});
