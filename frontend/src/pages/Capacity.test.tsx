// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    post: vi.fn(() => Promise.resolve({ projected: [10, 20, 30], current: 10, headroom_pct: 50, r_squared: 0.9, breach_period: null, model: "linear", recommendations: [] })),
  },
  ApiError: class ApiError extends Error {},
}));

import Capacity from "@/pages/Capacity";
import { ToastProvider } from "@/components/ui/Toast";
import { api } from "@/lib/api";

afterEach(() => cleanup());

describe("Capacity page", () => {
  it("renders the forecast workbench", async () => {
    render(
      <ToastProvider>
        <Capacity />
      </ToastProvider>,
    );
    expect(screen.getByText("Capacity & configuration")).toBeInTheDocument();
    expect(screen.getByText("Capacity forecast")).toBeInTheDocument();
    expect(await screen.findByText("Forecast parameters")).toBeInTheDocument();
  });

  it("submits the forecast form", async () => {
    render(
      <ToastProvider>
        <Capacity />
      </ToastProvider>,
    );
    const forecastButton = screen.getByRole("button", { name: /Forecast/ });
    fireEvent.click(forecastButton);
    expect(api.post).toHaveBeenCalledWith(
      "/capacity/forecast",
      expect.objectContaining({ model: "linear" }),
    );
    expect(await screen.findByText("Forecast parameters")).toBeInTheDocument();
  });
});
