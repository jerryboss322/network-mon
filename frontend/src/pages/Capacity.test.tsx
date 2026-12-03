// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    post: vi.fn(() => Promise.resolve({})),
  },
  ApiError: class ApiError extends Error {},
}));

import Capacity from "@/pages/Capacity";
import { ToastProvider } from "@/components/ui/Toast";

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
});
