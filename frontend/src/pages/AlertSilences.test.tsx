// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn(() =>
      Promise.resolve({ items: [], total: 0, page: 1, page_size: 20, total_pages: 1 }),
    ),
    post: vi.fn(() => Promise.resolve({})),
    del: vi.fn(() => Promise.resolve(undefined)),
  },
  ApiError: class ApiError extends Error {},
}));

import AlertSilences from "@/pages/AlertSilences";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("AlertSilences page", () => {
  it("renders the empty state and create action", async () => {
    render(
      <ToastProvider>
        <AlertSilences />
      </ToastProvider>,
    );
    expect(screen.getByText("Alert silences")).toBeInTheDocument();
    expect(await screen.findByText("No silences configured")).toBeInTheDocument();
    expect(screen.getAllByText("Create silence").length).toBeGreaterThan(0);
  });
});
