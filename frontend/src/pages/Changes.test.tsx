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

import Changes from "@/pages/Changes";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("Changes page", () => {
  it("renders the change console with an empty state", async () => {
    render(
      <ToastProvider>
        <Changes />
      </ToastProvider>,
    );
    expect(screen.getByText("Changes")).toBeInTheDocument();
    expect(await screen.findByText("No changes")).toBeInTheDocument();
    expect(screen.getByText("New change")).toBeInTheDocument();
  });
});
