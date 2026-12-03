// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    post: vi.fn(() => Promise.resolve({})),
    patch: vi.fn(() => Promise.resolve({})),
    del: vi.fn(() => Promise.resolve(undefined)),
  },
  ApiError: class ApiError extends Error {},
}));

import Platform from "@/pages/Platform";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("Platform page", () => {
  it("renders the plugin registry", async () => {
    render(
      <ToastProvider>
        <Platform />
      </ToastProvider>,
    );
    expect(screen.getByText("Platform")).toBeInTheDocument();
    expect(await screen.findByText("No plugins")).toBeInTheDocument();
    expect(screen.getByText("Identity providers")).toBeInTheDocument();
  });
});
