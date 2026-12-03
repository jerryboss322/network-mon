// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn(() => Promise.resolve([])),
    post: vi.fn(() => Promise.resolve([])),
  },
  ApiError: class ApiError extends Error {},
}));

import Governance from "@/pages/Governance";
import { ToastProvider } from "@/components/ui/Toast";

afterEach(() => cleanup());

describe("Governance page", () => {
  it("renders the policy simulator", async () => {
    render(
      <ToastProvider>
        <Governance />
      </ToastProvider>,
    );
    expect(screen.getByText("Governance")).toBeInTheDocument();
    expect(screen.getByText("Policy simulator")).toBeInTheDocument();
    expect(await screen.findByText("Effective permissions for operator")).toBeInTheDocument();
  });
});
