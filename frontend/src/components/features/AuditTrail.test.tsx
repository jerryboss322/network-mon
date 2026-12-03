// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

const getMock = vi.fn();
const postMock = vi.fn();

vi.mock("@/lib/api", () => ({
  api: {
    get: (...args: unknown[]) => getMock(...args),
    post: (...args: unknown[]) => postMock(...args),
  },
  ApiError: class ApiError extends Error {
    constructor(public status: number, message: string) {
      super(message);
    }
  },
}));

import AuditTrail from "@/components/features/AuditTrail";
import { ApiError } from "@/lib/api";

const decisions = [
  {
    subject: "alice@example.com",
    role: "ORG_ADMIN",
    permission: "admin:vault_rotate",
    allowed: true,
    source: "role_binding",
    risk: "high",
  },
  {
    subject: "bob@example.com",
    role: "VIEWER",
    permission: "devices:read",
    allowed: false,
    source: "default_deny",
    risk: "low",
  },
];

afterEach(() => {
  cleanup();
  getMock.mockReset();
  postMock.mockReset();
});

describe("AuditTrail", () => {
  it("renders decisions from the policy review API", async () => {
    getMock.mockResolvedValue(decisions);
    render(<AuditTrail />);

    expect(screen.getByText("Audit trail")).toBeInTheDocument();
    expect(await screen.findByText("alice@example.com")).toBeInTheDocument();
    expect(screen.getByText("bob@example.com")).toBeInTheDocument();
    expect(screen.getByText("admin:vault_rotate")).toBeInTheDocument();
    expect(getMock).toHaveBeenCalledWith(
      "/governance/policies/review",
      expect.objectContaining({ subject: "", role: "" }),
    );
  });

  it("filters, expands and opens a decision", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(decisions);
    render(<AuditTrail />);
    await screen.findByText("alice@example.com");

    await user.type(screen.getByLabelText("Search"), "bob");
    expect(screen.queryByText("alice@example.com")).not.toBeInTheDocument();
    expect(screen.getByText("bob@example.com")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Expand decision" }));
    expect(await screen.findByText("default_deny")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Open details" }));
    const dialog = screen.getByRole("dialog", { name: "Decision details" });
    expect(within(dialog).getByText("devices:read")).toBeInTheDocument();
  });

  it("runs server-side event analysis and shows the summary", async () => {
    const user = userEvent.setup();
    getMock.mockResolvedValue(decisions);
    postMock.mockResolvedValue({
      total: 2,
      high_risk_events: 1,
      by_action: { delete: 1, read: 1 },
      actors: [],
      suspicious: [{ actor: "alice@example.com", action: "delete", count: 1, risk: "high" }],
    });
    render(<AuditTrail />);
    await screen.findByText("alice@example.com");

    await user.click(screen.getByRole("button", { name: "Run analysis" }));

    await waitFor(() => {
      expect(postMock).toHaveBeenCalledWith(
        "/governance/audit-analysis",
        expect.objectContaining({ events: expect.any(Array) }),
      );
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Analysed 2 audit events.");
    expect(screen.getByText("delete: 1")).toBeInTheDocument();
    expect(screen.getAllByText("alice@example.com")).toHaveLength(2);
  });

  it("shows an empty state when the review has no decisions", async () => {
    getMock.mockResolvedValue([]);
    render(<AuditTrail />);
    expect(await screen.findByText("No audit decisions")).toBeInTheDocument();
  });

  it("shows an error with retry when the API fails", async () => {
    const user = userEvent.setup();
    getMock.mockRejectedValueOnce(new ApiError(500, "Review unavailable"));
    getMock.mockResolvedValue(decisions);
    render(<AuditTrail />);

    expect(await screen.findByText("Review unavailable")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("alice@example.com")).toBeInTheDocument();
  });
});
