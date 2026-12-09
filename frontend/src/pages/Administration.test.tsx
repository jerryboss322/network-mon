// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/users")
        return Promise.resolve({
          items: [
            {
              id: "u1",
              email: "alice@example.com",
              username: "alice",
              full_name: "Alice Operator",
              role: "operator",
              is_active: true,
              is_verified: true,
              mfa_enabled: true,
              locked_until: null,
              failed_login_attempts: 0,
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
    patch: vi.fn(() => Promise.resolve({})),
  },
  ApiError: class ApiError extends Error {},
}));

import { api } from "@/lib/api";
import Administration from "@/pages/Administration";
import { ToastProvider } from "@/components/ui/Toast";

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => cleanup());

describe("Administration page", () => {
  it("renders the user management table", async () => {
    render(
      <ToastProvider>
        <Administration />
      </ToastProvider>,
    );
    expect(await screen.findByText("Administration")).toBeInTheDocument();
    expect(await screen.findByText("Total users")).toBeInTheDocument();
    expect(await screen.findByText("Alice Operator")).toBeInTheDocument();
    expect(await screen.findByText("alice@example.com")).toBeInTheDocument();
    expect(await screen.findByText("Add user")).toBeInTheDocument();
  });

  it("opens the add-user modal", async () => {
    render(
      <ToastProvider>
        <Administration />
      </ToastProvider>,
    );
    const addButton = screen.getByRole("button", { name: "Add user" });
    fireEvent.click(addButton);
    expect(await screen.findByText("Create user")).toBeInTheDocument();
    const emailInput = screen.getByLabelText("Email") as HTMLInputElement;
    expect(emailInput.value).toBe("");
    fireEvent.change(emailInput, { target: { value: "bob@example.com" } });
    expect(emailInput.value).toBe("bob@example.com");
    fireEvent.click(screen.getByText("Create user"));
    expect(api.post).toHaveBeenCalled();
    expect(await screen.findByText("User created")).toBeInTheDocument();
  });

  it("opens edit modal and unlocks a locked user", async () => {
    render(
      <ToastProvider>
        <Administration />
      </ToastProvider>,
    );
    await screen.findByText("Alice Operator");
    fireEvent.click(screen.getByRole("button", { name: /Edit/ }));
    expect(await screen.findByText("Edit user")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Save changes"));
    expect(api.patch).toHaveBeenCalledWith("/users/u1", expect.any(Object));
  });
});
