// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "@/lib/auth";

vi.mock("@/lib/api", () => {
  let token: string | null = null;
  return {
    api: {
      post: vi.fn((path: string) => {
        if (path === "/auth/login")
          return Promise.resolve({ access_token: "tok", user: { id: "u1", email: "a@b.c" } });
        return Promise.resolve({});
      }),
    },
    getToken: vi.fn(() => token),
    setToken: vi.fn((t) => {
      token = t;
    }),
    ApiError: class ApiError extends Error {},
  };
});

import { api } from "@/lib/api";
import Login from "@/pages/Login";

afterEach(() => cleanup());

describe("Login page", () => {
  it("renders the sign-in form", async () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <Login />
        </MemoryRouter>
      </AuthProvider>,
    );
    expect(await screen.findByText("Sign in to the console")).toBeInTheDocument();
    expect(await screen.findByLabelText("Email")).toBeInTheDocument();
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
    expect(await screen.findByText("Sign in")).toBeInTheDocument();
  });

  it("shows an error on failed login", async () => {
    vi.mocked(api.post).mockRejectedValueOnce(new Error("Invalid credentials"));
    render(
      <AuthProvider>
        <MemoryRouter>
          <Login />
        </MemoryRouter>
      </AuthProvider>,
    );
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "a@b.c" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong" } });
    fireEvent.click(screen.getByText("Sign in"));
    expect(await screen.findByText("Sign-in failed.")).toBeInTheDocument();
  });
});
