// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: { get: vi.fn(() => Promise.resolve({})) },
  ApiError: class ApiError extends Error {},
}));

import Settings from "@/pages/Settings";

afterEach(() => cleanup());

describe("Settings page", () => {
  it("renders console preferences and organization panels", async () => {
    render(<Settings />);
    expect(await screen.findByText("Settings")).toBeInTheDocument();
    expect(await screen.findByText("Console preferences")).toBeInTheDocument();
    expect(await screen.findByText("Organization")).toBeInTheDocument();
    expect(await screen.findByText("User profile")).toBeInTheDocument();
    expect(await screen.findByText("Notifications")).toBeInTheDocument();
    expect(await screen.findByText("Appearance")).toBeInTheDocument();
  });

  it("persists refresh interval to localStorage on save", async () => {
    render(<Settings />);
    expect(await screen.findByText("Auto-refresh interval")).toBeInTheDocument();
    const selects = screen.getAllByRole("combobox");
    fireEvent.change(selects[0], { target: { value: "60" } });
    fireEvent.click(screen.getAllByText("Save changes")[0]);
    expect(localStorage.getItem("netpulse.refresh")).toBe("60");
  });

  it("toggles email notifications on/off", async () => {
    render(<Settings />);
    const emailToggle = screen.getAllByRole("checkbox")[0] as HTMLInputElement;
    const initial = emailToggle.checked;
    fireEvent.click(emailToggle);
    expect(emailToggle.checked).toBe(!initial);
    fireEvent.click(emailToggle);
    expect(emailToggle.checked).toBe(initial);
  });
});
