// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/devices")
        return Promise.resolve({
          items: [
            { id: "d1", hostname: "rtr-01", management_ip: "10.0.0.1", vendor: "Cisco", device_type: "router", status: "up" },
          ],
          meta: { total: 1 },
        });
      return Promise.resolve({});
    }),
    post: vi.fn(() => Promise.resolve({})),
    patch: vi.fn(() => Promise.resolve({})),
    del: vi.fn(() => Promise.resolve({})),
  },
  ApiError: class ApiError extends Error {},
}));

import { api } from "@/lib/api";
import Inventory from "@/pages/Inventory";
import { ToastProvider } from "@/components/ui/Toast";

beforeEach(() => {
  vi.stubGlobal("confirm", () => true);
  vi.clearAllMocks();
});

afterEach(() => cleanup());

describe("Inventory page", () => {
  it("renders the device inventory table", async () => {
    render(
      <ToastProvider>
        <Inventory />
      </ToastProvider>,
    );
    expect(await screen.findByText("Device inventory")).toBeInTheDocument();
    expect(await screen.findByText("Hostname")).toBeInTheDocument();
    expect(await screen.findByText("Management IP")).toBeInTheDocument();
    // "Vendor" appears as a table header and as a Select placeholder.
    expect(screen.getAllByText("Vendor").length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByText("rtr-01")).toBeInTheDocument();
    expect(await screen.findByText("Add device")).toBeInTheDocument();
  });

  it("opens the add-device modal and submits", async () => {
    render(
      <ToastProvider>
        <Inventory />
      </ToastProvider>,
    );
    const addButtons = screen.getAllByText("Add device");
    fireEvent.click(addButtons[0]);
    expect(await screen.findByText("Create device")).toBeInTheDocument();
    const hostnameInput = screen.getByLabelText("Hostname") as HTMLInputElement;
    expect(hostnameInput.value).toBe("");
    fireEvent.change(hostnameInput, { target: { value: "sw-01" } });
    expect(hostnameInput.value).toBe("sw-01");
    fireEvent.click(screen.getByText("Create device"));
    expect(api.post).toHaveBeenCalled();
    expect(await screen.findByText("Device created")).toBeInTheDocument();
  });

  it("opens edit modal and deletes a device", async () => {
    render(
      <ToastProvider>
        <Inventory />
      </ToastProvider>,
    );
    await screen.findByText("rtr-01");
    fireEvent.click(screen.getByText("Edit"));
    expect(await screen.findByText("Edit device")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Delete"));
    expect(api.del).toHaveBeenCalledWith("/devices/d1");
    expect(await screen.findByText("Device deleted")).toBeInTheDocument();
  });
});
