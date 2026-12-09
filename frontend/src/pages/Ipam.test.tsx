// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/subnets")
        return Promise.resolve({
          items: [
            {
              id: "s1",
              cidr: "10.0.0.0/24",
              name: "Core",
              gateway_ip: "10.0.0.1",
              vlan_number: 10,
              total_usable_hosts: 254,
              allocated_count: 10,
              available_count: 244,
              utilization_pct: 3.9,
              dhcp_enabled: true,
            },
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
import Ipam from "@/pages/Ipam";
import { ToastProvider } from "@/components/ui/Toast";

beforeEach(() => {
  vi.stubGlobal("confirm", () => true);
});

afterEach(() => cleanup());

describe("IPAM page", () => {
  it("renders subnet stat cards and the subnet table", async () => {
    render(
      <ToastProvider>
        <Ipam />
      </ToastProvider>,
    );
    expect(await screen.findByText("IPAM")).toBeInTheDocument();
    expect(await screen.findByText("Subnets")).toBeInTheDocument();
    expect(await screen.findByText("Allocated IPs")).toBeInTheDocument();
    expect(await screen.findByText("Total hosts")).toBeInTheDocument();
    expect(await screen.findByText("DHCP enabled")).toBeInTheDocument();
    expect(await screen.findByText("Subnet")).toBeInTheDocument();
    expect(await screen.findByText("10.0.0.0/24")).toBeInTheDocument();
    expect(await screen.findByText("Add subnet")).toBeInTheDocument();
  });

  it("opens the add-subnet modal", async () => {
    render(
      <ToastProvider>
        <Ipam />
      </ToastProvider>,
    );
    const addButton = screen.getByRole("button", { name: "Add subnet" });
    fireEvent.click(addButton);
    expect(await screen.findByText("Create subnet")).toBeInTheDocument();
    expect(await screen.findByText("Create subnet")).toBeInTheDocument();
    expect((screen.getByLabelText("CIDR") as HTMLInputElement).value).toBe("");
    fireEvent.change(screen.getByLabelText("CIDR"), { target: { value: "10.1.0.0/16" } });
    expect((screen.getByLabelText("CIDR") as HTMLInputElement).value).toBe("10.1.0.0/16");
  });

  it("opens edit modal and deletes a subnet", async () => {
    render(
      <ToastProvider>
        <Ipam />
      </ToastProvider>,
    );
    await screen.findByText("10.0.0.0/24");
    fireEvent.click(screen.getByText("Edit"));
    expect(await screen.findByText("Edit subnet")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Delete"));
    expect(api.del).toHaveBeenCalledWith("/subnets/s1");
    expect(await screen.findByText("Subnet deleted")).toBeInTheDocument();
  });
});
