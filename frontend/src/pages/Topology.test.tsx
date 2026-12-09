// @vitest-environment jsdom
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", () => ({
  api: {
    get: vi.fn((path: string) => {
      if (path === "/topology/graph")
        return Promise.resolve({
          nodes: [
            { id: "n1", label: "core-rtr", status: "up", position: { x: 0.2, y: 0.3 } },
            { id: "n2", label: "access-sw", status: "down", position: { x: 0.6, y: 0.7 } },
          ],
          links: [{ source: "n1", target: "n2", status: "ok" }],
          stats: { node_count: 2, link_count: 1 },
        });
      return Promise.resolve({});
    }),
  },
  ApiError: class ApiError extends Error {},
}));

import Topology from "@/pages/Topology";

afterEach(() => cleanup());

describe("Topology page", () => {
  it("renders the topology map and node inventory", async () => {
    render(
      <MemoryRouter>
        <Topology />
      </MemoryRouter>,
    );
    expect(await screen.findByText("Topology")).toBeInTheDocument();
    expect(await screen.findByText("Network topology")).toBeInTheDocument();
    expect(await screen.findByText("Total nodes")).toBeInTheDocument();
    expect(await screen.findByText("Links")).toBeInTheDocument();
    expect(await screen.findByText("Node")).toBeInTheDocument();
    expect(await screen.findByText("Status")).toBeInTheDocument();
    expect(await screen.findByText("ID")).toBeInTheDocument();
    expect(screen.getAllByText("core-rtr")).toHaveLength(2);
    expect(screen.getAllByText("access-sw")).toHaveLength(2);
  });

  it("filters nodes by status", async () => {
    render(
      <MemoryRouter>
        <Topology />
      </MemoryRouter>,
    );
    expect(await screen.findAllByText("core-rtr")).toHaveLength(2);
    fireEvent.click(screen.getByText("Down"));
    expect(screen.queryAllByText("core-rtr")).toHaveLength(0);
    expect(await screen.findAllByText("access-sw")).toHaveLength(2);
  });

  it("selects a node and shows its detail", async () => {
    render(
      <MemoryRouter>
        <Topology />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByText("n1"));
    expect(await screen.findByText("Node detail: core-rtr")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Clear selection"));
    expect(screen.queryByText("Node detail: core-rtr")).not.toBeInTheDocument();
  });
});
