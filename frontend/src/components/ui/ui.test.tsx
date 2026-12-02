// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => cleanup());
import { Drawer } from "@/components/ui/Drawer";
import { FormField } from "@/components/ui/FormField";
import { Modal } from "@/components/ui/Modal";
import { Pagination } from "@/components/ui/Pagination";
import { ToastProvider, useToast } from "@/components/ui/Toast";

describe("Modal", () => {
  it("renders nothing when closed", () => {
    const { container } = render(
      <Modal open={false} onClose={() => {}} title="Hidden">
        body
      </Modal>,
    );
    expect(container).toBeEmptyDOMElement();
  });

  it("renders title, description and calls onClose on escape", () => {
    const onClose = vi.fn();
    render(
      <Modal
        open
        onClose={onClose}
        title="Create silence"
        description="Scope the suppression"
        footer={<button type="button">Save</button>}
      >
        <p>Body content</p>
      </Modal>,
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText("Create silence")).toBeInTheDocument();
    expect(screen.getByText("Scope the suppression")).toBeInTheDocument();
    expect(screen.getByText("Body content")).toBeInTheDocument();
    expect(screen.getByText("Save")).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledOnce();
  });
});

describe("Drawer", () => {
  it("shows the detail panel and handles close", () => {
    const onClose = vi.fn();
    render(
      <Drawer open onClose={onClose} title="Incident detail">
        <span>Details here</span>
      </Drawer>,
    );
    expect(screen.getByRole("dialog")).toHaveAttribute("aria-modal", "true");
    expect(screen.getByText("Details here")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Close panel"));
    expect(onClose).toHaveBeenCalledOnce();
  });
});

describe("FormField", () => {
  it("associates label, hint and error with the input", () => {
    render(
      <FormField label="Endpoint" hint="Must be a valid URL" value="https://x" readOnly />,
    );
    const input = screen.getByLabelText("Endpoint");
    expect(input).toHaveAttribute("value", "https://x");
    expect(screen.getByText("Must be a valid URL")).toBeInTheDocument();
  });

  it("marks the input invalid when an error is present", () => {
    render(<FormField label="Endpoint" error="Required" />);
    expect(screen.getByLabelText("Endpoint")).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByText("Required")).toBeInTheDocument();
  });
});

describe("Pagination", () => {
  it("clamps navigation at the beginning and end", () => {
    const onPageChange = vi.fn();
    render(
      <Pagination page={1} pageSize={10} total={35} onPageChange={onPageChange} />,
    );
    expect(screen.getByText("1–10 of 35")).toBeInTheDocument();
    expect(screen.getByLabelText("First page")).toBeDisabled();
    expect(screen.getByLabelText("Previous page")).toBeDisabled();
    fireEvent.click(screen.getByLabelText("Next page"));
    expect(onPageChange).toHaveBeenCalledWith(2);
  });
});

function ToastTrigger() {
  const toast = useToast();
  return <button type="button" onClick={() => toast.success("Saved")}>Notify</button>;
}

describe("ToastProvider", () => {
  it("publishes notifications from descendants", () => {
    vi.useFakeTimers();
    render(
      <ToastProvider>
        <ToastTrigger />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByText("Notify"));
    expect(screen.getByText("Saved")).toBeInTheDocument();
    act(() => vi.advanceTimersByTime(5000));
    expect(screen.queryByText("Saved")).not.toBeInTheDocument();
    vi.useRealTimers();
  });
});
