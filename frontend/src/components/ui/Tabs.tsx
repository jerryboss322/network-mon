import type { HTMLAttributes, ReactNode } from "react";
import { useState } from "react";
import { cn } from "@/lib/cn";

export interface TabsProps {
  items: Array<{ id: string; label: ReactNode }>;
  value?: string;
  onChange?: (id: string) => void;
  className?: string;
}

/** Tab strip for switching between views within a panel. */
export function Tabs({ items, value, onChange, className }: TabsProps) {
  const [active, setActive] = useState(value ?? items[0]?.id ?? "");
  const handleChange = (id: string) => {
    setActive(id);
    onChange?.(id);
  };
  return (
    <div className={cn("flex gap-0 border-b border-line", className)}>
      {items.map((item) => {
        const isActive = active === item.id;
        return (
          <button
            key={item.id}
            onClick={() => handleChange(item.id)}
            className={cn(
              "px-4 py-3 text-sm border-b-2 transition",
              isActive
                ? "border-accent text-accent"
                : "text-muted border-transparent hover:border-line/60 hover:text-text",
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}
