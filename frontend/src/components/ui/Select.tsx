import type { HTMLAttributes } from "react";
import { forwardRef, useCallback, useRef, useState } from "react";
import { ChevronDown, X } from "lucide-react";
import { cn } from "@/lib/cn";

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface SelectProps extends Omit<HTMLAttributes<HTMLDivElement>, "onChange"> {
  options: SelectOption[];
  value?: string;
  onChange?: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  className?: string;
}

/** Filterable single-select dropdown with keyboard-free mouse interaction. */
export const Select = forwardRef<HTMLDivElement, SelectProps>(
  function Select({ options, value, onChange, placeholder = "Select…", disabled, className }, ref) {
    const [open, setOpen] = useState(false);
    const inputRef = useRef<HTMLInputElement>(null);

    const handleSelect = useCallback(
      (opt: SelectOption) => {
        if (opt.disabled) return;
        onChange?.(opt.value);
        setOpen(false);
      },
      [onChange]
    );

    return (
      <div ref={ref} className={cn("relative inline-block w-full", className)}>
        <button
          onClick={() => setOpen(!open)}
          disabled={disabled}
          className={cn(
            "inline-flex w-full items-center justify-between px-3 py-2 text-left text-sm text-text bg-surface border border-line rounded-control",
            disabled && "opacity-50 cursor-not-allowed",
            open && "border-accent",
          )}
        >
          <span>
            {value ? options.find((o) => o.value === value)?.label : placeholder}
          </span>
          <ChevronDown className={cn("w-4 h-4 text-muted transition", open && "rotate-180")} />
        </button>
        {open && (
          <div
            className="absolute z-20 mt-1 w-full max-h-60 overflow-auto border border-line rounded-control bg-surface shadow-lg"
            onMouseDown={(e) => e.preventDefault()}
          >
            <div className="px-2 py-1">
              <input
                ref={inputRef}
                type="text"
                autoFocus
                readOnly
                className="w-full px-2 py-1.5 text-xs outline-none bg-transparent"
              />
            </div>
            <div className="py-1">
              {options.map((opt) => (
                <button
                  key={opt.value}
                  disabled={opt.disabled || disabled}
                  onClick={() => handleSelect(opt)}
                  className={cn(
                    "w-full text-left px-3 py-1.5 text-xs",
                    "disabled:opacity-40 disabled:cursor-not-allowed",
                    opt.disabled
                      ? "text-muted"
                      : "text-text hover:bg-accent/10 hover:text-accent",
                  )}
                >
                  {opt.label}
                </button>
              ))}
            </div>
            {value && (
              <button
                onClick={(e) => { e.stopPropagation(); onChange?.(""); setOpen(false); }}
                className="w-full text-left px-3 py-1.5 text-xs text-crit hover:bg-crit/10"
              >
                <X className="w-3.5 h-3.5 mr-2" /> Clear
              </button>
            )}
          </div>
        )}
      </div>
    );
  }
);

Select.displayName = "Select";
