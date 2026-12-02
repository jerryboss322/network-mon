import { useId, type InputHTMLAttributes, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export interface FormFieldProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  hint?: string;
  error?: string;
  suffix?: ReactNode;
  wrapperClassName?: string;
}

/** Labelled text input with hint/error messaging and an optional trailing slot. */
export function FormField({
  label,
  hint,
  error,
  suffix,
  wrapperClassName,
  className,
  id,
  ...inputProps
}: FormFieldProps) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const hintId = `${inputId}-hint`;

  return (
    <div className={cn("flex flex-col gap-1.5", wrapperClassName)}>
      <label htmlFor={inputId} className="text-xs font-medium text-muted">
        {label}
      </label>
      <div className="relative">
        <input
          {...inputProps}
          id={inputId}
          aria-invalid={error ? true : undefined}
          aria-describedby={hint || error ? hintId : undefined}
          className={cn(
            "h-10 w-full rounded-control border border-line bg-bg px-3 text-sm text-text placeholder:text-muted/70",
            "focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent/40",
            error && "border-crit/70",
            suffix && "pr-10",
            className,
          )}
        />
        {suffix && (
          <span className="absolute inset-y-0 right-3 flex items-center text-muted">
            {suffix}
          </span>
        )}
      </div>
      {(hint || error) && (
        <p
          id={hintId}
          className={cn("text-xs", error ? "text-crit" : "text-muted")}
        >
          {error || hint}
        </p>
      )}
    </div>
  );
}
