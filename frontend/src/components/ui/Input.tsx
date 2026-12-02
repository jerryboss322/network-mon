import { forwardRef, type InputHTMLAttributes } from "react";
import { cn } from "@/lib/cn";

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  invalid?: boolean;
}

/** Text input with visible label handled by the caller; shows invalid state. */
export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
  { invalid, className, ...rest },
  ref,
) {
  return (
    <input
      ref={ref}
      aria-invalid={invalid || undefined}
      className={cn(
        "h-10 w-full rounded-control border bg-bg/60 px-3 text-sm text-text placeholder:text-muted/70",
        "transition focus:border-accent/70 focus:outline-none focus:ring-2 focus:ring-accent/30",
        invalid ? "border-crit/60" : "border-line",
        className,
      )}
      {...rest}
    />
  );
});