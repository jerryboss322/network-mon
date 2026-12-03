import type { HTMLAttributes } from "react";
import { cn } from "@/lib/cn";

export interface SkeletonProps extends HTMLAttributes<HTMLDivElement> {
  width?: string | number;
  height?: string | number;
  radius?: string;
  className?: string;
}

/** Animated placeholder that reserves layout space while content loads. */
export function Skeleton({
  width = "100%",
  height = "1em",
  radius = "0.25rem",
  className,
  ...rest
}: SkeletonProps) {
  return (
    <div
      {...rest}
      className={cn(
        "animate-pulse rounded-sm bg-line/60",
        className,
        { "w-full": typeof width === "string" && width === "100%" },
      )}
      style={{ width, height, borderRadius: radius }}
    />
  );
}
