// Copyright (c) Abstract Machines
// SPDX-License-Identifier: Apache-2.0

import type { InputHTMLAttributes, LooseInputHTMLAttributes } from "preact";
import { cn } from "@/lib/utils";

export function Input({
  className,
  ...props
}: LooseInputHTMLAttributes<HTMLInputElement>) {
  // LooseInputHTMLAttributes keeps `type` dynamic for callers, while the
  // intrinsic element expects its type/role-discriminated union.
  return (
    <input
      className={cn(
        "flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm transition-colors file:border-0 file:bg-transparent file:text-sm file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...(props as unknown as InputHTMLAttributes<HTMLInputElement>)}
    />
  );
}
