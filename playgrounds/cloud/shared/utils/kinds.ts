import type { ResourceKind } from "#shared/types/cloud";

export const movableKinds: readonly ResourceKind[] = ["folder", "project"];

export const containerKinds: readonly ResourceKind[] = ["org", "folder"];
