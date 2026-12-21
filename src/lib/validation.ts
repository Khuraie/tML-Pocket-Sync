import type { ModManifest } from "../types";

export const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
export const SHA256_RE = /^[a-f0-9]{64}$/;
export const WORKSHOP_ID_RE = /^\d{1,20}$/;
export const SAFE_TMOD_NAME_RE = /^[a-zA-Z0-9 _.-]{1,120}\.tmod$/;

export function isNonEmptyString(value: unknown, maxLen: number): value is string {
  return typeof value === "string" && value.trim().length > 0 && value.trim().length <= maxLen;
}

export function normalizeOptionalString(value: unknown, maxLen: number): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > maxLen) return null;
  return trimmed;
}

export function validateModManifest(input: unknown): { ok: true; manifest: ModManifest } | { ok: false; error: string } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { ok: false, error: "manifest must be an object" };
  }
  const obj = input as Record<string, unknown>;

  if (!Array.isArray(obj.enabled) || obj.enabled.length > 500) {
    return { ok: false, error: "manifest.enabled must be an array (max 500)" };
  }
  const enabled: string[] = [];
  for (const item of obj.enabled) {
    if (!isNonEmptyString(item, 120)) return { ok: false, error: "Invalid entry in manifest.enabled" };
    enabled.push(item.trim());
  }

  const rawWorkshop = obj.workshopIds ?? [];
  if (!Array.isArray(rawWorkshop) || rawWorkshop.length > 500) {
    return { ok: false, error: "manifest.workshopIds must be an array (max 500)" };
  }
  const workshopIds: string[] = [];
  for (const id of rawWorkshop) {
    const s = String(id).trim();
    if (!WORKSHOP_ID_RE.test(s)) return { ok: false, error: `Invalid workshopId: ${s}` };
    workshopIds.push(s);
  }

  const rawCustom = obj.customMods ?? [];
  if (!Array.isArray(rawCustom) || rawCustom.length > 200) {
    return { ok: false, error: "manifest.customMods must be an array (max 200)" };
  }
  const customMods = [];
  for (const mod of rawCustom) {
    if (!mod || typeof mod !== "object" || Array.isArray(mod)) {
      return { ok: false, error: "Invalid entry in manifest.customMods" };
    }
    const m = mod as Record<string, unknown>;
    if (typeof m.name !== "string" || !SAFE_TMOD_NAME_RE.test(m.name.trim())) {
      return { ok: false, error: "Each customMod.name must be a safe .tmod filename" };
    }
    if (typeof m.sha256 !== "string" || !SHA256_RE.test(m.sha256.toLowerCase())) {
      return { ok: false, error: "Each customMod.sha256 must be 64 hex chars" };
    }
    if (typeof m.sizeBytes !== "number" || !Number.isInteger(m.sizeBytes) || m.sizeBytes <= 0) {
      return { ok: false, error: "Each customMod.sizeBytes must be a positive integer" };
    }
    customMods.push({
      name: m.name.trim(),
      sha256: m.sha256.toLowerCase(),
      sizeBytes: m.sizeBytes,
    });
  }

  return { ok: true, manifest: { enabled, workshopIds, customMods } };
}
