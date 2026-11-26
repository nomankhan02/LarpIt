"use client";

/**
 * Stores creator management tokens (`lrp_mgmt_...`) in localStorage so the device
 * that created a transfer can update, change expiration, or delete it seamlessly,
 * and view its own created transfers in History even before signing into Supabase Auth.
 */

const STORAGE_KEY = "larpit_manage_tokens_v1";

export type TokenMap = Record<string, string>; // shortCode -> manageToken

export function getSavedTokenMap(): TokenMap {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function saveManageTokenForCode(shortCode: string, manageToken: string): void {
  if (typeof window === "undefined") return;
  try {
    const map = getSavedTokenMap();
    map[shortCode.toUpperCase()] = manageToken;
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota errors
  }
}

export function getManageTokenForCode(shortCode: string): string | null {
  const map = getSavedTokenMap();
  return map[shortCode.toUpperCase()] ?? null;
}

export function removeManageTokenForCode(shortCode: string): void {
  if (typeof window === "undefined") return;
  try {
    const map = getSavedTokenMap();
    delete map[shortCode.toUpperCase()];
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore
  }
}

export function getAllSavedManageTokens(): string[] {
  return Object.values(getSavedTokenMap());
}
