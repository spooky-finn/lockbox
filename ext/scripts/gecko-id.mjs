// Per-install Firefox add-on ID. An unsigned temporary add-on does not own its
// gecko ID, so a shared, published ID lets any add-on that declares it reach the
// native relay. The registration creates a random ID once and keeps it in
// ext/.gecko-id (ignored by Git); the build and the native manifest both use it.
import { randomBytes } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

// Used by builds made before a per-install ID exists, so existing registrations keep working.
export const LEGACY_GECKO_ID = "lockbox@lockbox.local";
const VALID = /^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,64}$/;

export const geckoIdPath = (root) => join(root, ".gecko-id");

function checked(value) {
  if (!VALID.test(value) || value === LEGACY_GECKO_ID) {
    throw new Error("ext/.gecko-id must hold one per-install Firefox add-on ID. Inspect or remove it, then register again.");
  }
  return value;
}

export async function readGeckoId(root) {
  let value;
  try {
    value = await readFile(geckoIdPath(root), "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
  return checked(value.trim());
}

// Returns the stored ID, creating it once. Never replaces an existing file.
export async function ensureGeckoId(root) {
  const existing = await readGeckoId(root);
  if (existing) return existing;
  const id = `lockbox-${randomBytes(16).toString("hex")}@lockbox.local`;
  await writeFile(geckoIdPath(root), id + "\n", { mode: 0o600, flag: "wx" });
  return id;
}
