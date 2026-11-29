import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { cp, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const ext = fileURLToPath(new URL("../", import.meta.url));
const LEGACY_ID = "lockbox@lockbox.local";

// Work on a disposable copy so tests never touch the real ext/.gecko-id,
// ext/dist or the browser's NativeMessagingHosts directory.
async function sandbox(t) {
  const directory = await mkdtemp(join(tmpdir(), "lockbox-register-test-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const root = join(directory, "ext");
  for (const item of ["scripts", "src", "icons"]) await cp(join(ext, item), join(root, item), { recursive: true });
  for (const item of ["manifest.json", "README.md"]) await cp(join(ext, item), join(root, item));
  await mkdir(join(directory, "assets"));
  await cp(join(ext, "../assets/lockbox-mark.svg"), join(directory, "assets/lockbox-mark.svg"));
  const host = join(directory, "lockbox-browser-host");
  await writeFile(host, "#!/bin/sh\n", { mode: 0o700 });
  return { directory, root, host };
}

const node = (root, script, args) => run(process.execPath, [join(root, "scripts", script), ...args], { cwd: root });
const register = (root, args) => node(root, "register-host.mjs", args);
const json = async (file) => JSON.parse(await readFile(file, "utf8"));
const exists = (file) => stat(file).then(() => true, () => false);

test("Firefox registration trusts a per-install add-on ID, never the shared legacy ID", async (t) => {
  const { directory, root, host } = await sandbox(t);
  const first = join(directory, "hosts-1");
  await register(root, ["--browser", "firefox", "--host", host, "--output-dir", first]);
  const manifest = await json(join(first, "app.lockbox.browser.json"));
  assert.equal(manifest.allowed_extensions.length, 1);
  const [id] = manifest.allowed_extensions;
  assert.notEqual(id, LEGACY_ID);
  assert.match(id, /^lockbox-[0-9a-f]{32}@lockbox\.local$/);
  assert.equal((await readFile(join(root, ".gecko-id"), "utf8")).trim(), id);
  assert.equal((await stat(join(root, ".gecko-id"))).mode & 0o077, 0);

  // The ID is created once: a later registration and the build reuse it.
  const second = join(directory, "hosts-2");
  await register(root, ["--browser", "firefox", "--host", host, "--output-dir", second]);
  assert.deepEqual((await json(join(second, "app.lockbox.browser.json"))).allowed_extensions, [id]);
  await node(root, "build.mjs", []);
  assert.equal((await json(join(root, "dist/firefox/manifest.json"))).browser_specific_settings.gecko.id, id);
  assert.equal((await json(join(root, "dist/chrome/manifest.json"))).browser_specific_settings, undefined);
});

test("Firefox registration refuses an existing manifest without creating a new add-on ID", async (t) => {
  const { directory, root, host } = await sandbox(t);
  const hosts = join(directory, "hosts");
  await mkdir(hosts);
  const existing = JSON.stringify({ name: "app.lockbox.browser", allowed_extensions: [LEGACY_ID] });
  await writeFile(join(hosts, "app.lockbox.browser.json"), existing);
  await assert.rejects(register(root, ["--browser", "firefox", "--host", host, "--output-dir", hosts]));
  assert.equal(await readFile(join(hosts, "app.lockbox.browser.json"), "utf8"), existing);
  // An existing setup keeps working: the next build still uses the registered legacy ID.
  assert.equal(await exists(join(root, ".gecko-id")), false);
  await node(root, "build.mjs", []);
  assert.equal((await json(join(root, "dist/firefox/manifest.json"))).browser_specific_settings.gecko.id, LEGACY_ID);
});

test("Firefox registration and build reject an invalid or legacy stored add-on ID", async (t) => {
  const { directory, root, host } = await sandbox(t);
  for (const value of [LEGACY_ID, "not an id", ""]) {
    await writeFile(join(root, ".gecko-id"), value + "\n");
    await assert.rejects(register(root, ["--browser", "firefox", "--host", host, "--output-dir", join(directory, "hosts")]));
    await assert.rejects(node(root, "build.mjs", []));
  }
  assert.equal(await exists(join(directory, "hosts/app.lockbox.browser.json")), false);
});

test("Chrome registration is unchanged and never creates a Firefox add-on ID", async (t) => {
  const { directory, root, host } = await sandbox(t);
  const hosts = join(directory, "hosts");
  const id = "abcdefghijklmnopabcdefghijklmnop";
  await register(root, ["--browser", "chrome", "--extension-id", id, "--host", host, "--output-dir", hosts]);
  const manifest = await json(join(hosts, "app.lockbox.browser.json"));
  assert.deepEqual(manifest.allowed_origins, [`chrome-extension://${id}/`]);
  assert.equal(manifest.allowed_extensions, undefined);
  assert.equal(await exists(join(root, ".gecko-id")), false);
});
