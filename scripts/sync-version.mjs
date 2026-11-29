import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)$/;

function parseSemver(v) {
  const m = SEMVER_RE.exec(String(v || "").trim());
  if (!m) {
    throw new Error(`Invalid semver "${v}". Expected strict X.Y.Z format.`);
  }
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

function bumpPatch(v) {
  const [maj, min, pat] = parseSemver(v);
  return `${maj}.${min}.${pat + 1}`;
}

async function fetchNpmPackageInfo(pkgName) {
  const url = `https://registry.npmjs.org/${encodeURIComponent(pkgName)}`;
  let lastErr;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(url, {
        headers: { Accept: "application/json" },
      });
      if (res.status === 404) {
        return { exists: false, latest: null, versions: new Set() };
      }
      if (!res.ok) {
        throw new Error(`npm registry returned HTTP ${res.status}`);
      }
      const data = await res.json();
      const versions = new Set(Object.keys(data.versions || {}));
      const latest = data["dist-tags"]?.latest || null;
      return { exists: true, latest, versions };
    } catch (err) {
      lastErr = err;
      if (attempt < 3) {
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
  }
  throw new Error(`Failed to query npm registry for "${pkgName}": ${lastErr?.message || lastErr}`);
}

function highestValidSemver(versions, fallback) {
  let highest = fallback && SEMVER_RE.test(fallback) ? fallback : null;
  for (const v of versions) {
    if (!SEMVER_RE.test(v)) continue;
    if (!highest || compareSemver(v, highest) > 0) {
      highest = v;
    }
  }
  return highest;
}

function writeJsonFile(filePath, data) {
  fs.writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
}

function syncVersionFiles(targetVersion, pkgName) {
  // 1. package.json
  const pkgPath = path.join(ROOT_DIR, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  pkg.version = targetVersion;
  writeJsonFile(pkgPath, pkg);

  // 2. package-lock.json (keep root version aligned for npm ci)
  const lockPath = path.join(ROOT_DIR, "package-lock.json");
  if (fs.existsSync(lockPath)) {
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
    lock.version = targetVersion;
    if (lock.packages && lock.packages[""]) {
      lock.packages[""].version = targetVersion;
      if (pkg.license) {
        lock.packages[""].license = pkg.license;
      }
    }
    writeJsonFile(lockPath, lock);
  }

  // 3. server.json
  const serverJsonPath = path.join(ROOT_DIR, "server.json");
  if (fs.existsSync(serverJsonPath)) {
    const serverJson = JSON.parse(fs.readFileSync(serverJsonPath, "utf8"));
    serverJson.version = targetVersion;
    if (Array.isArray(serverJson.packages)) {
      for (const entry of serverJson.packages) {
        if (entry && entry.registryType === "npm" && entry.identifier === pkgName) {
          entry.version = targetVersion;
        }
      }
    }
    writeJsonFile(serverJsonPath, serverJson);
  }

  // 4. src/server.ts
  const serverTsPath = path.join(ROOT_DIR, "src", "server.ts");
  const serverTs = fs.readFileSync(serverTsPath, "utf8");
  const versionConstRe = /export const SERVER_VERSION = "[^"]+";/;
  if (!versionConstRe.test(serverTs)) {
    throw new Error(`Could not find SERVER_VERSION constant in ${serverTsPath}`);
  }
  const updatedServerTs = serverTs.replace(
    versionConstRe,
    `export const SERVER_VERSION = "${targetVersion}";`,
  );
  fs.writeFileSync(serverTsPath, updatedServerTs, "utf8");

  // 5. plugin/plugin.json
  const pluginJsonPath = path.join(ROOT_DIR, "plugin", "plugin.json");
  if (fs.existsSync(pluginJsonPath)) {
    const pluginJson = JSON.parse(fs.readFileSync(pluginJsonPath, "utf8"));
    pluginJson.version = targetVersion;
    writeJsonFile(pluginJsonPath, pluginJson);
  }
}

async function main() {
  const args = process.argv.slice(2);
  let explicitVersion = "";
  let autoFromNpm = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--version" && args[i + 1]) {
      explicitVersion = args[++i].replace(/^v/i, "").trim();
    } else if (args[i] === "--auto-from-npm") {
      autoFromNpm = true;
    }
  }

  const pkgPath = path.join(ROOT_DIR, "package.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const pkgName = pkg.name;
  const currentVersion = pkg.version;

  let targetVersion = currentVersion;

  if (explicitVersion) {
    parseSemver(explicitVersion);
    targetVersion = explicitVersion;
  } else if (autoFromNpm) {
    const npmInfo = await fetchNpmPackageInfo(pkgName);
    if (npmInfo.exists) {
      const highestNpm = highestValidSemver(npmInfo.versions, npmInfo.latest);
      if (
        highestNpm &&
        (npmInfo.versions.has(currentVersion) || compareSemver(currentVersion, highestNpm) <= 0)
      ) {
        targetVersion = bumpPatch(highestNpm);
      }
    }
  } else {
    parseSemver(targetVersion);
  }

  syncVersionFiles(targetVersion, pkgName);

  const tag = `v${targetVersion}`;
  console.log(`Synced ${pkgName} to version ${targetVersion} (tag: ${tag})`);

  if (process.env.GITHUB_OUTPUT) {
    fs.appendFileSync(
      process.env.GITHUB_OUTPUT,
      `version=${targetVersion}\ntag=${tag}\n`,
      "utf8",
    );
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(1);
});
