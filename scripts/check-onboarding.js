const fs = require("node:fs");
const assert = require("node:assert/strict");

const app = fs.readFileSync("app.js", "utf8");
const page = fs.readFileSync("public/onboarding-guides.html", "utf8");

new Function(app);
const scripts = [...page.matchAll(/<script>([\\s\\S]*?)<\\/script>/gi)].map(m => m[1]);
assert.ok(scripts.length, "Onboarding upload page must contain its upload script");
for (const source of scripts) new Function(source);

for (const marker of [
  "async function trySendOnboardingPackage(",
  "function isClearRegistrationIntent(",
  "CREATE TABLE IF NOT EXISTS onboarding_package_deliveries",
  'app.post("/api/onboarding-assets/upload", checkPin, requireNotStaff',
  'title === "MRM Registration Guide 1"',
  'title === "MRM Registration Guide 2"',
  "needs_admin",
  "setAdminHandoff"
]) assert.ok(app.includes(marker), `Missing onboarding safeguard: ${marker}`);

assert.ok(page.includes("/api/onboarding-assets/upload"), "Upload page must call the protected upload endpoint");
assert.ok(page.includes("file.size>50000"), "Upload page must enforce the 50 KB image limit");
assert.ok(page.includes("image/webp"), "Upload page must accept WebP images");
console.log("MRM onboarding static checks passed.");
