import fs from "node:fs";
import path from "node:path";

const origin = String(process.argv[2] || process.env.QM_PUBLIC_ORIGIN || "").replace(/\/+$/, "");
if (!/^https:\/\/[^/]+$/.test(origin)) {
  console.error("Usage: node scripts/configure-clients.mjs https://your-domain.example");
  process.exit(1);
}
const root = process.cwd();

const extTemplate = fs.readFileSync(path.join(root, "extension", "manifest.template.json"), "utf8");
fs.writeFileSync(path.join(root, "extension", "manifest.json"), extTemplate.replaceAll("__APP_ORIGIN__", origin));
fs.writeFileSync(path.join(root, "extension", "config.js"), `export const SERVER_BASE = ${JSON.stringify(origin)};\n`);

const outlookTemplate = fs.readFileSync(path.join(root, "outlook-addin", "manifest.template.xml"), "utf8");
fs.writeFileSync(path.join(root, "outlook-addin", "manifest.xml"), outlookTemplate.replaceAll("__APP_ORIGIN__", origin));
fs.writeFileSync(path.join(root, "outlook-addin", "src", "config.js"), `export const SERVER_BASE = ${JSON.stringify(origin)};\n`);

const popup = path.join(root, "extension", "popup.html");
fs.writeFileSync(popup, fs.readFileSync(popup, "utf8").replace(/value="https:\/\/[^\"]+" disabled/, `value=${JSON.stringify(origin)} disabled`));
const taskpane = path.join(root, "outlook-addin", "src", "taskpane.html");
fs.writeFileSync(taskpane, fs.readFileSync(taskpane, "utf8").replace(/value="https:\/\/[^\"]+"/, `value=${JSON.stringify(origin)}`));

console.log(`Chrome extension and Outlook add-in configured for ${origin}`);
