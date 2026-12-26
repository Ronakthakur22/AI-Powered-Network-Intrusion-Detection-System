import chromium from "@sparticuz/chromium";
import puppeteer from "puppeteer-core";
import fs from "fs";
const base = process.argv[2], shots = process.argv[3];
fs.mkdirSync(shots, { recursive: true });
const browser = await puppeteer.launch({ executablePath: await chromium.executablePath(), args: chromium.args, headless: "shell" });
const page = await browser.newPage();
const problems = [], requests = [];
page.on("console", m => { if (["error", "warning"].includes(m.type())) problems.push(m.type() + ": " + m.text()); });
page.on("pageerror", e => problems.push("pageerror: " + e.message));
page.on("request", r => requests.push(new URL(r.url()).origin));
await page.emulateMediaFeatures([{ name: "prefers-color-scheme", value: "dark" }]);
await page.setViewport({ width: 1440, height: 1180 });
await page.goto(base, { waitUntil: "networkidle0" });
await new Promise(r => setTimeout(r, 600));
const out = await page.evaluate(() => ({
  status: document.getElementById("status").textContent,
  banner: (document.querySelector("#banners .banner") || {}).textContent,
  runHidden: document.getElementById("run-wrap").hidden, pauseHidden: document.getElementById("pause").hidden,
  kpis: [...document.querySelectorAll("#kpis .kpi")].map(k => k.querySelector(".label").textContent + "=" + k.querySelector(".value").textContent),
  alertRows: document.querySelectorAll("#alerts tbody tr.row").length,
  flowRows: document.querySelectorAll("#flows tbody tr").length,
  rects: document.querySelectorAll("#chart-alerts rect").length,
}));
console.log(JSON.stringify(out, null, 1));
console.log("origins contacted:", JSON.stringify([...new Set(requests)]));
console.log("PROBLEMS:", JSON.stringify(problems));
await page.screenshot({ path: shots + "/dashboard.png" });
await page.setViewport({ width: 390, height: 900, deviceScaleFactor: 2 });
await new Promise(r => setTimeout(r, 400));
await page.screenshot({ path: shots + "/dashboard-mobile.png" });
await browser.close();
