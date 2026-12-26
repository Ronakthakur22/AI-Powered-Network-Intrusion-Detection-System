import chromium from "@sparticuz/chromium";
import puppeteer from "puppeteer-core";
import { execFile } from "child_process";
const base = process.argv[2], monitorPid = Number(process.argv[3]);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const browser = await puppeteer.launch({ executablePath: await chromium.executablePath(), args: chromium.args, headless: "shell" });
const page = await browser.newPage();
const problems = [];
page.on("console", m => { if (m.type() === "error") problems.push(m.text()); });
page.on("pageerror", e => problems.push("pageerror: " + e.message));
await page.setViewport({ width: 1300, height: 900 });
await page.goto(base, { waitUntil: "networkidle0" });
await sleep(3500);
const snap = async () => page.evaluate(() => ({
  status: document.getElementById("status").textContent,
  packets: (document.querySelector("#kpis .kpi .value") || {}).textContent,
  alertRows: document.querySelectorAll("#alerts tbody tr.row").length,
  rules: [...document.querySelectorAll("#alerts tbody tr.row td:nth-child(4)")].map(t => t.textContent),
}));
const before = await snap();
console.log("BEFORE traffic:", JSON.stringify(before));
await new Promise((res, rej) => execFile("python3", ["scripts/loopback_demo.py"], { cwd: "/home/claude/ai-nids" }, (e) => e ? rej(e) : res()));
await sleep(5000);               // let the page poll (it refreshes every 2 s while live)
const during = await snap();
console.log("DURING (no page reload):", JSON.stringify(during));
process.kill(monitorPid, "SIGINT");     // same as pressing Ctrl+C in the monitor
await sleep(9000);               // run is marked finished; page polls every 5 s once not live
const after = await snap();
console.log("AFTER stop:", JSON.stringify({ status: after.status, packets: after.packets, alertRows: after.alertRows }));
console.log("PROBLEMS:", JSON.stringify(problems));
await browser.close();
