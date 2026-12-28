// SPDX-License-Identifier: GPL-2.0-or-later
/* The page of the module in a browser, with a stand-in for what the app of KernelSU gives
 * it (WebViewInterface.kt): node test/page.mjs [DIRECTORY for pictures]. Needs playwright.
 * And that everything the module shows is there in both languages, in the words of the
 * app's design. U1 to U7 of test-plan.md.
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { execSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(execSync("npm root -g").toString().trim() + "/")("playwright");
const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "../module/webroot");
const pictures = process.argv[2];
const ON = { t: "state", v: 1, version: "v0.1.0-170-gabcdef0", run: "on", net: true, server: "ok", key: "ok", since: 1798460000 };
const OFF = { ...ON, run: "off", net: null, server: null, since: null };
let n = 0, failed = 0;

function ok(name, what, good, seen) {
	console.log(`${good ? "ok" : "not ok"} ${++n} [${name}] ${what}`);
	if (!good) {
		failed++;
		console.log("  " + JSON.stringify(seen));
	}
}

/* In the page: root shells that take a while, and a phone as the test wants it. */
function standIn(phone) {
	window.phone = phone;
	phone.ran = [];
	const answers = {
		"app state": () => phone.gone ? [127, ""] : [0, `${JSON.stringify(phone.state)}\n{"t":"troubles","apps":[]}`],
		"app language": () => [0, JSON.stringify({ t: "language", tag: phone.tag })],
		"check": () => [1, "", "bpfroute: /data/adb/bpfroute/bpfroute.conf:7: <b>unknown</b> word"],
		"app start": () => {
			if (phone.error)
				return [1, JSON.stringify({ t: "error", code: phone.error, message: "" })];
			phone.state = phone.on;
			return [0, ""];
		},
		"app stop": () => {
			phone.state = phone.off;
			return [0, ""];
		},
	};
	window.ksu = {
		spawn(command, args, options, name) {
			const what = /^\/data\/adb\/modules\/bpfroute\/bin\/bpfroute (.*) <\/dev\/null$/.exec(command)?.[1];
			if (what !== "app state" && what !== "app language")
				phone.ran.push(what ?? command);
			setTimeout(() => {
				const [code, out, err] = answers[what]();
				for (const line of out ? out.split("\n") : [])
					window[name].stdout.emit("data", line);
				if (err)
					window[name].stderr.emit("data", err);
				window[name].emit("exit", code);
			}, phone.slow?.[what] ?? 20);
		},
	};
}

const browser = await chromium.launch();

async function open(phone, dark = false) {
	const page = await browser.newPage({ viewport: { width: 393, height: 780 }, deviceScaleFactor: 2, colorScheme: dark ? "dark" : "light", timezoneId: "Asia/Shanghai" });
	page.wrong = [];
	page.on("pageerror", e => page.wrong.push(String(e)));
	page.on("dialog", d => page.wrong.push(d.message()));
	await page.route("**/*", route => {
		const path = new URL(route.request().url()).pathname;
		if (path.startsWith("/internal/"))
			return route.fulfill({ contentType: "text/css", body: path.endsWith("insets.css") ? ":root { --window-inset-top: 32px; }" : "" });
		if (path === "/favicon.ico")
			return route.fulfill({ status: 404 });
		return route.fulfill({ path: join(ROOT, path === "/" ? "index.html" : path) });
	});
	await page.addInitScript(standIn, { on: ON, off: OFF, tag: "zh-CN", ...phone });
	await page.goto("https://mui.kernelsu.org/");
	await page.waitForSelector("main:not([hidden])");
	return page;
}

const see = page => page.evaluate(() => ({
	title: document.querySelector("h2").textContent,
	more: document.querySelector("#state p").textContent,
	color: document.querySelector("#state").className,
	buttons: [...document.querySelectorAll("button")].filter(b => !b.hidden).map(b => b.textContent),
	rows: Object.fromEntries([...document.querySelectorAll("dl > div")].map(d => [...d.children].map(c => c.textContent))),
	failed: document.querySelector("#failed").hidden ? null : document.querySelector("#failed").textContent,
	check: document.querySelector("#check").hidden ? null : document.querySelector("#check").textContent,
	ran: phone.ran,
}));

async function until(page, good) {
	let seen;
	for (let i = 0; i < 100; i++) {
		seen = await see(page);
		if (good(seen))
			return [true, seen];
		await page.waitForTimeout(50);
	}
	return [false, seen];
}

const picture = (page, name) => pictures && page.screenshot({ path: join(pictures, `${name}.png`) });

const looks = [
	["on", ON, "已开启", "", "on", ["关闭"], "On", ["Turn off"]],
	["off", OFF, "已关闭", "所有应用均为直接连接", "", ["开启"], "Off", ["Turn on"]],
	["starting", { ...ON, run: "starting" }, "正在开启…", "", "", ["关闭"], "Turning on…", ["Turn off"]],
	["hold", { ...ON, run: "hold", server: null }, "已暂停", "使用代理的应用已暂停联网", "", ["开启", "关闭"], "Paused", ["Turn on", "Turn off"]],
	["bad", { ...ON, run: "bad" }, "无法应用配置", "请修正配置文件。修正后会自动开启。", "wrong", ["关闭"], "Can’t apply the configuration", ["Turn off"]],
	["down", { ...OFF, run: "down" }, "请重启设备", "模块将在重启后生效", "", [], "Restart your device", []],
	["no-network", { ...ON, net: false }, "已开启", "无法访问互联网。网络恢复后会自动重新连接。", "wrong", ["关闭"], "On", ["Turn off"]],
	["no-server", { ...ON, server: "unreachable" }, "已开启", "无法连接到服务器。使用代理的应用暂时无法访问互联网。", "wrong", ["关闭"], "On", ["Turn off"]],
	["silent", { ...ON, server: "silent" }, "已开启", "服务器没有响应。请检查密码和设备时间。", "wrong", ["关闭"], "On", ["Turn off"]],
	["no-key", { ...ON, key: "missing" }, "已开启", "无法读取服务器密码。请在“分流”应用中重新设置服务器。", "wrong", ["关闭"], "On", ["Turn off"]],
];
for (const [name, state, title, more, color, buttons, english, englishButtons] of looks) {
	let page = await open({ state });
	let [good, s] = await until(page, s => s.title === title && s.more === more && s.color === color && `${s.buttons}` === `${buttons}`);
	ok("U1", `${name}, in Chinese`, good && !page.wrong.length, [s, page.wrong]);
	await picture(page, `${name}-zh`);
	await page.close();
	page = await open({ state, tag: "en" }, true);
	[good, s] = await until(page, s => s.title === english && `${s.buttons}` === `${englishButtons}`);
	ok("U1", `${name}, in English`, good && !/[\u4e00-\u9fff]/.test(await page.innerText("body")) && !page.wrong.length, [s, page.wrong]);
	await picture(page, `${name}-en-dark`);
	ok("U1", `${name}: it fits`, await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
	await page.close();
}

let page = await open({ state: ON });
let [good, s] = await until(page, s => s.title === "已开启");
ok("U2", "what is known is there", good && s.rows["网络"] === "已连接" && s.rows["服务器"] === "已连接" && s.rows["版本"] === ON.version && /2026/.test(s.rows["开启时间"]), s);
await page.waitForTimeout(400);
ok("U3", "opening it changes nothing", (await see(page)).ran.length === 0, await see(page));
await page.click("#off");
[good, s] = await until(page, s => s.title === "已关闭");
ok("U3", "off by one press, which can be hours after the last", good && `${s.ran}` === "app stop" && `${s.buttons}` === "开启", s);
await page.click("#on");
[good, s] = await until(page, s => s.title === "已开启");
ok("U3", "and on again", good && `${s.ran}` === "app stop,app start", s);
await page.evaluate(() => { phone.state = phone.off; });
[good, s] = await until(page, s => s.title === "已关闭");
ok("U4", "it follows what others do", good, s);
await page.evaluate(() => { phone.slow = { "app start": 1500 }; });
await page.click("#on");
[good, s] = await until(page, s => s.title === "正在开启…" && `${s.buttons}` === "关闭");
ok("U5", "a start that takes long can be stopped", good, s);
await page.click("#off");
[good, s] = await until(page, s => s.title === "已关闭");
ok("U5", "at once", good, s);
await page.evaluate(() => { phone.state = phone.off; phone.on = phone.off; });
await page.waitForTimeout(1600);
s = await see(page);
ok("U5", "and nothing is said of the start that has been stopped", s.title === "已关闭" && s.failed === null, s);
await page.close();

for (const [code, zh] of [["no-server", "尚未设置服务器。请在“分流”应用中添加服务器。"], ["config", "无法开启。请修正配置文件，然后重试。"], ["kernel", "此设备的内核不支持 BPF 模式"], ["down", "无法开启。请重启设备，然后重试。"], ["timeout", "所需时间比预期更长"], ["unheard-of", "出现问题，请重试。"]]) {
	page = await open({ state: OFF, error: code });
	await page.click("#on");
	[good, s] = await until(page, s => s.failed === zh && (code !== "config" || s.check?.includes("<b>unknown</b>")));
	ok("U6", `it cannot be turned on: ${code}`, good && !page.wrong.length, [s, page.wrong]);
	if (code === "config")
		await picture(page, "config-zh");
	await page.close();
}
page = await open({ state: ON, gone: true });
[good, s] = await until(page, s => s.title === "无法获取状态。请重新安装模块，然后重试。" && !s.buttons.length);
ok("U6", "the program is not there", good, s);
await page.close();
await browser.close();

/* What there is to read, wherever it is. */
const read = path => readFileSync(join(HERE, "..", path), "utf8");
const uncommented = read("module/webroot/page.js").match(/const TEXTS = (\{[\s\S]*?\n\});/)[1];
const texts = new Function(`return ${uncommented}`)();
const flat = (o, at = "") => Object.entries(o).flatMap(([k, v]) => typeof v === "string" ? [[at + k, v]] : flat(v, `${at}${k}.`));
const en = flat(texts.en), zh = flat(texts["zh-CN"]);
ok("U7", "the page has the same texts in both", `${en.map(t => t[0])}` === `${zh.map(t => t[0])}`, [en, zh]);
const chinese = s => /[\u4e00-\u9fff]/.test(s);
const shown = [...read("shown.c").matchAll(/"([^"]*(?:…|·|apps|应用)[^"]*)"/g)].map(m => m[1]);
const said = [...read("module/customize.sh").matchAll(/\$\(text \\\n\s*"(.*)" \\\n\s*"(.*)"\)/g)].map(m => [m[1], m[2]]);
ok("U7", "so do the list of modules and the installer", shown.length === 10 && shown.filter(chinese).length === 5 && said.length === 8 && said.every(([a, b]) => !chinese(a) && chinese(b)) && read("module/customize.sh").split("$(text ").length === 9, [shown, said]);
const all = [...zh.map(t => t[1]), ...shown.filter(chinese), ...said.map(t => t[1])];
const not = /走代理|直连|内网|外网|拉黑|拦截|失败|连不上|不能|没法|开着|关掉|停着|你|您|！|~|出站|策略/;
ok("U7", "none has a word that the design rules out", !all.some(t => not.test(t)), all.filter(t => not.test(t)));
ok("U7", "several sentences end with a full stop, one alone does not", all.every(t => t.includes("。") ? t.endsWith("。") : true), all.filter(t => t.includes("。") && !t.endsWith("。")));
ok("U7", "nowhere else is anything in Chinese", !chinese(read("module/module.prop.in") + read("app.c") + read("main.c") + read("module/webroot/index.html")), null);

console.log(`1..${n}\n# Totals: pass:${n - failed} fail:${failed}`);
process.exit(failed ? 1 : 0);
