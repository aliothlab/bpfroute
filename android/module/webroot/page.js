// SPDX-License-Identifier: GPL-2.0-or-later
/* The page of the module in the app of KernelSU: how it is, on and off. All else is set
 * in the app. It asks this program as the app does, see interface.md, and by commands
 * that are fixed: nothing that comes from outside gets into one, or into the page as
 * anything but text.
 *
 * ksu.exec() keeps the page waiting, ksu.spawn() does not: WebViewInterface.kt.
 */
"use strict";

const BPFROUTE = "/data/adb/modules/bpfroute/bin/bpfroute";
const EVERY = 2000; // ms

// The words are those of the app's design, see develop.md.
const TEXTS = {
	"en": {
		on: "On",
		off: "Off",
		starting: "Turning on…",
		stopping: "Turning off…",
		hold: "Paused",
		bad: "Can’t apply the configuration",
		down: "Restart your device",
		off_: "All apps are connecting directly",
		hold_: "Internet access is paused for proxied apps",
		bad_: "Fix the configuration file. It turns on automatically after that.",
		down_: "The module takes effect after a restart",
		no_network: "No internet. Reconnects automatically when you’re back online.",
		no_server: "Can’t connect to server. Proxied apps can’t access the internet.",
		silent: "Server isn’t responding. Check the password and your device’s time.",
		locked: "Can’t read the server password until you unlock your device. Proxied apps can’t access the internet.",
		missing: "Can’t read the server password. Set up the server again in App Routing.",
		turn_on: "Turn on",
		turn_off: "Turn off",
		network: "Network",
		server: "Server",
		since: "On since",
		version: "Version",
		connected: "Connected",
		disconnected: "Not connected",
		unused: "Not used yet",
		unresolved: "Can’t resolve the server address",
		unreachable: "Can’t connect",
		not_responding: "Not responding",
		failed: {
			"no-server": "No server yet. Add one in App Routing.",
			"config": "Can’t turn on. Fix the configuration file, then try again.",
			"kernel": "This device’s kernel doesn’t support BPF mode",
			"down": "Can’t turn on. Restart your device, then try again.",
			"timeout": "This is taking longer than expected",
			"": "Something went wrong. Try again.",
		},
		no_module: "Can’t get the status. Reinstall the module, then try again.",
	},
	"zh-CN": {
		on: "已开启",
		off: "已关闭",
		starting: "正在开启…",
		stopping: "正在关闭…",
		hold: "已暂停",
		bad: "无法应用配置",
		down: "请重启设备",
		off_: "所有应用均为直接连接",
		hold_: "使用代理的应用已暂停联网",
		bad_: "请修正配置文件。修正后会自动开启。",
		down_: "模块将在重启后生效",
		no_network: "无法访问互联网。网络恢复后会自动重新连接。",
		no_server: "无法连接到服务器。使用代理的应用暂时无法访问互联网。",
		silent: "服务器没有响应。请检查密码和设备时间。",
		locked: "首次解锁设备前无法读取服务器密码。使用代理的应用暂时无法访问互联网。",
		missing: "无法读取服务器密码。请在“分流”应用中重新设置服务器。",
		turn_on: "开启",
		turn_off: "关闭",
		network: "网络",
		server: "服务器",
		since: "开启时间",
		version: "版本",
		connected: "已连接",
		disconnected: "未连接",
		unused: "尚未使用",
		unresolved: "无法解析服务器地址",
		unreachable: "无法连接",
		not_responding: "没有响应",
		failed: {
			"no-server": "尚未设置服务器。请在“分流”应用中添加服务器。",
			"config": "无法开启。请修正配置文件，然后重试。",
			"kernel": "此设备的内核不支持 BPF 模式",
			"down": "无法开启。请重启设备，然后重试。",
			"timeout": "所需时间比预期更长",
			"": "出现问题，请重试。",
		},
		no_module: "无法获取状态。请重新安装模块，然后重试。",
	},
};

const $ = id => document.getElementById(id);
let tag = "en";
let text = TEXTS[tag];
let state = null; // the last one, or null if there is no answer
let doing = null; // "start" or "stop", while that runs
let calls = 0;

/* Resolves to { code, out, err } once it has ended. */
function run(command) {
	return new Promise(resolve => {
		const name = `ended${++calls}`;
		const out = [], err = [];
		window[name] = {
			stdout: { emit: (_, line) => out.push(line) },
			stderr: { emit: (_, line) => err.push(line) },
			emit(event, code) {
				if (event !== "exit")
					return;
				delete window[name];
				resolve({ code, out, err });
			},
		};
		// it reads what the shell reads otherwise
		ksu.spawn(`${BPFROUTE} ${command} </dev/null`, "[]", "{}", name);
	});
}

/* The line of that kind it says, see interface.md. */
function said(result, kind) {
	return result.out.map(line => {
		try {
			return JSON.parse(line);
		} catch {
			return null;
		}
	}).findLast(line => line?.t === kind);
}

/* What is wrong while it is on, the first thing first. */
function wrong(s) {
	if (s.net === false)
		return text.no_network;
	if (s.key === "locked" || s.key === "missing")
		return text[s.key];
	if (s.server === "unresolved" || s.server === "unreachable")
		return text.no_server;
	return s.server === "silent" ? text.silent : null;
}

function rows(s) {
	const servers = {
		ok: text.connected, unresolved: text.unresolved,
		unreachable: text.unreachable, silent: text.not_responding,
	};
	const all = [];

	if (s.run === "on") {
		if (s.net !== null)
			all.push([text.network, s.net ? text.connected : text.disconnected]);
		all.push([text.server, servers[s.server] ?? text.unused]);
	}
	if (s.since)
		all.push([text.since, new Date(s.since * 1000).toLocaleString(tag,
			{ dateStyle: "medium", timeStyle: "short" })]);
	all.push([text.version, s.version]);
	return all;
}

function row([name, value]) {
	const div = document.createElement("div");
	const dt = document.createElement("dt"), dd = document.createElement("dd");

	dt.textContent = name;
	dd.textContent = value;
	div.append(dt, dd);
	return div;
}

function show() {
	const s = state;
	const is = s?.run;
	const problem = is === "on" ? wrong(s) : null;
	const isOn = ["on", "hold", "starting", "bad"].includes(is);
	let title, more = "";

	document.querySelector("main").hidden = false;
	if (!s) {
		title = text.no_module;
	} else if (doing === "stop") {
		title = text.stopping;
	} else if (doing === "start" && is !== "on") {
		title = text.starting;
	} else {
		title = text[is] ?? is;
		more = problem ?? text[`${is}_`] ?? "";
	}
	$("state").className = !s || problem || (is === "bad" && !doing) ? "wrong" :
		is === "on" && !doing ? "on" : "";
	$("state").querySelector("h2").textContent = title;
	$("state").querySelector("p").textContent = more;
	// a stop holds also while a start is under way
	$("on").hidden = !s || is === "down" || (isOn && is !== "hold") || !!doing;
	$("off").hidden = !s || (!isOn && doing !== "start") || doing === "stop";
	$("on").textContent = text.turn_on;
	$("on").className = "main";
	$("off").textContent = text.turn_off;
	document.querySelector("dl").replaceChildren(...(s ? rows(s).map(row) : []));
	document.querySelector("dl").hidden = !s;
}

function fail(message) {
	$("failed").textContent = message ?? "";
	$("failed").hidden = !message;
}

/* The lines that say what is wrong with the configuration, as they are. */
async function check() {
	const lines = (await run("check")).err;

	$("check").textContent = lines.join("\n");
	$("check").hidden = !lines.length;
}

let asked = 0, answered = 0;

async function ask() {
	const mine = ++asked;
	const now = said(await run("app state"), "state");

	// one that was asked later has been faster
	if (mine < answered)
		return;
	answered = mine;
	const was = state?.run;
	state = now ?? null;
	if (state?.run === "bad" && was !== "bad")
		check();
	else if (state?.run !== "bad" && was === "bad")
		$("check").hidden = true;
	show();
}

async function act(what) {
	fail(null);
	$("check").hidden = true;
	doing = what;
	show();
	const result = await run(`app ${what}`);
	// what was pressed later counts, and says what became of it
	if (doing !== what)
		return;
	doing = null;
	const code = result.code ? said(result, "error")?.code ?? "" : null;
	if (code !== null && code !== "stopped") {
		fail(text.failed[code] ?? text.failed[""]);
		if (code === "config")
			check();
	}
	await ask();
}

async function language() {
	const now = said(await run("app language"), "language")?.tag;

	tag = now in TEXTS ? now : "en";
	text = TEXTS[tag];
	document.documentElement.lang = tag;
}

$("on").addEventListener("click", () => act("start"));
$("off").addEventListener("click", () => act("stop"));

async function begin() {
	await language();
	await ask();
}

document.addEventListener("visibilitychange", () => document.hidden || begin());
setInterval(() => document.hidden || asked > answered || ask(), EVERY);
begin();
