#!/usr/bin/env node
'use strict';

const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const viewPath = process.argv[2];
if (!viewPath) {
	console.error('Usage: node turboacc-ui-test.js <path-to-overview.js>');
	process.exit(2);
}

const source = fs.readFileSync(viewPath, 'utf8');

assert(!source.includes('window.confirm(') && !/\bconfirm\s*\(/.test(source), 'overview.js must not call window.confirm()');
assert(!source.includes('location.reload'), 'overview.js must never force location.reload()');
assert(!source.includes('backdrop-filter'), 'overview.js must never use backdrop-filter');
assert(!source.includes('#333') && !source.includes('#e6e6e6'), 'overview.js must not hardcode #333/#e6e6e6');
assert(source.includes("'require ui';"), 'overview.js must require LuCI ui');
assert(source.includes('ui.showModal('), 'overview.js must use ui.showModal for reset confirmation');
assert(source.includes('luci.zwrt_turboacc'), 'overview.js must invoke luci.zwrt_turboacc');
assert(source.includes('?v=1.8.0'), 'overview.js must reference CSS cache-buster ?v=1.8.0');
assert(source.includes('dscp:ef'), 'overview.js bypass placeholder must mention dscp:ef');
assert(source.includes('IPv6'), 'overview.js bypass placeholder must mention IPv6');

const fixtureSummary = {
	version: '1.1.0',
	features: {
		target: 'mediatek/filogic',
		arch: 'aarch64_cortex-a53',
		model: 'AirPi AP3000M',
		kernel: '6.18.60',
		fw4: true,
		offloading: true,
		offloading_hw: true,
		offloading_hw_ipv6: false,
		proxy_bypass: true,
		engines: { flow_offloading: true, fast_classifier: false, shortcut_fe_cm: false, mediatek_hnat: false, qca_nss_ecm: false },
		fullcone: true,
		fullcone_boolean: true,
		fullcone_nft: true,
		fullcone_broadcom: false,
		fullcone6: true,
		tcpcca: true,
		cca: [ 'reno', 'cubic', 'bbr' ],
		qdisc_supported: true,
		qdiscs: [ 'fq_codel', 'fq' ],
		wed: true,
		wed_module: 'mt7915e',
		bridger_installed: false,
		irqbalance_installed: true,
		packet_steering: true,
		packet_steering_all_cpus: true
	},
	status: {
		engine: 'flow_offloading',
		hw: false,
		hw_requested: true,
		hw_fallback: true,
		flowtable_devices: [ 'eth0', 'eth1', 'eth2', 'phy1-ap0' ],
		flowtable_device_details: [
			{ name: 'eth0', driver: 'mtk_soc_eth', hw_capable: true },
			{ name: 'eth2', driver: 'cdc_ncm', hw_capable: false }
		],
		fullcone: 'nft',
		fullcone6: false,
		fullcone_zones: [ 'wan' ],
		proxy_bypass_live: true,
		cca: 'bbr',
		qdisc: 'fq_codel',
		sysctl_persisted: true,
		running: true,
		wed_kernel: false,
		wed_boot: false,
		wed_reboot_required: false,
		mtk_ppe: { available: true, bound: 42, total: 128, ppe_count: 2 },
		bridger: { installed: false, running: false },
		irqbalance: { installed: true, enabled: true, running: true },
		packet_steering: '1',
		steering_flows: 0,
		conntrack: { count: 99, max: 63488, pct: 0, recommended_max: 65536, mem_mib: 489 }
	},
	config: {
		fastpath: 'flow_offloading',
		fastpath_fo_hw: true,
		fastpath_fo_hw_ipv6: true,
		fastpath_mh_eth_hnat_wed: false,
		proxy_bypass: true,
		fullcone: '1',
		fullcone6: false,
		tcpcca: 'bbr',
		default_qdisc: 'fq_codel',
		conntrack_max: 65536,
		packet_steering: '1',
		steering_flows: 0,
		preset: 'custom'
	},
	environment: {
		proxies: [
			{ id: 'sing-box', name: 'sing-box', via: 'nft table sing-box', mode: 'tproxy' },
			{ id: 'tun:openbox-tun', name: 'TUN 透明代理 (openbox-tun)', via: 'iface openbox-tun', mode: 'tun' }
		],
		proxy_active: true,
		proxy_modes: { has_tun: true, has_tproxy: true },
		sqm_active: false
	},
	conflicts: [
		{
			severity: 'warn',
			code: 'uci_drift',
			title: '检测到 TurboACC 与原生防火墙配置存在漂移',
			detail: 'flow_offloading 不一致',
			action_type: 'sync_firewall',
			recommended_preset: null
		},
		{
			severity: 'warn',
			code: 'proxy_hw_offload',
			title: '检测到透明代理与硬件流分载同时开启',
			detail: '建议切换代理兼容均衡预设',
			recommended_preset: 'proxy_compat'
		}
	],
	diagnostics: {
		fw4_caps: { fw4: true, flow_offloading: true, flow_offloading_hw: true, fullcone: true, fullcone_boolean: true },
		nft_tables: [ 'fw4', 'openbox', 'sing-box' ],
		flowtable_present: true,
		hw_offload_flag: false,
		flowtable_devices: [ 'eth0', 'eth1', 'eth2', 'phy1-ap0' ],
		flowtable_device_details: [
			{ name: 'eth0', driver: 'mtk_soc_eth', hw_capable: true },
			{ name: 'eth2', driver: 'cdc_ncm', hw_capable: false }
		],
		proxy_bypass_live: true,
		mtk_ppe: { available: true, bound: 42, total: 128, ppe_count: 2 },
		bridger: { installed: false, running: false },
		irqbalance: { installed: true, enabled: true, running: true }
	}
};

const rpcCalls = [];
const modalEvents = [];
const pollCallbacks = [];

function makeNode(tag, attrs, children) {
	const listeners = {};
	const classes = new Set();
	const node = {
		tagName: String(tag || 'div').toUpperCase(),
		attrs: {},
		style: {},
		children: [],
		textContent: '',
		value: '',
		checked: false,
		disabled: false,
		get className() { return Array.from(classes).join(' '); },
		set className(v) {
			classes.clear();
			String(v || '').split(/\s+/).filter(Boolean).forEach(function(c) { classes.add(c); });
		},
		classList: {
			add: function(c) { classes.add(c); },
			remove: function(c) { classes.delete(c); },
			toggle: function(c, force) {
				if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
				else if (force) classes.add(c);
				else classes.delete(c);
			},
			contains: function(c) { return classes.has(c); }
		},
		set innerHTML(v) { if (v === '') this.children = []; },
		setAttribute: function(k, v) { this.attrs[k] = String(v); if (k === 'class') this.className = v; },
		appendChild: function(ch) { if (ch != null) this.children.push(ch); return ch; },
		querySelector: function(sel) {
			const m = sel.match(/option\[value="([^"]+)"\]/);
			if (m) return this.children.find(function(c) { return c.tagName === 'OPTION' && c.value === m[1]; }) || null;
			return null;
		},
		addEventListener: function(ev, fn) { if (!listeners[ev]) listeners[ev] = []; listeners[ev].push(fn); },
		dispatch: function(ev, arg) { (listeners[ev] || []).forEach(function(fn) { fn(arg || {}); }); }
	};
	if (attrs) {
		Object.keys(attrs).forEach(function(k) {
			if (k === 'class') node.className = attrs[k];
			else if (k === 'click' && typeof attrs[k] === 'function') node.addEventListener('click', attrs[k]);
			else if (k === 'value') node.value = String(attrs[k]);
			else if (k === 'disabled' && attrs[k] !== null) node.disabled = true;
			else if (attrs[k] !== null && attrs[k] !== undefined) node.attrs[k] = String(attrs[k]);
		});
	}
	if (typeof children === 'string') node.textContent = children;
	else if (Array.isArray(children)) {
		children.forEach(function(ch) {
			if (typeof ch === 'string') node.textContent += ch;
			else if (ch != null) node.appendChild(ch);
		});
	}
	return node;
}

function findAll(root, pred, out) {
	out = out || [];
	if (!root || typeof root !== 'object') return out;
	if (pred(root)) out.push(root);
	if (Array.isArray(root.children)) root.children.forEach(function(ch) { findAll(ch, pred, out); });
	return out;
}

const sandbox = {
	console, Promise, setTimeout, clearTimeout, Object, Array, Number, String, Math, JSON, parseInt,
	E: makeNode,
	L: {
		resource: function(p) { return '/luci-static/resources/' + p; },
		url: function(p) { return '/cgi-bin/luci/' + p; }
	},
	document: {
		head: makeNode('head'),
		querySelector: function() { return null; },
		createElementNS: function(_ns, tag) { return makeNode(tag); }
	},
	view: { extend: function(spec) { return spec; } },
	poll: { add: function(fn) { pollCallbacks.push(fn); } },
	rpc: {
		declare: function(desc) {
			return function() {
				const args = Array.prototype.slice.call(arguments);
				rpcCalls.push({ method: desc.method, args: args });
				if (desc.method === 'summary') return Promise.resolve(fixtureSummary);
				if (desc.method === 'bufferbloat_test') return Promise.resolve({ ok: true, host: '223.5.5.5', idle_ms: 18.2, loaded_ms: 26.5, delta_ms: 8.3, grade: 'A', label: '优秀', advice: '顺滑' });
				return Promise.resolve({ ok: true, summary: fixtureSummary });
			};
		}
	},
	ui: {
		showModal: function(title, children) { modalEvents.push({ title, children }); },
		hideModal: function() {}
	}
};

const body = source.replace(/^\s*'require\s+[^']+';\s*$/gm, '');
const viewObj = vm.runInNewContext('(function() {\n' + body + '\n})()', sandbox, { filename: viewPath });

const helperExport = body.replace(/return\s+view\.extend\([\s\S]*$/, 'return { isRpcOk, availableEngines };');
const helpers = vm.runInNewContext('(function() {\n' + helperExport + '\n})()', sandbox, { filename: viewPath });

assert.strictEqual(helpers.isRpcOk({ ok: true }), true);
assert.strictEqual(helpers.isRpcOk({ rc: 0 }), false);
assert.strictEqual(helpers.isRpcOk({ ok: true, error: 'fail' }), false);
assert.deepStrictEqual(Array.from(helpers.availableEngines({ offloading: true, engines: { flow_offloading: true } }, 'disabled')), [ 'disabled', 'flow_offloading' ]);

(async function run() {
	const data = await viewObj.load();
	const root = viewObj.render(data);
	assert(root.classList.contains('zta-page'), 'root must have .zta-page');
	assert.strictEqual(pollCallbacks.length, 1);

	const tabs = findAll(root, function(n) { return n.attrs && n.attrs['data-tab']; });
	assert.strictEqual(tabs.length, 2, 'must render 2 tabs');

	// Conflict banner sync-from-firewall button triggers sync_from_firewall RPC
	const syncBtn = findAll(root, function(n) { return n.tagName === 'BUTTON' && n.textContent === '以防火墙为准同步'; })[0];
	assert(syncBtn, 'UCI drift advisory must render sync-from-firewall button');
	syncBtn.dispatch('click');
	await new Promise(function(r) { setTimeout(r, 20); });
	assert(rpcCalls.some(function(c) { return c.method === 'sync_from_firewall'; }), 'clicking sync button must invoke sync_from_firewall');

	// Conflict banner recommended preset button triggers apply_preset('proxy_compat')
	const recBtn = findAll(root, function(n) { return n.tagName === 'BUTTON' && n.textContent === '一键应用推荐预设'; })[0];
	assert(recBtn, 'recommended preset button must render for proxy+hw conflict');
	recBtn.dispatch('click');
	await new Promise(function(r) { setTimeout(r, 20); });
	const presetCall = rpcCalls.find(function(c) { return c.method === 'apply_preset'; });
	assert(presetCall && presetCall.args[0] === 'proxy_compat', 'clicking advisory button must call apply_preset(proxy_compat)');

	// Diagnostics tab includes Bufferbloat self-test button
	const bbBtn = findAll(root, function(n) { return n.attrs && n.attrs['data-bb-run'] === '1'; })[0];
	assert(bbBtn, 'bufferbloat self-test button must exist');
	bbBtn.dispatch('click');
	await new Promise(function(r) { setTimeout(r, 20); });
	assert(rpcCalls.some(function(c) { return c.method === 'bufferbloat_test'; }), 'clicking bufferbloat button must invoke bufferbloat_test');

	// Diagnostics tab includes link to ZWRT nftables flow chart
	const flowLink = findAll(root, function(n) { return n.tagName === 'A' && n.textContent.indexOf('nftables 流向图') >= 0; })[0];
	assert(flowLink && flowLink.attrs.href === '/cgi-bin/luci/admin/status/nftables', 'diagnostics must link to admin/status/nftables');

	// Multi-PPE count badge
	const ppePill = findAll(root, function(n) { return n.textContent && n.textContent.indexOf('MTK PPE (2x)') >= 0; })[0];
	assert(ppePill, 'multi-PPE hardware stack pill must render (2x) when ppe_count > 1');

	// Reset defaults must confirm via ui.showModal before invoking RPC
	const resetBtn = findAll(root, function(n) { return n.tagName === 'BUTTON' && n.textContent === '恢复出厂默认'; })[0];
	assert(resetBtn, 'reset button must exist');
	const beforeReset = rpcCalls.length;
	resetBtn.dispatch('click');
	await new Promise(function(r) { setTimeout(r, 20); });
	assert.strictEqual(modalEvents.length, 1, 'reset must prompt ui.showModal');
	assert.strictEqual(rpcCalls.length, beforeReset, 'reset must not execute before confirmation');

	console.log('zwrt-turboacc UI behavioral & contract tests passed');
})().catch(function(err) {
	console.error(err);
	process.exit(1);
});
