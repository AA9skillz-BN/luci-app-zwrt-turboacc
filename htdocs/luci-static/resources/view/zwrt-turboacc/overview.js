'use strict';
'require view';
'require poll';
'require rpc';
'require ui';

var callSummary = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'summary', expect: {} });
var callApplyConfig = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'apply_config', params: [ 'config' ], expect: {} });
var callApplyPreset = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'apply_preset', params: [ 'preset' ], expect: {} });
var callReloadRules = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'reload_rules', expect: {} });
var callResetDefaults = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'reset_defaults', expect: {} });
var callSyncFromFirewall = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'sync_from_firewall', expect: {} });
var callBufferbloatTest = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'bufferbloat_test', params: [ 'host' ], expect: {} });
var callTuneConntrack = rpc.declare({ object: 'luci.zwrt_turboacc', method: 'tune_conntrack', expect: {} });

var SVG_NS = 'http://www.w3.org/2000/svg';

var ENGINE_META = {
	disabled: { title: '关闭（原生转发路径）', desc: '不使用流分载旁路，所有流量完整经过 Netfilter 钩子（最适合 SQM 或复杂代理排障）' },
	flow_offloading: { title: 'firewall4 流分载 (推荐)', desc: 'ImmortalWrt 原生 nftables flowtable 软/硬件流分载，与 fw4 架构深度兼容' },
	fast_classifier: { title: 'Shortcut-FE (fast_classifier)', desc: '高通 SFE 内核旁路模块，与 firewall4 流分载互斥' },
	shortcut_fe_cm: { title: 'Shortcut-FE CM', desc: 'Shortcut-FE 连接管理器内核模块' },
	mediatek_hnat: { title: 'MediaTek HNAT (mtkhnat)', desc: '联发科私有驱动硬件 NAT 卸载引擎' },
	qca_nss_ecm: { title: 'Qualcomm NSS ECM', desc: '高通 NSS 硬件加速引擎（需 full tier 模式）' }
};

var DEFAULT_PRESETS = {
	direct_hw: {
		id: 'direct_hw',
		name: '极速硬件直连',
		desc: '优先软/硬件流分载 + Full-Cone + BBR + 全核分流，适合无透明代理高速直连'
	},
	proxy_compat: {
		id: 'proxy_compat',
		name: '代理兼容均衡',
		desc: '推荐 · 软件分载 + 代理标记旁路保护 + Full-Cone + BBR/fq_codel + 全核分流，适配 Open-Box / sing-box / OpenClash'
	},
	gaming_nat1: {
		id: 'gaming_nat1',
		name: '游戏低延迟 NAT1',
		desc: '软件分载 + Full-Cone NAT1 + BBR + 深度 RFS 流表，优化主机/P2P 联机'
	},
	clean_bbr: {
		id: 'clean_bbr',
		name: '纯净排障 / SQM 友好',
		desc: '关闭流分载与 Full-Cone，仅保留 BBR 与多核分流，兼容 SQM 精确限速与排障'
	}
};

var TA_CACHE_KEY = 'zwrt.turboacc.snapshot.v1';
var TA_CACHE_TTL_MS = 180000;

function readTaCache() {
	if (typeof sessionStorage === 'undefined')
		return null;
	try {
		var raw = sessionStorage.getItem(TA_CACHE_KEY);
		if (!raw) return null;
		var obj = JSON.parse(raw);
		if (!obj || !obj.ts || (Date.now() - obj.ts) > TA_CACHE_TTL_MS || !obj.data || !obj.data.features)
			return null;
		return obj.data;
	} catch (e) {
		return null;
	}
}

function writeTaCache(data) {
	if (typeof sessionStorage === 'undefined' || !data || !data.features)
		return;
	try {
		sessionStorage.setItem(TA_CACHE_KEY, JSON.stringify({ ts: Date.now(), data: data }));
	} catch (e) {}
}

function injectCss() {
	if (typeof document === 'undefined' || !document.head)
		return;
	if (document.querySelector('link[data-zwrt-turboacc-css]'))
		return;
	document.head.appendChild(E('link', {
		'rel': 'stylesheet',
		'data-zwrt-turboacc-css': '1',
		'href': L.resource('view/zwrt-turboacc/overview.css') + '?v=1.8.0'
	}));
}

function isRpcOk(res) {
	return !!(res && res.ok === true && !res.error);
}

function availableEngines(features, current) {
	var eng = (features && features.engines) || {};
	var list = [ 'disabled' ];
	if (features && features.offloading !== false)
		list.push('flow_offloading');
	[ 'fast_classifier', 'shortcut_fe_cm', 'mediatek_hnat', 'qca_nss_ecm' ].forEach(function(name) {
		if (name === 'qca_nss_ecm' && features && features.nss_ecm_ready === false)
			return;
		if (eng[name])
			list.push(name);
	});
	if (current && ENGINE_META[current] && list.indexOf(current) < 0)
		list.push(current);
	return list;
}

function engineLabel(engine) {
	return (ENGINE_META[engine] && ENGINE_META[engine].title) || '未启用';
}

function fullconeLabel(mode) {
	if (mode === '1' || mode === 'nft')
		return 'FULLCONENAT (nftables)';
	if (mode === '2' || mode === 'broadcom')
		return 'Broadcom NAT1';
	return '未启用';
}

function psLabel(mode) {
	if (mode === '2')
		return '全核启用 (All CPUs)';
	if (mode === '1')
		return '已启用 (RPS)';
	return '未启用';
}

function fmtCompactNum(n) {
	var v = Number(n || 0);
	if (v >= 1000000) return (v / 1000000).toFixed(1) + 'M';
	if (v >= 1000) return (v / 1000).toFixed(1) + 'K';
	return String(Math.round(v));
}

function devRoleTag(name, driver) {
	var n = String(name || '');
	var d = String(driver || '').toLowerCase();
	if (/rndis|cdc_|qmi|mbim|wwan/.test(d) || /^wwan|^usb/.test(n)) return '5G/USB';
	if (/^phy|^wlan|^ap|^ra/.test(n) || /mt79|ath|iwl/.test(d)) return 'Wi-Fi';
	return '以太网';
}

function buildSparklineSvg() {
	var svg = svgEl('svg', { 'class': 'zta-sparkline', 'viewBox': '0 0 120 24', 'preserveAspectRatio': 'none', 'aria-hidden': 'true' });
	var area = svgEl('polygon', { 'class': 'zta-spark-area', 'points': '' });
	var line = svgEl('polyline', { 'class': 'zta-spark-line', 'points': '' });
	svg.appendChild(area);
	svg.appendChild(line);
	return { svg: svg, area: area, line: line };
}

function buildBoltSvg() {
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', '28');
	svg.setAttribute('height', '28');
	svg.setAttribute('fill', 'currentColor');
	var path = document.createElementNS(SVG_NS, 'path');
	path.setAttribute('d', 'M13.5 2L4 13.5h6.5L9.5 22 20 10.5h-6.5L13.5 2z');
	svg.appendChild(path);
	return svg;
}

function buildPresetIconSvg(id) {
	var svg = document.createElementNS(SVG_NS, 'svg');
	svg.setAttribute('viewBox', '0 0 24 24');
	svg.setAttribute('width', '17');
	svg.setAttribute('height', '17');
	svg.setAttribute('fill', 'none');
	svg.setAttribute('stroke', 'currentColor');
	svg.setAttribute('stroke-width', '1.9');
	svg.setAttribute('stroke-linecap', 'round');
	svg.setAttribute('stroke-linejoin', 'round');
	var paths = {
		direct_hw: [ 'M13 2 3 14h9l-1 8 10-12h-9l1-8z' ],
		proxy_compat: [ 'M16 3h5v5', 'M4 20 21 3', 'M21 16v5h-5', 'M15 15l6 6', 'M4 4l5 5' ],
		gaming_nat1: [ 'M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2Z', 'M12 6a6 6 0 1 0 6 6', 'M12 10a2 2 0 1 0 2 2' ],
		clean_bbr: [ 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z', 'm9 12 2 2 4-4' ]
	};
	(paths[id] || paths.direct_hw).forEach(function(d) {
		var p = document.createElementNS(SVG_NS, 'path');
		p.setAttribute('d', d);
		svg.appendChild(p);
	});
	return svg;
}

function svgEl(tag, attrs, text) {
	var el = document.createElementNS(SVG_NS, tag);
	if (attrs) {
		Object.keys(attrs).forEach(function(k) { el.setAttribute(k, String(attrs[k])); });
	}
	if (text != null)
		el.textContent = String(text);
	return el;
}

function buildPacketFlowSvg() {
	var svg = svgEl('svg', {
		'class': 'zta-flow-svg',
		'viewBox': '0 0 820 120',
		'role': 'img',
		'aria-label': '实时数据包加速转发管线图'
	});

	// Base rails
	svg.appendChild(svgEl('path', { 'class': 'zta-flow-rail', 'd': 'M116 60 H188' }));
	svg.appendChild(svgEl('path', { 'class': 'zta-flow-rail', 'd': 'M296 60 C332 60, 338 28, 376 28 H514 C552 28, 558 60, 594 60' }));
	svg.appendChild(svgEl('path', { 'class': 'zta-flow-rail', 'd': 'M296 60 C332 60, 338 92, 376 92 H514 C552 92, 558 60, 594 60' }));
	svg.appendChild(svgEl('path', { 'class': 'zta-flow-rail', 'd': 'M702 60 H744' }));

	// Animated active beams
	var beamIn = svgEl('path', { 'class': 'zta-flow-beam is-entry', 'd': 'M116 60 H188' });
	var beamFast = svgEl('path', { 'class': 'zta-flow-beam is-fast', 'd': 'M296 60 C332 60, 338 28, 376 28 H514 C552 28, 558 60, 594 60' });
	var beamStd = svgEl('path', { 'class': 'zta-flow-beam is-std', 'd': 'M296 60 C332 60, 338 92, 376 92 H514 C552 92, 558 60, 594 60' });
	var beamOut = svgEl('path', { 'class': 'zta-flow-beam is-out', 'd': 'M702 60 H744' });
	svg.appendChild(beamIn);
	svg.appendChild(beamFast);
	svg.appendChild(beamStd);
	svg.appendChild(beamOut);

	function addNode(x, y, w, h, title, sub, cls) {
		var g = svgEl('g', { 'class': 'zta-fn-node ' + (cls || '') });
		var rect = svgEl('rect', { 'x': x, 'y': y, 'width': w, 'height': h, 'rx': '10' });
		var t1 = svgEl('text', { 'x': x + w / 2, 'y': y + 20, 'text-anchor': 'middle', 'class': 'zta-fn-t1' }, title);
		var t2 = svgEl('text', { 'x': x + w / 2, 'y': y + 36, 'text-anchor': 'middle', 'class': 'zta-fn-t2' }, sub);
		g.appendChild(rect);
		g.appendChild(t1);
		g.appendChild(t2);
		svg.appendChild(g);
		return { g: g, t1: t1, t2: t2 };
	}

	var nLan = addNode(16, 36, 100, 48, 'LAN 终端', '局域网入站', '');
	var nRps = addNode(188, 36, 108, 48, '多核引导', 'RPS / RFS', '');
	var nFast = addNode(376, 6, 138, 44, '流分载快车道', '未开启', 'is-lane');
	var nStd = addNode(376, 70, 138, 44, '常规 / 旁路', 'Netfilter', 'is-lane');
	var nTcp = addNode(594, 36, 108, 48, 'TCP / 队列', 'BBR · fq', '');
	var nWan = addNode(744, 36, 64, 48, '出口', 'WAN/5G', '');

	return {
		svg: svg,
		beamIn: beamIn,
		beamFast: beamFast,
		beamStd: beamStd,
		beamOut: beamOut,
		nLan: nLan,
		nRps: nRps,
		nFast: nFast,
		nStd: nStd,
		nTcp: nTcp,
		nWan: nWan
	};
}

function makeSwitch(checked, onChange) {
	var input = E('input', { 'type': 'checkbox' });
	input.checked = !!checked;
	if (onChange)
		input.addEventListener('change', function() { onChange(input.checked, input); });
	return {
		input: input,
		node: E('label', { 'class': 'zta-switch' }, [
			input,
			E('span', { 'class': 'zta-switch-slider' })
		])
	};
}

function showConfirmModal(title, bodyText, confirmLabel, danger) {
	return new Promise(function(resolve) {
		var doneFlag = false;
		function finish(val) {
			if (doneFlag)
				return;
			doneFlag = true;
			ui.hideModal();
			resolve(val);
		}
		ui.showModal(title, [
			E('p', { 'style': 'margin:0 0 14px; line-height:1.6;' }, bodyText),
			E('div', { 'style': 'display:flex; justify-content:flex-end; gap:8px;' }, [
				E('button', { 'class': 'zta-btn', 'type': 'button', 'click': function() { finish(false); } }, '取消'),
				E('button', { 'class': 'zta-btn ' + (danger ? 'zta-btn-danger' : 'zta-btn-primary'), 'type': 'button', 'click': function() { finish(true); } }, confirmLabel || '确认')
			])
		]);
	});
}

function cloneCfg(cfg) {
	return Object.assign({
		fastpath: 'disabled',
		fastpath_fo_hw: false,
		fastpath_fo_hw_ipv6: true,
		fastpath_fc_br: true,
		fastpath_fc_ipv6: true,
		fastpath_mh_eth_hnat: true,
		fastpath_mh_eth_hnat_v6: true,
		fastpath_mh_eth_hnat_wed: false,
		proxy_bypass: false,
		ft_auto_rebind: true,
		bypass_targets: '',
		fullcone: '0',
		fullcone6: false,
		tcpcca: 'cubic',
		default_qdisc: 'auto',
		conntrack_max: 0,
		sysctl_profile: 'default',
		bridger_enable: false,
		irqbalance_enable: false,
		packet_steering: '0',
		steering_flows: 0,
		preset: 'custom'
	}, cfg || {});
}

return view.extend({
	load: function() {
		injectCss();
		var cached = readTaCache();
		if (cached)
			return Promise.resolve({ _fromCache: true, data: cached });
		return callSummary().then(function(res) {
			if (res && res.features) writeTaCache(res);
			return { _fromCache: false, data: res || {} };
		}).catch(function() {
			return { _fromCache: false, data: {} };
		});
	},

	render: function(initial) {
		var fromCache = !!(initial && initial._fromCache);
		var summary = (initial && initial._fromCache !== undefined) ? (initial.data || {}) : (initial || {});
		var activeTab = 'console';
		var draft = cloneCfg(summary.config);
		var draftDirty = false;
		var busy = false;
		var toastTimer = null;

		var toastText = E('span', {}, '');
		var toastClose = E('button', { 'class': 'zta-btn zta-btn-sm', 'type': 'button' }, '关闭');
		var toastBox = E('div', { 'class': 'zta-toast' }, [ toastText, toastClose ]);

		function showToast(msg, kind) {
			toastText.textContent = msg;
			toastBox.className = 'zta-toast is-show ' + (kind === 'err' ? 'is-err' : (kind === 'warn' ? 'is-warn' : 'is-ok'));
			if (toastTimer)
				clearTimeout(toastTimer);
			toastTimer = setTimeout(function() {
				toastBox.className = 'zta-toast';
			}, kind === 'err' ? 6000 : 3500);
		}
		toastClose.addEventListener('click', function() { toastBox.className = 'zta-toast'; });

		// ---------- Top Bar & 2-Tab Navigation ----------
		var versionPill = E('span', { 'class': 'zta-pill' }, 'ZWRT TurboACC');
		var tabBtns = {};
		var tabsBar = E('div', { 'class': 'zta-tabs', 'role': 'tablist' }, [
			{ id: 'console', label: '加速控制台' },
			{ id: 'diag', label: '实时诊断与规则' }
		].map(function(t) {
			var b = E('button', {
				'class': 'zta-tab' + (t.id === activeTab ? ' is-active' : ''),
				'type': 'button',
				'role': 'tab',
				'data-tab': t.id
			}, t.label);
			b.addEventListener('click', function() { switchTab(t.id); });
			tabBtns[t.id] = b;
			return b;
		}));

		var topbar = E('div', { 'class': 'zta-topbar' }, [
			E('div', { 'class': 'zta-heading' }, [
				E('h2', {}, 'TurboACC 网络加速中心'),
				versionPill
			]),
			tabsBar
		]);

		// =====================================================================
		// TAB 1: ACCELERATION CONSOLE
		// =====================================================================
		var heroOrb = E('div', { 'class': 'zta-orb' }, [ buildBoltSvg() ]);
		var heroTitle = E('h3', { 'class': 'zta-hero-title' }, '正在探测内核加速状态…');
		var heroSub = E('div', { 'class': 'zta-hero-sub' }, '');
		var heroPills = E('div', { 'class': 'zta-actions' });

		var kpiEngineVal = E('div', { 'class': 'zta-kpi-v' }, '—');
		var kpiEngineSub = E('div', { 'class': 'zta-kpi-sub' }, '—');
		var kpiEngineBar = E('div', { 'class': 'zta-kpi-mini-fill is-ok', 'style': 'width:0%;' });
		var offloadHistory = [];
		var offloadSpark = buildSparklineSvg();
		var kpiNatVal = E('div', { 'class': 'zta-kpi-v' }, '—');
		var kpiNatSub = E('div', { 'class': 'zta-kpi-sub' }, '—');
		var kpiCcaVal = E('div', { 'class': 'zta-kpi-v' }, '—');
		var kpiCcaSub = E('div', { 'class': 'zta-kpi-sub' }, '—');
		var kpiPsVal = E('div', { 'class': 'zta-kpi-v' }, '—');
		var kpiPsSub = E('div', { 'class': 'zta-kpi-sub' }, '—');
		var kpiCtBar = E('div', { 'class': 'zta-kpi-mini-fill', 'style': 'width:0%;' });

		var flowViz = buildPacketFlowSvg();
		var flowWrap = E('div', { 'class': 'zta-flow-wrap' }, [ flowViz.svg ]);
		var ftStrip = E('div', { 'class': 'zta-ft-strip', 'style': 'display:none;' });

		function pulseHeroOrb() {
			heroOrb.classList.remove('is-flash');
			void heroOrb.offsetWidth;
			heroOrb.classList.add('is-flash');
		}

		var heroCard = E('div', { 'class': 'zta-card zta-hero' }, [
			E('div', { 'class': 'zta-hero-top' }, [
				E('div', { 'class': 'zta-hero-left' }, [
					heroOrb,
					E('div', {}, [ heroTitle, heroSub ])
				]),
				heroPills
			]),
			flowWrap,
			ftStrip,
			E('div', { 'class': 'zta-kpi-grid' }, [
				E('div', { 'class': 'zta-kpi' }, [
					E('div', { 'class': 'zta-kpi-head' }, [
						E('div', { 'class': 'zta-kpi-k' }, '转发流分载实态'),
						offloadSpark.svg
					]),
					kpiEngineVal,
					kpiEngineSub,
					E('div', { 'class': 'zta-kpi-mini-track' }, [ kpiEngineBar ])
				]),
				E('div', { 'class': 'zta-kpi' }, [ E('div', { 'class': 'zta-kpi-k' }, 'Full-Cone NAT 实测'), kpiNatVal, kpiNatSub ]),
				E('div', { 'class': 'zta-kpi' }, [ E('div', { 'class': 'zta-kpi-k' }, 'TCP 拥塞与队列调度'), kpiCcaVal, kpiCcaSub ]),
				E('div', { 'class': 'zta-kpi' }, [
					E('div', { 'class': 'zta-kpi-k' }, '多核分流 / 连接追踪'),
					kpiPsVal,
					kpiPsSub,
					E('div', { 'class': 'zta-kpi-mini-track' }, [ kpiCtBar ])
				])
			])
		]);

		var advisoriesBox = E('div', { 'class': 'zta-advisories' });

		var presetGrid = E('div', { 'class': 'zta-preset-grid' });
		var presetCard = E('div', { 'class': 'zta-card' }, [
			E('div', { 'class': 'zta-sec-head' }, [
				E('h3', { 'class': 'zta-sec-title' }, '场景一键预设'),
				E('span', { 'class': 'zta-sec-sub' }, '按当前设备能力自动适配并立即生效，无需刷新页面')
			]),
			presetGrid
		]);

		// Controls — Left Card (Engine & Hardware Offload)
		var selEngine = E('select', { 'class': 'zta-select' });
		var engineDescEl = E('div', { 'class': 'zta-form-desc' }, '');
		var swFoHw = makeSwitch(false, function(v) { draft.fastpath_fo_hw = v; draft.preset = 'custom'; markDirty(); syncVisibility(); });
		var swFoHw6 = makeSwitch(true, function(v) { draft.fastpath_fo_hw_ipv6 = v; draft.preset = 'custom'; markDirty(); });
		var swWed = makeSwitch(false, function(v) { draft.fastpath_mh_eth_hnat_wed = v; draft.preset = 'custom'; markDirty(); });
		var wedDescEl = E('div', { 'class': 'zta-form-desc' }, '开启联发科 Wi-Fi 6/7 无线硬件分载（持久化至 /etc/modules.d/；开启后会绕过部分 Wi-Fi AQL 队列调度，多终端延迟优先可保持关闭）');
		var swProxyBypass = makeSwitch(false, function(v) { draft.proxy_bypass = v; draft.preset = 'custom'; markDirty(); });
		var proxyBypassDescEl = E('div', { 'class': 'zta-form-desc' }, '在 fw4 forward 链流分载前自动跳过带 meta/ct mark 的透明代理或策略路由连接');
		var swFtAutoRebind = makeSwitch(true, function(v) { draft.ft_auto_rebind = v; draft.preset = 'custom'; markDirty(); });
		var inpBypassTargets = E('input', {
			'type': 'text',
			'class': 'zta-input',
			'placeholder': '如 192.168.1.50, 240e::/32, aa:bb:cc:dd:ee:01, dscp:ef, iface:wg0, udp:443',
			'autocomplete': 'off'
		});
		inpBypassTargets.addEventListener('input', function() {
			draft.bypass_targets = inpBypassTargets.value;
			draft.preset = 'custom';
			markDirty();
		});
		var swFcBr = makeSwitch(true, function(v) { draft.fastpath_fc_br = v; draft.preset = 'custom'; markDirty(); });
		var swFc6 = makeSwitch(true, function(v) { draft.fastpath_fc_ipv6 = v; draft.preset = 'custom'; markDirty(); });
		var swMhEth = makeSwitch(true, function(v) { draft.fastpath_mh_eth_hnat = v; draft.preset = 'custom'; markDirty(); syncVisibility(); });
		var swMh6 = makeSwitch(true, function(v) { draft.fastpath_mh_eth_hnat_v6 = v; draft.preset = 'custom'; markDirty(); });

		selEngine.addEventListener('change', function() {
			draft.fastpath = selEngine.value;
			draft.preset = 'custom';
			markDirty();
			syncVisibility();
		});

		var rowFoHw = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '硬件流分载 (HW Flow Offloading)'),
				E('div', { 'class': 'zta-form-desc' }, '将已建立流卸载至 SoC 硬件流表；遇不支持接口（如 USB 5G 网卡）时 fw4 自动降级软分载')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFoHw.node ])
		]);

		var rowFoHw6 = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'IPv6 硬件流分载'),
				E('div', { 'class': 'zta-form-desc' }, '关闭后仅 IPv4 走硬件卸载，IPv6 走常规转发路径')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFoHw6.node ])
		]);

		var rowWed = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'MediaTek WED 无线硬件卸载'),
				wedDescEl
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swWed.node ])
		]);

		var rowProxyBypass = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '代理标记流自动旁路流分载'),
				proxyBypassDescEl
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swProxyBypass.node ])
		]);

		var rowFtAutoRebind = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '接口变动自动重绑流表 (自愈)'),
				E('div', { 'class': 'zta-form-desc' }, 'Wi-Fi 重载、DFS 切信道或 5G 网卡重连后若缺失于 fw4 flowtable，自动防抖重载恢复满速')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFtAutoRebind.node ])
		]);

		var rowBypassTargets = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '自定义流分载旁路白名单'),
				E('div', { 'class': 'zta-form-desc' }, '逗号分隔 IPv4/CIDR 或端口（如 192.168.1.50, udp:443, tcp:22, 51820），命中流量不走流分载')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ inpBypassTargets ])
		]);

		var rowFcBr = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'SFE 网桥加速'),
				E('div', { 'class': 'zta-form-desc' }, '同时加速局域网桥接端口间流量')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFcBr.node ])
		]);

		var rowFc6 = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'SFE IPv6 加速'),
				E('div', { 'class': 'zta-form-desc' }, '同时加速 IPv6 转发流量')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFc6.node ])
		]);

		var rowMhEth = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'MediaTek 以太网 HNAT'),
				E('div', { 'class': 'zta-form-desc' }, '启用联发科私有以太网硬件 NAT 引擎')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swMhEth.node ])
		]);

		var rowMh6 = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'MediaTek IPv6 HNAT'),
				E('div', { 'class': 'zta-form-desc' }, '同时卸载 IPv6 转发流量')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swMh6.node ])
		]);

		var leftCard = E('div', { 'class': 'zta-card' }, [
			E('div', { 'class': 'zta-sec-head' }, [
				E('h3', { 'class': 'zta-sec-title' }, '转发引擎与硬件加速')
			]),
			E('div', { 'class': 'zta-form-list' }, [
				E('div', { 'class': 'zta-form-row' }, [
					E('div', { 'class': 'zta-form-info' }, [
						E('div', { 'class': 'zta-form-title' }, '加速引擎'),
						engineDescEl
					]),
					E('div', { 'class': 'zta-form-ctrl' }, [ selEngine ])
				]),
				rowFoHw,
				rowFoHw6,
				rowWed,
				rowProxyBypass,
				rowFtAutoRebind,
				rowBypassTargets,
				rowFcBr,
				rowFc6,
				rowMhEth,
				rowMh6
			])
		]);

		// Controls — Right Card (Full-Cone NAT, TCP CCA, Qdisc, Conntrack & Packet Steering / RFS)
		var selFullcone = E('select', { 'class': 'zta-select' });
		var swFullcone6 = makeSwitch(false, function(v) { draft.fullcone6 = v; draft.preset = 'custom'; markDirty(); });
		var selCca = E('select', { 'class': 'zta-select' });
		var selQdisc = E('select', { 'class': 'zta-select' });
		var selCtMax = E('select', { 'class': 'zta-select' }, [
			E('option', { 'value': '0' }, '系统默认 (不覆盖)'),
			E('option', { 'value': '16384' }, '16,384（小内存）'),
			E('option', { 'value': '32768' }, '32,768（均衡）'),
			E('option', { 'value': '65536' }, '65,536（推荐代理/多设备）'),
			E('option', { 'value': '131072' }, '131,072（大内存高并发）')
		]);
		var ctMaxDescEl = E('div', { 'class': 'zta-form-desc' }, '防止代理/BT 高并发导致连接表打满丢包，持久化写入 /etc/sysctl.d/');
		var selSysctlProfile = E('select', { 'class': 'zta-select' }, [
			E('option', { 'value': 'default' }, '系统默认 (不调优)'),
			E('option', { 'value': 'balanced_5g' }, '5G 与代理均衡 (推荐)'),
			E('option', { 'value': 'aggressive_proxy' }, '高并发激进回收 (8MB 缓冲)'),
			E('option', { 'value': 'high_conn' }, '高并发 Conntrack 快速 GC (TIME_WAIT 30s)')
		]);
		var swBridger = makeSwitch(false, function(v) { draft.bridger_enable = v; draft.preset = 'custom'; markDirty(); });
		var swIrqbalance = makeSwitch(false, function(v) { draft.irqbalance_enable = v; draft.preset = 'custom'; markDirty(); });
		var selPs = E('select', { 'class': 'zta-select' });
		var selFlows = E('select', { 'class': 'zta-select' }, [
			E('option', { 'value': '0' }, '默认关闭 (0)'),
			E('option', { 'value': '128' }, '128（推荐均衡）'),
			E('option', { 'value': '256' }, '256（高并发/游戏）'),
			E('option', { 'value': '512' }, '512（大内存设备）')
		]);

		selFullcone.addEventListener('change', function() { draft.fullcone = selFullcone.value; draft.preset = 'custom'; markDirty(); });
		selCca.addEventListener('change', function() { draft.tcpcca = selCca.value; draft.preset = 'custom'; markDirty(); });
		selQdisc.addEventListener('change', function() { draft.default_qdisc = selQdisc.value; draft.preset = 'custom'; markDirty(); });
		selCtMax.addEventListener('change', function() { draft.conntrack_max = parseInt(selCtMax.value, 10) || 0; draft.preset = 'custom'; markDirty(); });
		selSysctlProfile.addEventListener('change', function() { draft.sysctl_profile = selSysctlProfile.value; draft.preset = 'custom'; markDirty(); });
		selPs.addEventListener('change', function() { draft.packet_steering = selPs.value; draft.preset = 'custom'; markDirty(); syncVisibility(); });
		selFlows.addEventListener('change', function() { draft.steering_flows = parseInt(selFlows.value, 10) || 0; draft.preset = 'custom'; markDirty(); });

		var rowFullcone = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'Full-Cone NAT (NAT1)'),
				E('div', { 'class': 'zta-form-desc' }, '改善游戏联机、P2P 与语音穿透，自动适配 ImmortalWrt fw4 布尔/整型参数')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selFullcone ])
		]);

		var rowFullcone6 = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'IPv6 Full-Cone NAT'),
				E('div', { 'class': 'zta-form-desc' }, '绝大多数公网 IPv6 场景无需开启，仅在 IPv6 NAT6 环境下使用')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swFullcone6.node ])
		]);

		var rowCca = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'TCP 拥塞控制算法'),
				E('div', { 'class': 'zta-form-desc' }, '自动发现并按需 modprobe 加载 tcp_bbr 等算法，写入 /etc/sysctl.d/ 持久化')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selCca ])
		]);

		var rowQdisc = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '默认队列调度器 (default_qdisc)'),
				E('div', { 'class': 'zta-form-desc' }, 'BBR 建议搭配 fq_codel 或 fq 发包平滑调度，显著改善弱网与 5G 抖动')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selQdisc ])
		]);

		var rowCtMax = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'Conntrack 连接追踪上限'),
				ctMaxDescEl
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selCtMax ])
		]);

		var rowSysctlProfile = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '连接超时与 TCP 缓冲配置档'),
				E('div', { 'class': 'zta-form-desc' }, '优化 Conntrack TCP/UDP 老化时间、TCP Fast Open 与收发缓冲上限，减少高并发内存占用')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selSysctlProfile ])
		]);

		var rowBridger = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'bridger 二层硬件加速服务'),
				E('div', { 'class': 'zta-form-desc' }, '开启后同网段 Wi-Fi ↔ LAN 局域网互传亦可走硬件卸载通道')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swBridger.node ])
		]);

		var rowIrqbalance = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'irqbalance 多核中断均衡'),
				E('div', { 'class': 'zta-form-desc' }, '自动将网卡/无线硬件中断分散至多核 CPU，配合 Packet Steering 避免单核跑满')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ swIrqbalance.node ])
		]);

		var rowPs = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, '多核数据包引导 (Packet Steering)'),
				E('div', { 'class': 'zta-form-desc' }, '同步管理 ImmortalWrt 原生 RPS 多核软中断分流，显著提升多核转发与代理吞吐')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selPs ])
		]);

		var rowFlows = E('div', { 'class': 'zta-form-row' }, [
			E('div', { 'class': 'zta-form-info' }, [
				E('div', { 'class': 'zta-form-title' }, 'RFS 流表深度 (steering_flows)'),
				E('div', { 'class': 'zta-form-desc' }, '启用 Receive Flow Steering 将同连接报文调度至应用所在核心，降低跨核缓存抖动')
			]),
			E('div', { 'class': 'zta-form-ctrl' }, [ selFlows ])
		]);

		var advKernelDetails = E('details', { 'class': 'zta-adv-fold' }, [
			E('summary', {}, [
				E('span', {}, '进阶内核与多核调优'),
				E('span', { 'class': 'zta-adv-fold-hint' }, 'Conntrack · Sysctl · RPS/RFS · bridger · irqbalance')
			]),
			E('div', { 'class': 'zta-form-list', 'style': 'margin-top:8px;' }, [
				rowCtMax,
				rowSysctlProfile,
				rowPs,
				rowFlows,
				rowBridger,
				rowIrqbalance
			])
		]);

		var rightCard = E('div', { 'class': 'zta-card' }, [
			E('div', { 'class': 'zta-sec-head' }, [
				E('h3', { 'class': 'zta-sec-title' }, 'NAT、TCP 与多核优化')
			]),
			E('div', { 'class': 'zta-form-list' }, [
				rowFullcone,
				rowFullcone6,
				rowCca,
				rowQdisc
			]),
			advKernelDetails
		]);

		// Save Bar (sticky when dirty)
		var saveDot = E('span', { 'class': 'zta-save-dot' });
		var saveStateText = E('span', { 'style': 'font-size:13px; font-weight:600;' }, '当前配置已与内核规则同步');
		var btnDiscard = E('button', { 'class': 'zta-btn zta-btn-sm', 'type': 'button', 'disabled': '' }, '放弃更改');
		var btnSave = E('button', { 'class': 'zta-btn zta-btn-primary', 'type': 'button' }, '保存并立即生效');

		btnDiscard.addEventListener('click', function() {
			draft = cloneCfg(summary.config);
			clearDirty();
			syncDraftToControls();
			showToast('已放弃未保存更改', 'ok');
		});
		btnSave.addEventListener('click', applyDraft);

		var saveBar = E('div', { 'class': 'zta-savebar' }, [
			E('div', { 'class': 'zta-save-status' }, [ saveDot, saveStateText ]),
			E('div', { 'class': 'zta-actions' }, [ btnDiscard, btnSave ])
		]);

		var consolePane = E('div', { 'style': 'display:flex; flex-direction:column; gap:16px;' }, [
			heroCard,
			advisoriesBox,
			presetCard,
			E('div', { 'class': 'zta-two-col' }, [ leftCard, rightCard ]),
			saveBar
		]);

		// =====================================================================
		// TAB 2: REALTIME DIAGNOSTICS & NFTABLES RULES
		// =====================================================================
		var ftStatusPill = E('span', { 'class': 'zta-pill' }, '未激活');
		var ftOffloadPill = E('span', { 'class': 'zta-pill' }, '—');
		var ftBypassPill = E('span', { 'class': 'zta-pill' }, '未启用旁路');
		var ftDevicesWall = E('div', { 'class': 'zta-chip-wall' });

		var ctCountText = E('span', { 'class': 'zta-pill' }, '—');
		var ctBarFill = E('div', { 'class': 'zta-bar-fill', 'style': 'width:0%;' });
		var offloadRatioPill = E('span', { 'class': 'zta-pill' }, '—');
		var offloadBarFill = E('div', { 'class': 'zta-bar-fill is-ok', 'style': 'width:0%;' });
		var offloadBreakdownWall = E('div', { 'class': 'zta-chip-wall zta-offload-breakdown' });
		var offloadBox = E('div', { 'class': 'zta-offload-row', 'style': 'display:none;' }, [
			E('div', { 'class': 'zta-offload-head' }, [
				E('span', { 'class': 'zta-sec-sub' }, '实时流分载命中率 ([OFFLOAD] 活跃流占比)'),
				offloadRatioPill
			]),
			E('div', { 'class': 'zta-bar-track' }, [ offloadBarFill ]),
			offloadBreakdownWall
		]);
		var hwStackWall = E('div', { 'class': 'zta-chip-wall', 'style': 'margin-top:12px;' });

		var envTablesWall = E('div', { 'class': 'zta-chip-wall' });
		var envProxiesWall = E('div', { 'class': 'zta-chip-wall' });
		var capGrid = E('div', { 'class': 'zta-cap-grid' });

		var nftFlowLink = E('a', {
			'class': 'zta-btn',
			'href': (typeof L !== 'undefined' && typeof L.url === 'function') ? L.url('admin/status/nftables') : '#admin/status/nftables'
		}, 'nftables 流向图 →');
		var btnReload = E('button', { 'class': 'zta-btn zta-btn-primary', 'type': 'button' }, '重载防火墙与加速规则');
		var btnReset = E('button', { 'class': 'zta-btn zta-btn-danger', 'type': 'button' }, '恢复出厂默认');
		var btnTuneCt = E('button', { 'class': 'zta-btn zta-btn-sm', 'type': 'button', 'title': '一键应用高并发连接回收超时与推荐连接表上限' }, '⚡ 高并发回收调优');

		btnTuneCt.addEventListener('click', function() {
			if (busy)
				return;
			busy = true;
			btnTuneCt.disabled = true;
			showToast('正在应用高并发 Conntrack 回收调优…', 'warn');
			callTuneConntrack().then(function(r) {
				busy = false;
				btnTuneCt.disabled = false;
				if (!isRpcOk(r)) {
					showToast((r && r.error) || '连接跟踪调优失败', 'err');
					return;
				}
				if (r.summary)
					applySummary(r.summary);
				showToast('✓ 已应用高并发连接回收（ESTABLISHED 600s / 推荐表上限）', 'ok');
			}).catch(function(e) {
				busy = false;
				btnTuneCt.disabled = false;
				showToast('调优异常：' + e, 'err');
			});
		});

		// Bufferbloat Idle vs Loaded RTT Self-Test Card
		var btnBbRun = E('button', { 'class': 'zta-btn zta-btn-primary zta-btn-sm', 'type': 'button', 'data-bb-run': '1' }, '开始延迟膨胀自测 (~5s)');
		var bbResultWrap = E('div', { 'class': 'zta-bb-res' }, [
			E('div', { 'class': 'zta-sec-sub' }, '点击右侧按钮对比空载基准 RTT 与短时满载并发下的延迟增幅（A+ ~ D 评级），直观验证 BBR 与队列调度效果')
		]);

		btnBbRun.addEventListener('click', function() {
			if (busy)
				return;
			btnBbRun.disabled = true;
			btnBbRun.textContent = '自测中 (~5s)…';
			bbResultWrap.innerHTML = '';
			bbResultWrap.appendChild(E('div', { 'class': 'zta-sec-sub' }, '正在测量空载基准延迟并施加短时负载探测…'));
			callBufferbloatTest('223.5.5.5').then(function(r) {
				btnBbRun.disabled = false;
				btnBbRun.textContent = '重新自测';
				bbResultWrap.innerHTML = '';
				if (!r || !r.ok) {
					bbResultWrap.appendChild(E('div', { 'class': 'zta-sec-sub', 'style': 'color:var(--zt-err);' }, (r && r.error) || '缓冲膨胀自测失败'));
					return;
				}
				var g = String(r.grade || 'N/A');
				var gCls = (g === 'A+' || g === 'A') ? 'is-ok' : (g === 'B' ? 'is-info' : (g === 'C' ? 'is-warn' : 'is-err'));
				var maxBar = Math.max(Number(r.loaded_ms || 1), Number(r.idle_ms || 1), 10);
				var idlePct = Math.max(8, Math.min(100, Math.round((Number(r.idle_ms || 0) / maxBar) * 100)));
				var loadPct = Math.max(8, Math.min(100, Math.round((Number(r.loaded_ms || 0) / maxBar) * 100)));
				bbResultWrap.appendChild(E('div', { 'class': 'zta-bb-grid' }, [
					E('div', { 'class': 'zta-bb-grade ' + gCls }, g),
					E('div', { 'class': 'zta-bb-metrics' }, [
						E('div', { 'class': 'zta-bb-head' }, [
							E('strong', {}, r.label || g),
							E('span', { 'class': 'zta-pill ' + gCls }, '延迟增幅 +' + Number(r.delta_ms || 0).toFixed(1) + ' ms')
						]),
						E('div', { 'class': 'zta-bb-bar-row' }, [
							E('span', { 'class': 'zta-bb-bar-k' }, '空载基准'),
							E('div', { 'class': 'zta-bb-bar-track' }, [ E('div', { 'class': 'zta-bb-bar-fill is-ok', 'style': 'width:' + idlePct + '%;' }) ]),
							E('span', { 'class': 'zta-bb-bar-v' }, Number(r.idle_ms || 0).toFixed(1) + ' ms')
						]),
						E('div', { 'class': 'zta-bb-bar-row' }, [
							E('span', { 'class': 'zta-bb-bar-k' }, '满载探测'),
							E('div', { 'class': 'zta-bb-bar-track' }, [ E('div', { 'class': 'zta-bb-bar-fill ' + gCls, 'style': 'width:' + loadPct + '%;' }) ]),
							E('span', { 'class': 'zta-bb-bar-v' }, Number(r.loaded_ms || 0).toFixed(1) + ' ms')
						]),
						E('div', { 'class': 'zta-sec-sub', 'style': 'margin-top:4px;' }, r.advice || '')
					])
				]));
			}).catch(function(e) {
				btnBbRun.disabled = false;
				btnBbRun.textContent = '开始延迟膨胀自测 (~5s)';
				bbResultWrap.innerHTML = '';
				bbResultWrap.appendChild(E('div', { 'class': 'zta-sec-sub', 'style': 'color:var(--zt-err);' }, '自测请求异常：' + e));
			});
		});

		btnReload.addEventListener('click', function() {
			if (busy)
				return;
			busy = true;
			btnReload.disabled = true;
			showToast('正在重载 firewall4 与加速规则…', 'warn');
			callReloadRules().then(function(r) {
				busy = false;
				btnReload.disabled = false;
				if (!isRpcOk(r)) {
					showToast((r && r.error) || '规则重载失败', 'err');
					return;
				}
				if (r.summary)
					applySummary(r.summary);
				showToast('防火墙与加速规则已重新应用', 'ok');
			}).catch(function(e) {
				busy = false;
				btnReload.disabled = false;
				showToast('重载异常：' + e, 'err');
			});
		});

		btnReset.addEventListener('click', function() {
			showConfirmModal(
				'恢复 ZWRT TurboACC 出厂默认？',
				'将根据当前硬件能力重新探测默认加速引擎、Full-Cone 与 BBR 算法，并立即重载防火墙规则。',
				'确认重置',
				true
			).then(function(ok) {
				if (!ok || busy)
					return;
				busy = true;
				callResetDefaults().then(function(r) {
					busy = false;
					if (!isRpcOk(r)) {
						showToast((r && r.error) || '恢复默认失败', 'err');
						return;
					}
					clearDirty();
					if (r.summary)
						applySummary(r.summary);
					showToast('已恢复出厂默认加速配置', 'ok');
				}).catch(function(e) {
					busy = false;
					showToast('重置异常：' + e, 'err');
				});
			});
		});

		var diagPane = E('div', { 'style': 'display:none; flex-direction:column; gap:16px;' }, [
			E('div', { 'class': 'zta-two-col' }, [
				E('div', { 'class': 'zta-card' }, [
					E('div', { 'class': 'zta-sec-head' }, [
						E('h3', { 'class': 'zta-sec-title' }, 'nftables flowtable 实态'),
						E('div', { 'class': 'zta-actions' }, [ ftStatusPill, ftOffloadPill, ftBypassPill ])
					]),
					E('div', { 'class': 'zta-sec-sub', 'style': 'margin-bottom:10px;' }, '当前纳入 `inet fw4 flowtable ft` 的接口及驱动硬件支持状态：'),
					ftDevicesWall
				]),
				E('div', { 'class': 'zta-card' }, [
					E('div', { 'class': 'zta-sec-head' }, [
						E('h3', { 'class': 'zta-sec-title' }, 'Conntrack 与系统硬件加速栈'),
						E('div', { 'class': 'zta-actions' }, [ ctCountText, btnTuneCt ])
					]),
					E('div', { 'class': 'zta-sec-sub' }, '实时读取连接追踪负载、TCP 状态分布、分载命中率、MTK PPE 硬件条目、bridger 与 irqbalance 状态'),
					E('div', { 'class': 'zta-bar-track' }, [ ctBarFill ]),
					offloadBox,
					hwStackWall
				])
			]),
			E('div', { 'class': 'zta-card' }, [
				E('div', { 'class': 'zta-sec-head' }, [
					E('h3', { 'class': 'zta-sec-title' }, 'Bufferbloat 缓冲膨胀自测'),
					btnBbRun
				]),
				bbResultWrap
			]),
			E('div', { 'class': 'zta-card' }, [
				E('div', { 'class': 'zta-sec-head' }, [
					E('h3', { 'class': 'zta-sec-title' }, '透明代理与 nftables 表探测'),
					E('div', { 'class': 'zta-actions' }, [ nftFlowLink, btnReload, btnReset ])
				]),
				E('div', { 'class': 'zta-sec-sub', 'style': 'margin-bottom:8px;' }, '已识别透明代理 / QoS 环境：'),
				envProxiesWall,
				E('div', { 'class': 'zta-sec-sub', 'style': 'margin:14px 0 8px;' }, '当前活跃 nftables 表 (`nft list tables`)：'),
				envTablesWall
			]),
			E('div', { 'class': 'zta-card' }, [
				E('div', { 'class': 'zta-sec-head' }, [
					E('h3', { 'class': 'zta-sec-title' }, 'ImmortalWrt fw4 与内核能力矩阵'),
					E('span', { 'class': 'zta-sec-sub' }, '基于 `/usr/share/ucode/fw4.uc` 与 `/lib/modules/` 实时探测')
				]),
				capGrid
			])
		]);

		// =====================================================================
		// SHARED ACTIONS & RENDERING
		// =====================================================================
		function switchTab(id) {
			activeTab = id;
			try {
				if (window.history && window.history.replaceState)
					window.history.replaceState(null, '', '#' + id);
			} catch (e) {}
			Object.keys(tabBtns).forEach(function(k) {
				tabBtns[k].classList.toggle('is-active', k === id);
			});
			consolePane.style.display = id === 'console' ? 'flex' : 'none';
			diagPane.style.display = id === 'diag' ? 'flex' : 'none';
		}

		function markDirty() {
			draftDirty = true;
			saveBar.classList.add('is-dirty');
			saveStateText.textContent = '有未保存的加速设置更改（点击右侧保存立即生效）';
			btnDiscard.disabled = false;
			renderPresets();
		}

		function clearDirty() {
			draftDirty = false;
			saveBar.classList.remove('is-dirty');
			saveStateText.textContent = '当前配置已与内核规则同步';
			btnDiscard.disabled = true;
		}

		function applyPreset(id) {
			if (busy)
				return;
			busy = true;
			showToast('正在应用预设并刷新加速规则…', 'warn');
			callApplyPreset(id).then(function(r) {
				busy = false;
				if (!isRpcOk(r)) {
					showToast((r && r.error) || '应用预设失败', 'err');
					return;
				}
				clearDirty();
				if (r.summary)
					applySummary(r.summary);
				pulseHeroOrb();
				var note = r.wed_reboot_required ? '（WED 启动参数已写入，重启后生效）' : '';
				showToast('预设已立即生效' + note, 'ok');
			}).catch(function(e) {
				busy = false;
				showToast('预设请求异常：' + e, 'err');
			});
		}

		function syncFromFirewall() {
			if (busy)
				return;
			busy = true;
			showToast('正在以原生防火墙配置为准同步 TurboACC…', 'warn');
			callSyncFromFirewall().then(function(r) {
				busy = false;
				if (!isRpcOk(r)) {
					showToast((r && r.error) || '同步防火墙配置失败', 'err');
					return;
				}
				clearDirty();
				if (r.summary)
					applySummary(r.summary);
				showToast('已与 /etc/config/firewall 同步对齐', 'ok');
			}).catch(function(e) {
				busy = false;
				showToast('同步异常：' + e, 'err');
			});
		}

		function applyDraft() {
			if (busy)
				return;
			busy = true;
			btnSave.disabled = true;
			callApplyConfig(draft).then(function(r) {
				busy = false;
				btnSave.disabled = false;
				if (!isRpcOk(r)) {
					showToast((r && r.error) || '配置校验或应用失败', 'err');
					return;
				}
				clearDirty();
				if (r.summary)
					applySummary(r.summary);
				pulseHeroOrb();
				var note = r.wed_reboot_required ? '（WED 参数已持久化，重启生效）' : '';
				showToast('加速配置已保存并立即热生效' + note, 'ok');
			}).catch(function(e) {
				busy = false;
				btnSave.disabled = false;
				showToast('保存配置异常：' + e, 'err');
			});
		}

		function renderPresets() {
			var presets = (summary && summary.presets) || DEFAULT_PRESETS;
			var keys = [ 'direct_hw', 'proxy_compat', 'gaming_nat1', 'clean_bbr' ];
			presetGrid.innerHTML = '';
			keys.forEach(function(k) {
				var p = presets[k] || DEFAULT_PRESETS[k];
				var isAct = !draftDirty && draft.preset === k;
				var card = E('button', {
					'class': 'zta-preset-card' + (isAct ? ' is-active' : ''),
					'type': 'button',
					'data-preset': k
				}, [
					E('div', { 'class': 'zta-preset-head' }, [
						E('span', { 'class': 'zta-preset-ico' }, [ buildPresetIconSvg(k) ]),
						E('div', { 'class': 'zta-preset-title' }, p.name),
						isAct ? E('span', { 'class': 'zta-preset-check' }, '✓ 当前') : E('span')
					]),
					E('div', { 'class': 'zta-preset-desc' }, p.desc)
				]);
				card.addEventListener('click', function() { applyPreset(k); });
				presetGrid.appendChild(card);
			});
		}

		function syncVisibility() {
			var f = (summary && summary.features) || {};
			var fp = draft.fastpath;
			engineDescEl.textContent = (ENGINE_META[fp] && ENGINE_META[fp].desc) || '';

			rowFoHw.style.display = (fp === 'flow_offloading' && f.offloading_hw) ? 'flex' : 'none';
			rowFoHw6.style.display = (fp === 'flow_offloading' && f.offloading_hw && f.offloading_hw_ipv6 && draft.fastpath_fo_hw) ? 'flex' : 'none';
			rowWed.style.display = (fp === 'flow_offloading' && f.offloading_hw && f.wed && draft.fastpath_fo_hw) ? 'flex' : 'none';
			rowProxyBypass.style.display = (fp === 'flow_offloading' && f.proxy_bypass) ? 'flex' : 'none';
			rowFtAutoRebind.style.display = (fp === 'flow_offloading') ? 'flex' : 'none';
			rowBypassTargets.style.display = (fp === 'flow_offloading' && f.proxy_bypass) ? 'flex' : 'none';
			rowFcBr.style.display = (fp === 'fast_classifier') ? 'flex' : 'none';
			rowFc6.style.display = (fp === 'fast_classifier') ? 'flex' : 'none';
			rowMhEth.style.display = (fp === 'mediatek_hnat') ? 'flex' : 'none';
			rowMh6.style.display = (fp === 'mediatek_hnat' && draft.fastpath_mh_eth_hnat) ? 'flex' : 'none';

			rowFullcone.style.display = (f.fullcone_nft || f.fullcone_broadcom) ? 'flex' : 'none';
			rowFullcone6.style.display = f.fullcone6 ? 'flex' : 'none';
			rowCca.style.display = (f.tcpcca && Array.isArray(f.cca) && f.cca.length > 0) ? 'flex' : 'none';
			rowQdisc.style.display = (f.qdisc_supported && Array.isArray(f.qdiscs) && f.qdiscs.length > 0) ? 'flex' : 'none';
			rowPs.style.display = f.packet_steering ? 'flex' : 'none';
			rowFlows.style.display = (f.packet_steering && f.packet_steering_all_cpus && draft.packet_steering !== '0') ? 'flex' : 'none';
			rowBridger.style.display = f.bridger_installed ? 'flex' : 'none';
			rowIrqbalance.style.display = f.irqbalance_installed ? 'flex' : 'none';
		}

		function syncDraftToControls() {
			var f = (summary && summary.features) || {};
			var engines = availableEngines(f, draft.fastpath);
			selEngine.innerHTML = '';
			engines.forEach(function(e) {
				selEngine.appendChild(E('option', { 'value': e }, engineLabel(e)));
			});
			selEngine.value = draft.fastpath;

			swFoHw.input.checked = !!draft.fastpath_fo_hw;
			swFoHw6.input.checked = !!draft.fastpath_fo_hw_ipv6;
			swWed.input.checked = !!draft.fastpath_mh_eth_hnat_wed;
			swProxyBypass.input.checked = !!draft.proxy_bypass;
			swFtAutoRebind.input.checked = draft.ft_auto_rebind !== false;
			inpBypassTargets.value = draft.bypass_targets || '';
			swFcBr.input.checked = !!draft.fastpath_fc_br;
			swFc6.input.checked = !!draft.fastpath_fc_ipv6;
			swMhEth.input.checked = !!draft.fastpath_mh_eth_hnat;
			swMh6.input.checked = !!draft.fastpath_mh_eth_hnat_v6;

			selFullcone.innerHTML = '';
			selFullcone.appendChild(E('option', { 'value': '0' }, '关闭'));
			if (f.fullcone_nft)
				selFullcone.appendChild(E('option', { 'value': '1' }, 'FULLCONENAT (nftables)'));
			if (f.fullcone_broadcom)
				selFullcone.appendChild(E('option', { 'value': '2' }, 'Broadcom Full-Cone NAT1'));
			selFullcone.value = draft.fullcone;
			swFullcone6.input.checked = !!draft.fullcone6;

			selCca.innerHTML = '';
			var ccas = (Array.isArray(f.cca) && f.cca.length) ? f.cca : [ 'cubic' ];
			ccas.forEach(function(a) {
				selCca.appendChild(E('option', { 'value': a }, String(a).toUpperCase() + (a === 'bbr' ? '（推荐）' : '')));
			});
			selCca.value = draft.tcpcca;

			selQdisc.innerHTML = '';
			selQdisc.appendChild(E('option', { 'value': 'auto' }, '跟随系统 (auto)'));
			var qdiscs = (Array.isArray(f.qdiscs) && f.qdiscs.length) ? f.qdiscs : [];
			qdiscs.forEach(function(q) {
				var suffix = (q === 'fq_codel' || q === 'fq') ? '（BBR 推荐）' : '';
				selQdisc.appendChild(E('option', { 'value': q }, q + suffix));
			});
			if (draft.default_qdisc && !selQdisc.querySelector('option[value="' + draft.default_qdisc + '"]'))
				selQdisc.appendChild(E('option', { 'value': draft.default_qdisc }, draft.default_qdisc));
			selQdisc.value = draft.default_qdisc || 'auto';

			var ctStr = String(draft.conntrack_max || 0);
			if (!selCtMax.querySelector('option[value="' + ctStr + '"]'))
				selCtMax.appendChild(E('option', { 'value': ctStr }, ctStr + ' (自定义)'));
			selCtMax.value = ctStr;
			selSysctlProfile.value = draft.sysctl_profile || 'default';
			swBridger.input.checked = !!draft.bridger_enable;
			swIrqbalance.input.checked = !!draft.irqbalance_enable;

			selPs.innerHTML = '';
			selPs.appendChild(E('option', { 'value': '0' }, '关闭'));
			selPs.appendChild(E('option', { 'value': '1' }, '启用 (RPS)'));
			if (f.packet_steering_all_cpus)
				selPs.appendChild(E('option', { 'value': '2' }, '全核启用（推荐）'));
			selPs.value = draft.packet_steering;

			var sfStr = String(draft.steering_flows || 0);
			if (!selFlows.querySelector('option[value="' + sfStr + '"]'))
				selFlows.appendChild(E('option', { 'value': sfStr }, sfStr + ' (自定义)'));
			selFlows.value = sfStr;

			renderPresets();
			syncVisibility();
		}

		function applySummary(data) {
			if (!data)
				return;
			summary = data;
			if (data.features)
				writeTaCache(data);
			var f = data.features || {};
			var st = data.status || {};
			var env = data.environment || {};
			var diag = data.diagnostics || {};
			var ct = st.conntrack || {};

			versionPill.textContent = 'v' + (data.version || '1.0.0') + (f.model ? (' · ' + f.model) : '');

			// Hero summary
			var engActive = !!st.engine;
			heroOrb.className = 'zta-orb ' + (engActive ? (st.hw ? 'is-brand' : 'is-on') : '');
			if (engActive) {
				var modeTag = (st.engine === 'flow_offloading')
					? (st.hw ? '硬件流分载运行中' : (st.hw_fallback ? '软件流分载（硬件已自动降级）' : '软件流分载运行中'))
					: (engineLabel(st.engine) + ' 运行中');
				heroTitle.textContent = modeTag;
			} else {
				heroTitle.textContent = '流分载已关闭（原生转发路径）';
			}

			var platParts = [ f.target, f.arch, f.kernel ? ('Linux ' + f.kernel) : null ].filter(Boolean);
			heroSub.textContent = platParts.join(' · ') || 'OpenWrt / ImmortalWrt';

			heroPills.innerHTML = '';
			heroPills.appendChild(E('span', { 'class': 'zta-pill ' + (st.running ? 'is-ok' : 'is-warn') }, st.running ? 'fw4 规则就绪' : 'fw4 未运行'));
			if (env.proxy_active)
				heroPills.appendChild(E('span', { 'class': 'zta-pill is-info' }, '检测到透明代理'));
			if (st.fm350_ttl_bypass_live)
				heroPills.appendChild(E('span', { 'class': 'zta-pill is-info' }, 'FM350 TTL 旁路协同'));
			if (env.sqm_active)
				heroPills.appendChild(E('span', { 'class': 'zta-pill is-warn' }, '检测到 SQM QoS'));

			// 4 KPI Cards
			var ppe = st.mtk_ppe || {};
			var hitStr = (ct.offload_available && ct.offload_total > 0 && ct.offload_pct != null)
				? (' · 命中 ' + ct.offload_pct + '% (' + ct.offload_count + '/' + ct.offload_total + ')')
				: '';
			if (st.engine === 'flow_offloading') {
				kpiEngineVal.textContent = st.hw ? '硬件分载' : '软件分载';
				if (st.hw && ppe.available) {
					kpiEngineSub.textContent = 'MTK PPE 硬件绑定 ' + (ppe.bound || 0) + ' 条流' + hitStr;
				} else if (st.hw_fallback) {
					kpiEngineSub.textContent = '已请求硬件 · fw4 降级软分载' + hitStr;
				} else {
					kpiEngineSub.textContent = '已接入 ' + (st.flowtable_devices ? st.flowtable_devices.length : 0) + ' 个接口' +
						(hitStr || (st.proxy_bypass_live ? ' · 代理旁路保护中' : ''));
				}
			} else {
				kpiEngineVal.textContent = st.engine ? engineLabel(st.engine) : '未开启';
				kpiEngineSub.textContent = st.deferred ? '等待 NSS full tier' : (st.engine ? '内核模块已加载' : '仅使用常规转发');
			}

			var fcZones = Array.isArray(st.fullcone_zones) && st.fullcone_zones.length ? ('区域 ' + st.fullcone_zones.join('/') + ' · ') : '';
			kpiNatVal.textContent = st.fullcone ? (st.fullcone === 'broadcom' ? 'NAT1 (Broadcom)' : 'NAT1 (nft)') : '常规 NAT';
			kpiNatSub.textContent = st.fullcone6 ? (fcZones + 'IPv4 + IPv6 已激活') : (st.fullcone ? (fcZones + 'IPv4 Full-Cone 已生效') : '未启用 Full-Cone');

			kpiCcaVal.textContent = (st.cca ? String(st.cca).toUpperCase() : '—') + (st.qdisc ? (' · ' + st.qdisc) : '');
			kpiCcaSub.textContent = (st.sysctl_persisted ? 'sysctl.d 已持久化 · ' : '') +
				(f.cca ? ('可选 ' + f.cca.map(function(x) { return String(x).toUpperCase(); }).join('/')) : '—');

			kpiPsVal.textContent = psLabel(st.packet_steering);
			kpiPsSub.textContent = (ct.count != null && ct.max != null)
				? ('连接数 ' + ct.count + ' / ' + ct.max + (st.steering_flows > 0 ? (' · RFS ' + st.steering_flows) : ''))
				: (st.steering_flows > 0 ? ('RFS 流深度 ' + st.steering_flows) : '多核软中断引导');

			// KPI 3px Mini-Bars + 20-sample Offload Hit-Rate Sparkline
			var kpiOffPct = (ct.offload_available && ct.offload_total > 0 && ct.offload_pct != null)
				? Math.max(ct.offload_pct > 0 ? 5 : 0, Math.min(100, ct.offload_pct))
				: (engActive ? 100 : 0);
			kpiEngineBar.style.width = kpiOffPct + '%';
			kpiEngineBar.className = 'zta-kpi-mini-fill ' + (st.hw ? 'is-brand' : (engActive ? 'is-ok' : ''));

			if (ct.offload_available && ct.offload_pct != null) {
				offloadHistory.push(Math.max(0, Math.min(100, ct.offload_pct)));
				if (offloadHistory.length > 20) offloadHistory.shift();
				if (offloadHistory.length >= 2) {
					var pts = [];
					var denom = offloadHistory.length - 1;
					for (var si = 0; si < offloadHistory.length; si++) {
						var sx = (si * 120 / denom).toFixed(1);
						var sy = (22 - (offloadHistory[si] * 19 / 100)).toFixed(1);
						pts.push(sx + ',' + sy);
					}
					offloadSpark.line.setAttribute('points', pts.join(' '));
					offloadSpark.area.setAttribute('points', '0,24 ' + pts.join(' ') + ' 120,24');
				}
			}

			// @ft Active Channel Strip under Live Packet Flow SVG
			var stripDevs = (Array.isArray(st.flowtable_device_details) && st.flowtable_device_details.length)
				? st.flowtable_device_details
				: (st.flowtable_devices || []).map(function(d) { return { name: d, driver: null }; });
			var stripMissing = Array.isArray(st.flowtable_missing_devices) ? st.flowtable_missing_devices : [];
			ftStrip.innerHTML = '';
			if (stripDevs.length > 0 || stripMissing.length > 0 || st.proxy_bypass_live) {
				ftStrip.style.display = 'flex';
				ftStrip.appendChild(E('span', { 'class': 'zta-ft-strip-lbl' }, '@ft 通道'));
				stripDevs.forEach(function(d) {
					var role = devRoleTag(d.name, d.driver);
					ftStrip.appendChild(E('span', { 'class': 'zta-ft-tag is-ok', 'title': d.driver ? ('驱动: ' + d.driver) : d.name }, [
						E('span', { 'class': 'zta-ft-dot' }),
						d.name + ' · ' + role
					]));
				});
				stripMissing.forEach(function(md) {
					var mChip = E('button', {
						'type': 'button',
						'class': 'zta-ft-tag is-err',
						'title': '点击一键重绑 fw4 流表'
					}, '缺失 ' + md + ' · 点击重绑');
					mChip.addEventListener('click', function() { btnReload.click(); });
					ftStrip.appendChild(mChip);
				});
				if (st.proxy_bypass_live) {
					var bpTxt = st.proxy_bypass_packets > 0
						? ('代理旁路已保护 ' + fmtCompactNum(st.proxy_bypass_packets) + ' 包')
						: '代理旁路就绪';
					ftStrip.appendChild(E('span', { 'class': 'zta-ft-tag is-bypass' }, bpTxt));
				}
			} else {
				ftStrip.style.display = 'none';
			}

			var kpiCtPct = (ct.pct != null) ? Math.max(2, Math.min(100, ct.pct)) : 0;
			kpiCtBar.style.width = kpiCtPct + '%';
			kpiCtBar.className = 'zta-kpi-mini-fill' + (kpiCtPct >= 85 ? ' is-err' : (kpiCtPct >= 75 ? ' is-warn' : ''));

			// Update Live Packet Flow Pipeline SVG
			var rpsOn = st.packet_steering && st.packet_steering !== '0';
			flowViz.nRps.g.setAttribute('class', 'zta-fn-node' + (rpsOn ? ' is-active' : ''));
			flowViz.nRps.t2.textContent = rpsOn ? (st.steering_flows > 0 ? ('全核 · RFS ' + st.steering_flows) : 'RPS 已开启') : '默认单核';

			var fastModeCls = engActive ? (st.hw ? 'is-hw' : 'is-sw') : 'is-off';
			flowViz.beamFast.setAttribute('class', 'zta-flow-beam is-fast ' + fastModeCls);
			flowViz.nFast.g.setAttribute('class', 'zta-fn-node is-lane ' + fastModeCls);
			flowViz.nFast.t1.textContent = st.hw ? '硬件流分载 (HW)' : (engActive ? '软件流分载 (SW)' : '流分载快车道');
			flowViz.nFast.t2.textContent = (ct.offload_available && ct.offload_total > 0 && ct.offload_pct != null)
				? ('OFFLOAD ' + ct.offload_pct + '% 命中')
				: (engActive ? '已激活加速' : '未启用');

			var bypassTags = [];
			if (st.proxy_bypass_live) bypassTags.push('代理旁路');
			if (st.fm350_ttl_bypass_live) bypassTags.push('TTL 旁路');
			var stdActive = !engActive || bypassTags.length > 0;
			flowViz.beamStd.setAttribute('class', 'zta-flow-beam is-std ' + (bypassTags.length > 0 ? 'is-bypass' : (!engActive ? 'is-sw' : 'is-dim')));
			flowViz.nStd.g.setAttribute('class', 'zta-fn-node is-lane ' + (bypassTags.length > 0 ? 'is-bypass' : (!engActive ? 'is-active' : '')));
			flowViz.nStd.t1.textContent = bypassTags.length > 0 ? bypassTags.join(' + ') : '常规转发路径';
			flowViz.nStd.t2.textContent = bypassTags.length > 0 ? '安全绕过分载' : (!engActive ? '全量 Netfilter' : '未命中流回落');

			var bbrOn = st.cca && String(st.cca).toLowerCase() === 'bbr';
			flowViz.nTcp.g.setAttribute('class', 'zta-fn-node' + (bbrOn ? ' is-active' : ''));
			flowViz.nTcp.t2.textContent = (st.cca ? String(st.cca).toUpperCase() : 'CUBIC') + (st.qdisc ? (' · ' + st.qdisc) : '');
			flowViz.nWan.g.setAttribute('class', 'zta-fn-node' + (st.fullcone ? ' is-active' : ''));
			flowViz.nWan.t2.textContent = st.fullcone ? 'NAT1 出口' : 'WAN / 5G';

			// Honest inline status hints
			if (f.wed) {
				wedDescEl.textContent = '驱动 ' + (f.wed_module || 'mt7915e') +
					' · 内核当前：' + (st.wed_kernel ? '已启用' : '未启用') +
					(st.wed_reboot_required ? '（启动参数已更新，重启后生效）' : '（写入 /etc/modules.d/ 持久化）') +
					' · 注意：开启 WED 会绕过部分 Wi-Fi AQL 队列调度，多终端延迟优先可保持关闭';
			}
			proxyBypassDescEl.textContent = st.proxy_bypass_live
				? ('状态：已在 inet fw4 forward 链生效（' + (st.proxy_bypass_mode === 'chain_pre' ? 'chain-pre/forward，位于安全规则之后、流分载之前' : '位于 flow offload @ft 之前，仅作用域已建 TCP/UDP 流') + '）' +
					(st.proxy_bypass_packets > 0 ? (' · 已保护 ' + fmtCompactNum(st.proxy_bypass_packets) + ' 个代理包') : ''))
				: '开启后在 fw4 forward 链流分载前自动跳过带 meta/ct mark 的透明代理或策略路由连接';
			if (ct.mem_mib || ct.recommended_max) {
				ctMaxDescEl.textContent = (ct.mem_mib ? ('本机内存 ' + ct.mem_mib + ' MiB · ') : '') +
					'推荐上限 ' + (ct.recommended_max || 32768) + '，持久化写入 /etc/sysctl.d/';
			}

			// Advisories & Conflict Guard
			advisoriesBox.innerHTML = '';
			(data.conflicts || []).forEach(function(c) {
				var cls = c.severity === 'warn' ? 'is-warn' : (c.severity === 'ok' ? 'is-ok' : 'is-info');
				var rowChildren = [
					E('div', { 'class': 'zta-adv-body' }, [
						E('div', { 'class': 'zta-adv-title' }, c.title),
						E('div', { 'class': 'zta-adv-desc' }, c.detail)
					])
				];
				if (c.action_type === 'sync_firewall') {
					var actWrap = E('div', { 'class': 'zta-actions' });
					var btnSyncFw = E('button', { 'class': 'zta-btn zta-btn-sm', 'type': 'button' }, '以防火墙为准同步');
					btnSyncFw.addEventListener('click', syncFromFirewall);
					var btnApplyTa = E('button', { 'class': 'zta-btn zta-btn-primary zta-btn-sm', 'type': 'button' }, '以 TurboACC 覆盖生效');
					btnApplyTa.addEventListener('click', function() { btnReload.click(); });
					actWrap.appendChild(btnSyncFw);
					actWrap.appendChild(btnApplyTa);
					rowChildren.push(actWrap);
				} else if (c.action_type === 'reload_rules') {
					var btnRebind = E('button', { 'class': 'zta-btn zta-btn-primary zta-btn-sm', 'type': 'button' }, '一键重绑并重载 fw4');
					btnRebind.addEventListener('click', function() { btnReload.click(); });
					rowChildren.push(btnRebind);
				} else if (c.recommended_preset) {
					var btnRec = E('button', { 'class': 'zta-btn zta-btn-primary zta-btn-sm', 'type': 'button' }, '一键应用推荐预设');
					btnRec.addEventListener('click', function() { applyPreset(c.recommended_preset); });
					rowChildren.push(btnRec);
				}
				advisoriesBox.appendChild(E('div', { 'class': 'zta-adv ' + cls }, rowChildren));
			});

			// Tab 2 Diagnostics
			ftStatusPill.textContent = diag.flowtable_present ? 'flowtable ft 已激活' : '未创建 flowtable';
			ftStatusPill.className = 'zta-pill ' + (diag.flowtable_present ? 'is-ok' : '');
			ftOffloadPill.textContent = diag.hw_offload_flag ? 'flags offload (硬件)' : (diag.flowtable_present ? '软件流表' : '—');
			ftOffloadPill.className = 'zta-pill ' + (diag.hw_offload_flag ? 'is-brand' : '');
			ftBypassPill.textContent = diag.proxy_bypass_live ? '代理旁路生效中' : '未启用旁路';
			ftBypassPill.className = 'zta-pill ' + (diag.proxy_bypass_live ? 'is-info' : '');

			ftDevicesWall.innerHTML = '';
			var devDetails = (Array.isArray(diag.flowtable_device_details) && diag.flowtable_device_details.length)
				? diag.flowtable_device_details
				: (diag.flowtable_devices || []).map(function(d) { return { name: d, driver: null, hw_capable: true }; });
			var missingDevs = Array.isArray(diag.flowtable_missing_devices) ? diag.flowtable_missing_devices : [];
			if (devDetails.length === 0 && missingDevs.length === 0) {
				ftDevicesWall.appendChild(E('span', { 'class': 'zta-sec-sub' }, '当前无已绑定流分载接口'));
			} else {
				devDetails.forEach(function(d) {
					var label = d.name + (d.driver ? (' · ' + d.driver) : '') + (d.hw_capable === false ? ' (不支持硬解)' : '');
					ftDevicesWall.appendChild(E('span', {
						'class': 'zta-chip' + (d.hw_capable === false ? ' is-warn' : '')
					}, label));
				});
				missingDevs.forEach(function(md) {
					ftDevicesWall.appendChild(E('span', { 'class': 'zta-chip is-err' }, '缺失：' + md + ' (未绑定)'));
				});
			}

			if (ct.count != null && ct.max != null) {
				var pct = ct.pct != null ? ct.pct : 0;
				ctCountText.textContent = ct.count + ' / ' + ct.max + ' (' + pct + '%)';
				ctCountText.className = 'zta-pill ' + (pct >= 85 ? 'is-err' : (pct >= 75 ? 'is-warn' : 'is-ok'));
				ctBarFill.style.width = Math.max(2, Math.min(100, pct)) + '%';
				ctBarFill.className = 'zta-bar-fill' + (pct >= 85 ? ' is-err' : (pct >= 75 ? ' is-warn' : ''));
			} else {
				ctCountText.textContent = '不可读';
			}

			if (ct.offload_available && ct.offload_total > 0 && ct.offload_pct != null) {
				offloadBox.style.display = 'block';
				var opct = ct.offload_pct;
				var hwHint = ct.hw_offload_count > 0 ? (' · 含硬件 ' + ct.hw_offload_count) : '';
				offloadRatioPill.textContent = opct + '% (' + ct.offload_count + ' / ' + ct.offload_total + ' 流' + hwHint + ')';
				offloadRatioPill.className = 'zta-pill ' + (opct > 0 ? 'is-ok' : '');
				offloadBarFill.style.width = Math.max(opct > 0 ? 4 : 0, Math.min(100, opct)) + '%';
				offloadBreakdownWall.innerHTML = '';
				if (ct.tcp_total > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip' },
						'TCP 分载 ' + (ct.tcp_offload_pct != null ? ct.tcp_offload_pct : 0) + '% (' + ct.tcp_offload + '/' + ct.tcp_total + ')'));
				}
				if (ct.udp_total > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip' },
						'UDP 分载 ' + (ct.udp_offload_pct != null ? ct.udp_offload_pct : 0) + '% (' + ct.udp_offload + '/' + ct.udp_total + ')'));
				}
				if (ct.unoffloaded_marked > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip is-warn' },
						'标记旁路未分载 ' + ct.unoffloaded_marked));
				}
				if (ct.tcp_established > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip' },
						'ESTABLISHED ' + ct.tcp_established));
				}
				if (ct.tcp_time_wait > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip' + (ct.tcp_time_wait >= 200 ? ' is-warn' : '') },
						'TIME_WAIT ' + ct.tcp_time_wait));
				}
				if (ct.unreplied > 0) {
					offloadBreakdownWall.appendChild(E('span', { 'class': 'zta-chip' },
						'UNREPLIED ' + ct.unreplied));
				}
			} else {
				offloadBox.style.display = 'none';
			}

			hwStackWall.innerHTML = '';
			var dPpe = diag.mtk_ppe || ppe;
			if (dPpe && dPpe.available) {
				var ppeMulti = (dPpe.ppe_count && dPpe.ppe_count > 1) ? (' (' + dPpe.ppe_count + 'x)') : '';
				hwStackWall.appendChild(E('span', { 'class': 'zta-pill ' + (dPpe.bound > 0 ? 'is-ok' : 'is-info') }, 'MTK PPE' + ppeMulti + ' 硬件流：' + (dPpe.bound || 0) + ' / ' + (dPpe.total || 0)));
			}
			var dBr = diag.bridger || st.bridger;
			if (dBr) {
				hwStackWall.appendChild(E('span', {
					'class': 'zta-pill ' + (dBr.running ? 'is-ok' : (dBr.installed ? 'is-warn' : ''))
				}, 'bridger 二层硬解：' + (dBr.running ? '运行中' : (dBr.installed ? '已安装未运行' : '未安装'))));
			}
			var dIrq = diag.irqbalance || st.irqbalance;
			if (dIrq) {
				hwStackWall.appendChild(E('span', {
					'class': 'zta-pill ' + (dIrq.running ? 'is-ok' : '')
				}, 'irqbalance：' + (dIrq.running ? '运行中' : (dIrq.installed ? '未运行' : '未安装'))));
			}
			hwStackWall.appendChild(E('span', {
				'class': 'zta-pill ' + (st.sysctl_persisted ? 'is-ok' : '')
			}, 'sysctl.d：' + (st.sysctl_persisted ? '已持久化' : '未写入')));

			envProxiesWall.innerHTML = '';
			if (env.proxies && env.proxies.length > 0) {
				env.proxies.forEach(function(p) {
					var modeStr = p.mode === 'tun' ? ' [TUN]' : (p.mode === 'tproxy' ? ' [TProxy/nft]' : '');
					envProxiesWall.appendChild(E('span', { 'class': 'zta-pill is-info' }, p.name + modeStr + ' · ' + p.via));
				});
			} else {
				envProxiesWall.appendChild(E('span', { 'class': 'zta-pill is-ok' }, '未检测到透明代理表'));
			}
			if (env.sqm_active)
				envProxiesWall.appendChild(E('span', { 'class': 'zta-pill is-warn' }, 'SQM QoS 已启用'));
			if (env.xlat_active)
				envProxiesWall.appendChild(E('span', { 'class': 'zta-pill is-warn' }, '464XLAT / CLAT (' + (env.xlat_devs || []).join(', ') + ')'));

			envTablesWall.innerHTML = '';
			var tbs = diag.nft_tables || [];
			if (tbs.length === 0) {
				envTablesWall.appendChild(E('span', { 'class': 'zta-sec-sub' }, '未获取到 nftables 表列表'));
			} else {
				tbs.forEach(function(t) { envTablesWall.appendChild(E('span', { 'class': 'zta-chip' }, t)); });
			}

			var fwc = diag.fw4_caps || {};
			var capItems = [
				[ 'firewall4 (fw4)', !!fwc.fw4 ],
				[ 'fw4 软件流分载', !!fwc.flow_offloading ],
				[ '硬件流分载支持', !!f.offloading_hw ],
				[ 'IPv6 硬件流分载', !!fwc.flow_offloading_hw_ipv6 ],
				[ '代理旁路 (ruleset-post)', !!f.proxy_bypass ],
				[ 'Full-Cone (nftables)', !!f.fullcone_nft ],
				[ 'fw4 Full-Cone 参数类型', fwc.fullcone ? (fwc.fullcone_boolean ? 'bool (ImmortalWrt)' : 'int') : false ],
				[ 'IPv6 Full-Cone', !!f.fullcone6 ],
				[ 'MediaTek WED 模块', f.wed ? (f.wed_module || true) : false ],
				[ 'bridger 二层硬解', !!f.bridger_installed ],
				[ 'Packet Steering 全核', !!f.packet_steering_all_cpus ],
				[ 'TCP BBR 可用', Array.isArray(f.cca) && f.cca.indexOf('bbr') >= 0 ],
				[ '可用队列调度 (qdisc)', Array.isArray(f.qdiscs) && f.qdiscs.length ? f.qdiscs.join(' / ') : false ]
			];
			capGrid.innerHTML = '';
			capItems.forEach(function(item) {
				var ok = !!item[1];
				var valText = typeof item[1] === 'string' ? item[1] : (ok ? '支持' : '不支持');
				capGrid.appendChild(E('div', { 'class': 'zta-cap-item' }, [
					E('span', { 'class': 'zta-cap-name' }, item[0]),
					E('span', { 'class': 'zta-pill ' + (ok ? 'is-ok' : '') }, valText)
				]));
			});

			if (!draftDirty) {
				draft = cloneCfg(data.config);
				clearDirty();
				syncDraftToControls();
			}
		}

		poll.add(function() {
			return callSummary().then(function(latest) {
				if (latest && latest.features)
					applySummary(latest);
			}).catch(function() {});
		}, 5);

		applySummary(summary);
		var initHash = (typeof window !== 'undefined' && window.location && window.location.hash)
			? window.location.hash.replace(/^#/, '')
			: '';
		if (initHash === 'diag')
			switchTab('diag');
		if (fromCache) {
			/* SWR 缓存首帧秒出后，异步校准最新内核加速状态 */
			callSummary().then(function(latest) {
				if (latest && latest.features)
					applySummary(latest);
			}).catch(function() {});
		}

		return E('div', { 'class': 'zta-page' }, [
			topbar,
			toastBox,
			consolePane,
			diagPane
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
