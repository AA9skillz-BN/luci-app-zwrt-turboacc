'use strict';
// SPDX-License-Identifier: GPL-3.0-only
//
// Copyright (C) 2026 Arthur97172
// Copyright (C) 2026 AA9skillz-BN (ZWRT)
//
// ZWRT TurboACC runtime core — evolved from Arthur97172/luci-app-turboacc
// for ImmortalWrt upstream (firewall4 / nftables / Linux 6.12-6.18+).

import * as fs from 'fs';
import * as uci from 'uci';

export const VERSION = '1.8.0';
const CONFIG = 'turboacc';
const SECTION = 'config';
const FWCONFIG = 'firewall';
const FWDEFAULTS = '@defaults[0]';
const NETCONFIG = 'network';
const NETGLOBALS = '@globals[0]';

const NFT_CACHE_TTL = 3;
let _nftCache = { ts: 0, data: null };
let _fcModesCache = null;

function invalidate_nft_cache() {
	_nftCache = { ts: 0, data: null };
}

const HNAT = '/sys/kernel/debug/hnat';
const NSS_CONF = '/etc/nss.conf';
const WED_MODULES = [ 'mt7915e', 'mt7996e' ];
const SYSCTL_CONF = '/etc/sysctl.d/90-zwrt-turboacc.conf';
const PROXY_BYPASS_DIR = '/usr/share/nftables.d/ruleset-post';
const PROXY_BYPASS_NFT = PROXY_BYPASS_DIR + '/90-zwrt-turboacc-proxy-bypass.nft';
const PROXY_BYPASS_CHAIN_PRE_DIR = '/usr/share/nftables.d/chain-pre/forward';
const PROXY_BYPASS_CHAIN_PRE = PROXY_BYPASS_CHAIN_PRE_DIR + '/90-zwrt-turboacc-proxy-bypass.nft';
const REHEAL_STAMP = '/tmp/zwrt-turboacc-reheal.ts';
const DSCP_MAP = {
	be: 'cs0',
	cs0: 'cs0', cs1: 'cs1', cs2: 'cs2', cs3: 'cs3',
	cs4: 'cs4', cs5: 'cs5', cs6: 'cs6', cs7: 'cs7',
	af11: 'af11', af12: 'af12', af13: 'af13',
	af21: 'af21', af22: 'af22', af23: 'af23',
	af31: 'af31', af32: 'af32', af33: 'af33',
	af41: 'af41', af42: 'af42', af43: 'af43',
	ef: 'ef'
};

const HW_COMPAT = /(mediatek,mt(7621|7622|7623|7629|7981|7986|7988|2701)|qcom,ipq(40|60|80|95)|marvell,armada|airoha,(en|an)[0-9])/;
const MTK_COMPAT = /mediatek,mt(7621|7622|7623|7629|7981|7986|7988|2701)/;
const HW_UNSUPPORTED_DRIVERS = /^(cdc_|rndis_|qmi_|ax88|r8152|asix|usbnet|sierra_|huawei_|mtk_t7xx|fm350|tun|wireguard|veth|ppp|bridge)/i;
const HW_UNSUPPORTED_DEVNAMES = /^(wwan|usb|tun|utun|openbox-tun|singtun|wg|tailscale|ppp|docker|veth|mihomo)/i;
const BBR_PACING_QDISCS = { fq: true, fq_codel: true, cake: true };
const FT_FORWARDABLE_DEV = /^(eth|lan|wan|phy[0-9]+-ap|wlan|rax|ra[0-9]|wwan|usb)/i;
const FT_IGNORE_DEV = /^(lo|br-|ifb|tun|utun|openbox-tun|singtun|mihomo|wg|tailscale|docker|veth|464-|clat|sit|gre|ip6tnl|teql|dummy|bond|erspan)/i;

const SYSCTL_PROFILES = {
	default: {},
	balanced_5g: {
		'net.netfilter.nf_conntrack_tcp_timeout_established': '1800',
		'net.netfilter.nf_conntrack_udp_timeout': '30',
		'net.netfilter.nf_conntrack_udp_timeout_stream': '90',
		'net.ipv4.tcp_fastopen': '3',
		'net.core.rmem_max': '4194304',
		'net.core.wmem_max': '4194304'
	},
	aggressive_proxy: {
		'net.netfilter.nf_conntrack_tcp_timeout_established': '600',
		'net.netfilter.nf_conntrack_udp_timeout': '20',
		'net.netfilter.nf_conntrack_udp_timeout_stream': '60',
		'net.ipv4.tcp_fastopen': '3',
		'net.core.rmem_max': '8388608',
		'net.core.wmem_max': '8388608'
	},
	high_conn: {
		'net.netfilter.nf_conntrack_tcp_timeout_established': '600',
		'net.netfilter.nf_conntrack_tcp_timeout_time_wait': '30',
		'net.netfilter.nf_conntrack_tcp_timeout_close_wait': '30',
		'net.netfilter.nf_conntrack_tcp_timeout_fin_wait': '30',
		'net.netfilter.nf_conntrack_udp_timeout': '20',
		'net.netfilter.nf_conntrack_udp_timeout_stream': '60',
		'net.ipv4.tcp_fastopen': '3',
		'net.core.rmem_max': '8388608',
		'net.core.wmem_max': '8388608'
	}
};

export const PRESETS = {
	direct_hw: {
		id: 'direct_hw',
		name: '极速硬件直连',
		desc: '优先软/硬件流分载 + Full-Cone + BBR/fq_codel + 全核分流，适合无透明代理高速直连'
	},
	proxy_compat: {
		id: 'proxy_compat',
		name: '代理兼容均衡',
		desc: '推荐 · 软件分载 + 代理标记旁路保护 + Full-Cone + BBR/fq_codel + 全核分流，适配 Open-Box / sing-box / OpenClash'
	},
	gaming_nat1: {
		id: 'gaming_nat1',
		name: '游戏低延迟 NAT1',
		desc: '软件分载 + Full-Cone NAT1 + BBR/fq_codel + 深度 RFS 流表，降低联机抖动与 NAT 限制'
	},
	clean_bbr: {
		id: 'clean_bbr',
		name: '纯净排障 / SQM 友好',
		desc: '关闭流分载与 Full-Cone，仅保留 BBR/fq_codel 与多核分流，避免绕过 SQM 限速或复杂 TPROXY 规则'
	}
};

function sys_root() {
	let r = getenv('ZWRT_TA_SYS_ROOT');
	if (!r || r == '/')
		return '';
	return replace(r, /\/+$/, '');
}

function sp(path) {
	return sys_root() + path;
}

function read_text(path) {
	let value = fs.readfile(sp(path));
	return value != null ? trim(replace(value, "\x00", '')) : null;
}

function read_raw(path) {
	return fs.readfile(sp(path));
}

function read_int(path) {
	let value = read_text(path);
	return value != null && match(value, /^-?[0-9]+$/) ? int(value) : null;
}

function ensure_parent_dir(path) {
	let full = sp(path);
	let parts = split(full, '/');
	pop(parts);
	let cur = '';
	for (let i = 0; i < length(parts); i++) {
		if (parts[i] == '')
			continue;
		cur += '/' + parts[i];
		if (!fs.stat(cur))
			fs.mkdir(cur);
	}
}

function write_text(path, value) {
	ensure_parent_dir(path);
	return fs.writefile(sp(path), value) != null;
}

function has_path(path) {
	return fs.access(sp(path)) != null;
}

function remove_file(path) {
	if (!has_path(path))
		return false;
	return fs.unlink(sp(path)) == true;
}

function kernel_release() {
	return read_text('/proc/sys/kernel/osrelease') || '';
}

function mod_dir() {
	return '/lib/modules/' + kernel_release();
}

export function boolval(value) {
	if (value == null)
		return false;
	if (type(value) == 'bool')
		return value;
	if (type(value) == 'int')
		return value != 0;
	let v = lc(trim('' + value));
	return v == '1' || v == 'true' || v == 'yes' || v == 'on' || v == 'enabled' || v == 'y';
}

function module_dir(name) {
	let st = fs.stat(sp('/sys/module/' + name));
	return st != null && (st.type == 'directory' || st.type == 'dir' || st.type == 'link');
}

function module_file(name) {
	let base = mod_dir() + '/' + name;
	return has_path(base + '.ko') || has_path(base + '.ko.xz') || has_path(base + '.ko.gz');
}

function module_available(name) {
	if (module_dir(name) || module_file(name))
		return true;
	let builtin = read_raw(mod_dir() + '/modules.builtin');
	return builtin != null && index(builtin, name + '.ko') >= 0;
}

function module_refcnt(name) {
	return read_int('/sys/module/' + name + '/refcnt') ?? 0;
}

function nss_tier() {
	let src = read_raw(NSS_CONF);
	if (src == null)
		return null;
	for (let line in split('' + src, '\n')) {
		let m = match(line, /^\s*tier\s*=\s*['"]?([A-Za-z0-9_-]+)['"]?\s*$/);
		if (m != null)
			return m[1];
	}
	return 'wired';
}

function nss_ecm_ready() {
	let tier = nss_tier();
	return tier == null || tier == 'full';
}

export function fw4_caps() {
	let src = read_raw('/usr/share/ucode/fw4.uc');
	let caps = {
		fw4: src != null,
		flow_offloading: false,
		flow_offloading_hw: false,
		flow_offloading_hw_ipv6: false,
		fullcone: false,
		fullcone_boolean: false,
		fullcone6: false,
		tcpcca: false,
		hnat_mode: false,
		ruleset_post_includes: false,
		chain_pre_before_offload: false
	};

	if (src == null)
		return caps;

	caps.flow_offloading = match(src, /flow_offloading\s*:\s*\[\s*"bool"/) != null;
	caps.flow_offloading_hw = match(src, /flow_offloading_hw\s*:\s*\[\s*"bool"/) != null;
	caps.flow_offloading_hw_ipv6 = match(src, /flow_offloading_hw_ipv6\s*:\s*\[\s*"bool"/) != null;
	caps.fullcone = match(src, /fullcone\s*:\s*\[\s*"(bool|int)"/) != null;
	caps.fullcone_boolean = match(src, /fullcone\s*:\s*\[\s*"bool"/) != null;
	caps.fullcone6 = match(src, /fullcone6\s*:\s*\[\s*"bool"/) != null;
	caps.tcpcca = match(src, /tcpcca\s*:\s*\[\s*"string"/) != null;
	caps.hnat_mode = match(src, /flow_offloading\s*==\s*"3"/) != null;
	caps.ruleset_post_includes = (index(src, 'ruleset-post') >= 0) || has_path('/usr/share/nftables.d');

	let ruleset_src = read_raw('/usr/share/firewall4/templates/ruleset.uc');
	if (ruleset_src != null) {
		let fwd_pos = index(ruleset_src, 'chain forward');
		if (fwd_pos >= 0) {
			let fwd_slice = substr(ruleset_src, fwd_pos, 1200);
			let close_pos = index(fwd_slice, '\n\t}');
			if (close_pos < 0)
				close_pos = index(fwd_slice, '\n}');
			if (close_pos > 0)
				fwd_slice = substr(fwd_slice, 0, close_pos);
			let cp_pos = index(fwd_slice, 'chain-prepend');
			let ft_pos = index(fwd_slice, 'flow offload @ft');
			if (cp_pos >= 0 && ft_pos >= 0 && cp_pos < ft_pos)
				caps.chain_pre_before_offload = true;
		}
	}

	return caps;
}

function boardinfo() {
	let src = read_raw('/etc/openwrt_release') ?? '';
	let target = match(src, /DISTRIB_TARGET='([^']*)'/);
	let arch = match(src, /DISTRIB_ARCH='([^']*)'/);
	let release = match(src, /DISTRIB_RELEASE='([^']*)'/);
	let model = read_text('/tmp/sysinfo/model') || read_text('/proc/device-tree/model') || null;
	let board = read_text('/tmp/sysinfo/board_name') || null;

	return {
		target: target ? target[1] : null,
		arch: arch ? arch[1] : null,
		release: release ? release[1] : null,
		model: model,
		board_name: board
	};
}

function compatible_entries() {
	let compat = read_raw('/proc/device-tree/compatible') ??
	             read_raw('/sys/firmware/devicetree/base/compatible');
	return compat != null ? split(compat, "\0") : [];
}

function compat_matches(entries, pattern) {
	for (let i = 0; i < length(entries); i++) {
		if (match(entries[i], pattern) != null)
			return true;
	}
	return false;
}

function hw_platform() {
	if (compat_matches(compatible_entries(), HW_COMPAT))
		return true;
	return module_dir('qca_ssdk') || module_dir('ess_edma') || module_dir('mtk_ppe');
}

function mtk_platform() {
	return compat_matches(compatible_entries(), MTK_COMPAT);
}

function hnat_available() {
	return module_available('mtkhnat') || has_path(HNAT);
}

function hnat_enabled() {
	let value = read_text(HNAT + '/hook_toggle');
	if (value == null)
		return false;
	value = lc(value);
	return value == '1' || value == 'enabled' || value == 'y' || value == 'yes';
}

function find_wed_conf_path(mod) {
	let exact = '/etc/modules.d/' + mod;
	if (has_path(exact))
		return exact;
	let entries = fs.lsdir(sp('/etc/modules.d')) || [];
	let sorted = sort(entries);
	let num_re = regexp('^[0-9]+-' + mod + '$');
	for (let name in sorted) {
		if (match(name, num_re))
			return '/etc/modules.d/' + name;
	}
	let line_re = regexp('^\\s*' + mod + '(\\s|$)');
	for (let name in sorted) {
		let p = '/etc/modules.d/' + name;
		let raw = read_raw(p);
		if (raw == null)
			continue;
		for (let ln in split(raw, '\n')) {
			if (match(ln, line_re))
				return p;
		}
	}
	return has_path('/etc/modules.d') ? exact : null;
}

function find_wed_info() {
	for (let mod in WED_MODULES) {
		let param_path = '/sys/module/' + mod + '/parameters/wed_enable';
		if (has_path(param_path)) {
			let mod_conf = find_wed_conf_path(mod);
			let cur = read_text(param_path);
			let boot_txt = mod_conf ? read_text(mod_conf) : null;
			let boot_val = null;
			if (boot_txt != null) {
				let bm = match(boot_txt, /wed_enable=([YyNn01])/);
				if (bm)
					boot_val = (bm[1] == 'Y' || bm[1] == 'y' || bm[1] == '1');
			}
			let snap_path = '/tmp/zwrt-turboacc-wed-boot-' + mod;
			let boot_actual = read_text(snap_path);
			if (boot_actual == null && cur != null) {
				write_text(snap_path, cur + '\n');
				boot_actual = cur;
			}
			return {
				module: mod,
				param_path: param_path,
				conf_path: mod_conf,
				kernel_value: cur,
				kernel_enabled: boolval(cur),
				boot_actual_enabled: boolval(boot_actual),
				boot_configured: boot_val
			};
		}
	}
	return null;
}

function persist_wed_module_conf(wed, enabled) {
	if (!wed || !wed.conf_path)
		return false;
	let raw = read_raw(wed.conf_path);
	let want = enabled ? 'Y' : 'N';
	if (raw == null)
		return write_text(wed.conf_path, wed.module + ' wed_enable=' + want + '\n');
	let out = [];
	let matched = false;
	for (let line in split(trim(raw), '\n')) {
		if (match(line, regexp('^\\s*' + wed.module + '(\\s|$)'))) {
			matched = true;
			if (match(line, /wed_enable=[A-Za-z0-9]+/))
				push(out, replace(line, /wed_enable=[A-Za-z0-9]+/, 'wed_enable=' + want));
			else
				push(out, trim(line) + ' wed_enable=' + want);
		} else {
			push(out, line);
		}
	}
	if (!matched)
		push(out, wed.module + ' wed_enable=' + want);
	return write_text(wed.conf_path, join('\n', out) + '\n');
}

function nft_bin() {
	return has_path('/usr/sbin/nft') ? '/usr/sbin/nft' :
	       has_path('/sbin/nft') ? '/sbin/nft' : null;
}

function run_out(cmd, mock_file) {
	if (mock_file) {
		let mocked = read_raw(mock_file);
		if (mocked != null)
			return mocked;
	}
	if (length(sys_root()) > 0)
		return '';
	let fd = fs.popen(cmd, 'r');
	if (!fd)
		return '';
	let out = fd.read('all') ?? '';
	fd.close();
	return out;
}

function nft_probe(expression) {
	if (length(sys_root()) > 0)
		return false;
	let nft = nft_bin();
	if (nft == null)
		return false;
	let command = sprintf(
		"%s -c 'add table inet turboacc_probe; " +
		"add chain inet turboacc_probe c { type nat hook postrouting priority srcnat; policy accept; %s; }; ' " +
		">/dev/null 2>&1", nft, expression);
	return system(command) == 0;
}

export function read_cca_loaded() {
	let value = read_text('/proc/sys/net/ipv4/tcp_available_congestion_control');
	if (value == null)
		return [];
	return filter(split(value, ' '), function(item) { return item != ''; });
}

export function read_cca() {
	let list = read_cca_loaded();
	let seen = {};
	for (let a in list)
		seen[a] = true;

	let files = fs.lsdir(sp(mod_dir())) || [];
	for (let f in files) {
		let m = match(f, /^tcp_([a-z0-9_]+)\.ko(\.(xz|gz))?$/);
		if (!m)
			continue;
		let algo = m[1];
		if (algo == 'diag' || algo == 'md5' || algo == 'sigpool')
			continue;
		if (!seen[algo]) {
			seen[algo] = true;
			push(list, algo);
		}
	}
	return list;
}

export function read_qdiscs() {
	let list = [];
	let seen = {};
	function add_q(q) {
		if (!q || seen[q])
			return;
		seen[q] = true;
		push(list, q);
	}

	let cur = read_text('/proc/sys/net/core/default_qdisc');
	if (cur)
		add_q(cur);

	// Standard OpenWrt/ImmortalWrt pacing qdiscs
	for (let cand in [ 'fq_codel', 'fq', 'cake' ]) {
		if (cand == 'fq_codel' || module_available('sch_' + cand))
			add_q(cand);
	}
	return list;
}

function cca_value(value, available) {
	if (value != null && index(available, value) >= 0)
		return value;
	if (index(available, 'cubic') >= 0)
		return 'cubic';
	return length(available) ? available[0] : 'cubic';
}

function fullcone_modes(caps) {
	if (length(sys_root()) == 0 && _fcModesCache != null)
		return _fcModesCache;
	let nft_mod = module_available('nft_fullcone');
	let nft = caps.fullcone && (nft_mod || nft_probe('fullcone'));
	let broadcom = caps.fullcone && !nft_mod && nft_probe('masquerade fullcone');
	let res = { nft: nft, broadcom: broadcom };
	if (length(sys_root()) == 0)
		_fcModesCache = res;
	return res;
}

export function parse_flowtables(raw) {
	let res = {
		present: false,
		hw_offload_flag: false,
		devices: []
	};
	if (!raw || length(trim(raw)) == 0)
		return res;

	let in_fw4 = false;
	let in_ft = false;
	for (let line in split(raw, '\n')) {
		if (match(line, /^\s*table\s+inet\s+fw4\b/)) {
			in_fw4 = true;
			continue;
		}
		if (in_fw4 && match(line, /^\s*flowtable\s+\S+/)) {
			in_ft = true;
			res.present = true;
			continue;
		}
		if (in_ft) {
			if (match(line, /\bflags\s+offload\b/))
				res.hw_offload_flag = true;
			let dm = match(line, /devices\s*=\s*\{\s*([^}]+)\}/);
			if (dm) {
				for (let tok in split(dm[1], ',')) {
					let dev = trim(replace(tok, /"/g, ''));
					if (length(dev) > 0)
						push(res.devices, dev);
				}
			}
			if (match(line, /^\s*\}\s*$/))
				in_ft = false;
		}
	}
	return res;
}

export function parse_nat_jump_chains(raw) {
	let chains = [];
	let seen = {};
	for (let line in split(raw || '', '\n')) {
		let m = match(line, /\bjump\s+((src|dst)nat_[A-Za-z0-9_.-]+)/);
		if (m && !seen[m[1]]) {
			seen[m[1]] = true;
			push(chains, m[1]);
		}
	}
	return chains;
}

export function inspect_nftables() {
	let is_mock = length(sys_root()) > 0;
	let now = time();
	if (!is_mock && _nftCache.data != null && (now - _nftCache.ts) <= NFT_CACHE_TTL)
		return _nftCache.data;

	let nft = nft_bin();
	let ft_raw = '';
	let tb_raw = '';
	let nat_top_raw = '';
	let nat_zones_raw = '';
	let fwd_raw = '';

	if (is_mock) {
		ft_raw = run_out('', '/tmp/zwrt-ta-mock-flowtables');
		tb_raw = run_out('', '/tmp/zwrt-ta-mock-tables');
		nat_top_raw = run_out('', '/tmp/zwrt-ta-mock-nat');
		let mocked_zones = read_raw('/tmp/zwrt-ta-mock-nat-zones');
		if (mocked_zones != null)
			nat_zones_raw = mocked_zones;
		fwd_raw = run_out('', '/tmp/zwrt-ta-mock-forward');
	} else if (nft) {
		// Batch all read-only nft queries (including dynamic fw4 zone subchains) into 1 shell invocation
		let batch_cmd =
			"printf '===TA_FT===\\n'; " + nft + " list flowtables 2>/dev/null; " +
			"printf '===TA_TB===\\n'; " + nft + " list tables 2>/dev/null; " +
			"printf '===TA_NAT===\\n'; " +
			"nat=$(" + nft + " list chain inet fw4 srcnat 2>/dev/null; " + nft + " list chain inet fw4 dstnat 2>/dev/null); " +
			"printf '%s\\n' \"$nat\"; " +
			"printf '===TA_NATZ===\\n'; " +
			"for ch in $(printf '%s\\n' \"$nat\" | awk '{for(i=1;i<=NF;i++) if($i==\"jump\" && (index($(i+1),\"srcnat_\")==1 || index($(i+1),\"dstnat_\")==1)) print $(i+1)}' | sort -u); do " +
			nft + " list chain inet fw4 \"$ch\" 2>/dev/null; done; " +
			"printf '===TA_FWD===\\n'; " + nft + " list chain inet fw4 forward 2>/dev/null";
		let batch = run_out(batch_cmd, null);
		let sec = '';
		let ft_lines = [], tb_lines = [], nat_lines = [], natz_lines = [], fwd_lines = [];
		for (let line in split(batch || '', '\n')) {
			if (line == '===TA_FT===') { sec = 'ft'; continue; }
			if (line == '===TA_TB===') { sec = 'tb'; continue; }
			if (line == '===TA_NAT===') { sec = 'nat'; continue; }
			if (line == '===TA_NATZ===') { sec = 'natz'; continue; }
			if (line == '===TA_FWD===') { sec = 'fwd'; continue; }
			if (sec == 'ft') push(ft_lines, line);
			else if (sec == 'tb') push(tb_lines, line);
			else if (sec == 'nat') push(nat_lines, line);
			else if (sec == 'natz') push(natz_lines, line);
			else if (sec == 'fwd') push(fwd_lines, line);
		}
		ft_raw = join('\n', ft_lines);
		tb_raw = join('\n', tb_lines);
		nat_top_raw = join('\n', nat_lines);
		nat_zones_raw = join('\n', natz_lines);
		fwd_raw = join('\n', fwd_lines);
	}
	let nat_raw = (nat_top_raw || '') + '\n' + (nat_zones_raw || '');

	let ft = parse_flowtables(ft_raw);
	let tables = [];
	for (let line in split(tb_raw || '', '\n')) {
		let m = match(line, /^\s*table\s+\S+\s+(\S+)/);
		if (m)
			push(tables, m[1]);
	}

	let fc_mode = null;
	let fc_ipv6 = false;
	let fc_zones = [];
	let fc_zone_seen = {};
	if (nat_raw && index(nat_raw, 'fullcone') >= 0) {
		fc_mode = index(nat_raw, 'masquerade fullcone') >= 0 ? 'broadcom' : 'nft';
		for (let line in split(nat_raw, '\n')) {
			if (match(line, /meta\s+nfproto\s+ipv6[^\n]*fullcone/))
				fc_ipv6 = true;
			let zm = match(line, /!fw4:\s*Handle\s+([A-Za-z0-9_.-]+)\s+IPv[46]\s+fullcone/);
			if (zm && !fc_zone_seen[zm[1]]) {
				fc_zone_seen[zm[1]] = true;
				push(fc_zones, zm[1]);
			}
		}
	}

	// Verify our proxy offload bypass guard rule is live and ordered before `flow offload @ft`
	let bypass_idx = index(fwd_raw || '', '!zwrt-ta:');
	let offload_idx = index(fwd_raw || '', 'flow offload @ft');
	let proxy_bypass_live = (bypass_idx >= 0) && (offload_idx < 0 || bypass_idx < offload_idx);
	let proxy_bypass_packets = 0;
	let proxy_bypass_bytes = 0;
	if (bypass_idx >= 0) {
		for (let line in split(fwd_raw || '', '\n')) {
			if (index(line, '!zwrt-ta:') < 0)
				continue;
			let cm = match(line, /counter\s+packets\s+([0-9]+)\s+bytes\s+([0-9]+)/);
			if (cm) {
				proxy_bypass_packets += int(cm[1]);
				proxy_bypass_bytes += int(cm[2]);
			}
		}
	}

	// Detect FM350 TTL/Hop Limit rewrite bypass rule in fw4 forward chain (zero extra forks)
	let fm350_ttl_idx = index(fwd_raw || '', '!zwrt-fm350: ttl-bypass-offload');
	let fm350_ttl_bypass_live = (fm350_ttl_idx >= 0) && (offload_idx < 0 || fm350_ttl_idx < offload_idx);
	let fm350_ttl_dev = null;
	if (fm350_ttl_bypass_live) {
		for (let line in split(fwd_raw || '', '\n')) {
			if (index(line, '!zwrt-fm350: ttl-bypass-offload') < 0)
				continue;
			let dm = match(line, /oifname\s+"([A-Za-z0-9_.-]+)"/);
			if (dm) {
				fm350_ttl_dev = dm[1];
				break;
			}
		}
	}

	let result = {
		flowtable_present: ft.present,
		hw_offload_flag: ft.hw_offload_flag,
		flowtable_devices: ft.devices,
		tables: tables,
		fullcone_live: fc_mode,
		fullcone6_live: fc_ipv6,
		fullcone_zones: fc_zones,
		proxy_bypass_live: proxy_bypass_live,
		proxy_bypass_packets: proxy_bypass_packets,
		proxy_bypass_bytes: proxy_bypass_bytes,
		fm350_ttl_bypass_live: fm350_ttl_bypass_live,
		fm350_ttl_dev: fm350_ttl_dev
	};
	if (!is_mock)
		_nftCache = { ts: now, data: result };
	return result;
}

function read_mem_mib() {
	let raw = read_raw('/proc/meminfo');
	if (!raw)
		return null;
	let m = match(raw, /MemTotal:\s*(\d+)\s*kB/);
	return m ? int(int(m[1]) / 1024) : null;
}

function recommended_conntrack_max() {
	let mb = read_mem_mib();
	if (mb == null)
		return 32768;
	if (mb >= 384)
		return 65536;
	if (mb >= 192)
		return 32768;
	return 16384;
}

function read_conntrack() {
	let count = read_int('/proc/sys/net/netfilter/nf_conntrack_count');
	let max = read_int('/proc/sys/net/netfilter/nf_conntrack_max');
	let pct = (count != null && max != null && max > 0)
		? int(((count * 100.0) / (max * 1.0)) + 0.5)
		: null;
	let offload_available = false;
	let offload_count = 0;
	let hw_offload_count = 0;
	let offload_total = 0;
	let offload_pct = null;
	let tcp_total = 0;
	let tcp_offload = 0;
	let udp_total = 0;
	let udp_offload = 0;
	let unoffloaded_marked = 0;
	let unoffloaded_other = 0;
	let tcp_established = 0;
	let tcp_time_wait = 0;
	let unreplied = 0;

	// Scan /proc/net/nf_conntrack directly (0 forks) when table size is moderate
	if (count == null || count <= 4000) {
		let raw = read_raw('/proc/net/nf_conntrack');
		if (raw != null) {
			offload_available = true;
			for (let line in split(raw, '\n')) {
				if (length(line) < 10)
					continue;
				offload_total++;
				let is_tcp = index(line, ' tcp ') >= 0;
				let is_udp = !is_tcp && index(line, ' udp ') >= 0;
				if (is_tcp) {
					tcp_total++;
					if (index(line, ' ESTABLISHED ') >= 0) tcp_established++;
					else if (index(line, ' TIME_WAIT ') >= 0) tcp_time_wait++;
				} else if (is_udp) {
					udp_total++;
				}
				if (index(line, '[UNREPLIED]') >= 0)
					unreplied++;

				let is_hw = index(line, '[HW_OFFLOAD]') >= 0;
				let is_off = is_hw || index(line, '[OFFLOAD]') >= 0;
				if (is_off) {
					offload_count++;
					if (is_hw) hw_offload_count++;
					if (is_tcp) tcp_offload++;
					else if (is_udp) udp_offload++;
				} else {
					let mm = match(line, /\bmark=([0-9]+)/);
					if (mm && mm[1] != '0')
						unoffloaded_marked++;
					else
						unoffloaded_other++;
				}
			}
			if (offload_total > 0)
				offload_pct = int(((offload_count * 100.0) / (offload_total * 1.0)) + 0.5);
		}
	}

	let tcp_offload_pct = tcp_total > 0 ? int(((tcp_offload * 100.0) / (tcp_total * 1.0)) + 0.5) : null;
	let udp_offload_pct = udp_total > 0 ? int(((udp_offload * 100.0) / (udp_total * 1.0)) + 0.5) : null;

	return {
		count: count,
		max: max,
		pct: pct,
		recommended_max: recommended_conntrack_max(),
		mem_mib: read_mem_mib(),
		offload_available: offload_available,
		offload_count: offload_count,
		hw_offload_count: hw_offload_count,
		offload_total: offload_total,
		offload_pct: offload_pct,
		tcp_total: tcp_total,
		tcp_offload: tcp_offload,
		tcp_offload_pct: tcp_offload_pct,
		udp_total: udp_total,
		udp_offload: udp_offload,
		udp_offload_pct: udp_offload_pct,
		unoffloaded_marked: unoffloaded_marked,
		unoffloaded_other: unoffloaded_other,
		tcp_established: tcp_established,
		tcp_time_wait: tcp_time_wait,
		unreplied: unreplied
	};
}

function read_dev_driver(dev) {
	let link = fs.readlink(sp('/sys/class/net/' + dev + '/device/driver'));
	if (link) {
		let parts = split(link, '/');
		return parts[length(parts) - 1] || null;
	}
	let uev = read_raw('/sys/class/net/' + dev + '/device/uevent');
	if (uev) {
		let m = match(uev, /DRIVER=([^\r\n]+)/);
		if (m)
			return trim(m[1]);
	}
	return null;
}

export function classify_flowtable_devices(devices) {
	let details = [];
	let unsupported = [];
	for (let dev in (devices || [])) {
		let drv = read_dev_driver(dev);
		let is_bad = (drv != null && match(drv, HW_UNSUPPORTED_DRIVERS) != null)
			|| (match(dev, HW_UNSUPPORTED_DEVNAMES) != null);
		let item = {
			name: dev,
			driver: drv,
			hw_capable: !is_bad
		};
		push(details, item);
		if (is_bad)
			push(unsupported, item);
	}
	return { details: details, unsupported: unsupported };
}

export function detect_missing_flowtable_devices(ft_devices) {
	if (!ft_devices || length(ft_devices) == 0)
		return [];
	let ft_set = {};
	for (let d in ft_devices)
		ft_set[d] = true;
	let missing = [];
	let net_devs = fs.lsdir(sp('/sys/class/net')) || [];
	for (let dev in net_devs) {
		if (ft_set[dev])
			continue;
		if (match(dev, FT_IGNORE_DEV) != null)
			continue;
		if (match(dev, FT_FORWARDABLE_DEV) == null)
			continue;
		let state = read_text('/sys/class/net/' + dev + '/operstate');
		if (state == 'up')
			push(missing, dev);
	}
	return missing;
}

export function read_mtk_ppe() {
	function count_entries(raw) {
		let total = 0;
		let bound = 0;
		for (let line in split(raw, '\n')) {
			let s = trim(line);
			if (!length(s))
				continue;
			total++;
			if (match(s, /\bBND\b/))
				bound++;
		}
		return { bound: bound, total: total };
	}

	let single_path = '/sys/kernel/debug/mtk_ppe/entries';
	let single_raw = read_raw(single_path);
	if (single_raw != null) {
		let c = count_entries(single_raw);
		return { available: true, path: single_path, paths: [ single_path ], ppe_count: 1, bound: c.bound, total: c.total };
	}

	let paths = [];
	let total = 0;
	let bound = 0;
	for (let p in [
		'/sys/kernel/debug/ppe0/entries',
		'/sys/kernel/debug/ppe1/entries',
		'/sys/kernel/debug/ppe2/entries',
		'/sys/kernel/debug/ppe3/entries'
	]) {
		let raw = read_raw(p);
		if (raw == null)
			continue;
		let c = count_entries(raw);
		push(paths, p);
		bound += c.bound;
		total += c.total;
	}
	if (length(paths) > 0)
		return { available: true, path: paths[0], paths: paths, ppe_count: length(paths), bound: bound, total: total };
	return { available: false, path: null, paths: [], ppe_count: 0, bound: 0, total: 0 };
}

function pid_running(pid_file, comm_name) {
	let pid = read_text(pid_file);
	if (pid && match(pid, /^\d+$/) && has_path('/proc/' + pid))
		return true;
	if (!comm_name)
		return false;
	let procs = fs.lsdir(sp('/proc')) || [];
	for (let entry in procs) {
		if (!match(entry, /^\d+$/))
			continue;
		if (read_text('/proc/' + entry + '/comm') == comm_name)
			return true;
	}
	return false;
}

function read_bridger() {
	let installed = has_path('/usr/sbin/bridger') || has_path('/etc/init.d/bridger');
	let running = installed && pid_running('/var/run/bridger.pid', 'bridger');
	return { installed: installed, running: running };
}

function read_irqbalance(c) {
	let installed = has_path('/usr/sbin/irqbalance') || has_path('/etc/init.d/irqbalance');
	let enabled = false;
	if (installed && has_path('/etc/config/irqbalance')) {
		try {
			c.foreach('irqbalance', 'irqbalance', function(sec) {
				if (boolval(sec.enabled))
					enabled = true;
			});
		} catch (e) {}
	}
	let running = installed && pid_running('/var/run/irqbalance.pid', 'irqbalance');
	return { installed: installed, enabled: enabled, running: running };
}

function read_packet_steering(c) {
	let ps = c.get(NETCONFIG, NETGLOBALS, 'packet_steering');
	let sf = c.get(NETCONFIG, NETGLOBALS, 'steering_flows');
	let mode = (ps == '0' || ps == '1' || ps == '2') ? ps : '0';
	let flows = (sf != null && match('' + sf, /^\d+$/)) ? int(sf) : 0;
	return {
		available: has_path('/etc/init.d/packet_steering'),
		supports_all_cpus: has_path('/usr/libexec/network/packet-steering.uc'),
		mode: mode,
		steering_flows: flows
	};
}

export function detect_environment(nft_info, c) {
	let proxies = [];
	let seen = {};
	let has_tun = false;
	let has_tproxy = false;

	function add_proxy(id, name, via, mode) {
		if (seen[id])
			return;
		seen[id] = true;
		if (mode == 'tun') has_tun = true;
		if (mode == 'tproxy') has_tproxy = true;
		push(proxies, { id: id, name: name, via: via, mode: mode || 'nft' });
	}

	let table_map = [
		[ /^openclash/i, 'openclash', 'OpenClash' ],
		[ /^openbox/i, 'openbox', 'Open-Box' ],
		[ /^sing[-_]?box/i, 'sing-box', 'sing-box' ],
		[ /^homeproxy/i, 'homeproxy', 'HomeProxy' ],
		[ /^passwall2/i, 'passwall2', 'PassWall2' ],
		[ /^passwall/i, 'passwall', 'PassWall' ],
		[ /^nikki/i, 'nikki', 'Nikki (Mihomo)' ],
		[ /^mihomo/i, 'mihomo', 'Mihomo' ],
		[ /^ssrp|shadowsocksr/i, 'ssrplus', 'SSR Plus+' ],
		[ /^dae/i, 'dae', 'DAE (eBPF)' ]
	];

	for (let tb in (nft_info.tables || [])) {
		for (let rule in table_map) {
			if (match(tb, rule[0]))
				add_proxy(rule[1], rule[2], 'nft table ' + tb, 'tproxy');
		}
	}

	let net_devs = fs.lsdir(sp('/sys/class/net')) || [];
	let xlat_devs = [];
	for (let dev in net_devs) {
		if (match(dev, /^(openbox-tun|utun|Meta|singtun|tun-proxy|mihomo)/i))
			add_proxy('tun:' + dev, 'TUN 透明代理 (' + dev + ')', 'iface ' + dev, 'tun');
		if (match(dev, /^(464-|clat)/i))
			push(xlat_devs, dev);
	}

	let sqm_active = false;
	if (has_path('/etc/config/sqm')) {
		try {
			c.foreach('sqm', 'queue', function(sec) {
				if (boolval(sec.enabled))
					sqm_active = true;
			});
		} catch (e) {}
	}

	return {
		proxies: proxies,
		proxy_active: length(proxies) > 0,
		proxy_modes: { has_tun: has_tun, has_tproxy: has_tproxy },
		sqm_active: sqm_active,
		xlat_active: length(xlat_devs) > 0,
		xlat_devs: xlat_devs
	};
}

export function detect() {
	let caps = fw4_caps();
	let board = boardinfo();
	let fc = fullcone_modes(caps);
	let wed = find_wed_info();
	let c = uci.cursor();
	let ps = read_packet_steering(c);
	let br = read_bridger();
	let irq = read_irqbalance(c);

	return {
		target: board.target,
		arch: board.arch,
		release: board.release,
		model: board.model,
		board_name: board.board_name,
		kernel: kernel_release(),
		fw4: caps.fw4,
		offloading: caps.flow_offloading,
		offloading_hw: caps.flow_offloading_hw && hw_platform(),
		offloading_hw_ipv6: caps.flow_offloading_hw_ipv6,
		hnat_mode: caps.hnat_mode,
		proxy_bypass: caps.fw4 && caps.ruleset_post_includes,
		engines: {
			flow_offloading: caps.flow_offloading,
			fast_classifier: module_available('fast_classifier'),
			shortcut_fe_cm: module_available('shortcut_fe_cm'),
			mediatek_hnat: hnat_available(),
			qca_nss_ecm: has_path('/etc/init.d/qca-nss-ecm')
		},
		nss_tier: nss_tier(),
		nss_ecm_ready: nss_ecm_ready(),
		fullcone: caps.fullcone,
		fullcone_boolean: caps.fullcone_boolean,
		fullcone_nft: fc.nft,
		fullcone_broadcom: fc.broadcom,
		fullcone6: caps.fullcone6 && fc.nft,
		tcpcca: has_path('/proc/sys/net/ipv4/tcp_congestion_control'),
		cca: read_cca(),
		qdisc_supported: has_path('/proc/sys/net/core/default_qdisc'),
		qdiscs: read_qdiscs(),
		wed: wed != null && mtk_platform(),
		wed_module: wed ? wed.module : null,
		bridger_installed: br.installed,
		irqbalance_installed: irq.installed,
		packet_steering: ps.available,
		packet_steering_all_cpus: ps.supports_all_cpus
	};
}

export function normalize_fastpath(value) {
	if (value == 'flow_offloading' || value == 'fast_classifier' ||
	    value == 'shortcut_fe_cm' || value == 'mediatek_hnat' ||
	    value == 'qca_nss_ecm')
		return value;
	return 'disabled';
}

export function read_settings(c_override) {
	let c = c_override || uci.cursor();
	let fo_hw = boolval(c.get(CONFIG, SECTION, 'fastpath_fo_hw'));
	let fo_hw_ipv6 = c.get(CONFIG, SECTION, 'fastpath_fo_hw_ipv6');
	let fullcone = c.get(CONFIG, SECTION, 'fullcone') ?? '0';
	let ps = read_packet_steering(c);
	let br = read_bridger();
	let irq = read_irqbalance(c);
	let qdisc = c.get(CONFIG, SECTION, 'default_qdisc') ?? 'auto';
	let ct_raw = c.get(CONFIG, SECTION, 'conntrack_max');
	let ct_max = (ct_raw != null && match('' + ct_raw, /^\d+$/)) ? int(ct_raw) : 0;
	let sp_raw = c.get(CONFIG, SECTION, 'sysctl_profile') ?? 'default';
	let sysctl_profile = SYSCTL_PROFILES[sp_raw] ? sp_raw : 'default';

	return {
		fastpath: normalize_fastpath(c.get(CONFIG, SECTION, 'fastpath') ?? 'disabled'),
		fastpath_fo_hw: fo_hw,
		fastpath_fo_hw_ipv6: fo_hw_ipv6 == null ? true : boolval(fo_hw_ipv6),
		fastpath_fc_br: boolval(c.get(CONFIG, SECTION, 'fastpath_fc_br') ?? '1'),
		fastpath_fc_ipv6: boolval(c.get(CONFIG, SECTION, 'fastpath_fc_ipv6') ?? '1'),
		fastpath_mh_eth_hnat: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat') ?? '1'),
		fastpath_mh_eth_hnat_v6: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6') ?? '1'),
		fastpath_mh_eth_hnat_wed: boolval(c.get(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed')),
		proxy_bypass: boolval(c.get(CONFIG, SECTION, 'proxy_bypass')),
		ft_auto_rebind: boolval(c.get(CONFIG, SECTION, 'ft_auto_rebind') ?? '1'),
		bypass_targets: trim('' + (c.get(CONFIG, SECTION, 'bypass_targets') ?? '')),
		fullcone: (fullcone == '1' || fullcone == '2') ? fullcone : '0',
		fullcone6: boolval(c.get(CONFIG, SECTION, 'fullcone6')),
		tcpcca: c.get(CONFIG, SECTION, 'tcpcca') ?? 'cubic',
		default_qdisc: qdisc,
		conntrack_max: ct_max,
		sysctl_profile: sysctl_profile,
		bridger_enable: br.running,
		irqbalance_enable: irq.enabled,
		packet_steering: ps.mode,
		steering_flows: ps.steering_flows,
		preset: c.get(CONFIG, SECTION, 'preset') ?? 'custom'
	};
}

function ensure_section(cursor) {
	if (cursor.get(CONFIG, SECTION) != null)
		return;
	cursor.load(CONFIG);
	let sid = cursor.add(CONFIG, 'turboacc');
	if (sid != null)
		cursor.rename(CONFIG, sid, SECTION);
}

function import_existing_defaults(cursor) {
	let has_marker = (cursor.get(CONFIG, SECTION, 'zwrt_import_firewall') != null)
		|| (cursor.get(CONFIG, SECTION, 'ap3000m_import_firewall') != null);
	if (!has_marker)
		return false;

	cursor.delete(CONFIG, SECTION, 'zwrt_import_firewall');
	cursor.delete(CONFIG, SECTION, 'ap3000m_import_firewall');

	if (boolval(cursor.get(CONFIG, SECTION, 'initialized')))
		return true;

	for (let key in [ 'sw_flow', 'hw_flow', 'sfe_flow', 'hw_wed', 'bbr_cca', 'fullcone_nat' ]) {
		if (cursor.get(CONFIG, SECTION, key) != null)
			return true;
	}

	let sw = cursor.get(FWCONFIG, FWDEFAULTS, 'flow_offloading');
	let hw = cursor.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw');
	let fc = cursor.get(FWCONFIG, FWDEFAULTS, 'fullcone');
	let fc6 = cursor.get(FWCONFIG, FWDEFAULTS, 'fullcone6');

	if (sw == '0' || sw == '1')
		cursor.set(CONFIG, SECTION, 'fastpath', sw == '1' ? 'flow_offloading' : 'disabled');
	if (hw == '0' || hw == '1')
		cursor.set(CONFIG, SECTION, 'fastpath_fo_hw', hw);
	if (fc == '0' || fc == '1') {
		let features = detect();
		cursor.set(CONFIG, SECTION, 'fullcone', fc == '0' ? '0' :
			(features.fullcone_nft ? '1' : (features.fullcone_broadcom ? '2' : '0')));
	}
	if (fc6 == '0' || fc6 == '1')
		cursor.set(CONFIG, SECTION, 'fullcone6', fc6);

	let cca = cursor.get(FWCONFIG, FWDEFAULTS, 'tcpcca');
	if (cca != null && index(read_cca(), cca) >= 0)
		cursor.set(CONFIG, SECTION, 'tcpcca', cca);

	let wed = find_wed_info();
	if (wed != null && wed.kernel_value != null)
		cursor.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', wed.kernel_enabled ? '1' : '0');

	return true;
}

export function migrate_settings(cursor) {
	let trigger_changed = false;
	cursor.foreach('ucitrack', 'turboacc', function(section) {
		if (section.init == 'turboacc' && section.exec == null) {
			cursor.delete('ucitrack', section['.name']);
			trigger_changed = true;
		}
	});
	if (trigger_changed)
		cursor.commit('ucitrack');

	ensure_section(cursor);
	let legacy = [ 'sw_flow', 'hw_flow', 'sfe_flow', 'hw_wed', 'bbr_cca', 'fullcone_nat' ];
	let old = {};
	for (let key in legacy)
		old[key] = cursor.get(CONFIG, SECTION, key);

	let changed = import_existing_defaults(cursor);
	if (cursor.get(CONFIG, SECTION, 'fastpath') == null) {
		let features = detect();
		let values = {
			fastpath: boolval(old.sw_flow) ? 'flow_offloading' : (boolval(old.sfe_flow) ? 'fast_classifier' : 'disabled'),
			fastpath_fo_hw: boolval(old.hw_flow) ? '1' : '0',
			fastpath_fo_hw_ipv6: '1',
			fastpath_fc_br: '1',
			fastpath_fc_ipv6: '1',
			fastpath_mh_eth_hnat: '1',
			fastpath_mh_eth_hnat_v6: '1',
			fastpath_mh_eth_hnat_wed: boolval(old.hw_wed) ? '1' : '0',
			proxy_bypass: '0',
			ft_auto_rebind: '1',
			bypass_targets: '',
			fullcone: !boolval(old.fullcone_nat) ? '0' : (features.fullcone_nft ? '1' : (features.fullcone_broadcom ? '2' : '0')),
			fullcone6: '0',
			tcpcca: boolval(old.bbr_cca) ? 'bbr' : 'cubic',
			default_qdisc: 'auto',
			conntrack_max: '0',
			sysctl_profile: 'default'
		};
		for (let key in values) {
			if (cursor.get(CONFIG, SECTION, key) == null)
				cursor.set(CONFIG, SECTION, key, values[key]);
		}
		changed = true;
	}
	for (let key in legacy) {
		if (old[key] != null) {
			cursor.delete(CONFIG, SECTION, key);
			changed = true;
		}
	}
	if (cursor.get(CONFIG, SECTION, 'fastpath_fo_hw_applied') == null) {
		cursor.set(CONFIG, SECTION, 'fastpath_fo_hw_applied',
			boolval(cursor.get(CONFIG, SECTION, 'fastpath_fo_hw')) ? '1' : '0');
		changed = true;
	}
	if (!boolval(cursor.get(CONFIG, SECTION, 'initialized'))) {
		cursor.set(CONFIG, SECTION, 'initialized', '1');
		changed = true;
	}
	if (changed)
		cursor.commit(CONFIG);
}

function engine_usable(engine, caps, features) {
	if (engine == 'flow_offloading')
		return caps.flow_offloading;
	if (engine == 'qca_nss_ecm')
		return features.engines.qca_nss_ecm && features.nss_ecm_ready != false;
	return features.engines[engine] == true;
}

function stop_engine(engine) {
	if (engine != 'fast_classifier') {
		if (has_path('/sys/fast_classifier/skip_to_bridge_ingress'))
			write_text('/sys/fast_classifier/skip_to_bridge_ingress', '0');
		if (module_dir('fast_classifier')) {
			system('rm -f /dev/sfe_ipv6');
			system('rmmod fast_classifier 2>/dev/null');
		}
	}
	if (engine != 'shortcut_fe_cm' && module_dir('shortcut_fe_cm'))
		system('rmmod shortcut_fe_cm 2>/dev/null');
	if (engine != 'mediatek_hnat' && has_path(HNAT + '/hook_toggle'))
		write_text(HNAT + '/hook_toggle', '0');
}

function start_engine(engine, settings) {
	if (engine == 'fast_classifier') {
		if (!module_dir('fast_classifier'))
			system('modprobe fast_classifier 2>/dev/null');
		if (module_dir('fast_classifier')) {
			write_text('/sys/fast_classifier/skip_to_bridge_ingress', settings.fastpath_fc_br ? '1' : '0');
			if (settings.fastpath_fc_ipv6) {
				let dev = read_text('/sys/sfe_ipv6/debug_dev');
				if (dev != null && dev != '' && !has_path('/dev/sfe_ipv6'))
					system('mknod /dev/sfe_ipv6 c ' + dev + ' 0');
			} else {
				system('rm -f /dev/sfe_ipv6');
			}
			return true;
		}
		return false;
	}
	if (engine == 'shortcut_fe_cm') {
		if (!module_dir('shortcut_fe_cm'))
			system('modprobe shortcut_fe_cm 2>/dev/null');
		return module_dir('shortcut_fe_cm');
	}
	if (engine == 'mediatek_hnat') {
		if (!has_path(HNAT))
			return false;
		write_text(HNAT + '/hnat_setting', sprintf('8 %d', settings.fastpath_mh_eth_hnat_v6 ? 1 : 0));
		write_text(HNAT + '/hook_toggle', settings.fastpath_mh_eth_hnat ? '1' : '0');
		return true;
	}
	if (engine == 'qca_nss_ecm') {
		if (!nss_ecm_ready() || !has_path('/etc/init.d/qca-nss-ecm'))
			return false;
		system('/etc/init.d/qca-nss-ecm restart >/dev/null 2>&1');
		return true;
	}
	return true;
}

function desired_firewall(engine, settings, caps, features) {
	let desired = {};

	if (caps.flow_offloading) {
		if (engine == 'flow_offloading')
			desired.flow_offloading = '1';
		else if (engine == 'mediatek_hnat' && caps.hnat_mode && settings.fastpath_mh_eth_hnat)
			desired.flow_offloading = '3';
		else
			desired.flow_offloading = '0';
	}

	if (caps.flow_offloading_hw) {
		if (engine == 'flow_offloading' && features.offloading_hw)
			desired.flow_offloading_hw = settings.fastpath_fo_hw ? '1' : '0';
		else if (engine != 'flow_offloading')
			desired.flow_offloading_hw = '0';
	}

	if (caps.flow_offloading_hw_ipv6)
		desired.flow_offloading_hw_ipv6 = settings.fastpath_fo_hw_ipv6 ? '1' : '0';

	if (caps.fullcone) {
		let mode = settings.fullcone;
		if (mode != '1' && mode != '2')
			mode = '0';
		if (mode == '1' && !features.fullcone_nft)
			mode = '0';
		if (mode == '2' && !features.fullcone_broadcom)
			mode = '0';
		desired.fullcone = (caps.fullcone_boolean && mode == '2') ? '1' : mode;
	}

	if (caps.fullcone6)
		desired.fullcone6 = (settings.fullcone6 && features.fullcone_nft) ? '1' : '0';

	if (caps.tcpcca)
		desired.tcpcca = cca_value(settings.tcpcca, features.cca);

	return desired;
}

function is_valid_ipv6_cidr(tok) {
	let slash = index(tok, '/');
	let addr = slash >= 0 ? substr(tok, 0, slash) : tok;
	if (slash >= 0) {
		let pfx_s = substr(tok, slash + 1);
		if (!match(pfx_s, /^[0-9]{1,3}$/))
			return false;
		let pfx = int(pfx_s);
		if (pfx < 1 || pfx > 128)
			return false;
	}
	if (addr == '::' || index(addr, ':') < 0 || !match(addr, /^[0-9a-f:]+$/))
		return false;
	if (index(addr, ':::') >= 0)
		return false;
	let halves = split(addr, '::');
	if (length(halves) > 2)
		return false;
	let groups = 0;
	for (let h in halves) {
		if (h == '')
			continue;
		for (let g in split(h, ':')) {
			if (!match(g, /^[0-9a-f]{1,4}$/))
				return false;
			groups++;
		}
	}
	if (length(halves) == 2)
		return groups < 8;
	return groups == 8;
}

export function parse_bypass_targets(raw, bare_mode) {
	let text = trim('' + (raw ?? ''));
	if (length(text) == 0)
		return { ok: true, rules: [], tokens: [], normalized: '' };

	let pfx_cmd = bare_mode ? '' : 'insert rule inet fw4 forward ';
	let parts = split(text, /[,; \t\r\n]+/);
	let tokens = [];
	let rules = [];
	let seen = {};

	for (let raw_tok in parts) {
		let tok = lc(trim(raw_tok));
		if (length(tok) == 0)
			continue;
		if (seen[tok])
			continue;
		if (length(tokens) >= 24)
			return { ok: false, error: '自定义旁路目标最多支持 24 项' };

		// 1. IPv4 or IPv4/CIDR
		let ipm = match(tok, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
		if (ipm) {
			let o1 = int(ipm[1]), o2 = int(ipm[2]), o3 = int(ipm[3]), o4 = int(ipm[4]);
			let pfx = ipm[6] != null ? int(ipm[6]) : 32;
			if (o1 > 255 || o2 > 255 || o3 > 255 || o4 > 255 || pfx < 1 || pfx > 32)
				return { ok: false, error: '无效的 IPv4 / CIDR 地址：' + tok };
			seen[tok] = true;
			push(tokens, tok);
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip saddr ' + tok + ' counter accept comment "!zwrt-ta: Custom bypass src ' + tok + '"');
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip daddr ' + tok + ' counter accept comment "!zwrt-ta: Custom bypass dst ' + tok + '"');
			continue;
		}

		// 2. MAC address (6 hex octets, disjoint from IPv6)
		if (match(tok, /^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/)) {
			seen[tok] = true;
			push(tokens, tok);
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ether saddr ' + tok + ' counter accept comment "!zwrt-ta: Custom bypass mac ' + tok + '"');
			continue;
		}

		// 3. DSCP tag (dscp:ef, dscp:cs0..cs7, dscp:af11..af43, dscp:be -> cs0, or dscp:0..63)
		let dm = match(tok, /^dscp:([a-z0-9]+)$/);
		if (dm) {
			let val = DSCP_MAP[dm[1]];
			if (!val) {
				if (match(dm[1], /^[0-9]{1,2}$/)) {
					let dn = int(dm[1]);
					if (dn >= 0 && dn <= 63)
						val = '' + dn;
				}
			}
			if (!val)
				return { ok: false, error: '无效的 DSCP 标记：' + tok + '（支持 ef、cs0-cs7、af11-af43、be 或 0-63）' };
			let norm_dscp = 'dscp:' + val;
			seen[tok] = true;
			seen[norm_dscp] = true;
			push(tokens, norm_dscp);
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip dscp ' + val + ' counter accept comment "!zwrt-ta: Custom bypass ' + norm_dscp + '"');
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip6 dscp ' + val + ' counter accept comment "!zwrt-ta: Custom bypass ' + norm_dscp + '"');
			continue;
		}

		// 4. Interface name (iface:<dev> or dev:<dev>)
		let ifm = match(tok, /^(iface|dev):([a-z0-9_.-]{1,15})$/);
		if (ifm) {
			let dev = ifm[2];
			let norm_if = 'iface:' + dev;
			seen[tok] = true;
			seen[norm_if] = true;
			push(tokens, norm_if);
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } iifname "' + dev + '" counter accept comment "!zwrt-ta: Custom bypass in ' + dev + '"');
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } oifname "' + dev + '" counter accept comment "!zwrt-ta: Custom bypass out ' + dev + '"');
			continue;
		}

		// 5. tcp:port[-port] or udp:port[-port]
		let pm = match(tok, /^(tcp|udp):([0-9]{1,5})(-([0-9]{1,5}))?$/);
		if (pm) {
			let proto = pm[1];
			let p1 = int(pm[2]);
			let p2 = pm[4] != null ? int(pm[4]) : p1;
			if (p1 < 1 || p1 > 65535 || p2 < 1 || p2 > 65535 || p1 > p2)
				return { ok: false, error: '无效的端口范围：' + tok };
			let spec = p1 == p2 ? ('' + p1) : (p1 + '-' + p2);
			seen[tok] = true;
			push(tokens, proto + ':' + spec);
			push(rules, pfx_cmd + 'ct state established,related ' + proto + ' dport ' + spec + ' counter accept comment "!zwrt-ta: Custom bypass ' + proto + ':' + spec + '"');
			continue;
		}

		// 6. Bare port (applies to both tcp & udp)
		let bm = match(tok, /^([0-9]{1,5})$/);
		if (bm) {
			let p = int(bm[1]);
			if (p < 1 || p > 65535)
				return { ok: false, error: '无效的端口号：' + tok };
			seen[tok] = true;
			push(tokens, '' + p);
			push(rules, pfx_cmd + 'ct state established,related tcp dport ' + p + ' counter accept comment "!zwrt-ta: Custom bypass tcp:' + p + '"');
			push(rules, pfx_cmd + 'ct state established,related udp dport ' + p + ' counter accept comment "!zwrt-ta: Custom bypass udp:' + p + '"');
			continue;
		}

		// 7. IPv6 or IPv6/CIDR
		if (index(tok, ':') >= 0) {
			if (!is_valid_ipv6_cidr(tok))
				return { ok: false, error: '无效的 IPv6 / CIDR 地址：' + tok };
			seen[tok] = true;
			push(tokens, tok);
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip6 saddr ' + tok + ' counter accept comment "!zwrt-ta: Custom bypass src6 ' + tok + '"');
			push(rules, pfx_cmd + 'ct state established,related meta l4proto { tcp, udp } ip6 daddr ' + tok + ' counter accept comment "!zwrt-ta: Custom bypass dst6 ' + tok + '"');
			continue;
		}

		return { ok: false, error: '无效的旁路目标：' + tok + '（支持 IPv4/IPv6/CIDR、MAC、端口、dscp:ef 或 iface:wg0）' };
	}

	return { ok: true, rules: rules, tokens: tokens, normalized: join(', ', tokens) };
}

function sync_proxy_bypass_include(enable_proxy_bypass, bypass_targets_raw, caps_override) {
	let caps = caps_override || fw4_caps();
	let use_chain_pre = !!(caps && caps.chain_pre_before_offload);
	let parsed = parse_bypass_targets(bypass_targets_raw, use_chain_pre);
	let custom_rules = parsed.ok ? parsed.rules : [];

	if (!enable_proxy_bypass && length(custom_rules) == 0) {
		let r1 = remove_file(PROXY_BYPASS_CHAIN_PRE);
		let r2 = remove_file(PROXY_BYPASS_NFT);
		return r1 || r2;
	}

	let lines = [ '# Managed by ZWRT TurboACC — skip flowtable offload for proxy marks & custom targets' ];
	let target_file = use_chain_pre ? PROXY_BYPASS_CHAIN_PRE : PROXY_BYPASS_NFT;
	let stale_file = use_chain_pre ? PROXY_BYPASS_NFT : PROXY_BYPASS_CHAIN_PRE;

	if (use_chain_pre) {
		if (enable_proxy_bypass) {
			push(lines, 'ct state established,related meta l4proto { tcp, udp } ct mark != 0 counter accept comment "!zwrt-ta: Bypass offload for ct-marked proxy flows"');
			push(lines, 'ct state established,related meta l4proto { tcp, udp } meta mark != 0 counter accept comment "!zwrt-ta: Bypass offload for meta-marked proxy flows"');
		}
		for (let r in custom_rules)
			push(lines, r);
	} else {
		// insert rule prepends at index 0: emit custom rules in reverse first, then proxy mark rules last
		for (let i = length(custom_rules) - 1; i >= 0; i--)
			push(lines, custom_rules[i]);
		if (enable_proxy_bypass) {
			push(lines, 'insert rule inet fw4 forward ct state established,related meta l4proto { tcp, udp } meta mark != 0 counter accept comment "!zwrt-ta: Bypass offload for meta-marked proxy flows"');
			push(lines, 'insert rule inet fw4 forward ct state established,related meta l4proto { tcp, udp } ct mark != 0 counter accept comment "!zwrt-ta: Bypass offload for ct-marked proxy flows"');
		}
	}

	let stale_removed = remove_file(stale_file);
	let content = join('\n', lines) + '\n';
	let existing = read_raw(target_file);
	if (existing == content)
		return stale_removed;
	write_text(target_file, content);
	return true;
}

function run_out_rc(cmd, mock_file) {
	if (mock_file) {
		let mocked = read_raw(mock_file);
		if (mocked != null)
			return { ok: true, out: mocked };
	}
	if (length(sys_root()) > 0)
		return { ok: false, out: '' };
	let fd = fs.popen(cmd + '; printf "\\n__ZWRT_RC__:%d\\n" "$?"', 'r');
	if (!fd)
		return { ok: false, out: '' };
	let raw = fd.read('all') ?? '';
	fd.close();
	let pos = rindex(raw, '\n__ZWRT_RC__:');
	if (pos < 0)
		return { ok: false, out: raw };
	let rc_s = trim(substr(raw, pos + 13));
	let rc = match(rc_s, /^[0-9]+$/) ? int(rc_s) : 1;
	return { ok: (rc == 0), out: substr(raw, 0, pos) };
}

export function reheal_proxy_forward_rules(fwd_override, tables_override) {
	// fw4 restart 会清空由透明代理动态插入的 forward 放行规则；仅当 nft 正常且代理依赖 fw4 规则确实缺失时平滑恢复（30s 防重入冷却）
	let now = time();
	let last_ts = read_int(REHEAL_STAMP);
	if (last_ts != null && (now - last_ts) >= 0 && (now - last_ts) < 30)
		return { healed: [], skipped_cooldown: true, skipped_nft_error: false };

	let nft = nft_bin();
	let fwd = fwd_override;
	if (fwd == null) {
		if (!nft)
			return { healed: [], skipped_cooldown: false, skipped_nft_error: true };
		let fwd_res = run_out_rc(nft + ' list chain inet fw4 forward 2>/dev/null', '/tmp/zwrt-ta-mock-forward');
		if (!fwd_res.ok)
			return { healed: [], skipped_cooldown: false, skipped_nft_error: true };
		fwd = fwd_res.out || '';
	}
	if (index(fwd, 'chain forward') < 0)
		return { healed: [], skipped_cooldown: false, skipped_nft_error: true };

	let tables = tables_override;
	if (type(tables) != 'array') {
		tables = [];
		if (!nft)
			return { healed: [], skipped_cooldown: false, skipped_nft_error: true };
		let tb_res = run_out_rc(nft + ' list tables 2>/dev/null', '/tmp/zwrt-ta-mock-tables');
		if (!tb_res.ok)
			return { healed: [], skipped_cooldown: false, skipped_nft_error: true };
		for (let ln in split(tb_res.out || '', '\n')) {
			let m = match(ln, /^\s*table\s+\S+\s+(\S+)/);
			if (m)
				push(tables, m[1]);
		}
	}

	let healed = [];
	if (has_path('/etc/init.d/openbox') && has_path('/sys/class/net/openbox-tun') && index(fwd, 'openbox-tun') < 0) {
		system('/etc/init.d/openbox restart >/dev/null 2>&1');
		push(healed, 'openbox');
	}

	let tun_proxies = [
		{ name: 'openclash', init: '/etc/init.d/openclash', devs: [ 'utun' ], table_re: /^openclash/i },
		{ name: 'nikki', init: '/etc/init.d/nikki', devs: [ 'Meta', 'mihomo' ], table_re: /^(nikki|mihomo)/i },
		{ name: 'homeproxy', init: '/etc/init.d/homeproxy', devs: [ 'singtun', 'tun-proxy' ], table_re: /^(homeproxy|sing[-_]?box)/i }
	];
	for (let p in tun_proxies) {
		if (!has_path(p.init))
			continue;
		let active_dev = null;
		for (let d in p.devs) {
			if (has_path('/sys/class/net/' + d)) {
				active_dev = d;
				break;
			}
		}
		if (!active_dev)
			continue;
		if (index(fwd, active_dev) >= 0 || index(fwd, p.name) >= 0)
			continue;
		let has_own_table = false;
		for (let tb in tables) {
			if (match(tb, p.table_re)) {
				has_own_table = true;
				break;
			}
		}
		if (has_own_table)
			continue;
		system(p.init + ' reload >/dev/null 2>&1');
		push(healed, p.name);
	}

	if (length(healed) > 0)
		write_text(REHEAL_STAMP, '' + now + '\n');
	return { healed: healed, skipped_cooldown: false, skipped_nft_error: false };
}

function commit_firewall(desired, force_reload, need_restart) {
	let c = uci.cursor();
	let changed = false;
	let hw_changed = false;
	if (c.get(FWCONFIG, FWDEFAULTS) == null)
		return false;

	for (let key in desired) {
		let current = c.get(FWCONFIG, FWDEFAULTS, key);
		if (current == null || '' + current != desired[key]) {
			if (key == 'flow_offloading_hw')
				hw_changed = true;
			c.set(FWCONFIG, FWDEFAULTS, key, desired[key]);
			changed = true;
		}
	}

	if (changed)
		c.commit(FWCONFIG);

	if ((changed || force_reload || need_restart) && has_path('/var/run/fw4.state')) {
		// nftables flowtable 变更 flags offload（软/硬件切换）必须 fw4 restart 重建流表，仅 reload 无法清除旧 flags
		if (hw_changed || need_restart)
			system('/etc/init.d/firewall restart >/dev/null 2>&1');
		else
			system('/etc/init.d/firewall reload >/dev/null 2>&1');
		reheal_proxy_forward_rules();
	}

	return changed;
}

function ensure_cca_loaded(wanted) {
	if (!wanted || !match(wanted, /^[a-z0-9_]+$/))
		return;
	if (index(read_cca_loaded(), wanted) < 0 && module_file('tcp_' + wanted))
		system('modprobe tcp_' + wanted + ' 2>/dev/null');
}

function ensure_qdisc_loaded(wanted) {
	if (!wanted || wanted == 'auto' || !match(wanted, /^[a-z0-9_]+$/))
		return;
	if (module_file('sch_' + wanted) && !module_dir('sch_' + wanted))
		system('modprobe sch_' + wanted + ' 2>/dev/null');
}

function apply_sysctl(cca_wanted, qdisc_wanted, ct_max, sysctl_profile) {
	ensure_cca_loaded(cca_wanted);
	let loaded = read_cca_loaded();
	let eff_cca = length(loaded) ? cca_value(cca_wanted, loaded) : null;
	if (eff_cca)
		write_text('/proc/sys/net/ipv4/tcp_congestion_control', eff_cca);

	let eff_qdisc = null;
	if (qdisc_wanted && qdisc_wanted != 'auto' && match(qdisc_wanted, /^[a-z0-9_]+$/)) {
		ensure_qdisc_loaded(qdisc_wanted);
		if (has_path('/proc/sys/net/core/default_qdisc')) {
			write_text('/proc/sys/net/core/default_qdisc', qdisc_wanted);
			eff_qdisc = qdisc_wanted;
		}
	}

	let eff_ct = null;
	if (ct_max != null && ct_max >= 8192 && ct_max <= 262144) {
		if (has_path('/proc/sys/net/netfilter/nf_conntrack_max')) {
			write_text('/proc/sys/net/netfilter/nf_conntrack_max', '' + ct_max);
			eff_ct = ct_max;
		}
	}

	let lines = [ '# Managed by ZWRT TurboACC (do not edit manually)' ];
	if (eff_cca)
		push(lines, 'net.ipv4.tcp_congestion_control=' + eff_cca);
	if (eff_qdisc)
		push(lines, 'net.core.default_qdisc=' + eff_qdisc);
	if (eff_ct != null)
		push(lines, 'net.netfilter.nf_conntrack_max=' + eff_ct);

	let prof = SYSCTL_PROFILES[sysctl_profile || 'default'] || {};
	for (let k in prof) {
		let v = prof[k];
		let proc_path = '/proc/sys/' + replace(k, /\./g, '/');
		if (has_path(proc_path))
			write_text(proc_path, v);
		push(lines, k + '=' + v);
	}

	write_text(SYSCTL_CONF, join('\n', lines) + '\n');
}

function set_opt(cursor, key, value) {
	if (cursor.get(CONFIG, SECTION, key) == value)
		return false;
	cursor.set(CONFIG, SECTION, key, value);
	return true;
}

export function apply(force_fw_reload) {
	let c = uci.cursor();
	migrate_settings(c);

	let wanted_cca = c.get(CONFIG, SECTION, 'tcpcca');
	if (wanted_cca)
		ensure_cca_loaded(wanted_cca);

	let settings = read_settings(c);
	let caps = fw4_caps();
	let features = detect();
	let engine = normalize_fastpath(settings.fastpath);
	let config_changed = false;

	if (!engine_usable(engine, caps, features))
		engine = 'disabled';

	stop_engine(engine);

	if (engine != 'disabled' && !start_engine(engine, settings))
		engine = 'disabled';

	if (c.get(CONFIG, SECTION) != null &&
	    engine == 'flow_offloading' && features.offloading_hw &&
	    !settings.fastpath_fo_hw &&
	    c.get(CONFIG, SECTION, 'fastpath_fo_hw_applied') == null &&
	    c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw') == '1') {
		settings.fastpath_fo_hw = true;
		config_changed = set_opt(c, 'fastpath_fo_hw', '1');
	}

	let wed = find_wed_info();
	let wed_reboot_required = false;
	if (wed != null && mtk_platform()) {
		let wed_want = (engine == 'flow_offloading' && settings.fastpath_fo_hw && features.offloading_hw && settings.fastpath_mh_eth_hnat_wed);
		persist_wed_module_conf(wed, wed_want);
		write_text(wed.param_path, wed_want ? 'Y' : 'N');
		wed_reboot_required = (wed_want != wed.boot_actual_enabled);
	}

	let bypass_want = (engine == 'flow_offloading' && settings.proxy_bypass && features.proxy_bypass);
	let custom_bypass_want = (engine == 'flow_offloading' && features.proxy_bypass) ? settings.bypass_targets : '';
	let bypass_changed = sync_proxy_bypass_include(bypass_want, custom_bypass_want, caps);

	let desired = desired_firewall(engine, settings, caps, features);

	if (c.get(CONFIG, SECTION) != null &&
	    desired.flow_offloading_hw != null &&
	    set_opt(c, 'fastpath_fo_hw_applied', desired.flow_offloading_hw))
		config_changed = true;

	if (config_changed)
		c.commit(CONFIG);

	let nft_before = inspect_nftables();
	let want_hw = (desired.flow_offloading_hw == '1');
	let need_fw_restart = !!(nft_before && nft_before.flowtable_present && (nft_before.hw_offload_flag != want_hw));
	commit_firewall(desired, !!force_fw_reload || bypass_changed, need_fw_restart);
	apply_sysctl(desired.tcpcca ?? settings.tcpcca, settings.default_qdisc, settings.conntrack_max, settings.sysctl_profile);
	invalidate_nft_cache();

	return {
		ok: true,
		wed_reboot_required: wed_reboot_required
	};
}

export function stop() {
	let caps = fw4_caps();
	let desired = {};

	stop_engine('disabled');
	let bypass_changed = sync_proxy_bypass_include(false, '', caps);
	remove_file(SYSCTL_CONF);

	if (caps.flow_offloading)
		desired.flow_offloading = '0';
	if (caps.flow_offloading_hw)
		desired.flow_offloading_hw = '0';
	if (caps.flow_offloading_hw_ipv6)
		desired.flow_offloading_hw_ipv6 = '1';
	if (caps.fullcone)
		desired.fullcone = '0';
	if (caps.fullcone6)
		desired.fullcone6 = '0';

	commit_firewall(desired, bypass_changed);
	invalidate_nft_cache();
	return 0;
}

export function defaults(force_reset) {
	let c = uci.cursor();
	if (!force_reset) {
		migrate_settings(c);
		if (boolval(c.get(CONFIG, SECTION, 'initialized')))
			return 0;
	} else {
		ensure_section(c);
	}

	let caps = fw4_caps();
	let features = detect();
	let engine = 'disabled';

	if (features.engines.qca_nss_ecm && features.nss_ecm_ready)
		engine = 'qca_nss_ecm';
	else if (features.engines.mediatek_hnat)
		engine = 'mediatek_hnat';
	else if (caps.flow_offloading)
		engine = 'flow_offloading';
	else if (features.engines.fast_classifier)
		engine = 'fast_classifier';
	else if (features.engines.shortcut_fe_cm)
		engine = 'shortcut_fe_cm';

	let fo_hw = (engine == 'flow_offloading' && features.offloading_hw) ? '1' : '0';
	let current_cca = read_text('/proc/sys/net/ipv4/tcp_congestion_control');
	let prefer_cca = (index(features.cca, 'bbr') >= 0) ? 'bbr' : (current_cca ?? 'cubic');
	let cca = cca_value(prefer_cca, features.cca);

	c.set(CONFIG, SECTION, 'fastpath', engine);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw', fo_hw);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_applied', fo_hw);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_ipv6', '1');
	c.set(CONFIG, SECTION, 'fastpath_fc_br', '1');
	c.set(CONFIG, SECTION, 'fastpath_fc_ipv6', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6', '1');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', '0');
	c.set(CONFIG, SECTION, 'proxy_bypass', '0');
	c.set(CONFIG, SECTION, 'ft_auto_rebind', '1');
	c.set(CONFIG, SECTION, 'bypass_targets', '');

	if (features.fullcone_nft)
		c.set(CONFIG, SECTION, 'fullcone', '1');
	else if (features.fullcone_broadcom)
		c.set(CONFIG, SECTION, 'fullcone', '2');
	else
		c.set(CONFIG, SECTION, 'fullcone', '0');

	c.set(CONFIG, SECTION, 'fullcone6', '0');
	c.set(CONFIG, SECTION, 'tcpcca', cca);
	c.set(CONFIG, SECTION, 'default_qdisc', 'auto');
	c.set(CONFIG, SECTION, 'conntrack_max', '0');
	c.set(CONFIG, SECTION, 'sysctl_profile', 'default');
	c.set(CONFIG, SECTION, 'preset', 'custom');
	c.set(CONFIG, SECTION, 'initialized', '1');
	c.commit(CONFIG);

	return 0;
}

export function detect_uci_drift(c, cfg, caps, features) {
	if (c.get(FWCONFIG, FWDEFAULTS) == null)
		return [];
	let engine = normalize_fastpath(cfg.fastpath);
	if (!engine_usable(engine, caps, features))
		engine = 'disabled';
	let desired = desired_firewall(engine, cfg, caps, features);
	let drifts = [];
	let labels = {
		flow_offloading: '软件流分载 (flow_offloading)',
		flow_offloading_hw: '硬件流分载 (flow_offloading_hw)',
		fullcone: 'Full-Cone NAT (fullcone)',
		fullcone6: 'IPv6 Full-Cone (fullcone6)'
	};

	for (let key in [ 'flow_offloading', 'flow_offloading_hw', 'fullcone', 'fullcone6' ]) {
		if (desired[key] == null)
			continue;
		let fw_val = c.get(FWCONFIG, FWDEFAULTS, key);
		let norm_fw = (fw_val == null || fw_val == '') ? '0' : ('' + fw_val);
		if (norm_fw != desired[key]) {
			push(drifts, {
				key: key,
				label: labels[key] || key,
				turboacc: desired[key],
				firewall: norm_fw
			});
		}
	}
	return drifts;
}

function detect_sysctl_overrides() {
	let overrides = [];
	let dir = sp('/etc/sysctl.d');
	let entries = fs.lsdir(dir);
	if (!entries)
		return overrides;
	let watched = {
		'net.ipv4.tcp_congestion_control': true,
		'net.core.default_qdisc': true,
		'net.netfilter.nf_conntrack_max': true,
		'net.core.rmem_max': true,
		'net.core.wmem_max': true
	};
	for (let name in sort(entries)) {
		if (!match(name, /\.conf$/) || name <= '90-zwrt-turboacc.conf')
			continue;
		let raw = read_raw('/etc/sysctl.d/' + name);
		if (!raw)
			continue;
		let keys = [];
		let seen = {};
		for (let line in split(raw, '\n')) {
			let s = trim(line);
			if (!s || substr(s, 0, 1) == '#' || substr(s, 0, 1) == ';')
				continue;
			let m = match(s, /^([A-Za-z0-9_.-]+)\s*=/);
			if (m && watched[m[1]] && !seen[m[1]]) {
				seen[m[1]] = true;
				push(keys, m[1]);
			}
		}
		if (length(keys) > 0)
			push(overrides, { file: '/etc/sysctl.d/' + name, name: name, keys: keys });
	}
	return overrides;
}

export function status(nft_override) {
	let c = uci.cursor();
	let nft_info = nft_override || inspect_nftables();
	let wed = find_wed_info();
	let ps = read_packet_steering(c);
	let ct = read_conntrack();
	let ppe = read_mtk_ppe();
	let br = read_bridger();
	let irq = read_irqbalance(c);
	let dev_info = classify_flowtable_devices(nft_info.flowtable_devices);
	let missing_devs = nft_info.flowtable_present ? detect_missing_flowtable_devices(nft_info.flowtable_devices) : [];
	let sysctl_overrides = detect_sysctl_overrides();

	let result = {
		engine: null,
		hw: false,
		hw_requested: false,
		hw_fallback: false,
		flowtable_devices: nft_info.flowtable_devices,
		flowtable_device_details: dev_info.details,
		flowtable_missing_devices: missing_devs,
		hw_unsupported_devices: dev_info.unsupported,
		fullcone: null,
		fullcone6: nft_info.fullcone6_live,
		fullcone_zones: nft_info.fullcone_zones,
		proxy_bypass_live: nft_info.proxy_bypass_live,
		proxy_bypass_packets: nft_info.proxy_bypass_packets || 0,
		proxy_bypass_bytes: nft_info.proxy_bypass_bytes || 0,
		proxy_bypass_file: has_path(PROXY_BYPASS_CHAIN_PRE) || has_path(PROXY_BYPASS_NFT),
		proxy_bypass_mode: has_path(PROXY_BYPASS_CHAIN_PRE) ? 'chain_pre' : (has_path(PROXY_BYPASS_NFT) ? 'ruleset_post' : null),
		fm350_ttl_bypass_live: nft_info.fm350_ttl_bypass_live,
		fm350_ttl_dev: nft_info.fm350_ttl_dev,
		cca: read_text('/proc/sys/net/ipv4/tcp_congestion_control'),
		qdisc: read_text('/proc/sys/net/core/default_qdisc'),
		sysctl_persisted: has_path(SYSCTL_CONF),
		sysctl_overrides: sysctl_overrides,
		running: has_path('/var/run/fw4.state'),
		nss_tier: nss_tier(),
		wed_kernel: wed ? wed.kernel_enabled : false,
		wed_boot: wed ? wed.boot_configured : null,
		wed_reboot_required: wed ? (wed.boot_configured != null && wed.boot_configured != wed.boot_actual_enabled) : false,
		mtk_ppe: ppe,
		bridger: br,
		irqbalance: irq,
		packet_steering: ps.mode,
		steering_flows: ps.steering_flows,
		conntrack: ct
	};

	if (module_dir('ecm')) {
		result.engine = 'qca_nss_ecm';
	} else if (module_dir('fast_classifier')) {
		result.engine = 'fast_classifier';
	} else if (module_dir('shortcut_fe_cm')) {
		result.engine = 'shortcut_fe_cm';
	} else if (hnat_enabled()) {
		result.engine = 'mediatek_hnat';
	} else if (nft_info.flowtable_present || module_refcnt('nft_flow_offload') > 0) {
		result.engine = 'flow_offloading';
	}

	let wanted = normalize_fastpath(c.get(CONFIG, SECTION, 'fastpath') ?? 'disabled');
	if (result.engine == null && wanted == 'qca_nss_ecm' && !nss_ecm_ready())
		result.deferred = 'qca_nss_ecm';

	if (result.engine == 'flow_offloading') {
		let cfg_hw = boolval(c.get(CONFIG, SECTION, 'fastpath_fo_hw'));
		let fw_hw = c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw') == '1';
		result.hw_requested = cfg_hw && fw_hw;
		if (nft_info.flowtable_present) {
			result.hw = nft_info.hw_offload_flag;
			result.hw_fallback = result.hw_requested && !nft_info.hw_offload_flag;
		} else {
			result.hw = result.hw_requested;
		}
	}

	if (nft_info.fullcone_live != null) {
		result.fullcone = nft_info.fullcone_live;
	} else if (module_dir('nft_fullcone') && module_refcnt('nft_fullcone') > 0) {
		result.fullcone = 'nft';
	}

	return result;
}

export function build_conflicts(features, st, cfg, env, drifts) {
	let list = [];
	let proxy_names = [];
	for (let p in (env.proxies || []))
		push(proxy_names, p.name);
	let proxy_str = join(' / ', proxy_names);

	// 1. Dual-source UCI drift (/etc/config/turboacc vs /etc/config/firewall)
	if (length(drifts || []) > 0) {
		let items = [];
		for (let d in drifts)
			push(items, d.label + '（TurboACC=' + d.turboacc + ' / 防火墙=' + d.firewall + '）');
		push(list, {
			severity: 'warn',
			code: 'uci_drift',
			title: '检测到 TurboACC 与原生防火墙配置存在漂移',
			detail: '以下项在「网络 → 防火墙」与 TurboACC 中不一致：' + join('；', items) + '。可点击同步以对齐配置。',
			action_type: 'sync_firewall',
			recommended_preset: null
		});
	}

	// 1b. fw4 flowtable missing UP interfaces (Wi-Fi reload / DFS / 5G reconnect)
	if (cfg.fastpath == 'flow_offloading' && st.engine == 'flow_offloading' && length(st.flowtable_missing_devices || []) > 0) {
		push(list, {
			severity: 'warn',
			code: 'flowtable_missing_devs',
			title: '检测到活跃接口未绑定至 fw4 流分载表（' + join(' / ', st.flowtable_missing_devices) + '）',
			detail: 'Wi-Fi 重载、DFS 信道切换或 5G 网卡重连后，fw4 flowtable 可能丢失接口绑定导致静默降速。点击右侧可一键重绑，或开启「接口变动自动重绑流表」实现自愈。',
			action_type: 'reload_rules',
			recommended_preset: null
		});
	}

	// 1c. 464XLAT / CLAT virtual interface + Hardware Offload incompatibility
	if (env.xlat_active && cfg.fastpath == 'flow_offloading' && cfg.fastpath_fo_hw) {
		push(list, {
			severity: 'warn',
			code: 'xlat_hw_offload',
			title: '检测到 464XLAT / CLAT 隧道接口（' + join(' / ', env.xlat_devs || []) + '）与硬件分载冲突风险',
			detail: '464XLAT 虚拟隧道接口无法直接走 SoC 硬件流表，开启硬件流分载可能导致 IPv4-over-IPv6 断流或丢包，建议改用软件流分载。',
			recommended_preset: 'proxy_compat'
		});
	}

	// 2. Proxy vs Offloading conflict (distinguishing TProxy vs TUN & bypass protection)
	if (env.proxy_active && cfg.fastpath == 'flow_offloading' && cfg.fastpath_fo_hw) {
		push(list, {
			severity: 'warn',
			code: 'proxy_hw_offload',
			title: '检测到透明代理与硬件流分载同时开启',
			detail: '当前活跃代理：' + proxy_str + '。硬件流分载可能直接绕过 Netfilter/TPROXY/TUN 转发钩子导致代理分流失效或断流，建议一键切换「代理兼容均衡」预设。',
			recommended_preset: 'proxy_compat'
		});
	} else if (env.proxy_active && (cfg.fastpath == 'fast_classifier' || cfg.fastpath == 'shortcut_fe_cm' || cfg.fastpath == 'mediatek_hnat')) {
		push(list, {
			severity: 'warn',
			code: 'proxy_sfe_hnat',
			title: '检测到透明代理与旁路加速引擎冲突风险',
			detail: '当前活跃代理：' + proxy_str + '。SFE / HNAT 旁路转发易与透明代理冲突，建议改用 firewall4 软件分载或「代理兼容均衡」预设。',
			recommended_preset: 'proxy_compat'
		});
	} else if (env.proxy_active && cfg.fastpath == 'flow_offloading' && !cfg.proxy_bypass && features.proxy_bypass) {
		let mode_hint = (env.proxy_modes && env.proxy_modes.has_tproxy) ? '（检测到 TProxy/nftables 代理表）' : '';
		push(list, {
			severity: 'info',
			code: 'proxy_bypass_recommended',
			title: '建议开启「代理标记流自动旁路流分载」' + mode_hint,
			detail: '当前活跃代理：' + proxy_str + '。开启后会在 fw4 forward 链 `flow offload @ft` 之前自动跳过带 `meta/ct mark` 的代理连接，兼顾直连加速与代理不漏流。',
			recommended_preset: 'proxy_compat'
		});
	}

	// 3. SQM QoS / CAKE vs Offloading
	if (env.sqm_active && cfg.fastpath != 'disabled') {
		push(list, {
			severity: 'warn',
			code: 'sqm_offload',
			title: '检测到 SQM QoS 流量整形处于启用状态',
			detail: '流分载会绕过 Linux 队列整形（CAKE / fq_codel）导致 SQM 限速失效。若以低延迟抗缓冲膨胀优先，建议切换「纯净排障 / SQM 友好」预设。',
			recommended_preset: 'clean_bbr'
		});
	} else if (st.qdisc == 'cake' && cfg.fastpath != 'disabled') {
		push(list, {
			severity: 'info',
			code: 'cake_offload_notice',
			title: '默认队列为 CAKE，已分载流量将绕过 tc 整形队列',
			detail: '流分载旨在追求极低 CPU 占用的线速转发，命中分载的流不会经过 CAKE；若遇到下载拉满时延迟飙升，建议切回 fq_codel 或改用「纯净排障 / SQM 友好」预设。',
			recommended_preset: null
		});
	}

	// 3b. /etc/sysctl.d/ higher-priority override conflict check
	if (length(st.sysctl_overrides || []) > 0) {
		let ov_parts = [];
		for (let o in st.sysctl_overrides)
			push(ov_parts, o.name + '（覆盖 ' + join(', ', o.keys) + '）');
		push(list, {
			severity: 'warn',
			code: 'sysctl_override',
			title: '检测到更高优先级的 sysctl.d 配置可能覆盖 TurboACC 调优',
			detail: '以下文件编号大于 90-zwrt-turboacc.conf，重启后可能覆盖 BBR/队列/缓冲区参数：' + join('；', ov_parts) + '。建议将其重命名为 80-*.conf 以下。',
			recommended_preset: null
		});
	}

	// 4. Hardware offload fallback with specific offending device attribution
	if (st.hw_fallback) {
		let bad_names = [];
		for (let u in (st.hw_unsupported_devices || []))
			push(bad_names, u.name + (u.driver ? (' (' + u.driver + ')') : ''));
		let blame = length(bad_names) > 0
			? ('已定位不支持硬件流表的接口：' + join('、', bad_names) + '。')
			: '部分转发接口（如 USB 5G 网卡或虚拟网桥）不支持硬件流表，';
		push(list, {
			severity: 'info',
			code: 'hw_offload_fallback',
			title: '硬件流分载已由 firewall4 自动降级为软件分载',
			detail: blame + 'ImmortalWrt firewall4 已自动回退至软件流分载确保稳定转发，无需人工干预。',
			recommended_preset: null
		});
	}

	// 5. BBR + default_qdisc pacing advisory
	if (st.cca == 'bbr' && st.qdisc && !BBR_PACING_QDISCS[st.qdisc]) {
		push(list, {
			severity: 'info',
			code: 'bbr_qdisc_pacing',
			title: 'BBR 建议搭配 fq / fq_codel 队列调度器',
			detail: '当前默认队列调度器为 ' + st.qdisc + '。BBR 依赖内核发包平滑（pacing）发挥最大吞吐与抗抖动收益，建议在下方将「默认队列调度器」设为 fq_codel 或 fq。',
			recommended_preset: null
		});
	}

	// 6. MediaTek WED reboot & bridger L2 offload advisory
	if (st.wed_reboot_required) {
		push(list, {
			severity: 'info',
			code: 'wed_reboot',
			title: 'MediaTek WED 启动参数已更新，重启后生效',
			detail: 'mt7915e / mt7996e 仅在驱动加载阶段读取 wed_enable 参数；配置已持久化写入 /etc/modules.d/，重启路由器后即可生效。',
			recommended_preset: null
		});
	}
	if (features.wed && (st.wed_kernel || st.wed_boot) && st.bridger && !st.bridger.running) {
		push(list, {
			severity: 'info',
			code: 'wed_no_bridger',
			title: 'WED 已启用，但未检测到 bridger 二层加速守护进程',
			detail: st.bridger.installed
				? '已安装 bridger 但服务未运行；仅 Wi-Fi ↔ WAN 三层路由走 WED 卸载，Wi-Fi ↔ LAN 同网段互传需启动 bridger 才能走硬件加速。'
				: '未安装 OpenWrt 官方 bridger 包；当前仅 Wi-Fi ↔ WAN 三层转发走 WED，如需 Wi-Fi ↔ LAN 局域网互传满速硬解建议选装 bridger。',
			recommended_preset: null
		});
	}

	// 7. Conntrack high watermark or low cap with proxy
	let ct = st.conntrack || {};
	if (ct.pct != null && ct.pct >= 75) {
		push(list, {
			severity: 'warn',
			code: 'conntrack_high',
			title: 'Conntrack 连接追踪表负载偏高（' + ct.pct + '%）',
			detail: '当前连接数 ' + ct.count + ' / ' + ct.max + '，接近上限可能引发新连接被内核丢弃，建议将连接追踪上限提升至 ' + (ct.recommended_max || 65536) + '。',
			recommended_preset: null
		});
	} else if (env.proxy_active && ct.max != null && ct.max <= 16384 && (ct.recommended_max || 0) > ct.max) {
		push(list, {
			severity: 'info',
			code: 'conntrack_low_for_proxy',
			title: '代理环境下连接追踪上限偏低（' + ct.max + '）',
			detail: '透明代理并发连接数较高，根据本机内存推荐将 Conntrack 上限调至 ' + ct.recommended_max + ' 以防止高峰期满表丢包。',
			recommended_preset: null
		});
	}

	// 7b. FM350 TTL/Hop Limit rewrite bypass coordination notice
	if (st.fm350_ttl_bypass_live && cfg.fastpath == 'flow_offloading') {
		let dev_hint = st.fm350_ttl_dev ? ('（网卡 ' + st.fm350_ttl_dev + '）') : '';
		push(list, {
			severity: 'info',
			code: 'fm350_ttl_bypass',
			title: '蜂窝网卡已为 FM350 TTL 改写自动旁路流分载' + dev_hint,
			detail: '检测到 luci-app-zwrt-fm350 在 fw4 forward 链插入了 TTL 旁路规则，以确保蜂窝出口数据包固定 TTL/Hop Limit 不被流分载绕过；局域网及其他 WAN 口流分载不受影响。',
			recommended_preset: null
		});
	}

	// 8. Healthy proxy confirmation when no warnings
	let has_warn = false;
	for (let item in list) {
		if (item.severity == 'warn')
			has_warn = true;
	}
	if (env.proxy_active && !has_warn && length(list) == 0) {
		push(list, {
			severity: 'ok',
			code: 'proxy_ok',
			title: '透明代理兼容状态良好',
			detail: '检测到活跃代理（' + proxy_str + '），当前加速策略与之兼容' + (st.proxy_bypass_live ? '，且标记流自动旁路规则已生效' : '') + '。',
			recommended_preset: null
		});
	}

	return list;
}

export function build_summary() {
	let c = uci.cursor();
	let caps = fw4_caps();
	let features = detect();
	let nft_info = inspect_nftables();
	let env = detect_environment(nft_info, c);
	let cfg = read_settings(c);
	let st = status(nft_info);
	let drifts = detect_uci_drift(c, cfg, caps, features);
	let conflicts = build_conflicts(features, st, cfg, env, drifts);

	return {
		version: VERSION,
		ts: time(),
		features: features,
		status: st,
		config: cfg,
		presets: PRESETS,
		environment: env,
		drifts: drifts,
		conflicts: conflicts,
		diagnostics: {
			fw4_caps: caps,
			nft_tables: nft_info.tables,
			flowtable_present: nft_info.flowtable_present,
			hw_offload_flag: nft_info.hw_offload_flag,
			flowtable_devices: nft_info.flowtable_devices,
			flowtable_device_details: st.flowtable_device_details,
			flowtable_missing_devices: st.flowtable_missing_devices,
			fullcone_zones: nft_info.fullcone_zones,
			proxy_bypass_live: nft_info.proxy_bypass_live,
			sysctl_persisted: st.sysctl_persisted,
			mtk_ppe: st.mtk_ppe,
			bridger: st.bridger,
			irqbalance: st.irqbalance
		}
	};
}

export function sync_from_firewall() {
	let c = uci.cursor();
	if (c.get(FWCONFIG, FWDEFAULTS) == null)
		return { ok: false, error: '未找到 /etc/config/firewall 默认配置节' };

	let features = detect();
	ensure_section(c);

	let sw = boolval(c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading'));
	let hw = boolval(c.get(FWCONFIG, FWDEFAULTS, 'flow_offloading_hw'));
	let fc = c.get(FWCONFIG, FWDEFAULTS, 'fullcone');
	let fc6 = boolval(c.get(FWCONFIG, FWDEFAULTS, 'fullcone6'));

	c.set(CONFIG, SECTION, 'fastpath', sw ? 'flow_offloading' : 'disabled');
	c.set(CONFIG, SECTION, 'fastpath_fo_hw', (sw && hw) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_applied', (sw && hw) ? '1' : '0');
	if (boolval(fc)) {
		c.set(CONFIG, SECTION, 'fullcone', features.fullcone_nft ? '1' : (features.fullcone_broadcom ? '2' : '0'));
	} else {
		c.set(CONFIG, SECTION, 'fullcone', '0');
	}
	c.set(CONFIG, SECTION, 'fullcone6', fc6 ? '1' : '0');
	c.set(CONFIG, SECTION, 'preset', 'custom');
	c.set(CONFIG, SECTION, 'initialized', '1');
	c.commit(CONFIG);
	invalidate_nft_cache();

	return { ok: true, summary: build_summary() };
}

export function validate_and_apply_config(patch) {
	if (type(patch) != 'object')
		return { ok: false, error: '配置对象格式无效' };

	let c = uci.cursor();
	let features = detect();
	let cur = read_settings(c);

	let next_fp = ('fastpath' in patch) ? patch.fastpath : cur.fastpath;
	if (next_fp != 'disabled' && next_fp != 'flow_offloading' && next_fp != 'fast_classifier' &&
	    next_fp != 'shortcut_fe_cm' && next_fp != 'mediatek_hnat' && next_fp != 'qca_nss_ecm')
		return { ok: false, error: '不受支持的加速引擎：' + next_fp };

	let next_fc = ('fullcone' in patch) ? ('' + patch.fullcone) : cur.fullcone;
	if (next_fc != '0' && next_fc != '1' && next_fc != '2')
		return { ok: false, error: 'Full-Cone 模式仅支持 0 / 1 / 2' };

	let next_cca = ('tcpcca' in patch) ? trim('' + patch.tcpcca) : cur.tcpcca;
	if (!match(next_cca, /^[a-z0-9_]+$/) || index(features.cca, next_cca) < 0)
		return { ok: false, error: '不可用的 TCP 拥塞控制算法：' + next_cca };

	let next_qdisc = ('default_qdisc' in patch) ? trim('' + patch.default_qdisc) : cur.default_qdisc;
	if (next_qdisc != 'auto' && (!match(next_qdisc, /^[a-z0-9_]+$/) || index(features.qdiscs, next_qdisc) < 0))
		return { ok: false, error: '不可用的默认队列调度器：' + next_qdisc };

	let next_ct = ('conntrack_max' in patch) ? int(patch.conntrack_max) : cur.conntrack_max;
	if (next_ct != 0 && (next_ct < 8192 || next_ct > 262144))
		return { ok: false, error: 'Conntrack 上限须为 0（系统默认）或 8192..262144' };

	let next_ps = ('packet_steering' in patch) ? ('' + patch.packet_steering) : cur.packet_steering;
	if (next_ps != '0' && next_ps != '1' && next_ps != '2')
		return { ok: false, error: 'Packet Steering 模式仅支持 0 / 1 / 2' };

	let next_sf = ('steering_flows' in patch) ? int(patch.steering_flows) : cur.steering_flows;
	if (next_sf < 0 || next_sf > 4096)
		return { ok: false, error: 'RFS 流表深度须在 0..4096 之间' };

	let next_sp = ('sysctl_profile' in patch) ? trim('' + patch.sysctl_profile) : cur.sysctl_profile;
	if (!SYSCTL_PROFILES[next_sp])
		return { ok: false, error: '不支持的内核连接表与缓冲配置档：' + next_sp };

	let next_bt_raw = ('bypass_targets' in patch) ? ('' + patch.bypass_targets) : cur.bypass_targets;
	let parsed_bt = parse_bypass_targets(next_bt_raw);
	if (!parsed_bt.ok)
		return { ok: false, error: parsed_bt.error };

	let next_preset = ('preset' in patch) ? ('' + patch.preset) : 'custom';
	if (next_preset != 'direct_hw' && next_preset != 'proxy_compat' && next_preset != 'gaming_nat1' && next_preset != 'clean_bbr' && next_preset != 'custom')
		next_preset = 'custom';

	ensure_section(c);
	c.set(CONFIG, SECTION, 'fastpath', next_fp);
	c.set(CONFIG, SECTION, 'fastpath_fo_hw', boolval('fastpath_fo_hw' in patch ? patch.fastpath_fo_hw : cur.fastpath_fo_hw) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fo_hw_ipv6', boolval('fastpath_fo_hw_ipv6' in patch ? patch.fastpath_fo_hw_ipv6 : cur.fastpath_fo_hw_ipv6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fc_br', boolval('fastpath_fc_br' in patch ? patch.fastpath_fc_br : cur.fastpath_fc_br) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_fc_ipv6', boolval('fastpath_fc_ipv6' in patch ? patch.fastpath_fc_ipv6 : cur.fastpath_fc_ipv6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat', boolval('fastpath_mh_eth_hnat' in patch ? patch.fastpath_mh_eth_hnat : cur.fastpath_mh_eth_hnat) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_v6', boolval('fastpath_mh_eth_hnat_v6' in patch ? patch.fastpath_mh_eth_hnat_v6 : cur.fastpath_mh_eth_hnat_v6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'fastpath_mh_eth_hnat_wed', boolval('fastpath_mh_eth_hnat_wed' in patch ? patch.fastpath_mh_eth_hnat_wed : cur.fastpath_mh_eth_hnat_wed) ? '1' : '0');
	c.set(CONFIG, SECTION, 'proxy_bypass', boolval('proxy_bypass' in patch ? patch.proxy_bypass : cur.proxy_bypass) ? '1' : '0');
	c.set(CONFIG, SECTION, 'ft_auto_rebind', boolval('ft_auto_rebind' in patch ? patch.ft_auto_rebind : cur.ft_auto_rebind) ? '1' : '0');
	c.set(CONFIG, SECTION, 'bypass_targets', parsed_bt.normalized);
	c.set(CONFIG, SECTION, 'fullcone', next_fc);
	c.set(CONFIG, SECTION, 'fullcone6', boolval('fullcone6' in patch ? patch.fullcone6 : cur.fullcone6) ? '1' : '0');
	c.set(CONFIG, SECTION, 'tcpcca', next_cca);
	c.set(CONFIG, SECTION, 'default_qdisc', next_qdisc);
	c.set(CONFIG, SECTION, 'conntrack_max', '' + next_ct);
	c.set(CONFIG, SECTION, 'sysctl_profile', next_sp);
	c.set(CONFIG, SECTION, 'preset', next_preset);
	c.set(CONFIG, SECTION, 'initialized', '1');
	c.commit(CONFIG);

	if (features.bridger_installed && ('bridger_enable' in patch)) {
		let want_br = boolval(patch.bridger_enable);
		if (want_br != cur.bridger_enable) {
			if (want_br)
				system('/etc/init.d/bridger enable >/dev/null 2>&1; /etc/init.d/bridger start >/dev/null 2>&1');
			else
				system('/etc/init.d/bridger stop >/dev/null 2>&1; /etc/init.d/bridger disable >/dev/null 2>&1');
		}
	}

	if (features.irqbalance_installed && ('irqbalance_enable' in patch)) {
		let want_irq = boolval(patch.irqbalance_enable);
		if (want_irq != cur.irqbalance_enable && has_path('/etc/config/irqbalance')) {
			let irq_changed = false;
			try {
				c.foreach('irqbalance', 'irqbalance', function(sec) {
					c.set('irqbalance', sec['.name'], 'enabled', want_irq ? '1' : '0');
					irq_changed = true;
				});
			} catch (e) {}
			if (irq_changed) {
				c.commit('irqbalance');
				if (want_irq)
					system('/etc/init.d/irqbalance enable >/dev/null 2>&1; /etc/init.d/irqbalance restart >/dev/null 2>&1');
				else
					system('/etc/init.d/irqbalance stop >/dev/null 2>&1; /etc/init.d/irqbalance disable >/dev/null 2>&1');
			}
		}
	}

	let ps_changed = false;
	if (features.packet_steering && (('packet_steering' in patch) || ('steering_flows' in patch))) {
		let eff_ps = (!features.packet_steering_all_cpus && next_ps == '2') ? '1' : next_ps;
		if (c.get(NETCONFIG, NETGLOBALS) != null) {
			if ((c.get(NETCONFIG, NETGLOBALS, 'packet_steering') ?? '0') != eff_ps) {
				c.set(NETCONFIG, NETGLOBALS, 'packet_steering', eff_ps);
				ps_changed = true;
			}
			let cur_sf = c.get(NETCONFIG, NETGLOBALS, 'steering_flows');
			if (next_sf > 0) {
				if (cur_sf != ('' + next_sf)) {
					c.set(NETCONFIG, NETGLOBALS, 'steering_flows', '' + next_sf);
					ps_changed = true;
				}
			} else if (cur_sf != null) {
				c.delete(NETCONFIG, NETGLOBALS, 'steering_flows');
				ps_changed = true;
			}
			if (ps_changed) {
				c.commit(NETCONFIG);
				system('/etc/init.d/packet_steering reload >/dev/null 2>&1');
				if (has_path('/usr/sbin/ap3000m-net-tune'))
					system('/usr/sbin/ap3000m-net-tune apply >/dev/null 2>&1');
			}
		}
	}

	let res = apply(false);
	return {
		ok: true,
		wed_reboot_required: res.wed_reboot_required,
		packet_steering_reloaded: ps_changed,
		summary: build_summary()
	};
}

export function apply_preset_by_id(id) {
	if (!PRESETS[id])
		return { ok: false, error: '未知预设：' + id };

	let f = detect();
	let best_cca = index(f.cca, 'bbr') >= 0 ? 'bbr' : cca_value('cubic', f.cca);
	let best_qdisc = (index(f.qdiscs, 'fq_codel') >= 0) ? 'fq_codel' :
	                 (index(f.qdiscs, 'fq') >= 0 ? 'fq' : 'auto');
	let best_fc = f.fullcone_nft ? '1' : (f.fullcone_broadcom ? '2' : '0');
	let best_ps = f.packet_steering_all_cpus ? '2' : (f.packet_steering ? '1' : '0');
	let patch = {};

	if (id == 'direct_hw') {
		patch = {
			preset: 'direct_hw',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: f.offloading_hw,
			fastpath_fo_hw_ipv6: true,
			proxy_bypass: false,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			default_qdisc: best_qdisc,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 128 : 0
		};
	} else if (id == 'proxy_compat') {
		patch = {
			preset: 'proxy_compat',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: false,
			fastpath_mh_eth_hnat_wed: false,
			proxy_bypass: f.proxy_bypass,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			default_qdisc: best_qdisc,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 256 : 0
		};
	} else if (id == 'gaming_nat1') {
		patch = {
			preset: 'gaming_nat1',
			fastpath: f.offloading ? 'flow_offloading' : 'disabled',
			fastpath_fo_hw: false,
			proxy_bypass: false,
			fullcone: best_fc,
			fullcone6: false,
			tcpcca: best_cca,
			default_qdisc: best_qdisc,
			packet_steering: best_ps,
			steering_flows: f.packet_steering_all_cpus ? 256 : 0
		};
	} else if (id == 'clean_bbr') {
		patch = {
			preset: 'clean_bbr',
			fastpath: 'disabled',
			fastpath_fo_hw: false,
			fastpath_mh_eth_hnat_wed: false,
			proxy_bypass: false,
			fullcone: '0',
			fullcone6: false,
			tcpcca: best_cca,
			default_qdisc: best_qdisc,
			packet_steering: f.packet_steering ? '1' : '0',
			steering_flows: 0
		};
	}

	return validate_and_apply_config(patch);
}

export function grade_bufferbloat(idle_ms, loaded_ms) {
	if (idle_ms == null || loaded_ms == null)
		return { delta_ms: null, grade: 'N/A', label: '探测超时', advice: '请检查网络连通性或尝试更换测试目标后重试' };
	let delta = loaded_ms - idle_ms;
	if (delta < 0) delta = 0.0;
	delta = int(delta * 10.0 + 0.5) / 10.0;
	let grade, label, advice;
	if (delta <= 5.0) {
		grade = 'A+';
		label = '极佳 · 几乎无缓冲膨胀';
		advice = '满载延迟极其稳定，当前 BBR + 流分载组合处于理想状态';
	} else if (delta <= 15.0) {
		grade = 'A';
		label = '优秀 · 游戏与通话顺滑';
		advice = '满载延迟增幅很小，高负载下依然具备极低抖动';
	} else if (delta <= 35.0) {
		grade = 'B';
		label = '良好 · 满载轻微波动';
		advice = '日常使用流畅；若对竞技游戏极致敏感，可确认队列调度已设为 fq_codel / cake';
	} else if (delta <= 75.0) {
		grade = 'C';
		label = '一般 · 存在一定缓冲膨胀';
		advice = '满载时延迟上升较明显，建议确认已开启 TCP BBR 与 fq_codel，或排查上行满载';
	} else {
		grade = 'D';
		label = '明显膨胀 · 满载延迟飙升';
		advice = '链路存在明显缓冲排队，建议启用 BBR + fq_codel 并在 5G/宽带场景合理限速上行';
	}
	return { delta_ms: delta, grade: grade, label: label, advice: advice };
}

export function run_bufferbloat_test(target_host) {
	let host = trim('' + (target_host || '223.5.5.5'));
	if (!match(host, /^[A-Za-z0-9.-]{1,64}$/))
		host = '223.5.5.5';

	if (length(sys_root()) > 0) {
		let g = grade_bufferbloat(18.2, 26.5);
		return {
			ok: true,
			host: host,
			idle_ms: 18.2,
			loaded_ms: 26.5,
			delta_ms: g.delta_ms,
			grade: g.grade,
			label: g.label,
			advice: g.advice,
			mock: true
		};
	}

	let sh =
		'ping_avg() { ' +
		'out=$(ping -c "$1" -W 1 -q "$2" 2>/dev/null); ' +
		'printf "%s\\n" "$out" | sed -n "s/.*= [0-9.][0-9.]*\\/\\([0-9.][0-9.]*\\)\\/.*/\\1/p" | head -n 1; ' +
		'}; ' +
		'idle=$(ping_avg 4 "' + host + '"); ' +
		'if command -v curl >/dev/null 2>&1; then ' +
		'  curl -fsS --connect-timeout 2 --max-time 3 -o /dev/null "https://speed.cloudflare.com/__down?bytes=4000000" 2>/dev/null & ' +
		'  p1=$!; ' +
		'  curl -fsS --connect-timeout 2 --max-time 3 -o /dev/null "https://speed.cloudflare.com/__down?bytes=4000000" 2>/dev/null & ' +
		'  p2=$!; ' +
		'  loaded=$(ping_avg 5 "' + host + '"); ' +
		'  wait $p1 $p2 2>/dev/null || true; ' +
		'else ' +
		'  loaded=$(ping_avg 5 "' + host + '"); ' +
		'fi; ' +
		'printf "%s|%s\\n" "$idle" "$loaded"';

	let fd = fs.popen(sh, 'r');
	let raw = '';
	if (fd) {
		raw = trim(fd.read('all') || '');
		fd.close();
	}
	let parts = split(raw, '|');
	let idle_s = length(parts) >= 1 ? trim(parts[0]) : '';
	let load_s = length(parts) >= 2 ? trim(parts[1]) : '';
	let idle_ms = match(idle_s, /^[0-9]+(\.[0-9]+)?$/) ? (int((+idle_s) * 10.0 + 0.5) / 10.0) : null;
	let loaded_ms = match(load_s, /^[0-9]+(\.[0-9]+)?$/) ? (int((+load_s) * 10.0 + 0.5) / 10.0) : null;
	if (idle_ms == null || loaded_ms == null)
		return { ok: false, error: '延迟自测未能获取到有效 Ping 样本，请检查公网连通性', host: host };

	let g = grade_bufferbloat(idle_ms, loaded_ms);
	return {
		ok: true,
		host: host,
		idle_ms: idle_ms,
		loaded_ms: loaded_ms,
		delta_ms: g.delta_ms,
		grade: g.grade,
		label: g.label,
		advice: g.advice
	};
}

export function apply_high_conn_tuning() {
	return validate_and_apply_config({
		sysctl_profile: 'high_conn',
		conntrack_max: recommended_conntrack_max()
	});
}
