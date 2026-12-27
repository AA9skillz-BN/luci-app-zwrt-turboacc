"""Regression test suite for AA9skillz-BN/luci-app-zwrt-turboacc."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
UCODE = os.environ.get("UCODE_TEST_BIN") or shutil.which("ucode")
UCODE_LIB_DIR = os.environ.get("UCODE_LIB_DIR")


def write_lf(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))
    return path


class PackageContractTests(unittest.TestCase):
    def test_shell_scripts_pass_sh_n(self):
        for rel in (
            "root/etc/init.d/turboacc",
            "root/etc/uci-defaults/90-zwrt-turboacc",
            "root/etc/hotplug.d/iface/91-zwrt-turboacc-ft",
        ):
            p = REPO / rel
            res = subprocess.run(["sh", "-n", str(p)], text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_manifests_and_self_contained_makefile(self):
        menu = json.loads((REPO / "root/usr/share/luci/menu.d/luci-app-zwrt-turboacc.json").read_text(encoding="utf-8"))
        self.assertIn("admin/network/zwrt-turboacc", menu)
        self.assertEqual(menu["admin/network/zwrt-turboacc"]["action"]["path"], "zwrt-turboacc/overview")

        acl = json.loads((REPO / "root/usr/share/rpcd/acl.d/luci-app-zwrt-turboacc.json").read_text(encoding="utf-8"))
        entry = acl["luci-app-zwrt-turboacc"]
        for m in ("summary", "getSystemFeatures", "getStatus", "bufferbloat_test"):
            self.assertIn(m, entry["read"]["ubus"]["luci.zwrt_turboacc"])
        for m in ("apply_config", "apply_preset", "reload_rules", "reset_defaults", "sync_from_firewall", "tune_conntrack"):
            self.assertIn(m, entry["write"]["ubus"]["luci.zwrt_turboacc"])
        self.assertIn("getStatus", entry["read"]["ubus"]["luci.turboacc"])
        # Guard against ucode regex NUL syntax error on newer ImmortalWrt ucode
        for uc_path in (REPO / "root").rglob("*.uc"):
            uc_text = uc_path.read_text(encoding="utf-8")
            self.assertNotIn("/\\x00/", uc_text, f"Disallowed NUL regex in {uc_path}")
            self.assertNotIn("/\\x00/g", uc_text, f"Disallowed NUL regex in {uc_path}")

        mk = (REPO / "Makefile").read_text(encoding="utf-8")
        for needle in (
            "PKG_NAME:=luci-app-zwrt-turboacc",
            "PKG_VERSION:=1.8.0",
            "PKGARCH:=all",
            "CONFLICTS:=luci-app-turboacc",
            "+rpcd-mod-ucode",
            "+nftables-json",
            "zwrt_turboacc/core.uc",
            "zwrt_turboacc/main.uc",
            "zwrt-turboacc.uc",
            "90-zwrt-turboacc",
            "91-zwrt-turboacc-ft",
            "overview.js",
            "overview.css",
        ):
            self.assertIn(needle, mk)
        self.assertNotIn("feeds/luci/luci.mk", mk)

    def test_frontend_css_and_js_behavioral_suite(self):
        js_path = REPO / "htdocs/luci-static/resources/view/zwrt-turboacc/overview.js"
        css_path = REPO / "htdocs/luci-static/resources/view/zwrt-turboacc/overview.css"
        css_text = css_path.read_text(encoding="utf-8")
        self.assertNotIn("backdrop-filter", css_text)
        self.assertNotIn("#333", css_text)
        self.assertNotIn("#e6e6e6", css_text)
        self.assertIn(".zta-page", css_text)
        self.assertIn("background-repeat: no-repeat;", css_text)
        self.assertIn("white-space: nowrap;", css_text)
        js_text = js_path.read_text(encoding="utf-8")
        self.assertIn("zwrt.turboacc.snapshot.v1", js_text)
        self.assertIn("typeof sessionStorage", js_text)
        core_text = (REPO / "root/usr/share/ucode/zwrt_turboacc/core.uc").read_text(encoding="utf-8")
        self.assertIn("invalidate_nft_cache", core_text)
        self.assertIn("===TA_FT===", core_text)
        self.assertIn("VERSION = '1.8.0'", core_text)
        self.assertIn("chain_pre_before_offload", core_text)
        self.assertIn("export function reheal_proxy_forward_rules", core_text)
        self.assertIn("ppe_count", core_text)
        self.assertIn("dscp:", core_text)
        self.assertNotIn("find_bin(", core_text, "undefined find_bin() causes runtime crash")
        self.assertNotIn("run_cmd(", core_text, "undefined run_cmd() causes runtime crash")
        self.assertNotIn("(?:", core_text, "ucode uses POSIX ERE; PCRE non-capturing groups fail")
        self.assertNotRegex(core_text, r"/[^/\n]*(\+\?|\*\?|\?\?)[^/\n]*/", "ucode uses POSIX ERE; lazy quantifiers fail")
        self.assertNotRegex(core_text, r"/[^/\n]*(?<!\\)\[[^\]\n]*\\[sdwSDW][^\]\n]*\][^/\n]*/", "ucode POSIX ERE treats \\s inside [...] as literal s")

        hp_text = (REPO / "root/etc/hotplug.d/iface/91-zwrt-turboacc-ft").read_text(encoding="utf-8")
        self.assertIn("flock", hp_text)
        self.assertIn("9>&-", hp_text)

        if NODE:
            syn = subprocess.run([NODE, "--check", str(js_path)], text=True, capture_output=True)
            self.assertEqual(syn.returncode, 0, syn.stderr)
            beh = subprocess.run([NODE, str(REPO / "tests/turboacc-ui-test.js"), str(js_path)], text=True, capture_output=True)
            self.assertEqual(beh.returncode, 0, beh.stdout + beh.stderr)
            self.assertIn("passed", beh.stdout)

    def test_hotplug_ft_rebind_flock_and_debounce(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            mock_bin = td / "bin"
            mock_bin.mkdir()
            fw_log = td / "fw.log"
            fw_cmd = td / "mock-fw"
            write_lf(fw_cmd, f"#!/bin/sh\necho \"$*\" >> '{fw_log}'\n")
            os.chmod(fw_cmd, 0o755)
            fw_state = write_lf(td / "fw4.state", "1\n")

            uci_bin = write_lf(
                mock_bin / "uci",
                "#!/bin/sh\n"
                "case \"$*\" in\n"
                "  *ft_auto_rebind*) echo 1 ;;\n"
                "  *fastpath*) echo flow_offloading ;;\n"
                "esac\n",
            )
            os.chmod(uci_bin, 0o755)
            nft_bin = write_lf(
                mock_bin / "nft",
                "#!/bin/sh\n"
                "echo 'flowtable ft { devices = { \"eth0\", \"eth1\" } }'\n",
            )
            os.chmod(nft_bin, 0o755)

            base_env = os.environ.copy()
            base_env["PATH"] = f"{mock_bin}:{base_env.get('PATH', '')}"
            base_env["ZWRT_TA_FT_LOCK_DIR"] = str(td / "lock")
            base_env["ZWRT_TA_FT_STAMP"] = str(td / "rebind.ts")
            base_env["ZWRT_TA_FW_STATE"] = str(fw_state)
            base_env["ZWRT_TA_FW_CMD"] = str(fw_cmd)
            base_env["ZWRT_TA_FT_DELAY"] = "0"
            hp = str(REPO / "root/etc/hotplug.d/iface/91-zwrt-turboacc-ft")

            # Already bound device eth0 -> skips reload completely
            r0 = subprocess.run(["sh", hp], env=dict(base_env, ACTION="ifup", INTERFACE="lan", DEVICE="eth0"), capture_output=True, text=True)
            self.assertEqual(r0.returncode, 0, r0.stderr)
            self.assertFalse(fw_log.exists(), "already-bound device must not trigger reload")

            # Missing device phy0-ap0 -> triggers reload once (wait briefly for background child)
            r1 = subprocess.run(["sh", hp], env=dict(base_env, ACTION="ifup", INTERFACE="wlan0", DEVICE="phy0-ap0"), capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            # Immediate second trigger within 15s debounce -> suppressed
            r2 = subprocess.run(["sh", hp], env=dict(base_env, ACTION="ifup", INTERFACE="wlan1", DEVICE="phy1-ap0"), capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            import time as _t
            for _ in range(25):
                if fw_log.exists() and fw_log.read_text(encoding="utf-8").strip():
                    break
                _t.sleep(0.05)
            self.assertTrue(fw_log.exists(), "missing device must trigger firewall reload")
            lines = [ln for ln in fw_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(lines, ["reload"], f"debounce must collapse duplicate triggers: {lines}")

            # Important #8: empty stamp & backward NTP clock jump (future timestamp) must NOT error or stall
            write_lf(td / "rebind.ts", "")
            fw_log.unlink()
            r_empty = subprocess.run(["sh", hp], env=dict(base_env, ACTION="ifup", INTERFACE="wlan0", DEVICE="phy0-ap0"), capture_output=True, text=True)
            self.assertEqual(r_empty.returncode, 0, r_empty.stderr)
            for _ in range(25):
                if fw_log.exists() and fw_log.read_text(encoding="utf-8").strip():
                    break
                _t.sleep(0.05)
            self.assertTrue(fw_log.exists(), "empty stamp file must not crash or suppress reload")

            write_lf(td / "rebind.ts", "4102444800\n")
            fw_log.unlink()
            r_back = subprocess.run(["sh", hp], env=dict(base_env, ACTION="ifup", INTERFACE="wlan0", DEVICE="phy0-ap0"), capture_output=True, text=True)
            self.assertEqual(r_back.returncode, 0, r_back.stderr)
            for _ in range(25):
                if fw_log.exists() and fw_log.read_text(encoding="utf-8").strip():
                    break
                _t.sleep(0.05)
            self.assertTrue(fw_log.exists(), "backward clock jump (now < last) must not stall reload")


@unittest.skipUnless(UCODE, "ucode runtime required (installed by CI)")
class UcodeCoreTests(unittest.TestCase):
    def run_core_harness(self, sys_root: Path, initial_store: dict, body: str):
        core_src = (REPO / "root/usr/share/ucode/zwrt_turboacc/core.uc").read_text(encoding="utf-8")
        core_src = re.sub(r"^import \* as (fs|uci) from '(fs|uci)';$", "", core_src, flags=re.M)
        core_src = re.sub(r"^export ", "", core_src, flags=re.M)
        core_src = core_src.replace("system(", "sim_system(")

        harness = r'''
import * as fs from 'fs';
let store = __STORE__;
let commands = [];
let commits = [];
const mock_cursor = {
	get: function(c, s, k) {
		if (store[c] == null || store[c][s] == null) return null;
		return k == null ? store[c][s] : store[c][s][k];
	},
	set: function(c, s, k, v) {
		store[c] ??= {};
		store[c][s] ??= {};
		store[c][s][k] = v;
		return true;
	},
	delete: function(c, s, k) {
		if (store[c] == null) return true;
		if (k == null) delete store[c][s];
		else if (store[c][s] != null) delete store[c][s][k];
		return true;
	},
	foreach: function(c, t, fn) {
		if (store[c] == null) return;
		for (let s in store[c]) {
			if (store[c][s]['.type'] == t)
				fn({ ...store[c][s], '.name': s });
		}
	},
	commit: function(c) { push(commits, c); return true; },
	load: function(c) { return true; },
	add: function(c, t) { store[c] ??= {}; store[c].newsec = { '.type': t }; return 'newsec'; },
	rename: function(c, s, n) { store[c][n] = store[c][s]; delete store[c][s]; }
};
const uci = { cursor: function() { return mock_cursor; } };
function sim_system(cmd) {
	push(commands, cmd);
	if (cmd == 'modprobe tcp_bbr 2>/dev/null') {
		fs.writefile(getenv('ZWRT_TA_SYS_ROOT') + '/proc/sys/net/ipv4/tcp_available_congestion_control', 'reno cubic bbr\n');
	}
	return 0;
}
'''.replace("__STORE__", json.dumps(initial_store))

        with tempfile.TemporaryDirectory() as tmp:
            runner = write_lf(Path(tmp) / "run.uc", harness + "\n" + core_src + "\n" + body)
            cmd = [UCODE]
            if UCODE_LIB_DIR:
                cmd += ["-L", f"{UCODE_LIB_DIR}/*.so"]
            cmd.append(str(runner))
            env = os.environ.copy()
            env["ZWRT_TA_SYS_ROOT"] = sys_root.as_posix()
            res = subprocess.run(cmd, text=True, capture_output=True, env=env)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            return res.stdout

    def make_immortalwrt_sysroot(self, root: Path):
        write_lf(root / "proc/sys/kernel/osrelease", "6.18.60\n")
        write_lf(root / "etc/openwrt_release", "DISTRIB_TARGET='mediatek/filogic'\nDISTRIB_ARCH='aarch64_cortex-a53'\nDISTRIB_RELEASE='SNAPSHOT'\n")
        write_lf(root / "tmp/sysinfo/model", "AirPi AP3000M\n")
        write_lf(root / "tmp/sysinfo/board_name", "airpi,ap3000m\n")
        (root / "proc/device-tree").mkdir(parents=True, exist_ok=True)
        (root / "proc/device-tree/compatible").write_bytes(b"airpi,ap3000m\x00mediatek,mt7981\x00")
        write_lf(root / "usr/share/ucode/fw4.uc", '''
fullcone: [ "bool", "0" ],
fullcone6: [ "bool", "0" ],
flow_offloading: [ "bool", "0" ],
flow_offloading_hw: [ "bool", "0" ],
for (let position in [ 'ruleset-pre', 'ruleset-post' ]) {}
''')
        write_lf(root / "usr/sbin/nft", "nft\n")
        write_lf(root / "var/run/fw4.state", "1\n")
        write_lf(root / "lib/modules/6.18.60/nft_fullcone.ko", "ko\n")
        write_lf(root / "lib/modules/6.18.60/tcp_bbr.ko", "ko\n")
        write_lf(root / "lib/modules/6.18.60/sch_fq.ko", "ko\n")
        write_lf(root / "proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n")
        write_lf(root / "proc/sys/net/ipv4/tcp_congestion_control", "cubic\n")
        write_lf(root / "proc/sys/net/core/default_qdisc", "pfifo_fast\n")
        write_lf(root / "proc/meminfo", "MemTotal:         501248 kB\n")
        write_lf(root / "proc/sys/net/netfilter/nf_conntrack_count", "120\n")
        write_lf(root / "proc/sys/net/netfilter/nf_conntrack_max", "65536\n")
        write_lf(
            root / "proc/net/nf_conntrack",
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.2 dst=1.1.1.1 [OFFLOAD] use=2\n"
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.1.3 dst=8.8.8.8 [HW_OFFLOAD] use=2\n"
            "ipv4 2 udp 17 120 src=192.168.1.4 dst=223.5.5.5 mark=1 use=1\n",
        )
        write_lf(root / "etc/init.d/bridger", "#!/bin/sh\n")
        write_lf(root / "etc/init.d/irqbalance", "#!/bin/sh\n")
        write_lf(root / "etc/config/irqbalance", "config irqbalance 'irqbalance'\n\toption enabled '0'\n")
        write_lf(root / "sys/class/net/phy0-ap0/operstate", "up\n")
        (root / "sys/class/net/464-wan_4").mkdir(parents=True, exist_ok=True)
        write_lf(root / "sys/module/mt7915e/parameters/wed_enable", "N\n")
        write_lf(root / "etc/modules.d/mt7915e", "mt7915e wed_enable=N\n")
        write_lf(root / "etc/init.d/packet_steering", "#!/bin/sh\n")
        write_lf(root / "usr/libexec/network/packet-steering.uc", "ok\n")
        write_lf(root / "sys/kernel/debug/mtk_ppe/entries", "0001 BND IPv4 5T\n0002 BND IPv4 5T\n0003 UNB IPv4 5T\n")
        write_lf(root / "sys/class/net/eth0/device/uevent", "DRIVER=mtk_soc_eth\n")
        write_lf(root / "sys/class/net/eth2/device/uevent", "DRIVER=cdc_ncm\n")
        (root / "sys/class/net/openbox-tun").mkdir(parents=True, exist_ok=True)
        write_lf(root / "tmp/zwrt-ta-mock-flowtables", '''
table inet fw4 {
	flowtable ft {
		hook ingress priority filter
		devices = { "eth0", "eth1", "eth2", "phy1-ap0" }
		counter
	}
}
''')
        write_lf(root / "tmp/zwrt-ta-mock-tables", "table inet fw4\ntable inet openbox\ntable inet sing-box\n")
        write_lf(root / "tmp/zwrt-ta-mock-nat", 'oifname "eth2" jump srcnat_wan\n')
        write_lf(
            root / "tmp/zwrt-ta-mock-nat-zones",
            'meta nfproto ipv4 fullcone comment "!fw4: Handle wan IPv4 fullcone NAT srcnat traffic"\n'
            'meta nfproto ipv6 fullcone comment "!fw4: Handle wan IPv6 fullcone NAT srcnat traffic"\n',
        )
        write_lf(
            root / "tmp/zwrt-ta-mock-forward",
            'ct state established,related oifname "eth2" accept comment "!zwrt-fm350: ttl-bypass-offload"\n'
            'ct state established,related meta mark != 0 accept comment "!zwrt-ta: Bypass offload for meta-marked proxy flows"\n'
            'meta l4proto { tcp, udp } flow offload @ft\n',
        )

    def test_immortalwrt_fw4_nftables_truth_proxy_conflict_wed_and_presets(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = Path(tmp)
            self.make_immortalwrt_sysroot(sys_root)
            store = {
                "turboacc": {
                    "config": {
                        "zwrt_import_firewall": "1",
                        "fastpath": "flow_offloading",
                        "fastpath_fo_hw": "1",
                        "fullcone": "1",
                        "tcpcca": "bbr"
                    }
                },
                "firewall": {
                    "@defaults[0]": { "flow_offloading": "1", "flow_offloading_hw": "1", "fullcone": "1", "fullcone6": "0" }
                },
                "network": {
                    "@globals[0]": { "packet_steering": "1" }
                },
                "ucitrack": {
                    "dup": { ".type": "turboacc", "init": "turboacc" }
                }
            }
            out = self.run_core_harness(sys_root, store, r'''
defaults(false);
apply(false);

let sum = build_summary();
// 1. ImmortalWrt bool fullcone & auto-discovered BBR loaded via modprobe
assert(sum.features.fullcone_boolean == true);
assert(index(sum.features.cca, 'bbr') >= 0);
assert(sum.status.cca == 'bbr');
assert(index(commands, 'modprobe tcp_bbr 2>/dev/null') >= 0);

// 2. Honest nftables hardware fallback detection + zone subchain Full-Cone + PPE + driver attribution
assert(sum.status.engine == 'flow_offloading');
assert(sum.status.hw == false && sum.status.hw_requested == true && sum.status.hw_fallback == true);
assert(length(sum.status.flowtable_devices) == 4);
assert(length(sum.status.hw_unsupported_devices) == 1 && sum.status.hw_unsupported_devices[0].name == 'eth2');
assert(sum.status.fullcone == 'nft' && sum.status.fullcone6 == true);
assert(index(sum.status.fullcone_zones, 'wan') >= 0);
assert(sum.status.proxy_bypass_live == true);
assert(sum.status.mtk_ppe.available == true && sum.status.mtk_ppe.bound == 2 && sum.status.mtk_ppe.total == 3);
assert(sum.status.conntrack.count == 120 && sum.status.conntrack.max == 65536);
assert(sum.status.conntrack.offload_available == true && sum.status.conntrack.offload_count == 2 && sum.status.conntrack.hw_offload_count == 1 && sum.status.conntrack.offload_pct == 67);
assert(sum.status.conntrack.tcp_total == 2 && sum.status.conntrack.tcp_offload == 2 && sum.status.conntrack.tcp_offload_pct == 100);
assert(sum.status.conntrack.udp_total == 1 && sum.status.conntrack.udp_offload == 0 && sum.status.conntrack.unoffloaded_marked == 1);
assert(length(sum.status.flowtable_missing_devices) == 1 && sum.status.flowtable_missing_devices[0] == 'phy0-ap0');
assert(sum.environment.xlat_active == true && index(sum.environment.xlat_devs, '464-wan_4') >= 0);
assert(sum.status.fm350_ttl_bypass_live == true && sum.status.fm350_ttl_dev == 'eth2');
assert(sum.status.sysctl_persisted == true);
assert(index(read_raw('/etc/sysctl.d/90-zwrt-turboacc.conf'), 'net.ipv4.tcp_congestion_control=bbr') >= 0);

// 3. Proxy conflict (TUN + TProxy) + BBR qdisc pacing advisory + eth2 fallback attribution
assert(sum.environment.proxy_active == true);
assert(sum.environment.proxy_modes.has_tun == true && sum.environment.proxy_modes.has_tproxy == true);
let has_proxy_warn = false;
let has_fallback_info = false;
let has_bbr_qdisc = false;
let has_missing_ft = false;
let has_xlat_warn = false;
for (let c in sum.conflicts) {
	if (c.code == 'proxy_hw_offload') has_proxy_warn = true;
	if (c.code == 'hw_offload_fallback' && index(c.detail, 'eth2') >= 0) has_fallback_info = true;
	if (c.code == 'bbr_qdisc_pacing') has_bbr_qdisc = true;
	if (c.code == 'flowtable_missing_devs' && c.action_type == 'reload_rules') has_missing_ft = true;
	if (c.code == 'xlat_hw_offload') has_xlat_warn = true;
}
assert(has_proxy_warn && has_fallback_info && has_bbr_qdisc && has_missing_ft && has_xlat_warn);

// 4. Legacy ucitrack duplicate removed
assert(store.ucitrack.dup == null);

// 5. Apply proxy_compat preset -> disables hw offload, enables proxy_bypass + fq_codel + all-CPU packet_steering=2
let pr = apply_preset_by_id('proxy_compat');
assert(pr.ok == true);
assert(store.turboacc.config.fastpath == 'flow_offloading');
assert(store.turboacc.config.fastpath_fo_hw == '0');
assert(store.turboacc.config.proxy_bypass == '1');
assert(store.turboacc.config.default_qdisc == 'fq_codel');
assert(has_path('/usr/share/nftables.d/ruleset-post/90-zwrt-turboacc-proxy-bypass.nft'));
assert(index(read_raw('/etc/sysctl.d/90-zwrt-turboacc.conf'), 'net.core.default_qdisc=fq_codel') >= 0);
assert(store.network['@globals[0]'].packet_steering == '2');
assert(store.network['@globals[0]'].steering_flows == '256');
assert(index(commands, '/etc/init.d/packet_steering reload >/dev/null 2>&1') >= 0);

// 6. Dual-source UCI drift detection + sync_from_firewall()
store.firewall['@defaults[0]'].flow_offloading = '0';
let drift_sum = build_summary();
assert(length(drift_sum.drifts) >= 1);
let has_drift = false;
for (let c in drift_sum.conflicts) {
	if (c.code == 'uci_drift') has_drift = true;
}
assert(has_drift);
let sr = sync_from_firewall();
assert(sr.ok == true && store.turboacc.config.fastpath == 'disabled');
assert(length(sr.summary.drifts) == 0);

// 7. Enable WED + conntrack_max -> persists /etc/modules.d/mt7915e, sysctl.d & wed_no_bridger advisory
let wr = validate_and_apply_config({ fastpath: 'flow_offloading', fastpath_fo_hw: true, fastpath_mh_eth_hnat_wed: true, tcpcca: 'bbr', default_qdisc: 'fq', conntrack_max: 65536 });
assert(wr.ok == true && wr.wed_reboot_required == true);
assert(index(read_raw('/etc/modules.d/mt7915e'), 'wed_enable=Y') >= 0);
assert(index(read_raw('/etc/sysctl.d/90-zwrt-turboacc.conf'), 'net.netfilter.nf_conntrack_max=65536') >= 0);
let has_wed_bridger = false;
for (let c in wr.summary.conflicts) {
	if (c.code == 'wed_no_bridger') has_wed_bridger = true;
}
assert(has_wed_bridger);

// 7b. v1.4.0: custom bypass_targets, sysctl_profile, ft_auto_rebind, bridger & irqbalance controls
store.irqbalance = { irqbalance: { '.type': 'irqbalance', enabled: '0' } };
let v14 = validate_and_apply_config({
	fastpath: 'flow_offloading',
	fastpath_fo_hw: false,
	proxy_bypass: true,
	ft_auto_rebind: true,
	bypass_targets: '192.168.1.50, udp:443, 51820',
	sysctl_profile: 'balanced_5g',
	bridger_enable: true,
	irqbalance_enable: true
});
assert(v14.ok == true);
let nft_inc = read_raw('/usr/share/nftables.d/ruleset-post/90-zwrt-turboacc-proxy-bypass.nft');
assert(index(nft_inc, 'ip saddr 192.168.1.50') >= 0);
assert(index(nft_inc, 'udp dport 443') >= 0);
assert(index(nft_inc, 'tcp dport 51820') >= 0);
let sysctl_txt = read_raw('/etc/sysctl.d/90-zwrt-turboacc.conf');
assert(index(sysctl_txt, 'net.netfilter.nf_conntrack_tcp_timeout_established=1800') >= 0);
assert(index(sysctl_txt, 'net.ipv4.tcp_fastopen=3') >= 0);
assert(store.irqbalance.irqbalance.enabled == '1');
assert(index(commands, '/etc/init.d/bridger enable >/dev/null 2>&1; /etc/init.d/bridger start >/dev/null 2>&1') >= 0);

// 8. Reject invalid config inputs
assert(validate_and_apply_config({ fastpath: 'evil;id' }).ok == false);
assert(validate_and_apply_config({ tcpcca: 'nonexistent' }).ok == false);
assert(validate_and_apply_config({ default_qdisc: 'bogus_qdisc' }).ok == false);
assert(validate_and_apply_config({ conntrack_max: 999 }).ok == false);
assert(validate_and_apply_config({ steering_flows: 99999 }).ok == false);
assert(validate_and_apply_config({ sysctl_profile: 'evil_profile' }).ok == false);
assert(validate_and_apply_config({ bypass_targets: '1.2.3.4; rm -rf /' }).ok == false);
assert(validate_and_apply_config({ bypass_targets: '999.1.1.1' }).ok == false);

// 9. stop() cleans up generated proxy-bypass nft & sysctl.d files
stop();
assert(!has_path('/usr/share/nftables.d/ruleset-post/90-zwrt-turboacc-proxy-bypass.nft'));
assert(!has_path('/etc/sysctl.d/90-zwrt-turboacc.conf'));

// 10. v1.7.0: Bufferbloat grading tiers, mock probe & high-concurrency Conntrack tuning
assert(grade_bufferbloat(15.0, 18.0).grade == 'A+');
assert(grade_bufferbloat(15.0, 25.0).grade == 'A');
assert(grade_bufferbloat(15.0, 42.0).grade == 'B');
assert(grade_bufferbloat(15.0, 75.0).grade == 'C');
assert(grade_bufferbloat(15.0, 120.0).grade == 'D');
let bb = run_bufferbloat_test('223.5.5.5');
assert(bb.ok == true && bb.grade == 'A' && bb.delta_ms == 8.3);
let ct_tune = apply_high_conn_tuning();
assert(ct_tune.ok == true && ct_tune.summary.config.sysctl_profile == 'high_conn');
assert(index(read_raw('/etc/sysctl.d/90-zwrt-turboacc.conf'), 'net.netfilter.nf_conntrack_tcp_timeout_time_wait=30') >= 0);

print('zwrt-turboacc core verified\n');
''')
            self.assertIn("zwrt-turboacc core verified", out)

    def test_legacy_chenmozhijin_migration_and_script_compile_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = Path(tmp)
            self.make_immortalwrt_sysroot(sys_root)
            store = {
                "turboacc": {
                    "config": {
                        "sw_flow": "0",
                        "hw_flow": "0",
                        "sfe_flow": "0",
                        "hw_wed": "0",
                        "bbr_cca": "0",
                        "fullcone_nat": "0"
                    }
                },
                "firewall": { "@defaults[0]": { "flow_offloading": "1", "flow_offloading_hw": "1" } },
                "network": { "@globals[0]": { "packet_steering": "1" } },
                "ucitrack": {}
            }
            out = self.run_core_harness(sys_root, store, r'''
defaults(false);
apply(false);
let cfg = store.turboacc.config;
assert(cfg.fastpath == 'disabled' && cfg.fastpath_fo_hw == '0' && cfg.fullcone == '0' && cfg.tcpcca == 'cubic');
assert(cfg.sw_flow == null && cfg.bbr_cca == null);
print('legacy migration verified\n');
''')
            self.assertIn("legacy migration verified", out)

            # Compile-check main.uc & zwrt-turboacc.uc with ucode -c
            lib_dir = Path(tmp) / "lib/zwrt_turboacc"
            core_src = (REPO / "root/usr/share/ucode/zwrt_turboacc/core.uc").read_text(encoding="utf-8")
            core_src = re.sub(r"^import \* as uci from 'uci';$", "", core_src, flags=re.M)
            write_lf(lib_dir / "core.uc", core_src)
            for rel in ("root/usr/share/ucode/zwrt_turboacc/main.uc", "root/usr/share/rpcd/ucode/zwrt-turboacc.uc"):
                cmd = [UCODE, "-c", "-L", f"{Path(tmp) / 'lib'}/*.uc"]
                if UCODE_LIB_DIR:
                    cmd += ["-L", f"{UCODE_LIB_DIR}/*.so"]
                cmd += ["-o", "/dev/null", str(REPO / rel)]
                res = subprocess.run(cmd, text=True, capture_output=True)
                self.assertEqual(res.returncode, 0, f"{rel}: {res.stderr}")

    def test_v180_reheal_bypass_formats_multippe_and_numbered_wed(self):
        with tempfile.TemporaryDirectory() as tmp:
            sys_root = Path(tmp)
            self.make_immortalwrt_sysroot(sys_root)
            # Replace single mtk_ppe with dual ppe0 + ppe1
            (sys_root / "sys/kernel/debug/mtk_ppe/entries").unlink()
            write_lf(sys_root / "sys/kernel/debug/ppe0/entries", "0001 BND IPv4 5T\n0002 UNB IPv4 5T\n")
            write_lf(sys_root / "sys/kernel/debug/ppe1/entries", "0003 BND IPv4 5T\n0004 BND IPv6 5T\n")
            # Replace unnumbered mt7915e with numbered 50-mt7915e containing a sibling module
            (sys_root / "etc/modules.d/mt7915e").unlink()
            write_lf(sys_root / "etc/modules.d/50-mt7915e", "mt76\nmt7915e wed_enable=N\n")
            # Add proxy init scripts + utun device for reheal tests
            write_lf(sys_root / "etc/init.d/openbox", "#!/bin/sh\n")
            write_lf(sys_root / "etc/init.d/openclash", "#!/bin/sh\n")
            (sys_root / "sys/class/net/utun").mkdir(parents=True, exist_ok=True)
            # Upstream fw4 ruleset.uc: flow offload @ft comes BEFORE chain-prepend
            write_lf(
                sys_root / "usr/share/firewall4/templates/ruleset.uc",
                "chain forward {\n"
                "  meta l4proto { tcp, udp } flow offload @ft;\n"
                "  {% fw4.includes('chain-prepend', 'forward') %}\n"
                "  ct state established,related accept\n"
                "}\n",
            )
            store = {
                "turboacc": {
                    "config": {
                        "initialized": "1",
                        "fastpath": "flow_offloading",
                        "fastpath_fo_hw": "1",
                        "fastpath_mh_eth_hnat_wed": "1",
                        "proxy_bypass": "1",
                        "tcpcca": "bbr",
                    }
                },
                "firewall": {
                    "@defaults[0]": { "flow_offloading": "1", "flow_offloading_hw": "1", "fullcone": "1", "fullcone6": "0" }
                },
                "network": { "@globals[0]": { "packet_steering": "1" } },
                "ucitrack": {},
            }
            out = self.run_core_harness(sys_root, store, r'''
// 1. Multi-PPE aggregation
let ppe = read_mtk_ppe();
assert(ppe.available == true && ppe.ppe_count == 2 && ppe.bound == 3 && ppe.total == 4);

// 2. Numbered /etc/modules.d/50-mt7915e discovery & non-destructive persistence
let wed = find_wed_info();
assert(wed != null && wed.conf_path == '/etc/modules.d/50-mt7915e' && wed.boot_configured == false);
assert(persist_wed_module_conf(wed, true) == true);
let wed_txt = read_raw('/etc/modules.d/50-mt7915e');
assert(index(wed_txt, 'mt76') >= 0 && index(wed_txt, 'mt7915e wed_enable=Y') >= 0);

// 3. Reheal fixes crash + Review Focus #1: standalone openclash table NOT reloaded + 30s cooldown
let rh1 = reheal_proxy_forward_rules('chain forward { ct state established,related accept }', [ 'fw4', 'openclash' ]);
assert(rh1.skipped_cooldown == false);
assert(length(rh1.healed) == 1 && rh1.healed[0] == 'openbox');
assert(index(commands, '/etc/init.d/openbox restart >/dev/null 2>&1') >= 0);
assert(index(commands, '/etc/init.d/openclash reload >/dev/null 2>&1') < 0);

// Second call within 30s suppressed by cooldown
let rh2 = reheal_proxy_forward_rules('chain forward { ct state established,related accept }', [ 'fw4' ]);
assert(rh2.skipped_cooldown == true && length(rh2.healed) == 0);

// Clear cooldown stamp -> missing standalone openclash table + missing utun triggers openclash reload
remove_file('/tmp/zwrt-turboacc-reheal.ts');
let rh3 = reheal_proxy_forward_rules('chain forward { iifname "openbox-tun" accept }', [ 'fw4' ]);
assert(length(rh3.healed) == 1 && rh3.healed[0] == 'openclash');
assert(index(commands, '/etc/init.d/openclash reload >/dev/null 2>&1') >= 0);

// Important #12: failed/empty nft output must NOT trigger false proxy restarts/reloads
remove_file('/tmp/zwrt-turboacc-reheal.ts');
let cmd_cnt_before = length(commands);
let rh_err = reheal_proxy_forward_rules('', []);
assert(rh_err.skipped_nft_error == true && length(rh_err.healed) == 0);
assert(length(commands) == cmd_cnt_before);

// 4. Expanded bypass_targets formats + dscp:be -> cs0 + strict validation
let bp = parse_bypass_targets('240e::/32, AA:BB:CC:DD:EE:01, dscp:be, dscp:ef, iface:wg0', false);
assert(bp.ok == true);
let joined = join('\n', bp.rules);
assert(index(joined, 'meta l4proto { tcp, udp } ip6 saddr 240e::/32 counter accept') >= 0);
assert(index(joined, 'meta l4proto { tcp, udp } ether saddr aa:bb:cc:dd:ee:01 counter accept') >= 0);
assert(index(joined, 'meta l4proto { tcp, udp } ip dscp cs0 counter accept') >= 0);
assert(index(joined, 'meta l4proto { tcp, udp } ip6 dscp ef counter accept') >= 0);
assert(index(joined, 'meta l4proto { tcp, udp } iifname "wg0" counter accept') >= 0);
assert(index(joined, 'meta l4proto { tcp, udp } oifname "wg0" counter accept') >= 0);
assert(parse_bypass_targets('240e:::1', false).ok == false);
assert(parse_bypass_targets('1:2:3:4:5:6:7:8:9', false).ok == false);
assert(parse_bypass_targets('dscp:99', false).ok == false);
assert(parse_bypass_targets('iface:bad;id', false).ok == false);

// 5. Template-aware placement: upstream ruleset.uc -> ruleset-post with meta l4proto { tcp, udp }
let caps_up = fw4_caps();
assert(caps_up.chain_pre_before_offload == false);
sync_proxy_bypass_include(true, '192.168.1.50', caps_up);
let rp = read_raw('/usr/share/nftables.d/ruleset-post/90-zwrt-turboacc-proxy-bypass.nft');
assert(rp != null && index(rp, 'meta l4proto { tcp, udp } ct mark != 0 counter accept') >= 0);
assert(index(rp, 'ip saddr 192.168.1.50') < index(rp, 'ct mark != 0'), 'custom rules inserted before proxy marks so final nft order puts proxy marks first');
assert(!has_path('/usr/share/nftables.d/chain-pre/forward/90-zwrt-turboacc-proxy-bypass.nft'));

// Custom fw4 template where chain-prepend precedes flow offload @ft -> chain-pre/forward bare rules & legacy cleanup
write_text('/usr/share/firewall4/templates/ruleset.uc',
	"chain forward {\n" +
	"  {% fw4.includes('chain-prepend', 'forward') %}\n" +
	"  meta l4proto { tcp, udp } flow offload @ft;\n" +
	"  ct state established,related accept\n" +
	"}\n");
let caps_cp = fw4_caps();
assert(caps_cp.chain_pre_before_offload == true);
sync_proxy_bypass_include(true, '192.168.1.50', caps_cp);
let cp = read_raw('/usr/share/nftables.d/chain-pre/forward/90-zwrt-turboacc-proxy-bypass.nft');
assert(cp != null && index(cp, 'insert rule') < 0 && index(cp, 'ct state established,related meta l4proto { tcp, udp } ct mark != 0 counter accept') >= 0);
assert(!has_path('/usr/share/nftables.d/ruleset-post/90-zwrt-turboacc-proxy-bypass.nft'));

print('v180 features verified\n');
''')
            self.assertIn("v180 features verified", out)


if __name__ == "__main__":
    unittest.main()
