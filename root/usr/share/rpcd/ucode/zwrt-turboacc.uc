'use strict';
// SPDX-License-Identifier: GPL-3.0-only
// Native ubus rpcd backend for ZWRT TurboACC (exposes luci.zwrt_turboacc + backward-compat luci.turboacc)

import * as core from 'zwrt_turboacc.core';

return {
	'luci.zwrt_turboacc': {
		summary: {
			call: function() {
				return core.build_summary();
			}
		},
		getSystemFeatures: {
			call: function() {
				return core.detect();
			}
		},
		getStatus: {
			call: function() {
				return core.status();
			}
		},
		bufferbloat_test: {
			args: { host: '' },
			call: function(req) {
				return core.run_bufferbloat_test(req.args.host ?? '');
			}
		},
		tune_conntrack: {
			call: function() {
				return core.apply_high_conn_tuning();
			}
		},
		apply_config: {
			args: { config: {} },
			call: function(req) {
				return core.validate_and_apply_config(req.args.config);
			}
		},
		apply_preset: {
			args: { preset: '' },
			call: function(req) {
				return core.apply_preset_by_id(req.args.preset ?? '');
			}
		},
		reload_rules: {
			call: function() {
				let res = core.apply(true);
				return {
					ok: true,
					wed_reboot_required: res.wed_reboot_required,
					summary: core.build_summary()
				};
			}
		},
		reset_defaults: {
			call: function() {
				core.defaults(true);
				let res = core.apply(true);
				return {
					ok: true,
					wed_reboot_required: res.wed_reboot_required,
					summary: core.build_summary()
				};
			}
		},
		sync_from_firewall: {
			call: function() {
				return core.sync_from_firewall();
			}
		}
	},
	'luci.turboacc': {
		getSystemFeatures: {
			call: function() {
				return core.detect();
			}
		},
		getStatus: {
			call: function() {
				return core.status();
			}
		}
	}
};
