#!/usr/bin/ucode
'use strict';
// SPDX-License-Identifier: GPL-3.0-only
// ZWRT TurboACC CLI entry point (invoked by /etc/init.d/turboacc and uci-defaults)

import * as core from 'zwrt_turboacc.core';

let action = ARGV[0] || 'status';

if (action == 'apply') {
	core.apply(false);
	exit(0);
}
if (action == 'reload') {
	core.apply(true);
	exit(0);
}
if (action == 'stop') {
	core.stop();
	exit(0);
}
if (action == 'defaults') {
	core.defaults(false);
	exit(0);
}
if (action == 'detect') {
	print(sprintf('%.2J\n', core.detect()));
	exit(0);
}
if (action == 'status') {
	print(sprintf('%.2J\n', core.status()));
	exit(0);
}
if (action == 'summary') {
	print(sprintf('%.2J\n', core.build_summary()));
	exit(0);
}
if (action == 'sync_firewall') {
	print(sprintf('%.2J\n', core.sync_from_firewall()));
	exit(0);
}

warn('Usage: main.uc <apply|reload|stop|defaults|detect|status|summary|sync_firewall>\n');
exit(1);
