# SPDX-License-Identifier: GPL-3.0-only
# luci-app-zwrt-turboacc —— ZWRT 网络加速中心（基于 Arthur97172/luci-app-turboacc 深度适配 ImmortalWrt 上游）
#
# 全架构自包含包（PKGARCH:=all，不依赖 luci.mk），原生适配 ImmortalWrt firewall4 / nftables：
# Flow Offloading（含 nftables flags offload 实态核验）、MediaTek WED 启动参数持久化、
# Full-Cone NAT（自动适配 fw4 bool/int 差异）、TCP BBR 自动加载、多核 Packet Steering / RFS、
# 透明代理（OpenClash / Open-Box / sing-box / HomeProxy / PassWall / Nikki）与 SQM 实时冲突体检。

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-zwrt-turboacc
PKG_VERSION:=1.4.0
PKG_RELEASE:=1

PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=AA9skillz-BN

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=ZWRT TurboACC 网络加速中心
  DEPENDS:=+luci-base +firewall4 +nftables-json +ucode +ucode-mod-fs +ucode-mod-uci +rpcd-mod-ucode
  CONFLICTS:=luci-app-turboacc
  PKGARCH:=all
endef

define Package/$(PKG_NAME)/description
  ZWRT 全架构通用网络加速中心（基于 Arthur97172/luci-app-turboacc 面向 ImmortalWrt 上游重构）：
  支持 firewall4 软/硬件流分载真实状态核验（nftables flowtable flags offload）、Shortcut-FE、
  MediaTek HNAT / WED 持久化、QCA NSS ECM、Full-Cone NAT（自动兼容 fw4 bool/int 架构）、
  TCP BBR 拥塞控制自动加载、多核 Packet Steering / RFS，以及透明代理与 SQM 冲突体检。
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/conffiles
/etc/config/turboacc
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/turboacc \
		$(1)/etc/config/turboacc

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/turboacc \
		$(1)/etc/init.d/turboacc

	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./root/etc/uci-defaults/90-zwrt-turboacc \
		$(1)/etc/uci-defaults/90-zwrt-turboacc

	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DATA) ./root/etc/hotplug.d/iface/91-zwrt-turboacc-ft \
		$(1)/etc/hotplug.d/iface/91-zwrt-turboacc-ft

	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./root/lib/upgrade/keep.d/luci-app-zwrt-turboacc \
		$(1)/lib/upgrade/keep.d/luci-app-zwrt-turboacc

	$(INSTALL_DIR) $(1)/usr/share/ucode/zwrt_turboacc
	$(INSTALL_DATA) ./root/usr/share/ucode/zwrt_turboacc/core.uc \
		$(1)/usr/share/ucode/zwrt_turboacc/core.uc
	$(INSTALL_BIN) ./root/usr/share/ucode/zwrt_turboacc/main.uc \
		$(1)/usr/share/ucode/zwrt_turboacc/main.uc

	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-zwrt-turboacc.json \
		$(1)/usr/share/luci/menu.d/luci-app-zwrt-turboacc.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-zwrt-turboacc.json \
		$(1)/usr/share/rpcd/acl.d/luci-app-zwrt-turboacc.json

	$(INSTALL_DIR) $(1)/usr/share/rpcd/ucode
	$(INSTALL_DATA) ./root/usr/share/rpcd/ucode/zwrt-turboacc.uc \
		$(1)/usr/share/rpcd/ucode/zwrt-turboacc.uc

	$(INSTALL_DIR) $(1)/usr/share/ucitrack
	$(INSTALL_DATA) ./root/usr/share/ucitrack/luci-app-zwrt-turboacc.json \
		$(1)/usr/share/ucitrack/luci-app-zwrt-turboacc.json

	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/zwrt-turboacc
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zwrt-turboacc/overview.js \
		$(1)/www/luci-static/resources/view/zwrt-turboacc/overview.js
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/zwrt-turboacc/overview.css \
		$(1)/www/luci-static/resources/view/zwrt-turboacc/overview.css
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/uci-defaults/90-zwrt-turboacc ]; then
	/etc/uci-defaults/90-zwrt-turboacc >/dev/null 2>&1 || true
fi
exit 0
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
