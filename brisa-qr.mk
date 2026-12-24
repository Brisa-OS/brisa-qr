################################################################################
# brisa-qr — Brisa QR (C12, docs/28): QR code grande na tela para texto, link e Wi-Fi salvo (libqrencode).
# 0.1 21/12/2026. qr-teste: teste automático no tablet (uinput; confere módulos e pixels; /tmp/qr-teste.txt). App da loja.
################################################################################
BRISA_QR_VERSION = 0.2
BRISA_QR_SITE = $(BR2_EXTERNAL_AINOL_PATH)/package/brisa-qr/src
BRISA_QR_SITE_METHOD = local
BRISA_QR_LICENSE = GPL-3.0+
BRISA_QR_DEPENDENCIES = xlib_libX11 xlib_libXtst xlib_libXi cairo libqrencode openssl host-pkgconf
define BRISA_QR_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -Wno-format-truncation -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/qr $(@D)/qr.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo cairo-xlib x11 libqrencode libcrypto) -lm $(TARGET_LDFLAGS)
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -O2 -Wall -Wno-format-truncation -Wno-unused-function -I$(BR2_EXTERNAL_AINOL_PATH)/package/comum -o $(@D)/qr-teste $(@D)/qr-teste.c \
		$$($(PKG_CONFIG_HOST_BINARY) --cflags --libs cairo x11 xtst xi libqrencode libcrypto) -lm $(TARGET_LDFLAGS)
endef
define BRISA_QR_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/qr $(TARGET_DIR)/usr/bin/qr
	$(INSTALL) -D -m 0755 $(@D)/qr-teste $(TARGET_DIR)/usr/bin/qr-teste
	for f in $(BR2_EXTERNAL_AINOL_PATH)/package/brisa-qr/idiomas/*.txt; do \
		$(INSTALL) -D -m 0644 $$f $(TARGET_DIR)/usr/share/estacao/idiomas/$$(basename $$f .txt)/qr.txt || exit 1; \
	done
endef
$(eval $(generic-package))
