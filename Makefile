# LamparaPS3 - contenedor hldtux/ps3dev:latest (PSL1GHT + polarssl)
# Uso:  make pkg      -> genera LamparaPS3.pkg
#       make clean

TITLE     := Prender Lampara
APPID     := LAMP00001
CONTENTID := UP0001-$(APPID)_00-0000000000000000
TARGET    := LamparaPS3
PKGFILES  := release

PS3DEV    ?= /usr/local/ps3dev
PSL1GHT   ?= $(PS3DEV)/psl1ght

CC        := powerpc64-ps3-elf-gcc
CFLAGS    := -O2 -Wall -mcpu=cell -Iinclude \
             -I$(PSL1GHT)/ppu/include -I$(PS3DEV)/ppu/include -I$(PS3DEV)/portlibs/ppu/include
LDFLAGS   := -L$(PSL1GHT)/ppu/lib -L$(PS3DEV)/ppu/lib -L$(PS3DEV)/portlibs/ppu/lib
LIBS      := -lpolarssl -lnet -lsysutil -lio -lsysmodule -lc -lgcc

# Herramientas de empaquetado de PSL1GHT (se buscan una sola vez)
SFO_TOOL  := $(firstword $(wildcard $(PSL1GHT)/bin/sfo.py $(PS3DEV)/bin/sfo.py))
PKG_TOOL  := $(firstword $(wildcard $(PSL1GHT)/bin/pkg.py $(PS3DEV)/bin/pkg.py))
SFO_XML   := $(firstword $(wildcard $(PSL1GHT)/bin/sfo.xml $(PS3DEV)/bin/sfo.xml))

.PHONY: pkg clean

pkg: $(TARGET).pkg

$(TARGET).elf: source/main.c include/config.h
	$(CC) $(CFLAGS) source/main.c -o $@ $(LDFLAGS) $(LIBS)

$(TARGET).pkg: $(TARGET).elf
	@test -n "$(SFO_TOOL)" -a -n "$(PKG_TOOL)" -a -n "$(SFO_XML)" || \
	  { echo "ERROR: no encuentro sfo.py / pkg.py / sfo.xml bajo $(PS3DEV)"; exit 1; }
	rm -rf $(PKGFILES)
	mkdir -p $(PKGFILES)/USRDIR
	cp lamp_off.png $(PKGFILES)/ICON0.PNG
	cp lamp_on.png  $(PKGFILES)/USRDIR/lamp_on.png
	cp lamp_off.png $(PKGFILES)/USRDIR/lamp_off.png
	make_self_npdrm $(TARGET).elf $(PKGFILES)/USRDIR/EBOOT.BIN $(CONTENTID)
	python3 $(SFO_TOOL) --title "$(TITLE)" --appid "$(APPID)" -f $(SFO_XML) $(PKGFILES)/PARAM.SFO
	python3 $(PKG_TOOL) --contentid $(CONTENTID) $(PKGFILES)/ $@
	@echo "OK -> $@"

clean:
	rm -rf $(TARGET).elf $(TARGET).pkg $(PKGFILES)
