TITLE		:= Prender Lampara
APPID		:= LAMP00001
CONTENTID	:= UP0001-$(APPID)_00-0000000000000000
TARGET		:= LamparaPS3
PKGFILES	:= release

CC		:= powerpc64-ps3-elf-gcc
CFLAGS		:= -O2 -Wall -mcpu=cell -Iinclude -I/usr/local/ps3dev/psl1ght/ppu/include -I/usr/local/ps3dev/ppu/include -I/usr/local/ps3dev/portlibs/ppu/include
LDFLAGS		:= -L/usr/local/ps3dev/psl1ght/ppu/lib -L/usr/local/ps3dev/ppu/lib -L/usr/local/ps3dev/portlibs/ppu/lib
LIBS		:= -lpolarssl -lnet -lsysutil -lio -lsysmodule -lc -lgcc

pkg:
	$(CC) $(CFLAGS) source/main.c -o $(TARGET).elf $(LDFLAGS) $(LIBS)
	mkdir -p $(PKGFILES)/USRDIR
	cp lamp_off.png $(PKGFILES)/ICON0.PNG 2>/dev/null || true
	cp lamp_on.png $(PKGFILES)/USRDIR/lamp_on.png 2>/dev/null || true
	cp lamp_off.png $(PKGFILES)/USRDIR/lamp_off.png 2>/dev/null || true
	make_self_npdrm $(TARGET).elf $(PKGFILES)/USRDIR/EBOOT.BIN $(CONTENTID)
	@echo "Herramientas disponibles:" && ls /usr/local/ps3dev/bin/
	@SFO_BIN=$$(find /usr/local/ps3dev -type f \( -name "*sfo*" -o -name "*SFO*" \) | head -n 1); \
	SFO_XML=$$(find /usr/local/ps3dev -name "sfo.xml" | head -n 1); \
	PKG_BIN=$$(find /usr/local/ps3dev -type f \( -name "*pkg*" -o -name "*PKG*" \) | head -n 1); \
	echo "Usando SFO=$$SFO_BIN XML=$$SFO_XML PKG=$$PKG_BIN"; \
	$$SFO_BIN --title "$(TITLE)" --appid "$(APPID)" -f $$SFO_XML $(PKGFILES)/PARAM.SFO || $$SFO_BIN $(PKGFILES)/PARAM.SFO "$(TITLE)" "$(APPID)"; \
	$$PKG_BIN --contentid $(CONTENTID) $(PKGFILES)/ $(TARGET).pkg || $$PKG_BIN $(CONTENTID) $(PKGFILES)/ $(TARGET).pkg


