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
	/usr/local/ps3dev/bin/make_self_npdrm $(TARGET).elf $(PKGFILES)/USRDIR/EBOOT.BIN $(CONTENTID)
	/usr/local/ps3dev/bin/sfo --title "$(TITLE)" --appid "$(APPID)" -f /usr/local/ps3dev/bin/sfo.xml $(PKGFILES)/PARAM.SFO
	/usr/local/ps3dev/bin/pkg --contentid $(CONTENTID) $(PKGFILES)/ $(TARGET).pkg

