TITLE		:= Prender Lampara
APPID		:= LAMP00001
CONTENTID	:= UP0001-$(APPID)_00-0000000000000000
PKGFILES	:= release
TARGET		:= LamparaPS3
BUILD		:= build
SOURCES		:= source
INCLUDES	:= include

CFLAGS		:= -g -O2 -Wall -m64 -mcpu=cell -I$(PSL1GHT)/ppu/include -I$(PORTLIBS)/ppu/include
LDFLAGS		:= -m64 -L$(PSL1GHT)/ppu/lib -L$(PORTLIBS)/ppu/lib
LIBS		:= -lpolarssl -lnet -lsysutil -lio -lsysmodule

include $(PSL1GHT)/ppu_rules

pkg: $(TARGET).self
	@mkdir -p $(PKGFILES)/USRDIR
	@cp lamp_off.png $(PKGFILES)/ICON0.PNG 2>/dev/null || true
	@cp lamp_on.png $(PKGFILES)/USRDIR/lamp_on.png 2>/dev/null || true
	@cp lamp_off.png $(PKGFILES)/USRDIR/lamp_off.png 2>/dev/null || true
	@$(FSELF) -n $(TARGET).elf $(PKGFILES)/USRDIR/EBOOT.BIN
	@$(SFO) --title "$(TITLE)" --appid "$(APPID)" -f $(SFOXML) $(PKGFILES)/PARAM.SFO
	@$(PKG) --contentid $(CONTENTID) $(PKGFILES)/ $(TARGET).pkg
