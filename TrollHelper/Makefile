export EMBEDDED_ROOT_HELPER ?= 0
export LEGACY_CT_BUG ?= 0
export EMBED_TROLLSTORE_TAR ?= 0

TARGET := iphone:clang:16.5:14.0
INSTALL_TARGET_PROCESSES = TrollStorePersistenceHelper

ifdef CUSTOM_ARCHS
ARCHS = $(CUSTOM_ARCHS)
else
ARCHS = arm64
endif

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = TrollStorePersistenceHelper

TrollStorePersistenceHelper_FILES = $(wildcard *.m) $(wildcard ../Shared/*.m)
TrollStorePersistenceHelper_FRAMEWORKS = UIKit CoreGraphics CoreServices CoreTelephony
TrollStorePersistenceHelper_PRIVATE_FRAMEWORKS = Preferences MobileContainerManager
TrollStorePersistenceHelper_CFLAGS = -fobjc-arc -fno-modules -I../Shared -I../ct261_include -I../RootHelper

ifeq ($(LEGACY_CT_BUG),1)
TrollStorePersistenceHelper_CODESIGN_FLAGS =
TrollStorePersistenceHelper_CFLAGS += -DLEGACY_CT_BUG=1
else
TrollStorePersistenceHelper_CODESIGN_FLAGS =
endif

ifeq ($(EMBEDDED_ROOT_HELPER),1)
TrollStorePersistenceHelper_CFLAGS += -DEMBEDDED_ROOT_HELPER=1
TrollStorePersistenceHelper_FILES += $(wildcard ../RootHelper/*.m) ../RootHelper/ct261_sign.c ../RootHelper/version_stub.c $(wildcard ../ChOma/src/*.c) ../Exploits/fastPathSign/src/coretrust_bug.c ../Exploits/fastPathSign/src/codesign.m
TrollStorePersistenceHelper_LIBRARIES += archive
TrollStorePersistenceHelper_PRIVATE_FRAMEWORKS += SpringBoardServices BackBoardServices FrontBoardServices RunningBoardServices MobileIcons
TrollStorePersistenceHelper_CFLAGS += -I../ChOma/src -I../Exploits/fastPathSign/src
TrollStorePersistenceHelper_LDFLAGS += -L../ChOma/external/ios -lcrypto -L$(THEOS)/sdks/iPhoneOS16.5.sdk/usr/lib
ifeq ($(EMBED_TROLLSTORE_TAR),1)
TrollStorePersistenceHelper_LDFLAGS += -Wl,-sectcreate,__DATA,__trollstore_tar,$(THEOS_PROJECT_DIR)/Resources/TrollStore.tar
endif
endif

include $(THEOS_MAKE_PATH)/application.mk
