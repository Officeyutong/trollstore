TARGET := iphone:clang:16.5:14.0
ARCHS = arm64

ifdef TROLLSTORE_LITE
HELPER_NAME = trollstorehelper_lite
else
HELPER_NAME = trollstorehelper
endif

include $(THEOS)/makefiles/common.mk

TOOL_NAME = $(HELPER_NAME)

$(HELPER_NAME)_FILES = $(wildcard *.m) $(wildcard ../Shared/*.m) $(wildcard ../ChOma/src/*.c) ct261_sign.c version_stub.c

ifndef TROLLSTORE_LITE
$(HELPER_NAME)_FILES += ../Exploits/fastPathSign/src/coretrust_bug.c ../Exploits/fastPathSign/src/codesign.m
$(HELPER_NAME)_CODESIGN_FLAGS =
$(HELPER_NAME)_LDFLAGS = -L../ChOma/external/ios -lcrypto -L$(THEOS)/sdks/iPhoneOS16.5.sdk/usr/lib
else
$(HELPER_NAME)_CODESIGN_FLAGS = -Sentitlements.plist
endif
 
$(HELPER_NAME)_CFLAGS = -fobjc-arc -I../Shared -I../ChOma/src -I../Exploits/fastPathSign/src -I../ct261_include -I.

$(HELPER_NAME)_INSTALL_PATH = /usr/local/bin
$(HELPER_NAME)_LIBRARIES = archive
$(HELPER_NAME)_FRAMEWORKS = CoreTelephony
$(HELPER_NAME)_PRIVATE_FRAMEWORKS = SpringBoardServices BackBoardServices MobileContainerManager FrontBoardServices RunningBoardServices

ifdef TROLLSTORE_LITE
$(HELPER_NAME)_CFLAGS += -DTROLLSTORE_LITE -DDISABLE_SIGNING=1
endif

include $(THEOS_MAKE_PATH)/tool.mk
