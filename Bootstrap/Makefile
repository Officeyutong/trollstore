TARGET := iphone:clang:16.5:14.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = TrollStoreBootstrap

TrollStoreBootstrap_FILES = main.m LSPatcher.m TSHotdog.m Hotd0gShim.m worse_query.m
TrollStoreBootstrap_FRAMEWORKS = UIKit Foundation FileProvider
TrollStoreBootstrap_CFLAGS = -fobjc-arc -fno-modules -I. -Wno-error=arc-performSelector-leaks -Wno-error=deprecated-declarations -Wno-deprecated-declarations

include $(THEOS_MAKE_PATH)/application.mk
