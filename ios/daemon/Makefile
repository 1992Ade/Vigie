include $(THEOS)/makefiles/common.mk

TOOL_NAME = vigied
vigied_FILES = main.m Core.m Ioc.m Detectors.m Responder.m
vigied_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-error -Wno-unused-value $(VIGIE_SCHEME_CFLAGS)
vigied_FRAMEWORKS = Foundation CoreFoundation
vigied_CODESIGN_FLAGS = -Sentitlements.plist
vigied_INSTALL_PATH = /usr/libexec

include $(THEOS_MAKE_PATH)/tool.mk
