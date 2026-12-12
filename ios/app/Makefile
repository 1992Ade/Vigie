include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = Vigie
Vigie_FILES = main.m
Vigie_CFLAGS = -fobjc-arc -Wno-error $(VIGIE_SCHEME_CFLAGS)
Vigie_FRAMEWORKS = UIKit Foundation
Vigie_CODESIGN_FLAGS = -Sentitlements.plist
Vigie_RESOURCE_DIRS = Resources

include $(THEOS_MAKE_PATH)/application.mk
