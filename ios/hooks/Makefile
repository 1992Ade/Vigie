include $(THEOS)/makefiles/common.mk

TWEAK_NAME = VigieHooks
VigieHooks_FILES = Tweak.x
VigieHooks_CFLAGS = -fobjc-arc -Wno-error $(VIGIE_SCHEME_CFLAGS)
# Surtout PAS UIKit : ce dylib est injecté dans des démons système où charger UIKit fait planter le démarrage.
VigieHooks_FRAMEWORKS = Foundation

include $(THEOS_MAKE_PATH)/tweak.mk
