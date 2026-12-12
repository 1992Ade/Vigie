# Vigie iOS : un seul code source, deux paquets.
#   make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=roothide   (Dopamine-roothide, cible principale)
#   make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless   (Dopamine, palera1n)
TARGET := iphone:clang:latest:14.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = SpringBoard Vigie

ifeq ($(THEOS_PACKAGE_SCHEME),roothide)
export VIGIE_SCHEME_CFLAGS = -DVIGIE_ROOTHIDE=1
else
export VIGIE_SCHEME_CFLAGS =
endif

include $(THEOS)/makefiles/common.mk
SUBPROJECTS += daemon hooks app
include $(THEOS_MAKE_PATH)/aggregate.mk
