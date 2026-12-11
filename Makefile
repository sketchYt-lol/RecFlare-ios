TARGET := iphone:clang:latest:14.0
ARCHS := arm64
THEOS_PACKAGE_SCHEME := rootless

INSTALL_TARGET_PROCESSES = RecRoom

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = RecFlareRedirect

RecFlareRedirect_FILES = Tweak.xm
RecFlareRedirect_CFLAGS = -fobjc-arc -Wall
RecFlareRedirect_FRAMEWORKS = Foundation

include $(THEOS_MAKE_PATH)/tweak.mk
