// Accès au framework privé MobileWiFi par dlsym (aucune liaison statique : si un symbole manque
// sur une version d'iOS, la fonction correspondante est simplement désactivée).
// Entitlement requis : com.apple.wifi.manager-access (voir entitlements.plist).
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>

typedef struct __WiFiManager *WiFiManagerRef;
typedef struct __WiFiDevice *WiFiDeviceRef;
typedef struct __WiFiNetwork *WiFiNetworkRef;

static struct {
    WiFiManagerRef (*managerCreate)(CFAllocatorRef, int);
    CFArrayRef (*copyDevices)(WiFiManagerRef);
    WiFiNetworkRef (*copyCurrentNetwork)(WiFiDeviceRef);
    CFStringRef (*getSSID)(WiFiNetworkRef);
    CFTypeRef (*getProperty)(WiFiNetworkRef, CFStringRef);
    Boolean (*isWEP)(WiFiNetworkRef);
    Boolean (*isWPA)(WiFiNetworkRef);
    Boolean (*isEAP)(WiFiNetworkRef);
    void (*setPower)(WiFiManagerRef, Boolean);
    WiFiManagerRef manager;
} VGWiFi;

static inline void VGWiFiLoad(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    void *h = dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi", RTLD_LAZY);
    if (!h) return;
    VGWiFi.managerCreate = dlsym(h, "WiFiManagerClientCreate");
    VGWiFi.copyDevices = dlsym(h, "WiFiManagerClientCopyDevices");
    VGWiFi.copyCurrentNetwork = dlsym(h, "WiFiDeviceClientCopyCurrentNetwork");
    VGWiFi.getSSID = dlsym(h, "WiFiNetworkGetSSID");
    VGWiFi.getProperty = dlsym(h, "WiFiNetworkGetProperty");
    VGWiFi.isWEP = dlsym(h, "WiFiNetworkIsWEP");
    VGWiFi.isWPA = dlsym(h, "WiFiNetworkIsWPA");
    VGWiFi.isEAP = dlsym(h, "WiFiNetworkIsEAP");
    VGWiFi.setPower = dlsym(h, "WiFiManagerClientSetPower");
    if (VGWiFi.managerCreate) VGWiFi.manager = VGWiFi.managerCreate(kCFAllocatorDefault, 0);
}

/** Réseau Wi-Fi courant (à libérer avec CFRelease), ou NULL. */
static inline WiFiNetworkRef VGWiFiCopyCurrentNetwork(void) {
    VGWiFiLoad();
    if (!VGWiFi.manager || !VGWiFi.copyDevices || !VGWiFi.copyCurrentNetwork || !VGWiFi.getSSID || !VGWiFi.getProperty) return NULL;
    CFArrayRef devs = VGWiFi.copyDevices(VGWiFi.manager);
    if (!devs) return NULL;
    WiFiNetworkRef net = NULL;
    if (CFArrayGetCount(devs) > 0)
        net = VGWiFi.copyCurrentNetwork((WiFiDeviceRef)CFArrayGetValueAtIndex(devs, 0));
    CFRelease(devs);
    return net;
}
