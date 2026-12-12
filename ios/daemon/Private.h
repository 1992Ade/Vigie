// API présentes dans les bibliothèques système d'iOS mais absentes des en-têtes publics du SDK.
#pragma once
#include <CoreFoundation/CoreFoundation.h>
#include <sys/param.h>

// libproc (libsystem_kernel)
#define PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN)
int proc_listallpids(void *buffer, int buffersize);
int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
int proc_name(int pid, void *buffer, uint32_t buffersize);

// CFUserNotification (CoreFoundation) : présent dans le SDK patché de Theos, sinon déclaré ici.
#if __has_include(<CoreFoundation/CFUserNotification.h>)
  #include <CoreFoundation/CFUserNotification.h>
#else
enum {
    kCFUserNotificationStopAlertLevel = 0,
    kCFUserNotificationNoteAlertLevel = 1,
    kCFUserNotificationCautionAlertLevel = 2,
    kCFUserNotificationPlainAlertLevel = 3,
};
SInt32 CFUserNotificationDisplayNotice(CFTimeInterval timeout, CFOptionFlags flags, CFURLRef iconURL,
                                       CFURLRef soundURL, CFURLRef localizationURL, CFStringRef alertHeader,
                                       CFStringRef alertMessage, CFStringRef defaultButtonTitle);
#endif
