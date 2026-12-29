#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

#ifdef HAVE_RTLSDR_ANDROID
#include "rtl-sdr.h"
extern int rtlsdr_open_fd(rtlsdr_dev_t **out_dev, int fd);
extern int rtlsdr_read_sync_timeout(rtlsdr_dev_t *dev, void *buf, int len, int *n_read, unsigned int timeout_ms);
extern int rtlsdr_set_nearest_gain(rtlsdr_dev_t *dev, int target_tenths_db);
#endif

JNIEXPORT jboolean JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeIsSupported(
        JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    return JNI_TRUE;
#else
    return JNI_FALSE;
#endif
}

JNIEXPORT jlong JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeOpenFd(
        JNIEnv *env, jclass clazz, jint fd) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = NULL;
    if (rtlsdr_open_fd(&dev, (int)fd) != 0 || !dev) {
        return 0L;
    }
    return (jlong)(intptr_t)dev;
#else
    (void)fd;
    return 0L;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeGetTunerType(
        JNIEnv *env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return 0;
    return (jint)rtlsdr_get_tuner_type(dev);
#else
    (void)handle;
    return 0;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetSampleRate(
        JNIEnv *env, jclass clazz, jlong handle, jint rateHz) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_sample_rate(dev, (uint32_t)rateHz);
#else
    (void)handle; (void)rateHz;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetFrequency(
        JNIEnv *env, jclass clazz, jlong handle, jint freqHz) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_center_freq(dev, (uint32_t)freqHz);
#else
    (void)handle; (void)freqHz;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetGainMode(
        JNIEnv *env, jclass clazz, jlong handle, jboolean manual) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_tuner_gain_mode(dev, manual ? 1 : 0);
#else
    (void)handle; (void)manual;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetGain(
        JNIEnv *env, jclass clazz, jlong handle, jint gainTenthsDb) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_nearest_gain(dev, (int)gainTenthsDb);
#else
    (void)handle; (void)gainTenthsDb;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeResetBuffer(
        JNIEnv *env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_reset_buffer(dev);
#else
    (void)handle;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeReadSync(
        JNIEnv *env, jclass clazz, jlong handle, jbyteArray buf, jint len) {
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev || !buf || len <= 0) return -1;
    jbyte *ptr = (*env)->GetByteArrayElements(env, buf, NULL);
    if (!ptr) return -1;
    int n_read = 0;
    int rc = rtlsdr_read_sync_timeout(dev, ptr, (int)len, &n_read, 250);
    (*env)->ReleaseByteArrayElements(env, buf, ptr, 0);
    if (n_read > 0) return (jint)n_read;
    return (rc == 0) ? 0 : (jint)rc;
#else
    (void)env; (void)handle; (void)buf; (void)len;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetFreqCorrection(
        JNIEnv *env, jclass clazz, jlong handle, jint ppm) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_freq_correction(dev, (int)ppm);
#else
    (void)handle; (void)ppm;
    return -1;
#endif
}

JNIEXPORT jint JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeSetTunerBandwidth(
        JNIEnv *env, jclass clazz, jlong handle, jint bwHz) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (!dev) return -1;
    return (jint)rtlsdr_set_tuner_bandwidth(dev, (uint32_t)bwHz);
#else
    (void)handle; (void)bwHz;
    return -1;
#endif
}

JNIEXPORT void JNICALL
Java_com_dedective_app_core_RtlSdrUsbSource_nativeClose(
        JNIEnv *env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
#ifdef HAVE_RTLSDR_ANDROID
    rtlsdr_dev_t *dev = (rtlsdr_dev_t *)(intptr_t)handle;
    if (dev) {
        rtlsdr_close(dev);
    }
#else
    (void)handle;
#endif
}
