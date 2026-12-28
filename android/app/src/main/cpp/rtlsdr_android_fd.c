/*
 * Android USB-OTG file-descriptor wrapper for official osmocom/rtl-sdr (librtlsdr).
 * Includes librtlsdr.c directly so rtlsdr_open_fd() shares the exact baseband
 * initialization and tuner probing (E4000, R820T, R828D, FC0012, FC0013, FC2580).
 */
#include "librtlsdr.c"

int rtlsdr_open_fd(rtlsdr_dev_t **out_dev, int fd)
{
    int r;
    rtlsdr_dev_t *dev = NULL;
    uint8_t reg;

    if (!out_dev || fd < 0)
        return -1;

    dev = malloc(sizeof(rtlsdr_dev_t));
    if (NULL == dev)
        return -ENOMEM;

    memset(dev, 0, sizeof(rtlsdr_dev_t));
    memcpy(dev->fir, fir_default, sizeof(fir_default));

    /* On Android, UsbManager owns device discovery and hands us an open FD */
    libusb_set_option(NULL, LIBUSB_OPTION_NO_DEVICE_DISCOVERY);

    r = libusb_init(&dev->ctx);
    if (r < 0) {
        free(dev);
        return r;
    }

    dev->dev_lost = 1;

    r = libusb_wrap_sys_device(dev->ctx, (intptr_t)fd, &dev->devh);
    if (r < 0) {
        goto err;
    }

    if (libusb_kernel_driver_active(dev->devh, 0) == 1) {
        dev->driver_active = 1;
        libusb_detach_kernel_driver(dev->devh, 0);
    }

    r = libusb_claim_interface(dev->devh, 0);
    if (r < 0) {
        goto err;
    }

    dev->rtl_xtal = DEF_RTL_XTAL_FREQ;

    if (rtlsdr_write_reg(dev, USBB, USB_SYSCTL, 0x09, 1) < 0) {
        libusb_reset_device(dev->devh);
    }

    rtlsdr_init_baseband(dev);
    dev->dev_lost = 0;

    rtlsdr_get_usb_strings(dev, dev->manufact, dev->product, NULL);

    /* Probe tuners (identical to rtlsdr_open in osmocom/rtl-sdr v2.0.2) */
    rtlsdr_set_i2c_repeater(dev, 1);

    reg = rtlsdr_i2c_read_reg(dev, E4K_I2C_ADDR, E4K_CHECK_ADDR);
    if (reg == E4K_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_E4000;
        goto found;
    }

    reg = rtlsdr_i2c_read_reg(dev, FC0013_I2C_ADDR, FC0013_CHECK_ADDR);
    if (reg == FC0013_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_FC0013;
        goto found;
    }

    reg = rtlsdr_i2c_read_reg(dev, R820T_I2C_ADDR, R82XX_CHECK_ADDR);
    if (reg == R82XX_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_R820T;
        goto found;
    }

    reg = rtlsdr_i2c_read_reg(dev, R828D_I2C_ADDR, R82XX_CHECK_ADDR);
    if (reg == R82XX_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_R828D;
        goto found;
    }

    rtlsdr_set_gpio_output(dev, 4);
    rtlsdr_set_gpio_bit(dev, 4, 1);
    rtlsdr_set_gpio_bit(dev, 4, 0);

    reg = rtlsdr_i2c_read_reg(dev, FC2580_I2C_ADDR, FC2580_CHECK_ADDR);
    if ((reg & 0x7f) == FC2580_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_FC2580;
        goto found;
    }

    reg = rtlsdr_i2c_read_reg(dev, FC0012_I2C_ADDR, FC0012_CHECK_ADDR);
    if (reg == FC0012_CHECK_VAL) {
        dev->tuner_type = RTLSDR_TUNER_FC0012;
        rtlsdr_set_gpio_output(dev, 6);
        goto found;
    }

found:
    dev->tun_xtal = dev->rtl_xtal;
    dev->tuner = &tuners[dev->tuner_type];

    switch (dev->tuner_type) {
    case RTLSDR_TUNER_R828D:
        if (!(rtlsdr_check_dongle_model(dev, "RTLSDRBlog", "Blog V4"))) {
            dev->tun_xtal = R828D_XTAL_FREQ;
        }
        /* fall-through */
    case RTLSDR_TUNER_R820T:
        rtlsdr_demod_write_reg(dev, 1, 0xb1, 0x1a, 1);
        rtlsdr_demod_write_reg(dev, 0, 0x08, 0x4d, 1);
        rtlsdr_set_if_freq(dev, R82XX_IF_FREQ);
        rtlsdr_demod_write_reg(dev, 1, 0x15, 0x01, 1);
        break;
    case RTLSDR_TUNER_UNKNOWN:
        rtlsdr_set_direct_sampling(dev, 1);
        break;
    default:
        break;
    }

    if (dev->tuner->init)
        r = dev->tuner->init(dev);

    rtlsdr_set_i2c_repeater(dev, 0);

    *out_dev = dev;
    return 0;

err:
    if (dev) {
        if (dev->devh)
            libusb_close(dev->devh);
        if (dev->ctx)
            libusb_exit(dev->ctx);
        free(dev);
    }
    return r;
}

int rtlsdr_read_sync_timeout(rtlsdr_dev_t *dev, void *buf, int len, int *n_read, unsigned int timeout_ms)
{
    if (!dev || !dev->devh)
        return -1;
    int transferred = 0;
    int rc = libusb_bulk_transfer(dev->devh, 0x81, (unsigned char *)buf, len, &transferred, timeout_ms);
    if (n_read)
        *n_read = transferred;
    return rc;
}

int rtlsdr_set_nearest_gain(rtlsdr_dev_t *dev, int target_tenths_db)
{
    if (!dev)
        return -1;
    int count = rtlsdr_get_tuner_gains(dev, NULL);
    if (count <= 0 || count > 64)
        return rtlsdr_set_tuner_gain(dev, target_tenths_db);

    int gains[64];
    count = rtlsdr_get_tuner_gains(dev, gains);
    if (count <= 0)
        return rtlsdr_set_tuner_gain(dev, target_tenths_db);

    int best = gains[0];
    int best_diff = abs(gains[0] - target_tenths_db);
    for (int i = 1; i < count; i++) {
        int d = abs(gains[i] - target_tenths_db);
        if (d < best_diff) {
            best_diff = d;
            best = gains[i];
        }
    }
    return rtlsdr_set_tuner_gain(dev, best);
}
