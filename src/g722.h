/*
 * SpanDSP - a series of DSP components for telephony
 *
 * g722.h - The ITU G.722 codec.
 *
 * Written by Steve Underwood <steveu@coppice.org>
 *
 * Copyright (C) 2005 Steve Underwood
 *
 * Despite my general liking of the GPL, I place my own contributions
 * to this code in the public domain for the benefit of all mankind -
 * even the slimy ones who might try to proprietize my work and use it
 * to my detriment.
 *
 * Based on a single channel G.722 codec which is:
 ***** Copyright (c) CMU 1993 *****
 * Computer Science, Speech Group
 * Chengxiang Lu and Alex Hauptmann
 *
 * $Id: g722.h,v 1.1 2012/08/07 11:33:45 sobomax Exp $
 */

/*! \file */

#pragma once

#ifdef __cplusplus
extern "C" {
#endif

enum {
    G722_DEFAULT = 0x0000,
    G722_SAMPLE_RATE_8000 = 0x0001,
    G722_PACKED = 0x0002
};

#ifdef __cplusplus
}
#endif
