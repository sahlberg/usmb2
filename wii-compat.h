/* -*-  mode:c; tab-width:8; c-basic-offset:8; indent-tabs-mode:nil;  -*- */
#ifndef WII_COMPAT_H
#define WII_COMPAT_H

#include <stdint.h>

/* Broadway is big-endian. newlib has <sys/endian.h>, not glibc's <endian.h>,
 * and these macros swap. */
#include <sys/endian.h>

/* usmb2_open() only tests this bit. newlib does not define it. */
#ifndef O_DIRECTORY
#define O_DIRECTORY 0x100000
#endif

#endif
