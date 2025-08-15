/* $Id: upnpdescstrings.h,v 1.5 2007/02/09 10:12:52 nanard Exp $ */
/* miniupnp project
 * http://miniupnp.free.fr/ or http://miniupnp.tuxfamily.org/
 * (c) 2006 Thomas Bernard
 * This software is subject to the coditions detailed in
 * the LICENCE file provided within the distribution */
#ifndef __UPNPDESCSTRINGS_H__
#define __UPNPDESCSTRINGS_H__

#include "config.h"

/* strings used in the root device xml description */
#define ROOTDEV_FRIENDLYNAME		OS_NAME
#define ROOTDEV_MANUFACTURER		OS_NAMES
#define ROOTDEV_MANUFACTURERURL		OS_URL
#define ROOTDEV_MODELNAME			OS_NAMEM
#define ROOTDEV_MODELDESCRIPTION	OS_NAMED
#define ROOTDEV_MODELURL			OS_URL

#define WANDEV_FRIENDLYNAME			"WANDevice"
#define WANDEV_MANUFACTURER			"BUFFALO INC."
#define WANDEV_MANUFACTURERURL		"http://www.buffalotech.com/"
#ifdef A_BAND
#define WANDEV_MODELNAME			"WHR-1166DHP"
#define WANDEV_MODELDESCRIPTION		"BUFFALO WHR-1166DHP 802.11n Router"
#define WANCDEV_MODELNAME			"WHR-1166DHP"
#define WANCDEV_MODELDESCRIPTION	"BUFFALO WHR-1166DHP 802.11n Router"
#else
#define WANDEV_MODELNAME			"WHR-300HP2"
#define WANDEV_MODELDESCRIPTION		"BUFFALO WHR-300HP2 802.11n Router"
#define WANCDEV_MODELNAME			"WHR-300HP2"
#define WANCDEV_MODELDESCRIPTION	"BUFFALO WHR-300HP2 802.11n Router"
#endif
#define WANDEV_MODELNUMBER			UPNP_VERSION
#define WANDEV_MODELURL				"http://www.buffalotech.com/"
#define WANDEV_UPC					"11111111"
#define WANCDEV_FRIENDLYNAME		"WANConnectionDevice"
#define WANCDEV_MANUFACTURER		WANDEV_MANUFACTURER
#define WANCDEV_MANUFACTURERURL		WANDEV_MANUFACTURERURL
#define WANCDEV_MODELNUMBER			UPNP_VERSION
#define WANCDEV_MODELURL			"http://www.buffalotech.com/"
#define WANCDEV_UPC					"22222222"
#endif

