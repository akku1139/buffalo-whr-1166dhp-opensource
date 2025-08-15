/*
 *	Handle incoming frames
 *	Linux ethernet bridge
 *
 *	Authors:
 *	Lennert Buytenhek		<buytenh@gnu.org>
 *
 *	This program is free software; you can redistribute it and/or
 *	modify it under the terms of the GNU General Public License
 *	as published by the Free Software Foundation; either version
 *	2 of the License, or (at your option) any later version.
 */

#include <linux/slab.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/netfilter_bridge.h>
#include "br_private.h"
#include <linux/tcp.h>
#include <linux/ip.h>
#include <net/ip.h>
#include <linux/inetdevice.h>

// +++ Gemtek
#define		_GTK_Specific_Ctrl_For_Bridge_
extern int ipv6_passthru_init;
extern int ipv6_passthru_enable;
#ifdef		_GTK_Specific_Ctrl_For_Bridge_
extern int lan_wlan_ac_flag;
#endif		/* end of _GTK_Specific_Ctrl_For_Bridge_ */
// --- Gemtek

// +++ Gemtek
#ifdef BLOCK_WLAN_FW
extern unsigned char *wlan_access_ssid1;
extern unsigned char *wlan_access_ssid2;
extern unsigned char *wlan_access_ssid1_5g;
extern unsigned char *wlan_access_ssid2_5g;
#endif
// --- Gemtek

/* Bridge group multicast address 802.1d (pg 51). */
const u8 br_group_address[ETH_ALEN] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 };

static int br_pass_frame_up(struct sk_buff *skb)
{
	struct net_device *indev, *brdev = BR_INPUT_SKB_CB(skb)->brdev;
	struct net_bridge *br = netdev_priv(brdev);
	struct br_cpu_netstats *brstats = this_cpu_ptr(br->stats);

	u64_stats_update_begin(&brstats->syncp);
	brstats->rx_packets++;
	brstats->rx_bytes += skb->len;
	u64_stats_update_end(&brstats->syncp);

	indev = skb->dev;
	skb->dev = brdev;

	return NF_HOOK(NFPROTO_BRIDGE, NF_BR_LOCAL_IN, skb, indev, NULL,
		       netif_receive_skb);
}

/* note: already called with rcu_read_lock */
int br_handle_frame_finish(struct sk_buff *skb)
{
	const unsigned char *dest = eth_hdr(skb)->h_dest;
	struct net_bridge_port *p = br_port_get_rcu(skb->dev);
	struct net_bridge *br;
	struct net_bridge_fdb_entry *dst;
	struct net_bridge_mdb_entry *mdst;
	struct sk_buff *skb2;
	struct net_device *br0_dev;
  struct in_device *br0_in_dev;
  struct net *net;
	struct tcphdr _hdr, *th;
	char br0addr[16]={0}, daddr[16]={0};
	unsigned char *access_mac;
	char buf[64]={0};

	if (!p || p->state == BR_STATE_DISABLED)
		goto drop;

	/* insert into forwarding database after filtering to avoid spoofing */
	br = p->br;
	br_fdb_update(br, p, eth_hdr(skb)->h_source);

// +++ Gemtek
	if (skb->protocol == htons(ETH_P_IPV6))
	{
		// +++ Gemtek --- when bridge mode, Win 7 (Vista) PC with IPv6 connecting with 
		// ra0 SSID (more than one SSID enabled) vs wired side IPv6 router will have problem
		if (ipv6_passthru_init && ipv6_passthru_enable)
		{
			br_flood_forward(br, skb, 0);
			goto out;
		}	
	}
// --- Gemtek

	if (is_multicast_ether_addr(dest) &&
	    br_multicast_rcv(br, p, skb))
		goto drop;

	if (p->state == BR_STATE_LEARNING)
		goto drop;

	BR_INPUT_SKB_CB(skb)->brdev = br->dev;

	/* The packet skb2 goes to the local host (NULL to skip). */
	skb2 = NULL;

	if (br->dev->flags & IFF_PROMISC)
		skb2 = skb;

	dst = NULL;

	if (is_multicast_ether_addr(dest)) {
		mdst = br_mdb_get(br, skb);
		if (mdst || BR_INPUT_SKB_CB_MROUTERS_ONLY(skb)) {
			if ((mdst && !hlist_unhashed(&mdst->mglist)) ||
			    br_multicast_is_router(br))
				skb2 = skb;
			br_multicast_forward(mdst, skb, skb2);
			skb = NULL;
			if (!skb2)
				goto out;
		} else
			skb2 = skb;

		br->dev->stats.multicast++;
	} else if ((dst = __br_fdb_get(br, dest)) && dst->is_local) {
		skb2 = skb;
		/* Do not forward the packet since it's local. */
		skb = NULL;
		
		// +++ 2015/3/9 Gemtek-> Wlan can not access login page when isolation is enabled.
		#ifdef BLOCK_WLAN_FW
		if(skb2){
			if(!wlan_access_ssid1 && !strcmp(skb2->dev->name,"ra0")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}			
			}
			else if(!wlan_access_ssid2 && !strcmp(skb2->dev->name,"ra1")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
			else if(!wlan_access_ssid1_5g && !strcmp(skb2->dev->name,"rai0")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
			else if(!wlan_access_ssid2_5g && !strcmp(skb2->dev->name,"rai1")){
				th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
				if(th && th->syn && th->dest && (htons(th->dest) == 80)){
					memset(br0addr,0,sizeof(br0addr));
					memset(daddr,0,sizeof(daddr));
					br0_dev = dev_get_by_name(&init_net,"br0");
					br0_in_dev = in_dev_get(br0_dev);
					sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
					sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
					if(!strcmp(br0addr,daddr)){
						goto drop;
					}
				}				
			}
		}
		#endif
		// --- Gemtek
		#ifdef		_GTK_Specific_Ctrl_For_Bridge_
		if (lan_wlan_ac_flag != 3) // block access from acpli0 or apclii0
		{
			if(skb2)
		  {
		  	if(!strcmp(skb2->dev->name,"apcli0") || !strcmp(skb2->dev->name,"apclii0"))
				{
		      th = skb_header_pointer(skb2, ip_hdrlen(skb2), sizeof(_hdr), &_hdr);
		      if(th)
			    {
			      if(th->syn)
			      {
			  	    if(th->dest)
			  	    {
			  	    	if(htons(th->dest) == 80)
                {
                	memset(br0addr,0,sizeof(br0addr));
                	memset(daddr,0,sizeof(daddr));
                	br0_dev = dev_get_by_name(&init_net,"br0");
                  br0_in_dev = in_dev_get(br0_dev);
                  sprintf(br0addr,"%pI4",&br0_in_dev->ifa_list->ifa_address);
                  sprintf(daddr,"%pI4",&ip_hdr(skb2)->daddr);
                  if(!strcmp(br0addr,daddr))
                  {
                    access_mac = eth_hdr(skb2)->h_source;
                    sprintf(buf,"GTKApcliAccessMac:%02x:%02x:%02x:%02x:%02x:%02x\n",access_mac[0],access_mac[1],access_mac[2],access_mac[3],access_mac[4],access_mac[5]);
                    printk(buf);
                  }
				        }
				      }
				    }
				  }
			  }
		  }
		}
		#endif
	}

	if (skb) {
		if (dst)
			br_forward(dst->dst, skb, skb2);
		else
			br_flood_forward(br, skb, skb2);
	}

	if (skb2)
		return br_pass_frame_up(skb2);

out:
	return 0;
drop:
	kfree_skb(skb);
	goto out;
}

/* note: already called with rcu_read_lock */
static int br_handle_local_finish(struct sk_buff *skb)
{
	struct net_bridge_port *p = br_port_get_rcu(skb->dev);

	br_fdb_update(p->br, p, eth_hdr(skb)->h_source);
	return 0;	 /* process further */
}

/* Does address match the link local multicast address.
 * 01:80:c2:00:00:0X
 */
static inline int is_link_local(const unsigned char *dest)
{
	__be16 *a = (__be16 *)dest;
	static const __be16 *b = (const __be16 *)br_group_address;
	static const __be16 m = cpu_to_be16(0xfff0);

	return ((a[0] ^ b[0]) | (a[1] ^ b[1]) | ((a[2] ^ b[2]) & m)) == 0;
}

/*
 * Return NULL if skb is handled
 * note: already called with rcu_read_lock
 */
struct sk_buff *br_handle_frame(struct sk_buff *skb)
{
	struct net_bridge_port *p;
	const unsigned char *dest = eth_hdr(skb)->h_dest;
	int (*rhook)(struct sk_buff *skb);

	if (skb->pkt_type == PACKET_LOOPBACK)
		return skb;

	if (!is_valid_ether_addr(eth_hdr(skb)->h_source))
		goto drop;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		return NULL;

	p = br_port_get_rcu(skb->dev);

	if (unlikely(is_link_local(dest))) {
		/* Pause frames shouldn't be passed up by driver anyway */
		if (skb->protocol == htons(ETH_P_PAUSE))
			goto drop;

		/* If STP is turned off, then forward */
		if (p->br->stp_enabled == BR_NO_STP && dest[5] == 0)
			goto forward;

		if (NF_HOOK(NFPROTO_BRIDGE, NF_BR_LOCAL_IN, skb, skb->dev,
			    NULL, br_handle_local_finish))
			return NULL;	/* frame consumed by filter */
		else
			return skb;	/* continue processing */
	}

forward:
	switch (p->state) {
	case BR_STATE_FORWARDING:
		rhook = rcu_dereference(br_should_route_hook);
		if (rhook != NULL) {
			if (rhook(skb))
				return skb;
			dest = eth_hdr(skb)->h_dest;
		}
		/* fall through */
	case BR_STATE_LEARNING:
		if (!compare_ether_addr(p->br->dev->dev_addr, dest))
			skb->pkt_type = PACKET_HOST;

		NF_HOOK(NFPROTO_BRIDGE, NF_BR_PRE_ROUTING, skb, skb->dev, NULL,
			br_handle_frame_finish);
		break;
	default:
drop:
		kfree_skb(skb);
	}
	return NULL;
}
