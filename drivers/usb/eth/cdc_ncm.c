// SPDX-License-Identifier: GPL-2.0+
/*
 * CDC-NCM (USB Communications Device Class, Network Control Model) host driver.
 *
 * Written for the ASIX AX88179A, which only brings its Ethernet PHY up in its
 * CDC-NCM configuration (config 2) - the same path the Linux kernel uses via
 * drivers/net/usb/cdc_ncm.c. U-Boot's native asix88179 driver (config 1) cannot
 * link this particular dongle. This is a minimal NTB-16, single-datagram-per-NTB
 * implementation mirroring the Linux cdc_ncm bring-up sequence.
 *
 * The device is brought up *into* its NCM config by usb_prefer_cdc_ncm() in
 * common/usb.c (switching config after enumeration makes this dongle
 * re-enumerate); here we only enable the data interface, run the NCM control
 * handshake, and frame/deframe NTBs.
 */

#include <common.h>
#include <dm.h>
#include <log.h>
#include <usb.h>
#include <net.h>
#include <linux/delay.h>
#include "usb_ether.h"
#include <malloc.h>
#include <memalign.h>
#include <errno.h>
#include <asm/unaligned.h>

/* CDC class-specific requests (CDC 1.2 / NCM 1.0) */
#define CDC_SET_ETHERNET_PACKET_FILTER	0x43
#define CDC_GET_NTB_PARAMETERS		0x80
#define CDC_SET_NTB_INPUT_SIZE		0x86
#define CDC_SET_MAX_DATAGRAM_SIZE	0x88
#define CDC_NCM_MAX_DATAGRAM_SIZE	1514
/* How long to poll the status endpoint for the link-up notification. */
#define CDC_NCM_STATUS_POLL_MS		8000

/* CDC functional descriptors */
#define CDC_CS_INTERFACE		0x24
#define CDC_ETHERNET_FUNC_TYPE		0x0f

/* Ethernet packet filter bits */
#define CDC_PACKET_TYPE_DIRECTED	0x04
#define CDC_PACKET_TYPE_BROADCAST	0x08
#define CDC_PACKET_TYPE_ALL_MULTICAST	0x02

/* Interface classes / subclasses */
#define USB_CLASS_CDC_DATA		0x0a
#define CDC_SUBCLASS_NCM		0x0d

/* NTB-16 signatures */
#define NCM_NTH16_SIGN			0x484D434E	/* "NCMH" */
#define NCM_NDP16_SIGN			0x304D434E	/* "NCM0" */

#define NCM_RX_NTB_MAX			16384
#define NCM_TX_MAX			2048
#define CDC_CTL_TIMEOUT			1000
#define USB_BULK_SEND_TIMEOUT		5000

struct ncm_nth16 {
	__le32 dwSignature;
	__le16 wHeaderLength;
	__le16 wSequence;
	__le16 wBlockLength;
	__le16 wNdpIndex;
} __packed;

struct ncm_ndp16 {
	__le32 dwSignature;
	__le16 wLength;
	__le16 wNextNdpIndex;
} __packed;

struct ncm_dpe16 {
	__le16 wDatagramIndex;
	__le16 wDatagramLength;
} __packed;

struct cdc_ncm_private {
	struct ueth_data ueth;
	struct usb_device *udev;
	int ctrl_iface;		/* communication interface number */
	int data_iface;		/* data interface number */
	int imac;		/* iMACAddress string index */
	u16 ep_in_mps;		/* bulk IN  max packet size (data iface alt 1) */
	u16 ep_out_mps;		/* bulk OUT max packet size (data iface alt 1) */
	u16 ndp_out_div;	/* NTB OUT NDP/datagram divisor (wNdpOutDivisor) */
	u16 ndp_out_rem;	/* NTB OUT payload remainder (wNdpOutPayloadRemainder) */
	u16 ndp_out_align;	/* NTB OUT NDP alignment (wNdpOutAlignment) */
	u16 tx_seq;
	int ntb_off;		/* cursor over datagram-pointer entries in rxbuf */
	bool fwd_kicked;	/* status endpoint already serviced this session */
};

/*
 * Walk the raw descriptors of the NCM configuration to find the comm/data
 * interface numbers, the three endpoints, and the iMACAddress string index.
 */
static int cdc_ncm_parse(struct cdc_ncm_private *priv)
{
	struct usb_device *udev = priv->udev;
	int ncfg = udev->descriptor.bNumConfigurations;
	int idx, found = 0;

	priv->ctrl_iface = priv->data_iface = -1;
	priv->imac = 0;
	priv->ueth.ep_in = priv->ueth.ep_out = priv->ueth.ep_int = 0;

	for (idx = 0; idx < ncfg; idx++) {
		int total = usb_get_configuration_len(udev, idx);
		u8 *buf;
		int off, cur_class = 0;
		int has_ncm = 0;

		if (total < 0)
			continue;
		buf = malloc_cache_aligned(total);
		if (!buf)
			return -ENOMEM;
		if (usb_get_configuration_no(udev, idx, buf, total) < 0) {
			free(buf);
			continue;
		}

		for (off = 0; off + 2 <= total; off += buf[off]) {
			if (!buf[off])
				break;
			switch (buf[off + 1]) {
			case USB_DT_INTERFACE:
				cur_class = buf[off + 5];
				if (cur_class == USB_CLASS_COMM &&
				    buf[off + 6] == CDC_SUBCLASS_NCM) {
					priv->ctrl_iface = buf[off + 2];
					has_ncm = 1;
				} else if (cur_class == USB_CLASS_CDC_DATA) {
					priv->data_iface = buf[off + 2];
				}
				break;
			case CDC_CS_INTERFACE:
				if (buf[off + 2] == CDC_ETHERNET_FUNC_TYPE)
					priv->imac = buf[off + 3];
				break;
			case USB_DT_ENDPOINT: {
				u8 addr = buf[off + 2];
				u8 attr = buf[off + 3] & 0x03;
				u16 mps = get_unaligned_le16(buf + off + 4)
					  & 0x7ff;

				if (attr == USB_ENDPOINT_XFER_INT) {
					priv->ueth.ep_int = addr &
						USB_ENDPOINT_NUMBER_MASK;
					priv->ueth.irqinterval = buf[off + 6];
				} else if (attr == USB_ENDPOINT_XFER_BULK) {
					if (addr & USB_DIR_IN) {
						priv->ueth.ep_in = addr &
						    USB_ENDPOINT_NUMBER_MASK;
						priv->ep_in_mps = mps;
					} else {
						priv->ueth.ep_out = addr &
						    USB_ENDPOINT_NUMBER_MASK;
						priv->ep_out_mps = mps;
					}
				}
				break;
			}
			default:
				break;
			}
		}
		free(buf);

		if (has_ncm && priv->ueth.ep_in && priv->ueth.ep_out) {
			found = 1;
			break;
		}
		/* reset for next config */
		priv->ctrl_iface = priv->data_iface = -1;
		priv->imac = 0;
		priv->ueth.ep_in = priv->ueth.ep_out = priv->ueth.ep_int = 0;
	}

	if (!found) {
		printf("cdc_ncm: no NCM configuration found\n");
		return -ENODEV;
	}
	debug("cdc_ncm: ctrl=%d data=%d ep_in=%d ep_out=%d ep_int=%d imac=%d\n",
	      priv->ctrl_iface, priv->data_iface, priv->ueth.ep_in,
	      priv->ueth.ep_out, priv->ueth.ep_int, priv->imac);
	return 0;
}

static int cdc_ncm_ctrl(struct cdc_ncm_private *priv, u8 req, u16 val,
			 void *data, u16 len)
{
	return usb_control_msg(priv->udev, usb_sndctrlpipe(priv->udev, 0),
			       req, USB_TYPE_CLASS | USB_RECIP_INTERFACE,
			       val, priv->ctrl_iface, data, len,
			       CDC_CTL_TIMEOUT);
}


static int cdc_ncm_set_alt(struct cdc_ncm_private *priv, int alt)
{
	return usb_control_msg(priv->udev, usb_sndctrlpipe(priv->udev, 0),
			       USB_REQ_SET_INTERFACE, USB_RECIP_INTERFACE,
			       alt, priv->data_iface, NULL, 0, CDC_CTL_TIMEOUT);
}

/*
 * Bring up the CDC-NCM data path, mirroring Linux cdc_ncm_bind_common():
 *   set_interface(data,1) -> set_interface(data,0) -> NTB init (at alt0) ->
 *   pause -> set_interface(data,1).
 * The alt-setting TOGGLE forces a data-interface reset; the AX88179A's MAC
 * stays disabled (PHY links but no frames forwarded) without it. Per the NCM
 * spec GET_NTB_PARAMETERS / SET_NTB_INPUT_SIZE must be issued while the data
 * interface is in alt 0.
 */
static int cdc_ncm_setup(struct cdc_ncm_private *priv)
{
	struct usb_device *udev = priv->udev;
	__le32 in_size = cpu_to_le32(NCM_RX_NTB_MAX);
	int ret, i;

	/* alt1 (the dongle may still be mid-flap, so retry), then alt0. */
	for (i = 0; i < 5; i++) {
		ret = cdc_ncm_set_alt(priv, 1);
		if (ret >= 0)
			break;
		mdelay(50);
	}
	if (ret < 0) {
		debug("cdc_ncm: set_interface(alt1) failed: %d\n", ret);
		return ret;
	}
	cdc_ncm_set_alt(priv, 0);

	/* GET_NTB_PARAMETERS at alt 0 - gives the OUT NDP alignment the AX88179A
	 * requires (8/8/6). SET_NTB_FORMAT is skipped: Linux only sends it when
	 * the device also supports NTB-32, and this device is NTB-16 only. */
	{
		ALLOC_CACHE_ALIGN_BUFFER(u8, ntp, 32);
		int g = usb_control_msg(udev, usb_rcvctrlpipe(udev, 0),
			CDC_GET_NTB_PARAMETERS,
			USB_DIR_IN | USB_TYPE_CLASS | USB_RECIP_INTERFACE,
			0, priv->ctrl_iface, ntp, 28, CDC_CTL_TIMEOUT);
		if (g >= 28) {
			priv->ndp_out_div   = get_unaligned_le16(ntp + 20);
			priv->ndp_out_rem   = get_unaligned_le16(ntp + 22);
			priv->ndp_out_align = get_unaligned_le16(ntp + 24);
		}
		if (priv->ndp_out_div < 4)   priv->ndp_out_div = 4;
		if (priv->ndp_out_align < 4) priv->ndp_out_align = 4;
	}

	mdelay(20);			/* firmware settle pause (Linux does ~15ms) */

	/* Enable the data interface (alt 1) - this connects the data path. */
	cdc_ncm_set_alt(priv, 1);

	/*
	 * U-Boot enumerated the data interface at alt 0 (no endpoints), so the
	 * controller has no max-packet size for the alt-1 bulk endpoints. Set
	 * them from the parsed descriptors and reset the data toggles, or
	 * usb_bulk_msg() builds a bad qTD and the EHCI transfer faults.
	 */
	if (priv->ep_in_mps)
		udev->epmaxpacketin[priv->ueth.ep_in] = priv->ep_in_mps;
	if (priv->ep_out_mps)
		udev->epmaxpacketout[priv->ueth.ep_out] = priv->ep_out_mps;
	usb_settoggle(udev, priv->ueth.ep_in, 0, 0);
	usb_settoggle(udev, priv->ueth.ep_out, 1, 0);

	/*
	 * At alt 1: set RX NTB size, then the max datagram size. The latter is
	 * the key - captured from Linux's cdc_ncm, the AX88179A forwards NO
	 * frames until SET_MAX_DATAGRAM_SIZE has been issued (default is 0).
	 */
	{
		ALLOC_CACHE_ALIGN_BUFFER(__le32, insz, 1);
		ALLOC_CACHE_ALIGN_BUFFER(__le16, mds, 1);

		*insz = in_size;
		cdc_ncm_ctrl(priv, CDC_SET_NTB_INPUT_SIZE, 0, insz,
			     sizeof(*insz));
		*mds = cpu_to_le16(CDC_NCM_MAX_DATAGRAM_SIZE);
		cdc_ncm_ctrl(priv, CDC_SET_MAX_DATAGRAM_SIZE, 0, mds,
			     sizeof(*mds));
		/* RX packet filter: DIRECTED | BROADCAST | ALL_MULTICAST. */
		cdc_ncm_ctrl(priv, CDC_SET_ETHERNET_PACKET_FILTER,
			     CDC_PACKET_TYPE_DIRECTED | CDC_PACKET_TYPE_BROADCAST |
			     CDC_PACKET_TYPE_ALL_MULTICAST, NULL, 0);
	}

	mdelay(10);
	return 0;
}

static int cdc_ncm_eth_start(struct udevice *dev)
{
	struct cdc_ncm_private *priv = dev_get_priv(dev);

	priv->tx_seq = 0;
	priv->ntb_off = 0;
	priv->ueth.rxlen = 0;
	priv->ueth.rxptr = 0;
	/* The data path was already brought up in probe (on the settled, link-up
	 * device). Re-running the alt-toggle setup here just resets it again. */

	/*
	 * Service the interrupt (status) endpoint, as usbnet does on open: the
	 * AX88179A does not start forwarding until the host has polled its
	 * status endpoint and consumed its NETWORK_CONNECTION notification.
	 * Keep one interrupt queue armed and poll it until the notification
	 * arrives (or a timeout). Only needed ONCE per USB session - it persists
	 * across eth_start/stop, so dhcp + multiple tftpboots stay fast.
	 */
	if (priv->ueth.ep_int && !priv->fwd_kicked) {
		ALLOC_CACHE_ALIGN_BUFFER(u8, nb, 16);
		struct int_queue *q;

		q = create_int_queue(priv->udev,
				     usb_rcvintpipe(priv->udev, priv->ueth.ep_int),
				     1, 16, nb, priv->ueth.irqinterval);
		if (q) {
			ulong end = get_timer(0) + CDC_NCM_STATUS_POLL_MS;

			while (get_timer(0) < end) {
				if (poll_int_queue(priv->udev, q))
					break;
				mdelay(20);
			}
			destroy_int_queue(priv->udev, q);
		}
		priv->fwd_kicked = true;
	}
	return 0;
}

static void cdc_ncm_eth_stop(struct udevice *dev)
{
}

static int cdc_ncm_eth_send(struct udevice *dev, void *packet, int length)
{
	struct cdc_ncm_private *priv = dev_get_priv(dev);
	ALLOC_CACHE_ALIGN_BUFFER(u8, msg, NCM_TX_MAX);
	struct ncm_nth16 *nth = (struct ncm_nth16 *)msg;
	struct ncm_ndp16 *ndp;
	struct ncm_dpe16 *dpe;
	int align = priv->ndp_out_align ? priv->ndp_out_align : 4;
	int div   = priv->ndp_out_div   ? priv->ndp_out_div   : 4;
	/*
	 * The device's wNdpOutPayloadRemainder is relative to the IP header;
	 * Linux subtracts the Ethernet header length so the DATAGRAM start lands
	 * at (off % div) == ((rem - ETH_HLEN) & (div - 1)). For this dongle
	 * (rem=6, div=8) that is 0. Using the raw remainder (off%8==6) makes the
	 * AX88179A silently drop the frame.
	 */
	int rem = (priv->ndp_out_rem - 14) & (div - 1);
	int ndp_len = sizeof(*ndp) + 2 * sizeof(*dpe);
	/*
	 * Linux layout (verified via usbmon): NTH, then the NDP aligned to
	 * ndp_out_align, then the datagram at (off % div) == rem after the NDP.
	 */
	int ndp_off = (sizeof(*nth) + align - 1) & ~(align - 1);
	int dlen = length < 60 ? 60 : length;	/* pad short frames to ETH_ZLEN */
	int dgram_off = ndp_off + ndp_len;
	int total, actual, ret;

	while ((dgram_off % div) != rem)
		dgram_off++;
	total = dgram_off + dlen;

	if (length <= 0 || total > NCM_TX_MAX)
		return -EINVAL;

	memset(msg, 0, dgram_off);		/* NTH + NDP region + pad */
	put_unaligned_le32(NCM_NTH16_SIGN, &nth->dwSignature);
	put_unaligned_le16(sizeof(*nth), &nth->wHeaderLength);
	put_unaligned_le16(priv->tx_seq++, &nth->wSequence);
	put_unaligned_le16(total, &nth->wBlockLength);
	put_unaligned_le16(ndp_off, &nth->wNdpIndex);

	ndp = (struct ncm_ndp16 *)(msg + ndp_off);
	put_unaligned_le32(NCM_NDP16_SIGN, &ndp->dwSignature);
	put_unaligned_le16(ndp_len, &ndp->wLength);
	put_unaligned_le16(0, &ndp->wNextNdpIndex);

	dpe = (struct ncm_dpe16 *)(msg + ndp_off + sizeof(*ndp));
	put_unaligned_le16(dgram_off, &dpe[0].wDatagramIndex);
	put_unaligned_le16(dlen, &dpe[0].wDatagramLength);

	memcpy(msg + dgram_off, packet, length);
	memset(msg + dgram_off + length, 0, dlen - length);	/* ETH_ZLEN pad */
	/* dpe[1] left zero = NDP terminator */

	ret = usb_bulk_msg(priv->udev,
			   usb_sndbulkpipe(priv->udev, priv->ueth.ep_out),
			   msg, total, &actual, USB_BULK_SEND_TIMEOUT);
	if (ret < 0)
		debug("cdc_ncm: tx failed: %d\n", ret);
	return ret;
}

/* Validate an NTB and return the byte offset of the first datagram-pointer. */
static int cdc_ncm_ntb_dpe0(u8 *ntb, int len)
{
	u16 ndp_idx;

	if (len < (int)sizeof(struct ncm_nth16))
		return 0;
	if (get_unaligned_le32(ntb) != NCM_NTH16_SIGN)
		return 0;
	ndp_idx = get_unaligned_le16(ntb + 10);		/* wNdpIndex */
	if (ndp_idx + sizeof(struct ncm_ndp16) > (unsigned)len)
		return 0;
	if (get_unaligned_le32(ntb + ndp_idx) != NCM_NDP16_SIGN)
		return 0;
	return ndp_idx + sizeof(struct ncm_ndp16);	/* first dpe16 */
}

static int cdc_ncm_eth_recv(struct udevice *dev, int flags, uchar **packetp)
{
	struct cdc_ncm_private *priv = dev_get_priv(dev);
	struct ueth_data *ueth = &priv->ueth;
	u8 *ntb;
	int len, ret;

	len = usb_ether_get_rx_bytes(ueth, &ntb);
	if (!len) {
		if (!(flags & ETH_RECV_CHECK_DEVICE))
			return -EAGAIN;
		ret = usb_ether_receive(ueth, NCM_RX_NTB_MAX);
		if (ret == -EAGAIN)
			return ret;
		if (ret < 0)
			return ret;
		len = usb_ether_get_rx_bytes(ueth, &ntb);
		if (!len)
			return -EAGAIN;
		priv->ntb_off = cdc_ncm_ntb_dpe0(ntb, len);
		if (!priv->ntb_off) {
			usb_ether_advance_rxbuf(ueth, -1);
			return -EINVAL;
		}
	}

	/* Walk datagram-pointer entries of the current NTB. */
	while (priv->ntb_off + (int)sizeof(struct ncm_dpe16) <= len) {
		u16 di = get_unaligned_le16(ntb + priv->ntb_off);
		u16 dl = get_unaligned_le16(ntb + priv->ntb_off + 2);

		priv->ntb_off += sizeof(struct ncm_dpe16);
		if (!di || !dl)
			break;				/* NDP terminator */
		if (di + dl > len)
			continue;
		*packetp = ntb + di;
		return dl;
	}

	/* NTB exhausted - release it and ask for the next one. */
	priv->ntb_off = 0;
	usb_ether_advance_rxbuf(ueth, -1);
	return -EAGAIN;
}

static int cdc_ncm_free_pkt(struct udevice *dev, uchar *packet, int len)
{
	/* RX buffer is consumed in recv() once the whole NTB is drained. */
	return 0;
}

static void cdc_ncm_mac_from_string(struct cdc_ncm_private *priv,
				    u8 *enetaddr)
{
	char str[16];
	int i, ret;

	if (!priv->imac)
		return;
	ret = usb_string(priv->udev, priv->imac, str, sizeof(str));
	if (ret < 0 || ret < 12)
		return;
	for (i = 0; i < 6; i++) {
		char b[3] = { str[i * 2], str[i * 2 + 1], 0 };

		enetaddr[i] = simple_strtoul(b, NULL, 16);
	}
}

static int cdc_ncm_eth_probe(struct udevice *dev)
{
	struct eth_pdata *pdata = dev_get_plat(dev);
	struct cdc_ncm_private *priv = dev_get_priv(dev);
	struct ueth_data *ueth = &priv->ueth;
	int ret;

	priv->udev = dev_get_parent_priv(dev);
	ueth->pusb_dev = priv->udev;

	ret = cdc_ncm_parse(priv);
	if (ret)
		return ret;

	ueth->rxsize = NCM_RX_NTB_MAX;
	ueth->rxbuf = memalign(ARCH_DMA_MINALIGN, NCM_RX_NTB_MAX);
	if (!ueth->rxbuf)
		return -ENOMEM;

	/*
	 * Run the NCM bring-up (the alt-toggle + NTB handshake) here: the hub
	 * settle-loop re-probes us on every re-enumeration flap, and this
	 * control-transfer activity is what drives the dongle through its flap
	 * to a settled, link-up state (carrier on). eth_start then services the
	 * status endpoint to kick the device into forwarding.
	 */
	cdc_ncm_setup(priv);
	cdc_ncm_mac_from_string(priv, pdata->enetaddr);
	/* Printed once per re-enumeration during the settle loop, so keep it
	 * quiet by default; the device still shows up in `usb tree`/`usb info`. */
	debug("cdc_ncm: AX88179A in NCM mode, MAC %pM\n", pdata->enetaddr);
	return 0;
}

static const struct eth_ops cdc_ncm_eth_ops = {
	.start		= cdc_ncm_eth_start,
	.send		= cdc_ncm_eth_send,
	.recv		= cdc_ncm_eth_recv,
	.free_pkt	= cdc_ncm_free_pkt,
	.stop		= cdc_ncm_eth_stop,
};

U_BOOT_DRIVER(cdc_ncm_eth) = {
	.name		= "cdc_ncm_eth",
	.id		= UCLASS_ETH,
	.probe		= cdc_ncm_eth_probe,
	.ops		= &cdc_ncm_eth_ops,
	.priv_auto	= sizeof(struct cdc_ncm_private),
	.plat_auto	= sizeof(struct eth_pdata),
};

static const struct usb_device_id cdc_ncm_eth_id_table[] = {
	{ USB_DEVICE(0x0b95, 0x1790) },		/* ASIX AX88179A */
	{ }
};

U_BOOT_USB_DEVICE(cdc_ncm_eth, cdc_ncm_eth_id_table);
