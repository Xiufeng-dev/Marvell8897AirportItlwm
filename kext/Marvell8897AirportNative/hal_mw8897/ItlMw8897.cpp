/*
 * ItlMw8897.cpp - P4 backend for the Marvell 88W8897 (11ab:2b38) on macOS 12.7.6.
 *
 * What is proven on hardware:
 *   - BAR2 register window, 843,828-byte firmware download, READY handshake;
 *   - HostCmd channel (polled, no interrupts): GET_HW_SPEC, FUNC_INIT,
 *     MAC_ADDRESS, RECONF_TX_BUFF, MAC_CONTROL, scan;
 *   - scan results parsed from the firmware BSS descriptors and fed into
 *     net80211 as synthesized beacons, so they land in ic->ic_tree.
 *
 * Architecture (both boot hangs are why it looks like this):
 *   attach()/enable() do ZERO device I/O. All hardware work runs on the
 *   one-shot hwScanTask() kernel thread, so the kext-loading thread can never
 *   block on a PCIe read and hold up boot.
 *
 * The scan path, end to end (each step verified by reading the sources):
 *   airportd -> AirportItlwm::setSCAN_REQ (AirportSTAIOCTL.cpp:1339) refuses
 *   while ic_state <= IEEE80211_S_INIT, otherwise arms a 100 ms fakeScanDone
 *   timer that posts APPLE80211_M_SCAN_DONE; airportd then reads the BSS list
 *   from ic->ic_tree through getSCAN_RESULT. So the state must be left at
 *   S_SCAN after a scan, which hwScan() does. ieee80211_new_state() is only a
 *   macro over ic_newstate (proto.h:130), hence mwNewState() below is the only
 *   place that can move that state.
 *
 * Still missing, in order: C2 association + WPA2 keys, C3 TX/RX data path.
 * Everything the radio needs already exists in the verified P3 kext
 * (kext/Marvell8897/); this file ports it rather than reinventing it.
 */

#include "ItlMw8897.hpp"

#include <sys/errno.h>          /* EOPNOTSUPP for the pre-attach ioctl guard */
#include <net/kpi_interface.h>  /* ifnet_set_lladdr: update the macOS ifnet MAC */
#include <libkern/OSAtomic.h>   /* OSCompareAndSwap: the chip-access gate */
#include <kern/clock.h>         /* clock_get_uptime: the gate watchdog's clock */
#include <mach/mach_time.h>     /* absolutetime_to_nanoseconds */
#include <net80211/ieee80211_node.h>   /* ieee80211_find_rxnode/release_node */
#include <net80211/ieee80211_proto.h>  /* ieee80211_inputm */
#include <net/if_llc.h>                /* LLC_SNAPFRAMELEN/LLC_SNAP_LSAP/LLC_UI */
#include <pexpert/pexpert.h>    /* PE_parse_boot_argn: mw8897.re_* knobs */
#include <IOKit/IODMACommand.h>  /* IOVA mapping: the device DMA goes through VT-d */
#include <IOKit/pwr_mgt/IOPM.h>  /* kIOPMPowerOff/On for the D3cold reset */
#include <sys/vnode.h>           /* vnode_open/vn_rdwr: the tune file below */
#include <sys/fcntl.h>           /* FREAD */

/* Defined further down (near the scan path); declared early because the freeze
 * snapshot and the ADDBA path both take timestamps. */
static inline UInt64 mwAbsMs(void);

#define MWLOG(fmt, ...) IOLog("Marvell8897Native: " fmt "\n", ##__VA_ARGS__)

/* Defined in overlay/AirportItlwm/AirportItlwm.cpp: APPLE80211_M_SSID_CHANGED
 * after an association, so configd re-runs DHCP on a network switch. */
extern "C" void itlwm_post_ssid_changed(void);
extern "C" void itlwm_set_link_state(int up);
extern "C" void itlwm_post_assoc_done(void);
extern "C" void itlwm_post_rsn_done(void);

OSDefineMetaClassAndStructors(ItlMw8897, ItlHalService)

/* ------------------------------------------------------------------ */
/* net80211 ifnet shims                                               */
/* ------------------------------------------------------------------ */

/*
 * ioctl must reach net80211, otherwise airportd sees an interface that
 * answers nothing (this is what the P4-C prototype effectively was). iwn
 * does the same thing in iwn_ioctl().
 */
static int
mw8897_ioctl(struct _ifnet *ifp, u_long cmd, caddr_t data)
{
    /*
     * Panic guard: net80211's node/crypto/media structures only exist after
     * ieee80211_ifattach(). An ioctl that arrives earlier (IONF is allowed to
     * touch the interface while configureInterface() runs) would walk zeroed
     * pointers inside ieee80211_ioctl(), so refuse instead of forwarding.
     */
    struct mw8897_softc *sc = (struct mw8897_softc *)ifp->if_softc;
    if (sc == NULL || !sc->attached)
        return EOPNOTSUPP;
    /*
     * Bounded diagnostic: proves whether airportd's scan/power requests reach
     * the driver at all. Without it, "no results in the UI" cannot be told apart
     * from "the request never arrived". Capped at 20 distinct commands.
     */
    {
        static u_long seen[20];
        static int nSeen;
        int i, known = 0;
        for (i = 0; i < nSeen; i++)
            if (seen[i] == cmd) { known = 1; break; }
        if (!known && nSeen < 20) {
            seen[nSeen++] = cmd;
            MWLOG("ioctl: first-seen cmd 0x%lx", (unsigned long)cmd);
        }
    }
    return ieee80211_ioctl(ifp, cmd, data);
}

/*
 * Single live instance, used to reach the driver from the C callbacks net80211
 * installs (if_start, ic_newstate). Declared up here because mw8897_start() is
 * one of those callbacks and cannot touch private members: it is a free function,
 * exactly like the ieee80211com hooks.
 */
static ItlMw8897 *sMwInstance = NULL;

/*
 * C3a: TX entry point.
 *
 * This is a plain C function because net80211 stores it in ifp->if_start, so it
 * cannot reach the protected command-gate accessors. It hands the work to
 * mwStart(), which dispatches onto the command gate exactly like
 * ItlIwn::iwn_start (ItlIwn.cpp:3757-3762).
 *
 * Dequeuing has to happen on the gate: the TX doorbell waits for the firmware
 * read pointer with IOSleep(), and the calling context here is net80211 while
 * it holds its own locks.
 */
static void
mw8897_start(struct _ifnet *ifp)
{
    struct mw8897_softc *sc = (struct mw8897_softc *)ifp->if_softc;

    if (sc == NULL || !sc->attached || sMwInstance == NULL)
        return;
    sMwInstance->mwStart(ifp);
}

static void
mw8897_watchdog(struct _ifnet *ifp)
{
    (void)ifp;
}

/* ------------------------------------------------------------------ */
/* identity                                                          */
/* ------------------------------------------------------------------ */

bool
ItlMw8897::mw8897_match(IOPCIDevice *device)
{
    if (!device)
        return false;
    return device->configRead16(kIOPCIConfigVendorID) == MW8897_VENDOR_ID &&
           device->configRead16(kIOPCIConfigDeviceID) == MW8897_DEVICE_ID;
}

/*
 * See the note on create() in ItlMw8897.hpp: the allocation size and every
 * fSoftc access must come from one translation unit. The log line is the
 * runtime half of the check - the build script compares it with the immediate
 * at the operator-new call site.
 */
ItlHalService *
ItlMw8897::create()
{
    MWLOG("hal: create sizeof=%u (0x%x)",
          (unsigned)sizeof(ItlMw8897), (unsigned)sizeof(ItlMw8897));
    /*
     * Value-initialise, i.e. keep the parentheses.
     *
     * mw8897_softc is a plain POD with no in-class initialisers and
     * ItlMw8897 has no user-provided constructor, so `new ItlMw8897` (no
     * parentheses) leaves every scalar member - attached, radioUp, assocAid,
     * radioDegraded, the ring pointers - with indeterminate values. That only
     * ever worked because fresh kernel pages happen to be zero. `new ItlMw8897()`
     * zero-initialises the whole object before running the implicit constructor,
     * which is exactly the state every one of those fields is documented to
     * start in (fSoftc.attached is the single readiness gate).
     *
     * This matters for correctness, not just tidiness: any code path that
     * branches on assocAid before the first association - including the
     * post-association probes - is only meaningful if that read is definitively
     * zero at bring-up.
     *
     * The allocation size is unchanged, so the layout gate still applies.
     */
    return new ItlMw8897();
}

/* ------------------------------------------------------------------ */
/* hardware access (ported from P3)                                   */
/* ------------------------------------------------------------------ */

UInt32
ItlMw8897::hwRead(UInt32 offset)
{
    /*
     * Hard stop after a wedged command: a chip that has stopped answering can
     * make a PCIe config/BAR read block forever, and a blocked read inside the
     * kext-loading thread hangs the boot (observed 2026-10-28 23:43 on the
     * first scan attempt). Once degraded, no register is touched again.
     */
    if (fSoftc.radioDegraded)
        return 0xffffffffu;
    if (fSoftc.regs == NULL || offset + 4 > (UInt32)fSoftc.regLen)
        return 0xffffffffu;
    return fSoftc.regs[offset / 4];
}

/*
 * Byte read of the BAR (2026-11-10). The firmware dump hands its memory out
 * through the byte window 0xCF8..0xCFF, and mwifiex reads it with readb();
 * hwRead() is a 32-bit array access, so it cannot express "byte at 0xCFB".
 * Returning false rather than a made-up value matters here: 0xFF is the dump's
 * "ready" token, so a stale or degraded read that returned 0xFF would look like
 * a healthy handshake.
 */
bool
ItlMw8897::hwReadByte(UInt32 offset, UInt8 *out)
{
    if (out == NULL)
        return false;
    if (fSoftc.radioDegraded)
        return false;
    if (fSoftc.regs == NULL || offset >= (UInt32)fSoftc.regLen)
        return false;
    *out = ((volatile UInt8 *)fSoftc.regs)[offset];
    return true;
}

void
ItlMw8897::hwWrite(UInt32 offset, UInt32 value)
{
    if (fSoftc.radioDegraded)
        return;
    if (fSoftc.regs == NULL || offset + 4 > (UInt32)fSoftc.regLen)
        return;
    fSoftc.regs[offset / 4] = value;
    /* Non-posted: read-back then barrier. Required by the 88W8897 firmware for
     * TX ring write pointers (see P3 Marvell8897.cpp:3970-3980; upstream
     * mwifiex "Use non-posted PCI register writes", 2021-08-30). */
    (void)fSoftc.regs[offset / 4];
    __sync_synchronize();
}

/*
 * Map BAR2, enable memory decoding + bus mastering, and read the PCIe scratch
 * window. Sequence and offsets are P3's (Marvell8897.cpp:1623-1644, 81-117);
 * nothing here is written to the chip.
 */
bool
ItlMw8897::hwBringUp(IOPCIDevice *device)
{
    /* A failed (re-)map must not leave the stale "enabled" flag behind. */
    fSoftc.hwEnabled = false;

    /*
     * Config space first, MMIO second.
     *
     * start() runs during the S4 image restore too, and IOKit waits for it
     * before the boot can continue. A device that did not come back after a
     * power transition answers 0xFFFF in config space; mapping BAR2 and then
     * touching MMIO in that state blocks the boot with no way out (measured
     * 2026-11-22: every hibernation resume hung on the progress bar, and the
     * same machine resumes normally with this driver removed). Refuse instead,
     * so the boot completes without the NIC.
     */
    for (UInt32 i = 0; i < 40; i++) {              /* 2 s, 50 ms steps */
        if (device->configRead16(kIOPCIConfigVendorID) != 0xFFFFu)
            break;
        IOSleep(50);
    }
    if (device->configRead16(kIOPCIConfigVendorID) == 0xFFFFu) {
        MWLOG("hw: device absent in config space - refusing to map BAR2");
        return false;
    }
    fSoftc.bar2Base = device->configRead32(kIOPCIConfigBaseAddress2);
    fSoftc.bar2Map = device->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress2);
    if (fSoftc.bar2Map == NULL) {
        MWLOG("hw: BAR2 map FAILED (vendor 0x%04x device 0x%04x)",
              device->configRead16(kIOPCIConfigVendorID),
              device->configRead16(kIOPCIConfigDeviceID));
        return false;
    }
    fSoftc.regs   = (volatile UInt32 *)fSoftc.bar2Map->getVirtualAddress();
    fSoftc.regLen = fSoftc.bar2Map->getLength();
    if (fSoftc.regs == NULL || fSoftc.regLen < MW8897_SCRATCH_15 + 4) {
        MWLOG("hw: BAR2 unusable (virt=%p len=0x%llx)",
              (void *)fSoftc.regs, (unsigned long long)fSoftc.regLen);
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
        fSoftc.regs = NULL;
        return false;
    }

    device->setMemoryEnable(true);
    device->setBusMasterEnable(true);
    fSoftc.hwEnabled = true;

    /*
     * ASPM.
     *
     * The 88W8897 firmware is documented to crash or lose transfers when PCIe
     * L1/L1.1 latency is high (linux-wireless series "Work around firmware bugs
     * on 88W8897 chip", bugzilla.kernel.org #109681). HostCmds are DMA-read by
     * the firmware from host memory, so a link that enters L1 between the
     * doorbell and that read loses the command. Measured shape matches: every
     * bring-up command (link continuously busy) answers, while every
     * post-association command (link idle between bursts) times out with the
     * doorbell consumed and an empty response buffer.
     *
     * macOS exposes no ASPM boot-arg, so clear the ASPM enable bits in the PCIe
     * Link Control register here and log the transition.
     */
    {
        UInt8 cap = (UInt8)(device->configRead8(kIOPCIConfigCapabilitiesPtr) & 0xfc);
        for (UInt32 guard = 0; cap != 0 && guard < 16; guard++) {
            const UInt8 id   = device->configRead8(cap);
            const UInt8 next = (UInt8)(device->configRead8(cap + 1) & 0xfc);
            if (id == 0x10) {              /* PCI Express capability */
                const UInt16 lc  = device->configRead16(cap + 0x10);
                const UInt16 lc2 = device->configRead16(cap + 0x30);
                device->configWrite16(cap + 0x10, (UInt16)(lc & ~0x3u));
                device->configWrite16(cap + 0x30, (UInt16)(lc2 & ~0x7u));
                MWLOG("hw: pcie cap=0x%02x linkctrl=0x%04x->0x%04x "
                      "linkctrl2=0x%04x->0x%04x (ASPM off)",
                      cap, lc, device->configRead16(cap + 0x10),
                      lc2, device->configRead16(cap + 0x30));
                break;
            }
            cap = next;
        }
    }

    /*
     * C3b: serialises the read-modify-write of 0xC05C between the TX path (on
     * the command gate) and the RX service thread. Allocated here so its
     * lifetime covers every path that can touch the register.
     */
    if (fSoftc.chPtrLock == NULL) {
        fSoftc.chPtrLock = IOLockAlloc();
        if (fSoftc.chPtrLock == NULL)
            MWLOG("hw: chPtrLock alloc failed, 0xC05C publish cannot be atomic");
    }
    /*
     * One command at a time across all threads. Without it the ITCM scan and
     * the association probes demonstrably consume each other's responses
     * (measured 2026-11-21 23:36: 0x0086 got 0x80a4's completion and vice
     * versa, then every read timed out).
     */
    if (fSoftc.cmdLock == NULL) {
        fSoftc.cmdLock = IOLockAlloc();
        if (fSoftc.cmdLock == NULL)
            MWLOG("hw: cmdLock alloc failed, command channel is unsynchronised");
    }
    /* P7: short critical sections around the firmware power state. Never held
     * while a HostCmd is in flight (see the design's lock order). */
    if (fSoftc.psLock == NULL) {
        fSoftc.psLock = IOLockAlloc();
        if (fSoftc.psLock == NULL)
            MWLOG("hw: psLock alloc failed, power state is advisory only");
    }

    MWLOG("hw: BAR2 mapped len=0x%llx, memory+busmaster ON", (unsigned long long)fSoftc.regLen);
    MWLOG("hw: scratch0=0x%08x scratch2=0x%08x scratch3=0x%08x scratch15=0x%08x",
          hwRead(MW8897_SCRATCH_0), hwRead(MW8897_SCRATCH_2),
          hwRead(MW8897_SCRATCH_3), hwRead(MW8897_SCRATCH_15));
    /* Read-only: what the PCIe link's power management looks like before the
     * firmware is up, so a later survey has something to be compared with. */
    mwAspmSurvey("bring-up");
    /*
     * Take the link out of ASPM L1 and its substates before the firmware
     * runs. This is the one upstream-documented prevention for the 8897 data
     * engine dying under traffic (see mwAspmQuiesce).
     */
    mwAspmQuiesce("bring-up");
    /* Read-only: arms the resetmode=5 rail path only if SBRG checks out. */
    (void)mwGpioProbe();
    return true;
}

/* ------------------------------------------------------------------ */
/* stage C0b: radio bring-up, ported from P3                          */
/* ------------------------------------------------------------------ */

IOBufferMemoryDescriptor *
ItlMw8897::hwAllocDma(UInt32 size)
{
    /* Identical to P3's allocDma (Marvell8897.cpp:673-679): physically
     * contiguous, double-mapped, and below 4 GiB because the firmware only ever
     * sees the low 32 bits of a descriptor address. */
    return IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task,
        kIOMemoryPhysicallyContiguous | kIODirectionOutIn | kIOMemoryUnshared,
        size, 0xFFFFFFFFULL);
}

/*
 * Turn a DMA buffer into the address the DEVICE must use.
 *
 * With AppleVTD active every access from this PCI function goes through an
 * IOMMU domain, so a raw physical address is not automatically a valid device
 * address: the kernel log filled with
 *     vtd[0] fault: device 2:0:0 reason 0x5
 * about twice a second (idle) while the driver programmed physical addresses
 * into its descriptors. IODMACommand asks the mapper for a 32-bit IOVA - the
 * width the firmware's descriptors can hold - and the result replaces the
 * physical address everywhere a descriptor or scratch register is filled in.
 *
 * The buffer is physically contiguous (hwAllocDma), so a single segment is the
 * normal outcome; a fragmented mapping is treated as failure and the caller
 * falls back to the physical address, which keeps the driver working on hosts
 * without VT-d.
 */
bool
ItlMw8897::hwMapDma(IOBufferMemoryDescriptor *md, IODMACommand **cmd,
                    UInt32 *addr)
{
    /*
     * DISABLED on purpose (2026-10-31 19:50): mapping every DMA buffer through
     * IODMACommand did stop the VT-d faults (0 in the kernel ring) but the data
     * path went completely dead - rx.fed stayed 0 while the ring pointers
     * stopped moving, i.e. this firmware needs the physical addresses it was
     * always given, so the faults had another cause. The most likely one was
     * DMA-after-free on the TX side, and the submit-then-wait path that caused
     * it is gone: since 2026-11-01 TX frames live in one pool whose slots are
     * reused only after the firmware's read pointer passed them, so the chip
     * can never be reading memory the host has taken back.
     *
     * The mapping code is left in place (unused) so it can be re-enabled with a
     * boot-arg if someone wants to revisit it.
     */
    if (md == NULL || cmd == NULL || addr == NULL)
        return false;
    /*
     * DISABLED: stage-1 experiment (2026-10-31 20:04) mapped only the RX ring
     * and RX buffers and the interface never associated at all (port.open=0,
     * en4 inactive, dma.mapped=2). This firmware cannot consume IOVA
     * descriptors on this host, so mapping is off and every site uses the
     * physical address - the configuration that carries traffic.
     */
    fSoftc.dmaFallback++;
    return false;
    IODMACommand *c = IODMACommand::withSpecification(
        kIODMACommandOutputHost32, 32, 0, IODMACommand::kMapped, 0, 1, NULL, NULL);
    if (c == NULL) {
        fSoftc.dmaFallback++;
        return false;
    }
    if (c->setMemoryDescriptor(md) != kIOReturnSuccess) {
        c->release();
        fSoftc.dmaFallback++;
        return false;
    }
    UInt64 off = 0;
    UInt32 nsegs = 8;
    IODMACommand::Segment32 segs[8];
    if (c->gen32IOVMSegments(&off, segs, &nsegs) != kIOReturnSuccess ||
        nsegs != 1) {
        c->clearMemoryDescriptor();
        c->release();
        fSoftc.dmaFallback++;
        MWLOG("dma: mapping not contiguous (%u segments), using physical", nsegs);
        return false;
    }
    *cmd = c;
    *addr = (UInt32)segs[0].fIOVMAddr;
    fSoftc.dmaMapped++;
    return true;
}

void
ItlMw8897::hwUnmapAllDma()
{
    IODMACommand **maps[] = {
        &fSoftc.fwMap, &fSoftc.cmdMap, &fSoftc.rspMap,
        &fSoftc.txRingMap, &fSoftc.rxRingMap, &fSoftc.evtRingMap,
        &fSoftc.evtBufsMap, &fSoftc.rxBufsMap, &fSoftc.sleepCookieMap,
    };
    for (UInt32 i = 0; i < sizeof(maps) / sizeof(maps[0]); i++) {
        if (*maps[i] != NULL) {
            (*maps[i])->clearMemoryDescriptor();
            (*maps[i])->release();
            *maps[i] = NULL;
        }
    }
}

void
ItlMw8897::hwAckHostInt()
{
    /* Write-1-to-clear, with P3's 0xFFFFFFFF guard (Marvell8897.cpp:3225-3230). */
    UInt32 st = hwRead(MW8897_HOST_INT_STATUS);
    if (st != 0 && st != 0xFFFFFFFFu)
        hwWrite(MW8897_HOST_INT_STATUS, ~st);
}

/*
 * HostCmd transaction. Port of P3's sendCommand (Marvell8897.cpp:3805-3881).
 *
 * ONE DELIBERATE DIFFERENCE: P3 calls pollEvents(false) inside the wait loop;
 * stage C0b has no event-ring consumer yet, so this only acknowledges the host
 * interrupt line. That is sufficient to receive a command response (it arrives
 * in rspDma at SCRATCH_4/5), but it means event notifications are dropped, not
 * processed. Stage C1 replaces this with a real event drain.
 */
/*
 * Command channel serialisation (2026-11-21).
 *
 * hwSendCommand() is called from more than one thread - the RX service thread
 * (RSSI poll, ITCM scan, capture, firmware dump) and the join/association
 * thread (scan, associate, probes). The cmdInFlight flag was only ever a hint:
 * checking it and then setting it is not atomic, so two callers could both get
 * in. With the ITCM scan issuing up to 16k reads per pass that race became
 * routine - measured 23:36, the log shows
 *   cmd 0x0086: unexpected response command 0x80a4
 *   cmd 0x00a4: unexpected response command 0x8086
 * i.e. each caller consumed the other's completion, after which every 0x0086
 * timed out and the pass produced garbage.
 *
 * The lock is taken for the whole command (arm, wait, read response), which is
 * exactly the serialisation cmdInFlight was meant to provide.
 */
bool
ItlMw8897::hwSendCommand(UInt16 cmd, UInt16 action, UInt16 bodyLen,
                         const void *body, UInt32 timeoutMs,
                         UInt8 **resp, UInt16 *respSize, UInt16 *result)
{
    if (fSoftc.cmdLock == NULL) {
        MWLOG("cmd 0x%04x: command lock missing, refusing to send", cmd);
        return false;
    }
    IOLockLock(fSoftc.cmdLock);
    const bool ok = hwSendCommandLocked(cmd, action, bodyLen, body, timeoutMs,
                                        resp, respSize, result);
    IOLockUnlock(fSoftc.cmdLock);
    return ok;
}

bool
ItlMw8897::hwSendCommandLocked(UInt16 cmd, UInt16 action, UInt16 bodyLen,
                               const void *body, UInt32 timeoutMs,
                               UInt8 **resp, UInt16 *respSize, UInt16 *result)
{
    (void)action;
    /*
     * Nothing may reach the chip between wake and the deferred re-init.
     * This runs on the service thread while the power-management callback is
     * waiting to acknowledge; a 15 s HostCmd timeout loop inside the gate blocks
     * that acknowledge and the boot never leaves the progress bar (measured
     * 2026-11-22, three builds in a row).
     */
    if (fSoftc.resumeReinit && !fSoftc.resumeInitActive)
        return false;
    if (fSoftc.cmdDma == NULL || fSoftc.rspDma == NULL) {
        MWLOG("cmd 0x%04x: DMA not allocated", cmd);
        return false;
    }

    UInt8 *buf = (UInt8 *)fSoftc.cmdDma->getBytesNoCopy();
    UInt8 *rsp = (UInt8 *)fSoftc.rspDma->getBytesNoCopy();
    const UInt32 cpa = fSoftc.cmdAddr ? fSoftc.cmdAddr
                                      : (UInt32)fSoftc.cmdDma->getPhysicalAddress();
    const UInt32 rpa = fSoftc.rspAddr ? fSoftc.rspAddr
                                      : (UInt32)fSoftc.rspDma->getPhysicalAddress();
    const UInt32 len = MW8897_INTF_HDR + sizeof(MwHostCmdHdr) + bodyLen;

    if (buf == NULL || rsp == NULL || len > MW8897_DMA_BUF)
        return false;

    /*
     * Deliberately NO sleep-confirm probe here.
     *
     * Measured 2026-10-30 on build 380eee3e: checking the buffer unconditionally
     * made the handler fire four times, exactly once per PS_MODE_ENH command we
     * send (2 at bring-up + 2 before association) - i.e. it was reading our own
     * command's response, not a firmware sleep request. A sleep confirmation
     * only counts when it arrives as a NEW completion (HOST_INTR_CMD_DONE with
     * no command in flight), which is where the two remaining call sites check
     * for it. Writes of 0xC18=4 made from here were spurious.
     */
    memset(buf, 0, len);
    *(UInt16 *)(buf + 0) = (UInt16)len;
    *(UInt16 *)(buf + 2) = (UInt16)MW8897_TYPE_CMD;
    MwHostCmdHdr *h = (MwHostCmdHdr *)(buf + MW8897_INTF_HDR);
    h->command = cmd;
    h->size    = (UInt16)(sizeof(MwHostCmdHdr) + bodyLen);
    h->seq     = 1;
    h->result  = 0;
    if (body && bodyLen)
        memcpy(buf + MW8897_INTF_HDR + sizeof(MwHostCmdHdr), body, bodyLen);

    memset(rsp, 0, MW8897_UPLD_SIZE);
    __sync_synchronize();

    hwWrite(MW8897_SCRATCH_4, (UInt32)rpa);
    hwWrite(MW8897_SCRATCH_5, (UInt32)(rpa >> 32));
    hwAckHostInt();
    IODelay(50);

    /*
     * Sleep handshake: while the cookie reads anything other than
     * FW_AWAKE_COOKIE the firmware is asleep and will consume the doorbell
     * without ever producing a completion. mwifiex refuses to touch the chip in
     * that state and wakes it first (pcie.c:268-292, 650-692); do the same,
     * bounded, and only when the cookie actually says so.
     */
    const UInt32 cookie0 = fSoftc.sleepCookie
        ? *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy() : 0;
    if (mwFwAsleep()) {
        MWLOG("cmd 0x%04x: fw asleep (cookie=0x%08x), waking", cmd, cookie0);
        const bool woke = mwWakeCard();
        /*
         * Upstream resets the card when the firmware stops answering wakeups
         * (init.c:51 wakeup_timer_fn); before 2026-11-20 we only logged it.
         * The count is consecutive: one successful wake clears it.
         */
        if (woke) {
            fSoftc.wakeFails = 0;
            if (fSoftc.hsOn || fSoftc.autoDsOn || fSoftc.psModeOn)
                mwPsSetState(MW_PS_AWAKE, "command wake");
        } else if (fSoftc.wakeFails < 0xFFFFu) {
            fSoftc.wakeFails++;
            if ((fSoftc.hsOn || fSoftc.autoDsOn || fSoftc.psModeOn) &&
                fSoftc.wakeFails >= 3u)
                mwPsSetState(MW_PS_RECOVERY_REQUIRED, "three wake failures");
        }
        const UInt32 cookie1 = fSoftc.sleepCookie
            ? *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy() : 0;
        MWLOG("cmd 0x%04x: wake %s (cookie 0x%08x -> 0x%08x)", cmd,
              woke ? "ok" : "timed out", cookie0, cookie1);
    }

    /*
     * Host-interrupt state just before this command is armed. If DNLD_DONE
     * (bit 0) or UPLD_RDY (bit 1) is already latched here, the firmware's
     * completion queue was already backed up when we rang the doorbell - which
     * separates "the chip is wedged" from "we stopped acknowledging it".
     * Reported in the timeout log as preint.
     */
    const UInt32 preInt = hwRead(MW8897_HOST_INT_STATUS);

    hwWrite(MW8897_SCRATCH_0, (UInt32)cpa);
    hwWrite(MW8897_SCRATCH_1, (UInt32)(cpa >> 32));
    hwWrite(MW8897_SCRATCH_2, len);
    hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_DOOR_BELL);

    /*
     * PROBE B (2026-10-29 21:1x): sample the CPU doorbell while the outcome is
     * still unambiguous.
     *
     * Writing CPU_INTR_DOOR_BELL sets that bit, and the firmware clears it when
     * it picks the request up - mwifiex polls for exactly that in the firmware
     * download path (pcie.c:2284-2307). Reading it only at the end of a 15 s
     * timeout cannot separate two very different failures:
     *   bit observed here  => the write reached the chip and firmware took it
     *   never observed     => the write never landed (or the reg auto-clears)
     *
     * GATED ON ASSOCIATION - and that gate is not cosmetic. The first version of
     * this probe ran on every command and broke the boot outright: build
     * 8c4092ae never brought the radio up (en4 `status: inactive`, Ipkts 0,
     * zero HAL log lines) on two consecutive boots, while 27af7e42 booted and
     * associated normally. Reading CPU_INT_STATUS right after the doorbell is
     * therefore not free during bring-up, whatever the reason. Restricting it to
     * the associated state keeps the bring-up byte-for-byte identical to the
     * build that works, and the failures we are chasing only ever happen after
     * S_RUN anyway.
     */
    /*
     * PROBE B retired 2026-10-30 18:2x.
     *
     * It sampled CPU_INT_STATUS for 500 us after the doorbell, gated on
     * assocAid != 0 - i.e. it only ever ran post-association, the exact window
     * where commands stopped working. P3's proven sendCommand() does no such
     * sampling, and matching its timing byte for byte is the point of this
     * change, so the fields stay (for the log format) but are always zero.
     */
    const UInt32 cpuT0 = 0, cpuT50 = 0, cpuT500 = 0;
    const bool probeB = false;

    UInt32 st = 0, waited = 0;
    fSoftc.cmdInFlight = 1;
    while (waited < timeoutMs) {
        /* A command that was frozen by the sleep must abort here, before it
         * reads the powered-down chip again. The resume init itself sets
         * resumeInitActive and is therefore not affected. */
        if (fSoftc.resumeReinit && !fSoftc.resumeInitActive) {
            fSoftc.cmdInFlight = 0;
            return false;
        }
        st = hwRead(MW8897_HOST_INT_STATUS);
        if (st & MW8897_HOST_INTR_CMD_DONE)
            break;
        /*
         * Read-only wait, exactly like P3's sendCommand()
         * (Marvell8897.cpp:3860-3875): poll events, sleep, re-read. It never
         * writes HOST_INT_STATUS or HOST_INT_MASK while the command is
         * outstanding.
         *
         * P3 is the driver that installed PTK/GTK through 0x005E AFTER
         * association on this hardware (HANDOFF 2026-10-27 12:10), so its
         * timing is the reference that is known to complete commands in the
         * associated state. Every acknowledgement that was added to this loop
         * since then (UPLD/DNLD clear, full ~st clear, mask toggling,
         * EVENT_DONE write, CPU_INT_STATUS sampling) touched exactly the
         * window in which the firmware stopped answering, so it is now gone.
         *
         * Never deliver frames from here: hwPollRx() -> if_input() takes
         * itl80211's command gate and deadlocked the bring-up on 2026-10-29.
         */
        hwPollEvents(false);
        IOSleep(2);
        waited += 2;
    }
    /*
     * A missing CMD_DONE bit does NOT prove the command did not run.
     *
     * mwifiex drives completion from HOST_INTR_CMD_DONE only (pcie.c:2554), but
     * the response body is DMA'd into our own cmdrsp buffer (SCRATCH_4/5)
     * independently of that bit, and HOST_INT_STATUS is one register shared by
     * UPLD_RDY/CMD_DONE/EVENT_RDY. Measured 2026-10-29 20:2x: every command
     * issued after S_RUN timed out for its entire budget (host_int read back 0,
     * cpu_int 0) while TX still put frames on the air and RX still delivered
     * them - so the open question was whether the firmware answered and only the
     * notification was lost.
     *
     * rspDma is zeroed before the doorbell (see the memset above), so a
     * plausible length carrying OUR OWN command id cannot be a stale response
     * from the previous transaction. Accepting it is strictly better than
     * declaring timeout: it turns a lost interrupt into a completed command
     * instead of degrading the radio.
     */
    const bool intOk = (st & MW8897_HOST_INTR_CMD_DONE) != 0;
    bool lateOk = false;
    bool viaRetry = false;
    UInt16 lateLen = 0, lateType = 0, lateCmd = 0, lateResult = 0;
    if (!intOk) {
        __sync_synchronize();
        volatile UInt8 *vrsp = rsp;
        lateLen  = *(volatile UInt16 *)(vrsp + 0);
        lateType = *(volatile UInt16 *)(vrsp + 2);
        volatile MwHostCmdHdr *vh =
            (volatile MwHostCmdHdr *)(vrsp + MW8897_INTF_HDR);
        lateCmd    = vh->command;
        lateResult = vh->result;
        const UInt16 lateSize = vh->size;
        /*
         * The response carries HostCmd_RET_BIT (0x8000) ORed into the command
         * id (mwifiex fw.h:454); the success path below already compares
         * against (cmd | 0x8000), so match exactly that. Comparing against the
         * bare id here would reject every real response and make this whole
         * check dead code.
         */
        lateOk = lateLen >= (MW8897_INTF_HDR + sizeof(MwHostCmdHdr))
              && lateLen <= MW8897_UPLD_SIZE
              && lateType == MW8897_TYPE_CMD
              && lateCmd == (UInt16)(cmd | 0x8000)
              && lateSize >= sizeof(MwHostCmdHdr);
        /*
         * Log what actually discriminates the remaining hypotheses. SCRATCH_12
         * is deliberately NOT logged any more: it is reg->drv_rdy, written by
         * the HOST at init (mwifiex pcie.c:2342), so reading back 0xfedcba00
         * only proves we wrote it. The real firmware liveness marker is
         * reg->fw_status = SCRATCH_3 (pcie.c:2346), and HOST_INT_STATUS_MASK
         * says whether CMD_DONE could reach us at all.
         */
        /*
         * Same rate limit as the short line below: the diagnostic path can
         * produce thousands of these, and each one is the most expensive line
         * in the driver. First four and then one in 64 keeps the forensic
         * detail (register snapshot at the failure) without the storm.
         */
        if (fSoftc.cmdTimeoutLogs < 4u ||
            (fSoftc.cmdTimeoutLogs & 0x3Fu) == 0) {
            MWLOG("cmd 0x%04x: timeout after %u ms (host_int=0x%08x "
                  "preint=0x%08x cpu_int=0x%08x pb=%u cpu@0=0x%08x "
                  "cpu@50us=0x%08x cpu@500us=0x%08x fwstat=0x%08x "
                  "mask=0x%08x rsp_len=%u rsp_type=0x%04x rsp_cmd=0x%04x "
                  "rsp_result=0x%04x accept=%u cookie=0x%08x)",
                  cmd, waited, st, preInt, hwRead(MW8897_CPU_INT_STATUS),
                  probeB ? 1u : 0u, cpuT0, cpuT50, cpuT500,
                  hwRead(MW8897_SCRATCH_3), hwRead(MW8897_HOST_INT_STATUS_MASK),
                  lateLen, lateType, lateCmd, lateResult, lateOk ? 1u : 0u,
                  fSoftc.sleepCookie
                      ? *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy()
                      : 0);
        }
    }
    /*
     * PROBE C - RETIRED 2026-10-29 21:35, and deliberately not replaced.
     *
     * It implemented mwifiex_pm_wakeup_card() (pcie.c:652-692): write
     * FIRMWARE_READY_PCIE to reg->fw_status (SCRATCH_3) up to 15 times with a
     * 500 us poll for a host interrupt, then re-arm and retry the command.
     *
     * Measured, on build 535e01f3, all three post-association commands:
     *
     *   cmd 0x0003  wake probe woke=0 host_int=0x00000000
     *   cmd 0x0024  wake probe woke=0 host_int=0x00000000
     *
     * so the wake never produced an interrupt, and the retry never had a chance
     * to run. Worse, it appears to have damaged the command path: the two
     * commands that went through the wake loop both showed
     * cpu@0=0x00000002 / cpu@50us=0x00000000 (doorbell written, consumed within
     * 50 us), while the very next command - issued straight after the second
     * wake loop - ended its 15 s timeout with cpu_int=0x00000002, i.e. the
     * doorbell bit was never consumed at all.
     *
     * Writing SCRATCH_3 is exactly the register the firmware uses to report
     * itself ready, so poking it from the host is not a neutral act. Retired.
     */
    if (!intOk && !lateOk) {
        fSoftc.cmdInFlight = 0;
        /*
         * A background sweep must never be able to latch the radio (2026-11-06).
         *
         * radioDegraded is there to catch a dead command channel, and three
         * timeouts in a row is the right threshold for that. But a scan issued
         * while associated is the one command this firmware is known to drop
         * intermittently (see the 0x0006 timeouts in every boot), and since the
         * driver started sweeping every 60 s to keep the AP cache fresh, three
         * of those arrive within three minutes and latch the radio for the rest
         * of the boot - which then shows up exactly as "switching to another AP
         * fails immediately": every join is refused with
         * `join-thread: refused (up=1 scanDone=1 degraded=1)` and networksetup
         * answers "Could not find network".
         *
         * mwRefreshRssi() already does the same thing for its advisory probe:
         * clear the counter, do not take the radio down.
         */
        if (fSoftc.cmdNoLatch) {
            fSoftc.cmdTimeouts = 0;
            MWLOG("cmd 0x%04x: timeout after %u ms, ignored (background scan)",
                  cmd, waited);
            return false;
        }
        /*
         * Do not keep talking to a chip that missed a command. Everything after
         * this point (event acks, RX pointer publishes, further commands) is a
         * write into an unknown state, and the follow-up reads are what can
         * block. Marking the radio degraded makes hwRead/hwWrite inert.
         *
         * Three in a row, not one: measured 2026-10-29 18:39, a single scan
         * timeout used to latch this for the whole boot, after which 15 join
         * attempts were refused and the interface sat there unassociated while
         * DHCP shouted into the void. Still bounded, but a transient miss now
         * costs one retry instead of the whole session.
         */
        fSoftc.cmdTimeouts++;
        if (fSoftc.cmdTimeouts >= 3) {
            fSoftc.radioDegraded = true;
            MWLOG("cmd 0x%04x: %u timeouts in a row, radio marked degraded, "
                  "no further register access", cmd, (unsigned)fSoftc.cmdTimeouts);
        } else if (fSoftc.cmdTimeoutLogs < 4u ||
                   (fSoftc.cmdTimeoutLogs & 0x3Fu) == 0) {
            /*
             * Bounded (2026-11-21). The ITCM scan issues up to 16k diagnostics
             * per pass and every one of them logs; against a wedged firmware
             * measured 13:47, 567 of the 784 kernel-ring lines were timeout
             * reports, which pushed the scan's own capture report out of the
             * buffer. First four, then one in 64; the counter keeps the truth.
             */
            MWLOG("cmd 0x%04x: timeout %u/3, radio left usable", cmd,
                  (unsigned)fSoftc.cmdTimeouts);
        }
        if (fSoftc.cmdTimeoutLogs < 0xFFFFFFFFu)
            fSoftc.cmdTimeoutLogs++;
        return false;
    }
    if (!intOk && !viaRetry) {
        MWLOG("cmd 0x%04x: response accepted despite missing CMD_DONE", cmd);
        __sync_synchronize();
    }
    hwAckHostInt();
    fSoftc.cmdInFlight = 0;
    fSoftc.cmdTimeouts = 0;
    /*
     * A completed command proves the channel is alive, so the degraded-recovery
     * budget starts over. It used to be three per boot for good, which meant a
     * long session could burn all three on transients and then stay latched
     * until a reboot even though the firmware answered every later command.
     */
    fSoftc.degradedRecoveries = 0;

    UInt16 rxLen = *(UInt16 *)(rsp + 0);
    MwHostCmdHdr *rh = (MwHostCmdHdr *)(rsp + MW8897_INTF_HDR);
    if (respSize)
        *respSize = rxLen > sizeof(MwHostCmdHdr)
                        ? (UInt16)(rxLen - sizeof(MwHostCmdHdr) - MW8897_INTF_HDR) : 0;
    if (result) *result = rh->result;
    if (resp)   *resp = rsp + MW8897_INTF_HDR + sizeof(MwHostCmdHdr);
    if (rh->command != (UInt16)(cmd | 0x8000)) {
        /*
         * Bounded log (2026-11-21). This firmware answers the ADDBA decline
         * (0x00CF) with command 0x0000, and an AP that keeps re-requesting
         * block-ack makes that a storm: measured 12:39, 1590 of the 1596 lines
         * in the kernel ring were this one message, which pushed every other
         * diagnostic line (aspm, memscan, link) out of the buffer. The counter
         * keeps the fact; the first four and then one in 128 keep the log.
         */
        fSoftc.cmdMismatch++;
        if (fSoftc.cmdMismatch <= 4 || (fSoftc.cmdMismatch & 0x7Fu) == 0) {
            MWLOG("cmd 0x%04x: unexpected response command 0x%04x (#%u)",
                  cmd, rh->command, (unsigned)fSoftc.cmdMismatch);
        }
    }
    return true;
}

/*
 * Firmware download. Port of P3 downloadFirmware (Marvell8897.cpp:3883-3938).
 * The block length is dictated by SCRATCH_2 (the chip asks for a size), the
 * payload is padded to FW_BLOCK, and the doorbell write is followed by polling
 * CPU_INT_STATUS for the ACK. All bounds are P3's, including the retry cap.
 */
bool
ItlMw8897::hwDownloadFirmware()
{
    if (fSoftc.fwDma == NULL)
        return false;
    UInt8 *buf = (UInt8 *)fSoftc.fwDma->getBytesNoCopy();
    const UInt32 pa = fSoftc.fwAddr ? fSoftc.fwAddr
                                    : (UInt32)fSoftc.fwDma->getPhysicalAddress();
    if (buf == NULL || (pa + MW8897_DMA_BUF) > 0xFFFFFFFFULL) {
        MWLOG("fw: DMA buffer unusable");
        return false;
    }

    hwWrite(MW8897_HOST_INT_MASK, 0);
    UInt32 offset = 0;
    int block = 0, retries = 0;
    const UInt32 dlStart = (UInt32)mwAbsMs();

    while (offset < kMw8897FwLen) {
        /* Hard wall-clock cap: the per-block waits add up to minutes on a
         * chip that is not there, and this path can run during boot. */
        if ((UInt32)mwAbsMs() - dlStart > 15000u) {
            MWLOG("fw: download aborted after 15 s at %u", offset);
            return false;
        }
        UInt32 len = 0;
        for (int t = 0; t < 100; t++) {
            len = hwRead(MW8897_SCRATCH_2);
            if (len) break;
            IODelay(20);
        }
        if (!len) { MWLOG("fw: no block length at %u", offset); return false; }
        if (len > MW8897_UPLD_SIZE) { MWLOG("fw: bad block length 0x%x", len); return false; }
        if (len & 1) {
            if (++retries > 2) { MWLOG("fw: CRC retry limit at %u", offset); return false; }
            continue;
        }
        retries = 0;

        UInt32 txlen = len;
        if (kMw8897FwLen - offset < txlen) txlen = (UInt32)(kMw8897FwLen - offset);
        UInt32 padded = ((txlen + MW8897_FW_BLOCK - 1) / MW8897_FW_BLOCK) * MW8897_FW_BLOCK;
        if (padded > MW8897_DMA_BUF) { MWLOG("fw: padded too large"); return false; }

        memcpy(buf, kMw8897Fw + offset, txlen);
        if (padded > txlen) memset(buf + txlen, 0, padded - txlen);
        __sync_synchronize();

        hwWrite(MW8897_SCRATCH_0, (UInt32)pa);
        hwWrite(MW8897_SCRATCH_1, (UInt32)(pa >> 32));
        hwWrite(MW8897_SCRATCH_2, padded);
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_DOOR_BELL);

        UInt32 st = MW8897_CPU_INTR_DOOR_BELL;
        for (int t = 0; t < 100; t++) {
            st = hwRead(MW8897_CPU_INT_STATUS);
            if (!(st & MW8897_CPU_INTR_DOOR_BELL)) break;
            IODelay(20);
        }
        if (st & MW8897_CPU_INTR_DOOR_BELL) { MWLOG("fw: block %d not ACKed", block); return false; }

        offset += txlen;
        if (++block > 5000) { MWLOG("fw: too many blocks"); return false; }
    }
    MWLOG("fw: download complete %u bytes in %d blocks", offset, block);
    return true;
}

/* Port of P3 checkFirmwareReady (Marvell8897.cpp:3940-3954): mark the ready
 * cookie in SCRATCH_12, then wait for the chip to echo it in SCRATCH_3. */
bool
ItlMw8897::hwWaitFirmwareReady()
{
    hwWrite(MW8897_HOST_INT_STATUS_MASK, MW8897_HOST_INTR_MASK);
    hwWrite(MW8897_SCRATCH_12, MW8897_FW_READY);
    UInt32 st = 0;
    int tries = 0;
    for (; tries < 300; tries++) {
        st = hwRead(MW8897_SCRATCH_3);
        if (st == MW8897_FW_READY) break;
        IOSleep(10);
    }
    MWLOG("fw: status 0x%08x after %d tries -> %s", st, tries,
          (st == MW8897_FW_READY) ? "READY" : "NOT READY");

    /*
     * Re-enable host interrupts. hwDownloadFirmware() writes 0xC34 = 0 before
     * the download and this HAL never restored it, so HOST_INT_MASK stayed 0
     * for the whole boot; 0xC3C written above is the status mask, a different
     * register. mwifiex_pcie_enable_host_int() writes HOST_INTR_MASK to 0xC34
     * once the firmware is ready and again after every command/event
     * completion (pcie.c). Without it the card's completion interrupts can be
     * gated, which is one candidate for "commands work during bring-up, then
     * stop once the interface reaches S_RUN".
     */
    if (st == MW8897_FW_READY)
        hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);

    return st == MW8897_FW_READY;
}

/*
 * Rings + DESC_DETAILS. Port of P3 setupRings (Marvell8897.cpp:1807-1888).
 * RX descriptors are filled before the firmware is told the ring base, because
 * the firmware may start DMA as soon as DESC_DETAILS is answered.
 */
bool
ItlMw8897::hwSetupRings()
{
    /*
     * Allocate once. mwRadioRestart() calls this again after re-downloading
     * the firmware and must not leak a set of rings each time.
     */
    if (fSoftc.txRing == NULL)
        fSoftc.txRing  = hwAllocDma(MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);
    if (fSoftc.rxRing == NULL)
        fSoftc.rxRing  = hwAllocDma(MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);
    if (fSoftc.evtRing == NULL)
        fSoftc.evtRing = hwAllocDma(MW8897_MAX_EVT_BD_HW * MW8897_EVT_BD_SIZE);
    if (fSoftc.evtBufs == NULL)
        fSoftc.evtBufs = hwAllocDma(MW8897_MAX_EVT_BD_HW * MW8897_EVT_BUF_SIZE);
    if (fSoftc.rxBufs == NULL)
        fSoftc.rxBufs = hwAllocDma(MW8897_MAX_TXRX_BD * MW8897_RX_BUF_SIZE);
    /*
     * One 2 KiB buffer per TX slot, allocated once (mwifiex tx_buf_list[],
     * pcie.h:200). This is what replaces the per-frame IOBufferMemoryDescriptor
     * + IODMACommand of the P3-shaped path.
     */
    if (fSoftc.txBufs == NULL)
        fSoftc.txBufs = hwAllocDma(MW8897_MAX_TXRX_BD * MW8897_TX_DMA);
    if (!fSoftc.txRing || !fSoftc.rxRing || !fSoftc.evtRing ||
        !fSoftc.evtBufs || !fSoftc.rxBufs || !fSoftc.txBufs) {
        MWLOG("rings: allocation failed");
        return false;
    }

    UInt8 *tx = (UInt8 *)fSoftc.txRing->getBytesNoCopy();
    UInt8 *rx = (UInt8 *)fSoftc.rxRing->getBytesNoCopy();
    UInt8 *ev = (UInt8 *)fSoftc.evtRing->getBytesNoCopy();
    UInt8 *eb = (UInt8 *)fSoftc.evtBufs->getBytesNoCopy();
    UInt8 *rb = (UInt8 *)fSoftc.rxBufs->getBytesNoCopy();
    UInt8 *tb = (UInt8 *)fSoftc.txBufs->getBytesNoCopy();
    /*
     * STAGE 1 (2026-10-31 21:2x): only the RX ring and the RX buffers are
     * mapped, because those are the ones that can be verified on their own
     * (`rx.fed` plus the VT-d fault counter). Everything else stays on physical
     * addresses for now; the rest of the DMA sites follow once this works.
     */
    hwMapDma(fSoftc.rxRing, &fSoftc.rxRingMap, &fSoftc.rxRingAddr);
    hwMapDma(fSoftc.rxBufs, &fSoftc.rxBufsMap, &fSoftc.rxBufsAddr);
    MWLOG("dma: rx mapped=%u fallback=%u", fSoftc.dmaMapped, fSoftc.dmaFallback);

    const IOPhysicalAddress txp = fSoftc.txRingAddr ? fSoftc.txRingAddr
        : fSoftc.txRing->getPhysicalAddress();
    const IOPhysicalAddress rxp = fSoftc.rxRingAddr ? fSoftc.rxRingAddr
        : fSoftc.rxRing->getPhysicalAddress();
    const IOPhysicalAddress evp = fSoftc.evtRingAddr ? fSoftc.evtRingAddr
        : fSoftc.evtRing->getPhysicalAddress();
    const IOPhysicalAddress ebp = fSoftc.evtBufsAddr ? fSoftc.evtBufsAddr
        : fSoftc.evtBufs->getPhysicalAddress();
    const IOPhysicalAddress rbp = fSoftc.rxBufsAddr ? fSoftc.rxBufsAddr
        : fSoftc.rxBufs->getPhysicalAddress();
    const IOPhysicalAddress tbp = fSoftc.txBufsAddr ? fSoftc.txBufsAddr
        : fSoftc.txBufs->getPhysicalAddress();

    if (!tx || !rx || !ev || !eb || !rb || !tb) {
        MWLOG("rings: getBytesNoCopy failed");
        return false;
    }

    memset(tx, 0, MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);
    memset(rx, 0, MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);
    memset(ev, 0, MW8897_MAX_EVT_BD_HW * MW8897_EVT_BD_SIZE);
    for (UInt32 i = 0; i < fSoftc.evtBdCount; i++) {
        MwEvtDesc *d = (MwEvtDesc *)(ev + i * MW8897_EVT_BD_SIZE);
        d->paddr = ebp + i * MW8897_EVT_BUF_SIZE;
        d->len   = MW8897_EVT_BUF_SIZE;
        d->flags = 0;
    }
    memset(rb, 0, MW8897_MAX_TXRX_BD * MW8897_RX_BUF_SIZE);
    memset(tb, 0, MW8897_MAX_TXRX_BD * MW8897_TX_DMA);
    MWLOG("rings: tx pool %u x %u B at 0x%llx", (unsigned)MW8897_MAX_TXRX_BD,
          (unsigned)MW8897_TX_DMA, (unsigned long long)tbp);
    for (UInt32 i = 0; i < MW8897_MAX_TXRX_BD; i++) {
        MwPfuDesc *d = (MwPfuDesc *)(rx + i * MW8897_TXRX_BD_SIZE);
        d->paddr    = rbp + i * MW8897_RX_BUF_SIZE;
        d->len      = MW8897_RX_BUF_SIZE;
        d->frag_len = MW8897_RX_BUF_SIZE;
        d->offset   = 0;
        d->flags    = MW8897_RX_BD_FLAGS;
    }
    __sync_synchronize();

    /*
     * Hand the descriptor image to the mapper: with an IOVA the device may be
     * reading a bounce copy, so the host's writes have to be pushed through the
     * command (IODMACommand contract) or it sees stale descriptors.
     */
    if (fSoftc.rxRingMap != NULL)
        fSoftc.rxRingMap->writeBytes(0, rx,
            MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);

    MwPcieDetails det;
    memset(&det, 0, sizeof(det));
    det.txbd_addr_lo  = (UInt32)txp;
    det.txbd_addr_hi  = (UInt32)(txp >> 32);
    det.txbd_count    = MW8897_MAX_TXRX_BD;
    det.rxbd_addr_lo  = (UInt32)rxp;
    det.rxbd_addr_hi  = (UInt32)(rxp >> 32);
    det.rxbd_count    = MW8897_MAX_TXRX_BD;
    det.evtbd_addr_lo = (UInt32)evp;
    det.evtbd_addr_hi = (UInt32)(evp >> 32);
    det.evtbd_count   = fSoftc.evtBdCount;

    if (fSoftc.sleepCookie == NULL)
        fSoftc.sleepCookie = hwAllocDma(16);
    if (fSoftc.sleepCookie) {
        /*
         * mwifiex initialises the cookie to FW_AWAKE_COOKIE (pcie.c:1260-1263)
         * and only ever accesses the chip while it still reads back as awake.
         * A zeroed buffer cannot distinguish "asleep" from "never written".
         */
        memset(fSoftc.sleepCookie->getBytesNoCopy(), 0, 16);
        *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy() =
            MW8897_FW_AWAKE_COOKIE;
        det.sleep_cookie_addr_lo = (UInt32)fSoftc.sleepCookie->getPhysicalAddress();
        det.sleep_cookie_addr_hi = 0;   /* 32-bit device */
    }

    /*
     * Windows sends this body as 36 bytes with no sleep cookie (fn-pciecfg);
     * mainline Linux sends 44 including the cookie. Both are valid requests,
     * so the width is a boot-arg rather than a rebuild.
     */
    const UInt16 detLen = fSoftc.reDesc36 ? 36 : (UInt16)sizeof(det);

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_PCIE_DESC_DETAILS, 1, detLen, &det, 500,
                       &resp, &size, &result)) {
        MWLOG("rings: desc_details got no response");
        return false;
    }
    MWLOG("rings: desc_details size=%u result=0x%04x evtbd=%u body=%u",
          size, result, fSoftc.evtBdCount, detLen);
    return result == 0;
}

/*
 * Event ring drain. Port of P3 pollEvents (Marvell8897.cpp:3538-3631), including
 * the 0x80 roll bit: the firmware/host event pointers are 4-bit indices plus a
 * phase bit, so comparing them as plain counters would either spin forever or
 * stop early. Bounds on the descriptor's paddr are added here (P3 trusted it;
 * a stale descriptor would be a wild pointer).
 */
/*
 * Freeze snapshot (2026-11-08).
 *
 * The open question is why the firmware's data engine stops producing frames
 * while its command CPU keeps answering. Host-side counters already say *that*
 * it happened; what a firmware person needs is the *state*: the SCRATCH
 * registers (command buffer address/size, firmware status, event ring
 * pointers), the interrupt registers, and the last few events the firmware
 * raised - captured at the instant the driver declares the loss, before any
 * rebuild touches the chip.
 *
 * Everything lives in one static buffer (single instance, see sMwInstance) and
 * is published as OSData, because a kext cannot write to disk. Bounded by
 * construction: 24 registers, 64 pointer samples, 8 events, no allocation on
 * the sampling path, one capture per freeze episode.
 */
static struct {
    volatile UInt32 seq;                 /* bumped per capture */
    UInt64          ms;                  /* absolute time of the capture */
    char            reason[48];
    UInt32          regN;
    UInt32          regAddr[MW_FRZ_REGS];
    UInt32          regVal[MW_FRZ_REGS];
    UInt32          histN;               /* samples written (<= MW_FRZ_HIST) */
    UInt32          histIdx;             /* next slot */
    UInt32          hist[MW_FRZ_HIST][8];/* ms, rxWr, rxRd, txWr, txRd, txSent, rxFrames, flags */
    UInt32          evtN;
    UInt32          evtIdx;
    UInt32          evtMs[MW_FRZ_EVT];
    UInt32          evtId[MW_FRZ_EVT];
    UInt32          evtLen[MW_FRZ_EVT];
    UInt32          evtBody[MW_FRZ_EVT][4];   /* first 16 bytes */
} gFrz;

/* Published-once bookkeeping, so the 2 s status publish does not reallocate. */
static UInt32 gFrzPublishedSeq;

/*
 * Firmware dump buffer (2026-11-10). Static on purpose: the capture runs from
 * the watchdog, so it must not allocate, and 64 KB of BSS in a 16 MB kext is
 * cheaper than any allocation on a path that is already dealing with a wedged
 * chip. Capacity is the byte budget's hard ceiling.
 */
static UInt8  gFwDump[MW8897_FW_DUMP_CAP];
static UInt32 gFwDumpPublishedSeq;

/*
 * Pointer history, sampled by the service loop. Cheap on purpose: everything it
 * needs is already in the softc except the two chip pointers, which the loop has
 * just read.
 */
void
ItlMw8897::mwFreezeSample()
{
    const UInt32 i = gFrz.histIdx & (MW_FRZ_HIST - 1);
    UInt32 flags = 0;
    if (fSoftc.cmdInFlight)      flags |= 1u;
    if (fSoftc.radioDegraded)    flags |= 2u;
    if (fSoftc.assocAid != 0)    flags |= 4u;
    if (fSoftc.linkLostPending)  flags |= 8u;

    gFrz.hist[i][0] = (UInt32)(mwAbsMs() & 0xFFFFFFFFu);
    gFrz.hist[i][1] = fSoftc.rxWr;
    gFrz.hist[i][2] = fSoftc.rxRd;
    gFrz.hist[i][3] = fSoftc.txWr;
    gFrz.hist[i][4] = fSoftc.txRd;
    gFrz.hist[i][5] = fSoftc.txSent;
    gFrz.hist[i][6] = fSoftc.rxFrames;
    gFrz.hist[i][7] = flags;
    gFrz.histIdx = (i + 1);
    if (gFrz.histN < MW_FRZ_HIST)
        gFrz.histN++;
}

void
ItlMw8897::mwFreezeCapture(const char *reason)
{
    static const UInt32 kRegs[] = {
        MW8897_SCRATCH_0, MW8897_SCRATCH_1, MW8897_SCRATCH_2, MW8897_SCRATCH_3,
        MW8897_CPU_INT_EVENT, MW8897_CPU_INT_STATUS,
        MW8897_HOST_INT_STATUS, MW8897_HOST_INT_MASK,
        MW8897_HOST_INT_STATUS_MASK,
        MW8897_RX_WR_PTR, MW8897_TX_RX_PTR,
        MW8897_SCRATCH_4,         /* 0xCD0 cmd/rsp address lo              */
        MW8897_SCRATCH_4 + 0x04,  /* 0xCD4                                 */
        MW8897_SCRATCH_4 + 0x08,  /* 0xCD8                                 */
        MW8897_SCRATCH_4 + 0x0C,  /* 0xCDC                                 */
        MW8897_SCRATCH_4 + 0x10,  /* 0xCE0                                 */
        MW8897_SCRATCH_4 + 0x14,  /* 0xCE4                                 */
        MW8897_SCRATCH_10,        /* 0xCE8 host event read pointer         */
        MW8897_SCRATCH_11,        /* 0xCEC firmware event write pointer    */
        MW8897_SCRATCH_12,        /* 0xCF0 driver-ready                    */
        MW8897_SCRATCH_12 + 0x08, /* 0xCF8                                 */
        MW8897_SCRATCH_15,        /* 0xCFC                                 */
        MW8897_SCRATCH_3          /* repeated on purpose: last in the dump */
    };

    if (gFrz.seq >= 8)      /* bounded per boot: 8 freezes is already a lot */
        return;

    gFrz.ms = mwAbsMs();
    gFrz.regN = 0;
    for (unsigned i = 0; i < sizeof(kRegs) / sizeof(kRegs[0]) && i < MW_FRZ_REGS; i++) {
        gFrz.regAddr[i] = kRegs[i];
        gFrz.regVal[i]  = hwRead(kRegs[i]);
        gFrz.regN++;
    }
    /*
     * Reason string, copied by hand: this path runs from the watchdog and must
     * not depend on printf formatting or allocate.
     */
    unsigned n = 0;
    if (reason != NULL) {
        while (reason[n] != '\0' && n + 1 < sizeof(gFrz.reason)) {
            gFrz.reason[n] = reason[n];
            n++;
        }
    }
    gFrz.reason[n] = '\0';
    gFrz.evtN = (gFrz.evtN > MW_FRZ_EVT) ? MW_FRZ_EVT : gFrz.evtN;
    __sync_synchronize();
    gFrz.seq = gFrz.seq + 1;
    MWLOG("freeze: snapshot #%u captured (%s, rxWr=0x%x txWr=0x%x rxFrames=%u txSent=%u)",
          (unsigned)gFrz.seq, gFrz.reason, fSoftc.rxWr, fSoftc.txWr,
          (unsigned)fSoftc.rxFrames, (unsigned)fSoftc.txSent);
    mwTrace("freeze snapshot");

    /*
     * The 16 fixed words first: the cheapest cross-check, and it must run
     * before the scan below occupies the command channel. It used to be called
     * only from the data-loss ladder, which meant the frzstall capture (the
     * one that actually fires first) carried no memory read at all - measured
     * 2026-11-21 13:18, the first real stall produced two captures with no
     * probe because of that.
     */
    mwMemProbe(reason != NULL ? reason : "freeze");

    /*
     * Link power state at the moment of the capture: read-only config space,
     * and the one measurement that says whether ASPM L1/L1.x was in play.
     */
    mwAspmSurvey(reason != NULL ? reason : "freeze");

    /*
     * Chunked ITCM scan first (memscan=1): it asks the command CPU which words
     * changed, which is the one question the 0xCF4 dump cannot answer once the
     * firmware stops serving it. Read-only, bounded by memscan_capture ms.
     */
    mwMemScanCapture(reason != NULL ? reason : "freeze");

    /*
     * Firmware memory dump, last in the capture and before any rebuild: this is
     * the only moment when the chip still holds the state that killed it. Off
     * unless the tune file set fwdump=<bytes>, and bounded inside.
     */
    mwFwDumpCapture(reason != NULL ? reason : "freeze");
}

/*
 * Firmware memory dump, a bounded port of mwifiex_pcie_rdwr_firmware() and
 * mwifiex_pcie_fw_dump() (pcie.c:2650-2790).
 *
 * Why this exists: every register the driver can read is identical on a healthy
 * and a wedged link (measured 2026-11-10, artifacts/freeze/freeze-probe-1-200107.txt
 * vs the freeze snapshots), and the wedge follows wall-clock time rather than
 * frame count. The only remaining host-side source of truth is the firmware's
 * own memory, which this firmware offers through the scratch window.
 *
 * Return: 0 = failed, 1 = ready (0xFF seen), 2 = this region is complete
 * (its 0xF0+idx done flag seen).
 */
UInt32
ItlMw8897::mwFwDumpRdwr(UInt8 doneFlag)
{
    if (hwRead(MW8897_SCRATCH_3) != MW8897_FW_READY)
        return 0;
    hwWrite(MW8897_FW_DUMP_CTRL, MW8897_FW_DUMP_HOST_READY);

    for (UInt32 tries = 0; tries < MW8897_FW_DUMP_POLL; tries++) {
        UInt8 ctrl = 0;
        if (!hwReadByte(MW8897_FW_DUMP_CTRL, &ctrl))
            return 0;
        if (ctrl == MW8897_FW_DUMP_DONE)
            return 1;
        if (doneFlag != 0 && ctrl == doneFlag)
            return 2;
        /*
         * mwifiex re-writes 0xEE whenever the firmware replaced the value with
         * something else (it consumed the previous handshake).
         */
        if (ctrl != MW8897_FW_DUMP_HOST_READY)
            hwWrite(MW8897_FW_DUMP_CTRL, MW8897_FW_DUMP_HOST_READY);
        IODelay(150);           /* mwifiex usleep_range(100, 200) */
    }
    return 0;
}

/*
 * Pull firmware memory into gFwDump. Called once per declared data-path loss
 * (before any rebuild touches the chip) and by the fwdumptest trigger.
 *
 * Bounded three ways - bytes (fwDumpBudget), rounds (MW8897_FW_DUMP_ROUNDS) and
 * wall clock (MW8897_FW_DUMP_MS) - because a wedged firmware can make every
 * handshake cost its full 100-try poll, and AGENTS.md rule 11 does not allow an
 * unbounded or minutes-long loop on the service path. A truncated dump is still
 * useful: the regions are emitted in the firmware's own order, ITCM first.
 */
void
ItlMw8897::mwFwDumpCapture(const char *why)
{
    fSoftc.fwDumpBytes = 0;
    fSoftc.fwDumpRegions = 0;
    fSoftc.fwDumpStatus = 0;
    fSoftc.fwdDumpCount = 0;
    for (UInt32 i = 0; i < 16; i++)
        fSoftc.fwdDumpSize[i] = 0;

    if (fSoftc.fwDumpBudget == 0 || fSoftc.fwDumpBudget > MW8897_FW_DUMP_CAP)
        return;

    const UInt64 t0 = mwAbsMs();
    UInt32 st = mwFwDumpRdwr(0);
    if (st != 1) {
        fSoftc.fwDumpStatus = 2;
        MWLOG("fwdump: firmware did not enter dump mode (%s)", why);
        mwTrace("fwdump fail");
        fSoftc.fwDumpSeq++;
        return;
    }

    UInt8 nreg = 0;
    if (!hwReadByte(MW8897_FW_DUMP_START, &nreg)) {
        fSoftc.fwDumpStatus = 2;
        fSoftc.fwDumpSeq++;
        return;
    }
    /* mwifiex: a count of 0 means one W8997-style single region. */
    const UInt32 regions = (nreg == 0) ? 1u : (UInt32)nreg;
    fSoftc.fwDumpRegions = regions;
    fSoftc.fwdDumpCount = nreg;      /* as returned, before the 0-means-1 rule */

    bool stopped = false;
    for (UInt32 idx = 0; idx < regions && !stopped; idx++) {
        UInt32 size = MW8897_FW_DUMP_MAX_MEMSIZE;
        if (nreg != 0) {
            if (mwFwDumpRdwr(0) != 1) {
                stopped = true;
                break;
            }
            size = 0;
            for (UInt32 i = 0; i < 4; i++) {
                UInt8 b = 0;
                if (!hwReadByte(MW8897_FW_DUMP_START + i, &b)) {
                    size = 0;
                    break;
                }
                size |= (UInt32)b << (i * 8);
            }
        }
        if (idx < 16)
            fSoftc.fwdDumpSize[idx] = size;
        if (size == 0) {
            /* "Firmware dump Finished!" - the documented end marker. */
            hwWrite(MW8897_FW_DUMP_CTRL, MW8897_FW_DUMP_READ_DONE);
            break;
        }

        const UInt8 done = (UInt8)(MW8897_FW_DUMP_DONE_BASE + idx);
        for (UInt32 round = 0; round < MW8897_FW_DUMP_ROUNDS; round++) {
            st = mwFwDumpRdwr(done);
            if (st == 0) {
                stopped = true;
                break;
            }
            for (UInt32 off = MW8897_FW_DUMP_START;
                 off <= MW8897_FW_DUMP_END; off++) {
                UInt8 b = 0;
                if (!hwReadByte(off, &b)) {
                    stopped = true;
                    break;
                }
                if (fSoftc.fwDumpBytes < fSoftc.fwDumpBudget &&
                    fSoftc.fwDumpBytes < MW8897_FW_DUMP_CAP)
                    gFwDump[fSoftc.fwDumpBytes++] = b;
            }
            if (st == 2)                  /* region complete */
                break;
            if (fSoftc.fwDumpBytes >= fSoftc.fwDumpBudget) {
                stopped = true;           /* byte budget reached */
                break;
            }
            if ((mwAbsMs() - t0) >= MW8897_FW_DUMP_MS) {
                stopped = true;           /* wall-clock budget reached */
                break;
            }
        }
        if (stopped)
            break;
    }

    fSoftc.fwDumpStatus = (fSoftc.fwDumpBytes > 0) ? 1 : 2;
    fSoftc.fwDumpSeq++;
    MWLOG("fwdump: %u bytes from %u region(s), status=%u%s (%s)",
          (unsigned)fSoftc.fwDumpBytes, (unsigned)regions,
          (unsigned)fSoftc.fwDumpStatus, stopped ? ", truncated" : "", why);
    mwTrace("fwdump captured");
}

UInt32
ItlMw8897::hwPollEvents(bool ackInt)
{
    if (fSoftc.evtRing == NULL || fSoftc.evtBufs == NULL)
        return 0;

    UInt8 *ring = (UInt8 *)fSoftc.evtRing->getBytesNoCopy();
    UInt8 *bufs = (UInt8 *)fSoftc.evtBufs->getBytesNoCopy();
    const IOPhysicalAddress ebp = fSoftc.evtBufsAddr ? fSoftc.evtBufsAddr
        : fSoftc.evtBufs->getPhysicalAddress();
    UInt32 count = fSoftc.evtBdCount;
    if (count < MW8897_MAX_EVT_BD || count > MW8897_MAX_EVT_BD_HW)
        count = MW8897_MAX_EVT_BD;
    IOPhysicalAddress eend = ebp + (count * MW8897_EVT_BUF_SIZE);
    if (ring == NULL || bufs == NULL)
        return 0;

    UInt32 wr = hwRead(MW8897_SCRATCH_11);
    UInt32 rd = fSoftc.evtRd;
    UInt32 handled = 0;

    while (handled < count) {
        bool diff = ((wr & MW8897_EVTBD_MASK) != (rd & MW8897_EVTBD_MASK));
        bool roll = ((wr & 0x80) == (rd & 0x80));
        if (!diff && !roll)
            break;
        UInt32 idx = rd & MW8897_EVTBD_MASK;
        if (idx >= count) {
            MWLOG("event: index %u outside %u descriptors", idx, count);
            break;
        }
        MwEvtDesc *d = (MwEvtDesc *)(ring + idx * MW8897_EVT_BD_SIZE);
        IOPhysicalAddress pa = d->paddr;
        if (pa < ebp || pa + 4 > eend) {
            MWLOG("event: descriptor %u out-of-range paddr 0x%llx", idx,
                  (unsigned long long)pa);
            break;
        }
        UInt8 *buf   = bufs + (pa - ebp);
        UInt16 len   = *(UInt16 *)(buf + 0);
        UInt16 type  = *(UInt16 *)(buf + 2);
        UInt32 cause = len >= 8 ? *(UInt32 *)(buf + 4) : 0;
        UInt32 eid   = cause & MW8897_EVENT_ID_MASK;

        fSoftc.evtCount++;
        if (fSoftc.evtCount <= 12)
            MWLOG("event: id=0x%03x len=%u type=%u", eid, len, type);

        /*
         * The firmware owns the 802.11 state machine, so it is also the only
         * one that notices a dead link: the host never sees the AP's beacons
         * (this is a fullmac) and every synthetic beacon we feed net80211 comes
         * from the last scan. Ignoring these events is why the UI showed full
         * bars after the AP was out of range and the interface never
         * disconnected or rescanned.
         *
         * IDs from mwifiex fw.h: EVENT_LINK_LOST 0x003,
         * EVENT_DEAUTHENTICATED 0x008, EVENT_DISASSOCIATED 0x009,
         * EVENT_PRE_BEACON_LOST 0x031.
         *
         * The actual state change runs from the service loop, not from here:
         * this function is also called from hwSendCommand()'s wait loop, where
         * touching net80211 state would be re-entrant.
         */
        /*
         * Keep the last few events for the freeze snapshot. Every event is
         * recorded, not just the interesting ones: after a freeze the question
         * is precisely what the firmware was saying just before it stopped, and
         * an event nobody classified (0x06a, 0x017, ...) is part of the answer.
         */
        {
            const UInt32 ei = gFrz.evtIdx & (MW_FRZ_EVT - 1);
            gFrz.evtMs[ei] = (UInt32)(mwAbsMs() & 0xFFFFFFFFu);
            gFrz.evtId[ei] = eid;
            gFrz.evtLen[ei] = len;
            for (unsigned b = 0; b < 4; b++) {
                const UInt32 off = 8u + b * 4u;
                gFrz.evtBody[ei][b] = (off + 4u <= len)
                    ? (UInt32)(buf[off] | (buf[off+1] << 8) |
                               (buf[off+2] << 16) | ((UInt32)buf[off+3] << 24))
                    : 0;
            }
            gFrz.evtIdx = ei + 1;
            if (gFrz.evtN < MW_FRZ_EVT)
                gFrz.evtN++;
        }

        if (eid == 0x003 || eid == 0x008 || eid == 0x009 || eid == 0x031) {
            if (eid != 0x031 || !fSoftc.linkLostPending) {
                fSoftc.linkLostPending = 1;
                fSoftc.linkLostEid = eid;
            }
            mwTrace(eid == 0x031 ? "beacon lost" : "fw link lost");
        }

        /*
         * Block-Ack setup (2026-11-02).
         *
         * The AP initiates A-MPDU with an ADDBA Request, which the firmware
         * hands to the host as EVENT_ADDBA carrying a
         * host_cmd_ds_11n_addba_req body, and the host is expected to answer
         * with HostCmd 0x00CF (mwifiex sta_event.c:969-974). Ignoring it - what
         * this HAL did until now - leaves the link with no BA session, i.e. one
         * MPDU and one ACK per frame, which is the measured ~7% efficiency.
         *
         * Only queued here: this function also runs inside hwSendCommand()'s
         * wait loop, where starting another command would re-enter.
         */
        if (eid == MW8897_EVENT_ADDBA && len >= 8 + sizeof(fSoftc.addbaReq)) {
            memcpy(fSoftc.addbaReq, buf + 8, sizeof(fSoftc.addbaReq));
            fSoftc.addbaPending = 1;
            fSoftc.addbaReqs++;
            if (fSoftc.addbaReqs <= 6) {
                const UInt8 *r = fSoftc.addbaReq;
                MWLOG("addba: request tid=%u dialog=%u param=0x%04x tmo=%u ssn=%u "
                      "peer=%02x:%02x:%02x:%02x:%02x:%02x",
                      (unsigned)((r[8] | (r[9] << 8)) >> 2), (unsigned)r[7],
                      (unsigned)(r[8] | (r[9] << 8)),
                      (unsigned)(r[10] | (r[11] << 8)),
                      (unsigned)(r[12] | (r[13] << 8)),
                      r[1], r[2], r[3], r[4], r[5], r[6]);
            }
        }

        /*
         * DELBA / BA stream timeout (2026-11-08, upstream sta_event.c:975-985).
         *
         * EVENT_DELBA 0x034 and EVENT_BA_STREAM_TIEMOUT 0x037 both mean a
         * session this host opened (or answered) is gone. Upstream deletes its
         * table entry so the stream can be set up again; this HAL ignored both,
         * so after the AP tore a session down the host still believed it had
         * one, never retried, and left the firmware's aggregation bookkeeping
         * half-open - the state that later rejects ordinary commands.
         *
         * Bookkeeping only (no HostCmd here): same rule as EVENT_ADDBA above.
         * The TID sits in the top nibble of the parameter word at offset 12
         * (11n.h DELBA_TID_POS = 12, DELBA_PARAM_SET layout).
         */
        if ((eid == 0x034 || eid == 0x037) && len >= 8 + 16) {
            const UInt8 *b = buf + 8;
            const UInt16 pset = (UInt16)(b[12] | (b[13] << 8));
            const UInt8 tid = (UInt8)((pset >> 12) & 0x7);
            fSoftc.txBaTids &= ~(1u << tid);
            fSoftc.txBaDone &= ~(1u << tid);   /* a fresh request is allowed */
            MWLOG("addba: %s for tid=%u - session cleared, a new one may be set up",
                  eid == 0x034 ? "DELBA from the AP" : "BA stream timeout",
                  (unsigned)tid);
            mwTrace(eid == 0x034 ? "delba" : "ba timeout");
        }

        /*
         * Events this HAL still does not act on (2026-11-18, task 6-3).
         *
         * These are counted, never handled - deliberately. The open question is
         * whether the firmware reports a power-state transition (PS_AWAKE /
         * PS_SLEEP), a TX-flow-control pause (TX_DATA_PAUSE) or a host-sleep
         * action request (HS_ACT_REQ) at the moment RX submission stops. Every
         * capture so far had no counter for them, so "the firmware never sent
         * one" and "it sent one and we ignored it" were indistinguishable.
         *
         * IDs and names come from two independent sources that agree: mwifiex
         * (reference/mwifiex/src/fw.h:533-591) and the Windows driver's event
         * dispatcher, which keys on 0x80000000|id (artifacts/windows-driver,
         * disassembled 2026-11-18: 0x8000000a/0b PS_AWAKE/PS_SLEEP,
         * 0x80000055 TX_DATA_PAUSE, 0x80000047 HS_ACT_REQ).
         *
         * Logging is bounded: first occurrence, then every 128th, so a firmware
         * that repeats one of these every tick cannot flood the kernel log.
         */
        switch (eid) {
        case 0x00a: fSoftc.evtPsAwake++;     break;
        case 0x00b: fSoftc.evtPsSleep++;     break;
        case 0x055: fSoftc.evtTxPause++;     break;
        case 0x047: fSoftc.evtHsAct++;       break;
        case 0x059: fSoftc.evtRxbaSync++;    break;
        case 0x02b: fSoftc.evtPortRelease++; break;
        case 0x017: fSoftc.evtWmm++;         break;
        default: break;
        }
        if (fSoftc.hsOn || fSoftc.autoDsOn || fSoftc.psModeOn)
            mwPsEvent(eid);
        if (eid == 0x00a || eid == 0x00b || eid == 0x055 || eid == 0x047) {
            const UInt32 seen = (eid == 0x00a) ? fSoftc.evtPsAwake :
                                (eid == 0x00b) ? fSoftc.evtPsSleep :
                                (eid == 0x055) ? fSoftc.evtTxPause
                                               : fSoftc.evtHsAct;
            if (seen == 1 || (seen & 0x7f) == 0) {
                const char *what = (eid == 0x00a) ? "PS_AWAKE" :
                                   (eid == 0x00b) ? "PS_SLEEP" :
                                   (eid == 0x055) ? "TX_DATA_PAUSE"
                                                  : "HS_ACT_REQ";
                MWLOG("event: id=0x%03x %s seen %u time(s) - counted, not acted on",
                      eid, what, (unsigned)seen);
            }
        }

        d->paddr = 0;
        d->len   = 0;
        d->flags = 0;
        UInt32 next = (rd + 1) & MW8897_EVTBD_MASK;
        UInt32 rb   = rd & 0x80;
        if (next >= count) {
            next = 0;
            rb ^= 0x80;
        }
        rd = rb | next;
        handled++;
        d->paddr = pa;                  /* descriptor back for firmware reuse */
        d->len   = MW8897_EVT_BUF_SIZE;
    }

    if (handled) {
        /* mwifiex ack order: publish the host read pointer, then complete. */
        hwWrite(MW8897_SCRATCH_10, rd);
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INT_EVENT_DONE);
        fSoftc.evtRd = rd;
    } else if (!fSoftc.cmdInFlight &&
               (hwRead(MW8897_HOST_INT_STATUS) & MW8897_HOST_INTR_EVENT_RDY)) {
        /*
         * mwifiex's other branch (pcie.c:1903-1906): EVENT_RDY with no new ring
         * entry is still acknowledged with CPU_INTR_EVENT_DONE. Without it the
         * event handshake stays half-open and CPU_INT_STATUS keeps reading
         * 0x20 (EVENT_DONE) - measured in every post-association timeout on
         * 2026-10-30. The firmware appears to hold command processing until
         * this acknowledgement arrives, which is why TX/RX kept working while
         * every HostCmd timed out.
         */
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INT_EVENT_DONE);
    }
    if (ackInt)
        hwAckHostInt();
    return handled;
}

/*
 * Answer an ADDBA Request: HostCmd 0x00CF, port of
 * mwifiex_cmd_11n_addba_rsp (11n_rxreorder.c:452-520) and of its call site in
 * mwifiex sta_event.c:969-974.
 *
 * Why this matters: without a Block-Ack session the downlink can only carry
 * single MPDUs, each with its own ACK and backoff - the ~7 % airtime efficiency
 * measured at both 2.4 and 5 GHz on 2026-11-02. The window is clamped to this
 * HAL's RX ring depth (32 descriptors) instead of mwifiex's 64
 * (MWIFIEX_STA_AMPDU_DEF_RXWINSIZE): the firmware cannot hold more frames than
 * the ring has buffers, so a larger window could only stall it.
 *
 * Runs on the service thread with no command in flight.
 */
bool
ItlMw8897::mwHandleAddba()
{
    const UInt8 *r = fSoftc.addbaReq;      /* host_cmd_ds_11n_addba_req */
    MwAddbaRsp rsp;

    memset(&rsp, 0, sizeof(rsp));
    memcpy(rsp.peer_mac, r + 1, 6);        /* [0] is add_req_result */
    rsp.dialog_token = r[7];

    UInt16 param = (UInt16)(r[8] | (r[9] << 8));
    const UInt8 tid = (UInt8)((param >> 2) & 0xF);
    /*
     * TID gate (2026-11-09, A1). The request is always answered - leaving it
     * half-open is the old bug - but under mw8897.rxba=2 (default) only TID 0
     * gets a session; every other TID is declined with status 37. Evidence:
     * freeze-1 had the data engine die under two concurrent RX BA sessions
     * (TID 0 + TID 4); upstream gates per TID via aggr_prio_tbl (11n.h:81,
     * 11n.c:168-179). rxba=1 accepts everything (old behavior), 0 declines
     * everything.
     */
    const bool decline = (fSoftc.rxbaMode == 0) ||
                         (fSoftc.rxbaMode == 2 && tid != 0);
    rsp.status_code  = decline ? MW8897_ADDBA_RSP_DECLINED
                               : 0;       /* ADDBA_RSP_STATUS_ACCEPT */

    param = (UInt16)((param & ~(0x7Fu << 6)) | (32u << 6));
    rsp.block_ack_param_set = param;
    rsp.block_ack_tmo = (UInt16)(r[10] | (r[11] << 8));
    rsp.ssn           = (UInt16)(r[12] | (r[13] << 8));

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    const bool sent = hwSendCommand(HOSTCMD_11N_ADDBA_RSP, 1, sizeof(rsp), &rsp,
                                    1000, &resp, &size, &result);
    if (!sent || result != 0) {
        fSoftc.addbaRspFail++;
        MWLOG("addba: response %s (size=%u result=0x%04x)",
              sent ? "refused" : "no response", size, result);
        return false;
    }
    if (decline) {
        fSoftc.addbaRefused++;
        if (fSoftc.addbaRefused <= 8) {
            MWLOG("addba: declined tid=%u dialog=%u (rxba=%u, status=37)",
                  (unsigned)tid, (unsigned)rsp.dialog_token,
                  (unsigned)fSoftc.rxbaMode);
        }
        mwTrace("addba declined");
        return true;
    }
    fSoftc.addbaRspOk++;
    if (fSoftc.addbaRspOk <= 8) {
        MWLOG("addba: accepted tid=%u win=%u ssn=%u dialog=%u result=0x%04x",
              (unsigned)tid, (unsigned)((param >> 6) & 0x7F),
              rsp.ssn, rsp.dialog_token, result);
    }
    return true;
}

/*
 * Originate a TX Block Ack (HostCmd 0x00CE), the uplink counterpart.
 *
 * The AP only asks for BA on its own downlink. For our uplink the host has to
 * open the session, which mwifiex does from the WMM queue as soon as a TID has
 * queued more than a few packets (wmm.c:1447-1457 -> mwifiex_send_addba,
 * 11n.c:576-632): param_set = (tid << 2) | (64 << 6) | IMMEDIATE_BLOCK_ACK(2),
 * timeout 0xffff, a non-zero dialog token. Without it the firmware can only
 * send single MPDUs on our side too - the uplink measured 1.0 frame per
 * doorbell and 0.35-0.47 MB/s.
 *
 * Runs on the service thread with no command in flight.
 */
bool
ItlMw8897::mwSendTxAddba(UInt8 tid)
{
    struct ieee80211com *ic = &fSoftc.ic;
    if (ic->ic_bss == NULL || fSoftc.txBaDead)
        return false;

    MwAddbaReq req;
    memset(&req, 0, sizeof(req));
    memcpy(req.peer_mac, ic->ic_bss->ni_bssid, 6);
    /*
     * Dialog token: increment, skip 0 (mwifiex 11n.c:580,620-624).
     *
     * It used to be the constant 1. Reusing one token for every session and
     * every retry makes a new request indistinguishable from a duplicate of the
     * old one, on the AP side and inside the firmware alike - and a BA session
     * that the AP reads as a duplicate is exactly the state that leaves the
     * firmware's aggregation bookkeeping half-open.
     */
    if (++fSoftc.txBaDialog == 0)
        fSoftc.txBaDialog = 1;
    req.dialog_token = (UInt8)fSoftc.txBaDialog;
    req.block_ack_param_set = (UInt16)(((tid & 0x7u) << 2) |
                                       (64u << 6) |        /* TX window      */
                                       0x0002u);           /* immediate BA   */
    if (tid == 0)
        req.block_ack_param_set |= 0x0001u;                /* A-MSDU inside  */
    req.block_ack_tmo = 0xFFFF;                            /* fw default     */
    req.ssn = 0;

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    const bool sent = hwSendCommand(HOSTCMD_11N_ADDBA_REQ, 0, sizeof(req), &req,
                                    1000, &resp, &size, &result);

    /*
     * Read the per-command result, not just the transport result.
     *
     * HostCmd_CMD_11N_ADDBA_REQ answers with host_cmd_ds_11n_addba_rsp
     * (fw.h:1714): byte 0 is add_rsp_result and byte 8 is status_code. Upstream
     * branches on both (11n.c:142-170): a non-zero status_code means the AP
     * refused, BA_RESULT_TIMEOUT (0x2) means "try again later", anything else
     * means "this stream is not allowed" and the table entry is dropped.
     *
     * This HAL only ever looked at the transport result, so a rejected session
     * counted as a success and stayed in the firmware - chapter and verse for
     * the 2026-11-02 experiment that associated fine and then could not DHCP.
     */
    UInt8 addRspResult = 0xFF;
    UInt16 statusCode = 0xFFFF;
    if (sent && resp != NULL && size >= 10) {
        addRspResult = resp[0];
        statusCode = (UInt16)(resp[8] | (resp[9] << 8));
    }

    if (!sent || result != 0 || statusCode != 0) {
        fSoftc.txBaFail++;
        fSoftc.txBaDone |= (1u << (tid & 7));   /* one retry per association */
        MWLOG("addba: tx req tid=%u dialog=%u failed (sent=%d result=0x%04x "
              "add_rsp=%u status=0x%04x size=%u)",
              (unsigned)tid, (unsigned)req.dialog_token, sent ? 1 : 0,
              (unsigned)result, (unsigned)addRspResult, (unsigned)statusCode,
              (unsigned)size);
        /*
         * Upstream retries only on a timeout; a straight refusal marks the
         * stream unusable for the session. Keep that distinction, and make the
         * refusal permanent so the service loop stops asking: a firmware that
         * refused once will refuse again, and re-asking poisons its state.
         */
        if (addRspResult != 0x2 && statusCode != 0)
            fSoftc.txBaDead = true;
        return false;
    }

    fSoftc.txBaOk++;
    fSoftc.txBaTids |= (1u << (tid & 7));
    fSoftc.txBaEstMs = mwAbsMs();
    /*
     * A session just changed how the firmware aggregates, so give the RX
     * watchdog a fresh window: the kill switch below must measure a freeze
     * that started *after* this point, not one that was already running.
     */
    fSoftc.rxProgressAbsMs = mwAbsMs();
    fSoftc.txAtRxProgress = fSoftc.txSent;
    fSoftc.rxFramesAtProgress = fSoftc.rxFrames;
    MWLOG("addba: tx session tid=%u dialog=%u param=0x%04x add_rsp=%u "
          "status=0x%04x -> uplink A-MPDU enabled",
          (unsigned)tid, (unsigned)req.dialog_token, req.block_ack_param_set,
          (unsigned)addRspResult, (unsigned)statusCode);
    return true;
}

/*
 * Tear a TX BA session down (HostCmd 0x00CF with DELBA semantics is 0x00CE's
 * counterpart: mwifiex uses HostCmd_CMD_11N_DELBA, 11n.c:640-660).
 *
 * Upstream always cleans up: on a refused request, on EVENT_DELBA, on
 * BA_STREAM_TIMEOUT. This HAL had no such path, so a session the AP dropped
 * stayed in the firmware's table for the rest of the association.
 */
bool
ItlMw8897::mwSendDelba(UInt8 tid, UInt8 initiator)
{
    struct ieee80211com *ic = &fSoftc.ic;
    if (ic->ic_bss == NULL)
        return false;

    MwDelbaReq req;
    memset(&req, 0, sizeof(req));
    memcpy(req.peer_mac, ic->ic_bss->ni_bssid, 6);
    req.del_ba_param_set = (UInt16)((UInt16)(tid & 0x7u) << 12);   /* DELBA_TID_POS */
    if (initiator)
        req.del_ba_param_set |= 0x0800u;   /* DELBA_INITIATOR */

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    const bool sent = hwSendCommand(HOSTCMD_11N_DELBA, 1, sizeof(req), &req,
                                    1000, &resp, &size, &result);
    fSoftc.txBaTids &= ~(1u << (tid & 7));
    MWLOG("addba: tx delba tid=%u initiator=%u %s (result=0x%04x)",
          (unsigned)tid, (unsigned)initiator, sent ? "sent" : "no response",
          (unsigned)result);
    return sent;
}


/**
 * React to a firmware link-loss event.
 *
 * Runs on the service thread with no command in flight. The firmware already
 * dropped the association on its side, so this only has to make the host agree:
 * close the port, drop the stale keys from our own state, take the link down
 * (that is what makes net80211/DLIL notice and what makes the UI stop showing
 * full bars), then start a fresh join for the configured SSID - which is also
 * the "scan on its own" behaviour that was missing.
 */
/*
 * The chip has just been initialised (power-on, reset or firmware re-download):
 * put every piece of host-side state back to what it is at bring-up, then let
 * net80211 rescan.
 *
 * The event read pointer is the part that matters. Upstream rebuilds the rings
 * in mwifiex_reinit_sw() for exactly this reason; here the phase bit is spelled
 * out at the bring-up site (see the evtRd comment in hwRadioBringUp): the ring
 * index carries a phase the firmware flips when it wraps, so a stale pointer
 * makes hwPollEvents() report "no events" forever, the firmware never gets its
 * event ring acknowledged, and every command issued afterwards waits for a
 * completion that cannot arrive. That is what froze the machine on the AP join
 * after the first successful hibernation resume (2026-11-23 01:0x): the wake
 * path reset the RX pointer but kept evtRd from the previous boot.
 */
bool
ItlMw8897::mwChipBackOnline()
{
    struct ieee80211com *ic = &fSoftc.ic;

    fSoftc.evtRd = 0x80;                 /* phase bit set at power-on */
    fSoftc.rxWr = fSoftc.rxWrLast = 0;
    fSoftc.rxRd = MW8897_RX_WRAP_BIT;    /* wrap marker set, as upstream */
    hwWrite(MW8897_SCRATCH_10, fSoftc.evtRd);

    fSoftc.cmdInFlight = 0;
    fSoftc.cmdTimeouts = 0;
    fSoftc.assocAid = 0;
    fSoftc.assocStatus = 0;
    /*
     * A freshly downloaded firmware starts both rings at zero, so the host
     * side has to follow. The restart pipeline already did this before
     * hwRadioBringUp(); the wake path now shares the same routine, and leaving
     * txWr at its pre-sleep value makes the first post-resume submission land
     * in a slot the new firmware does not expect (txRd never matches again).
     */
    fSoftc.txWr = 0;
    fSoftc.txRd = 0;
    fSoftc.txBatchOpen = false;
    fSoftc.txPending = 0;
    fSoftc.txStallTicks = 0;
    fSoftc.txStalled = false;
    fSoftc.txBaTids = 0;
    fSoftc.txBaDone = 0;
    /* New link: start both stall windows from here. */
    fSoftc.rxProgressMs = fSoftc.msNow;
    fSoftc.rxProgressAbsMs = mwAbsMs();
    mwWpaForget();
    mwWpaSetPort(false);
    ieee80211_set_link_state(ic, LINK_STATE_DOWN);

    hwPollEvents(true);                  /* drop whatever the old session left */
    const bool ok = hwEnableDataPath();
    if (ok) {
        hwPollEvents(true);
        hwScan();
    }
    fSoftc.scanDone = true;
    if (ok && ic->ic_des_esslen > 0)
        hwStartJoinThread();
    return ok;
}


/*
 * Recovery state machine (2026-11-23).
 *
 * Windows' WDI power handler has three branches (FW still alive / FW gone /
 * device not accessible); mwifiex has one full reinit (mwifiex_reinit_sw) for
 * the reset/D3cold case.  This is the macOS equivalent: transport first, then
 * the firmware cookie decides between the alive path and the full cold path.
 * No MMIO/HostCmd is allowed before mwTransportUp() returns true.
 */
enum {
    MW_REC_ABSENT = 0,
    MW_REC_TRANSPORT,
    MW_REC_BOOTROM,
    MW_REC_FW_ALIVE,
    MW_REC_RINGS,
    MW_REC_DATA_PATH,
    MW_REC_MLME,
    MW_REC_DEGRADED
};
enum { MW_REC_T_RESUME = 1, MW_REC_T_RESTART = 2 };
enum { MW_FW_BOOTROM = 0, MW_FW_ALIVE = 1, MW_FW_ABSENT = 2 };

static const char *
mwRecName(UInt32 s)
{
    switch (s) {
    case MW_REC_ABSENT:     return "absent";
    case MW_REC_TRANSPORT:  return "transport";
    case MW_REC_BOOTROM:    return "bootrom";
    case MW_REC_FW_ALIVE:   return "fw-alive";
    case MW_REC_RINGS:      return "rings";
    case MW_REC_DATA_PATH:  return "data-path";
    case MW_REC_MLME:       return "mlme";
    case MW_REC_DEGRADED:   return "degraded";
    default:                return "?";
    }
}

void
ItlMw8897::mwSetRecoveryState(UInt32 state)
{
    const bool changed = (fSoftc.recoveryState != state);
    fSoftc.recoveryState = state;
    if (changed)
        MWLOG("recover: state -> %s", mwRecName(state));
    if (fSoftc.dev != NULL)
        fSoftc.dev->setProperty("mw8897.recovery", mwRecName(state));
}

/*
 * Transport: config space -> BAR2 -> memory/bus master.  Always releases the
 * old mapping first, so a power cut that moved or cleared BAR2 cannot leave a
 * stale regs pointer behind.  hwBringUp() itself now clears hwEnabled on entry
 * and only sets it again on success.
 */
bool
ItlMw8897::mwTransportUp()
{
    if (fSoftc.dev == NULL)
        return false;

    const UInt32 barNow =
        fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    /* FLR/SBR can leave BAR2 at 0x0000000c or any other non-zero value, not
     * only 0; the saved enumeration value is the only correct one. */
    if (fSoftc.bar2Base != 0 && barNow != fSoftc.bar2Base) {
        fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, fSoftc.bar2Base);
        IOSleep(20);
    }
    if (fSoftc.bar2Map != NULL) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
    }
    fSoftc.regs = NULL;

    if (!hwBringUp(fSoftc.dev)) {
        fSoftc.hwEnabled = false;
        mwSetRecoveryState(MW_REC_ABSENT);
        return false;
    }
    mwSetRecoveryState(MW_REC_TRANSPORT);
    return true;
}

/*
 * Firmware cookie, after transport is known good.  This is the same signal as
 * Windows' 0xCFC/0xCF0 == 0xFEDCBA00 check and mwifiex's fw_status poll.
 */
UInt32
ItlMw8897::mwFwState()
{
    UInt32 st = 0xFFFFFFFFu;
    for (UInt32 i = 0; i < 40; i++) {      /* 2 s, 50 ms steps */
        st = hwRead(MW8897_SCRATCH_3);
        if (st != 0xFFFFFFFFu)
            break;
        IOSleep(50);
    }
    if (st == 0xFFFFFFFFu)
        return MW_FW_ABSENT;
    if (st == MW8897_FW_READY)
        return MW_FW_ALIVE;
    return MW_FW_BOOTROM;
}

bool
ItlMw8897::mwRecoverFail(const char *why)
{
    MWLOG("recover: FAILED at %s (state=%s)",
          why != NULL ? why : "?", mwRecName(fSoftc.recoveryState));
    fSoftc.radioUp = false;
    fSoftc.radioDegraded = true;
    fSoftc.scanDone = true;
    fSoftc.joinPending = 0;
    fSoftc.assocPending = 0;
    ieee80211_set_link_state(&fSoftc.ic, LINK_STATE_DOWN);
    mwSetRecoveryState(MW_REC_DEGRADED);
    return false;
}

bool
ItlMw8897::mwRecover(UInt32 trigger)
{
    /* Recovery owns the degraded latch: clear it before the transport read,
     * then put it back on any failure. Without this, hwRead()/hwWrite()
     * refuse every register on a retry after a timeout. */
    fSoftc.radioDegraded = false;

    if (!mwTransportUp())
        return mwRecoverFail("transport");

    const UInt32 fw = mwFwState();
    if (fw == MW_FW_ABSENT)
        return mwRecoverFail("firmware/device did not answer");

    if (fw == MW_FW_ALIVE) {
        mwSetRecoveryState(MW_REC_FW_ALIVE);
        MWLOG("recover: firmware alive (scr3=0x%08x), no re-download",
              (unsigned)MW8897_FW_READY);
        /*
         * Resume: the chip kept running, so its ring pointers, our host
         * phases and the association all survived.  Only the interrupt mask
         * was dropped in hwSuspendPrep(); the caller restores it.
         */
        if (trigger == MW_REC_T_RESUME) {
            /*
             * S3 only: the firmware survived, so a Host Sleep configuration
             * from hwSuspendPrep() is still armed. Cancel it before any data
             * command (mwifiex_pcie_resume -> mwifiex_cancel_hs). S4 never
             * gets here; it takes the cold path and mwRadioBringUp resets the
             * flags.
             */
            if (fSoftc.hsOn && fSoftc.hsConfigured)
                (void)mwHsCancel();
            return true;
        }
        /*
         * Restart with a live firmware (resetmode=4 sends FUNC_SHUTDOWN but
         * does not power-cycle).  Re-enable the data path without resetting
         * host phases, then rescan; a failed MAC_CONTROL/scan is not a
         * "success" just because the cookie is still there.
         */
        hwPollEvents(true);
        if (!hwEnableDataPath())
            return mwRecoverFail("MAC_CONTROL on alive fw");
        hwPollEvents(true);
        if (!hwScan())
            return mwRecoverFail("scan on alive fw");
        fSoftc.scanDone = true;
        if (fSoftc.ic.ic_des_esslen > 0)
            hwStartJoinThread();
        mwSetRecoveryState(MW_REC_MLME);
        return true;
    }

    /* Boot ROM: the full cold path (Windows "FW gone", mwifiex reinit_sw). */
    mwSetRecoveryState(MW_REC_BOOTROM);
    MWLOG("recover: firmware gone (scr3 != 0x%08x), full re-init",
          (unsigned)MW8897_FW_READY);
    fSoftc.radioDegraded = false;
    fSoftc.cmdInFlight = 0;
    fSoftc.cmdTimeouts = 0;
    fSoftc.rxResyncs = 0;
    fSoftc.rxEscalations = 0;
    fSoftc.rxWr = fSoftc.rxWrLast = 0;
    fSoftc.rxRd = MW8897_RX_WRAP_BIT;
    fSoftc.evtRd = 0x80;
    fSoftc.txWr = fSoftc.txRd = 0;
    fSoftc.txBatchOpen = false;
    fSoftc.txPending = 0;
    fSoftc.txStallTicks = 0;
    fSoftc.txStalled = false;
    fSoftc.txBaTids = 0;
    fSoftc.txBaDone = 0;
    fSoftc.rxProgressMs = fSoftc.msNow;
    fSoftc.rxProgressAbsMs = mwAbsMs();

    if (!hwRadioBringUp())
        return mwRecoverFail("firmware download/rings/HW spec");
    mwSetRecoveryState(MW_REC_RINGS);
    if (!mwChipBackOnline())
        return mwRecoverFail("data path/scan");
    mwSetRecoveryState(MW_REC_MLME);
    return true;
}

void
ItlMw8897::mwHandleLinkLost()
{
    fSoftc.linkLostPending = 0;
    const UInt32 eid = fSoftc.linkLostEid;
    fSoftc.swLinkLost++;

    struct ieee80211com *ic = &fSoftc.ic;
    if (eid != 0)
        MWLOG("link: firmware reported loss (event 0x%03x, aid=0x%04x, state=%d)",
              eid, fSoftc.assocAid, (int)ic->ic_state);
    else
        MWLOG("link: the data-path watchdog declared the loss (aid=0x%04x, state=%d)",
              fSoftc.assocAid, (int)ic->ic_state);

    /*
     * Count RX-dead associations here too (2026-11-08 20:12).
     *
     * The loop breaker was first armed only in the stalled-handshake handler,
     * and that path never runs when the handshake never starts: the firmware's
     * own EVENT_DEAUTHENTICATED(0x008) arrives first, this function drops the
     * association, the join re-runs, and the cycle repeats every 4 s. Measured
     * on the first 80 MHz boot: 7 re-associations in 25 s, port.open=0 the
     * whole time, rxFrames never moving. Counting the same way on both paths is
     * what makes the hold actually trigger.
     */
    if (fSoftc.rxFrames == fSoftc.rxFramesAtAssoc) {
        if (fSoftc.rxDeadAssocs < 0xFFFF)
            fSoftc.rxDeadAssocs++;
        if (fSoftc.rxDeadAssocs >= MW8897_RXDEAD_ASSOC_MAX &&
            fSoftc.joinHoldUntil == 0) {
            fSoftc.joinHoldUntil = mwAbsMs() + MW8897_JOIN_HOLD_MS;
            MWLOG("link: %u associations in a row received nothing - pausing the "
                  "re-join for %u s so the AP can drop its stale station entry",
                  (unsigned)fSoftc.rxDeadAssocs,
                  (unsigned)(MW8897_JOIN_HOLD_MS / 1000));
            mwTrace("rejoin hold");
        }
    } else {
        fSoftc.rxDeadAssocs = 0;
    }

    fSoftc.assocAid = 0;
    fSoftc.assocStatus = 0;
    fSoftc.pendingMacCtrl = 1;      /* re-arm the data path after the rejoin */
    fSoftc.dataLostProbeMs = 0;     /* the next association starts a fresh window */
    fSoftc.slowSampleMs = 0;
    /* The BA sessions die with the link; txBaDead stays as it is (a refusal is
     * a property of the AP, not of this association). */
    fSoftc.txBaTids = 0;
    fSoftc.txBaDone = 0;
    mwWpaForget();                  /* no HostCmd: the link is already gone */
    mwWpaSetPort(false);
    ieee80211_set_link_state(ic, LINK_STATE_DOWN);

    if (ic->ic_state != IEEE80211_S_SCAN) {
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
    } else if (!fSoftc.joinPending && !fSoftc.assocPending) {
        hwStartJoinThread();
    }
    mwPublishStatus();
}

/*
 * RX ring "not empty" test, using mwifiex's 8897 phase encoding.
 *
 * The host read pointer starts with the rollover bit set while the firmware
 * write pointer starts at zero. Empty is therefore
 *
 *     (wr & 0x3FF) == (rd & 0x3FF)  &&  (wr & 0x400) != (rd & 0x400)
 *
 * and the loop runs in the complement. Comparing the two packed values for
 * plain equality (what this driver did before 2026-11-24) starts by treating
 * the initial 0x400/0x000 pair as non-empty, silently drains one whole circle
 * of zero-length descriptors, and then runs the ring in-phase with the
 * firmware - a different protocol from the one mwifiex uses for this part.
 */
static inline bool
mwRxRingNotEmpty(UInt32 wr, UInt32 rd)
{
    return ((wr & MW8897_RX_IDX_MASK) != (rd & MW8897_RX_IDX_MASK)) ||
           ((wr & MW8897_RX_WRAP_BIT) == (rd & MW8897_RX_WRAP_BIT));
}

/*
 * RX ring drain. Port of P3 pollRx (Marvell8897.cpp:2136-2284) with the
 * protocol consumers removed: C1a only counts/classifies frames to learn
 * whether the firmware delivers radio traffic inside this kext. The buffer
 * index comes from the ring pointer, never from the fw-written paddr (that was
 * the 2026-10-22 wild-pointer panic).
 */
UInt32
ItlMw8897::hwPollRx()
{
    if (fSoftc.rxBufs == NULL || fSoftc.rxRing == NULL)
        return 0;
    UInt8 *base = (UInt8 *)fSoftc.rxBufs->getBytesNoCopy();
    if (base == NULL)
        return 0;

    UInt32 wr = hwRead(MW8897_RX_WR_PTR) & MW8897_RX_PTR_MASK;
    fSoftc.rxWr = wr;
    fSoftc.rxTicks++;
    UInt32 rd = fSoftc.rxRd & MW8897_RX_PTR_MASK;
    UInt32 handled = 0;

    /*
     * Pointer comparison and advance follow mwifiex's 8897 phase encoding:
     * both sides are {rollover bit, 5-bit index}, but the host read pointer
     * carries the opposite rollover bit from the firmware write pointer when
     * the ring is empty (rd = wr ^ 0x400), and the advance normalises the
     * index to 0..31 while flipping the rollover bit exactly when it wraps
     * (Marvell8897.cpp:2140-2144, TxRingArith.h:49-56). The earlier plain
     * `rd != wr` comparison drained a zero-length circle at boot and then
     * ran the ring in-phase, which is not the protocol the firmware uses.
     */
    UInt8 stage[MW8897_RX_BUF_SIZE];
    while (mwRxRingNotEmpty(wr, rd) && handled < 32) {
        UInt32 idx = rd & (MW8897_MAX_TXRX_BD - 1);
        const UInt8 *buf = base + idx * MW8897_RX_BUF_SIZE;
        /*
         * With an IOVA the device may have written into a bounce copy, so the
         * frame is pulled through the command (IODMACommand contract). In the
         * unmapped configuration this is a straight read of our own memory.
         */
        if (fSoftc.rxBufsMap != NULL) {
            if (fSoftc.rxBufsMap->readBytes((UInt64)idx * MW8897_RX_BUF_SIZE,
                                            stage,
                                            MW8897_RX_BUF_SIZE) != kIOReturnSuccess) {
                fSoftc.rxDrop++;
                break;
            }
            buf = stage;
        }
        UInt16 pktLen = *(UInt16 *)(buf + 6);
        UInt16 pktOff = *(UInt16 *)(buf + 8);

        if (pktLen >= 14 && (UInt32)pktOff + pktLen + 4 <= MW8897_RX_BUF_SIZE) {
            const UInt8 *fr = buf + 4 + pktOff;
            const UInt16 et = (UInt16)((fr[12] << 8) | fr[13]);
            /*
             * These are Ethernet II frames, not 802.11: our MAC_CONTROL sets
             * ETHERII (hwEnableDataPath), so the firmware does the 802.11<->802.3
             * conversion in both directions - the same contract our TX side
             * relies on (mwTxDataFrame converts to 802.3 before hwTxSend).
             * Measured 2026-10-29 17:27: the first drained frames read
             * `len=60 fc=0xffff`, which is `dst = ff:ff:ff:ff:ff:ff`, i.e. a
             * 60-byte broadcast - real traffic, not garbage.
             *
             * Classification is P3's (Marvell8897.cpp:2161-2170) because it is
             * what answers the C3b question: did the AP's controlled port ever
             * open for us.
             */
            fSoftc.rxFrames++;
            if ((fr[0] & fr[1] & fr[2] & fr[3] & fr[4] & fr[5]) == 0xff)
                fSoftc.rxGroup++;
            else if (fr[0] & 0x01)
                fSoftc.rxGroup++;
            else if (fr[0] || fr[1] || fr[2])
                fSoftc.rxUcast++;
            else
                fSoftc.rxOther++;
            if (fSoftc.rxFrames <= 8) {
                MWLOG("rx: eth len=%u et=0x%04x dst=%02x:%02x:%02x:%02x:%02x:%02x",
                      pktLen, et, fr[0], fr[1], fr[2], fr[3], fr[4], fr[5]);
            }
            hwRxDeliver(fr, pktLen);
        } else if (pktLen != 0) {
            fSoftc.rxDrop++;
        }

        /*
         * Hand the descriptor back exactly the way mwifiex does
         * (pcie.c:1606-1625, PFU path for this chip: pfu_enabled = 1).
         *
         * mwifiex replaces the skb and rewrites desc2->paddr/len/frag_len/
         * offset/flags before advancing the read pointer. We reuse the same
         * buffer (we copy the frame out instead of handing the skb to the
         * stack), but the descriptor still has to be re-armed: the firmware
         * clears ownership as it writes a frame, and a descriptor nobody
         * re-arms is never used again. Without this the ring loses entries lap
         * by lap, and the firmware eventually has nowhere to deliver - which is
         * what "RX stops while TX and HostCmd keep working" looks like.
         */
        {
            MwPfuDesc *d = (MwPfuDesc *)((UInt8 *)fSoftc.rxRing->getBytesNoCopy() +
                                         idx * MW8897_TXRX_BD_SIZE);
            d->paddr    = (UInt32)((fSoftc.rxBufsAddr
                                    ? fSoftc.rxBufsAddr
                                    : fSoftc.rxBufs->getPhysicalAddress()) +
                                   idx * MW8897_RX_BUF_SIZE);
            d->len      = (UInt16)MW8897_RX_BUF_SIZE;
            d->frag_len = (UInt16)MW8897_RX_BUF_SIZE;
            d->offset   = 0;
            d->flags    = MW8897_RX_BD_FLAGS;
            __sync_synchronize();
            /*
             * With an IOVA the descriptor ring itself is a bounce copy. Push
             * this descriptor to the device before the read pointer below is
             * published, exactly like mwifiex's dma_map_single() makes the
             * rewritten descriptor visible before it writes rx_rdptr.
             */
            if (fSoftc.rxRingMap != NULL)
                fSoftc.rxRingMap->writeBytes(
                    (UInt64)idx * MW8897_TXRX_BD_SIZE, d,
                    MW8897_TXRX_BD_SIZE);
        }

        /*
         * Normalised advance (TxRingArith.h:49-56): the 5-bit index wraps and
         * the rollover bit flips exactly when it does, so the value stays in
         * the same encoding the firmware writes to 0xC08C.
         */
        {
            const UInt32 idxNext = (fSoftc.rxRd + 1) &
                                   (MW8897_MAX_TXRX_BD - 1);
            UInt32 roll = fSoftc.rxRd & MW8897_RX_WRAP_BIT;
            if (idxNext == 0)
                roll ^= MW8897_RX_WRAP_BIT;
            fSoftc.rxRd = roll | idxNext;
        }
        /*
         * Publish this descriptor's read pointer, then read the firmware's
         * write pointer back — the exact order of
         * mwifiex_pcie_process_recv_data() (pcie.c:1637-1648). The read-back
         * both flushes the posted 0xC05C write and refreshes `wr` for the next
         * loop iteration. Publishing once per drain was a throughput
         * optimisation (2026-10-31: per-frame MMIO capped the drain at
         * ~430 frames/s), but it leaves up to 32 freed descriptors invisible
         * to the firmware until the tick ends; this revision follows upstream
         * and lets the measurement decide whether that was also the RX stall.
         */
        handled++;
        wr = hwPublishPtrs();
        rd = fSoftc.rxRd & MW8897_RX_PTR_MASK;
    }
    /*
     * No hwAckHostInt() here. HOST_INT_STATUS is a single register shared with
     * the HostCmd path, whose wait loop polls it for HOST_INTR_CMD_DONE
     * (bit 2). A periodic drain that clears the whole status register can
     * swallow that bit; measured 2026-10-29 16:50, a firmware scan issued
     * after S_RUN timed out with `status 0x00000000` for a full 15 s while the
     * same build scanned fine on the next boot. The event ring has its own
     * completion path (SCRATCH_10 + CPU_INT_EVENT=EVENT_DONE in hwPollEvents),
     * so nothing here needs the global acknowledge.
     */
    return handled;
}

/*
 * Atomic publish of 0xC05C = {host TX write pointer | host RX read pointer}.
 *
 * The register is PCIE_WR_DATA_PTR_Q0_Q1 (mwifiex pcie.h:71) and carries both
 * pointers, so every writer has to read-modify-write. TX writes it from the
 * command gate; the RX service thread writes it from its own thread.
 */
UInt32
ItlMw8897::hwPublishPtrs()
{
    if (fSoftc.chPtrLock)
        IOLockLock(fSoftc.chPtrLock);
    /*
     * Both halves come from the software shadows, never from a read-back.
     *
     * Upstream publishes the RX read pointer the same way: it writes
     * `card->rxbd_rdptr | (card->txbd_wrptr & reg->tx_wrap_mask)` in one go
     * (pcie.c:1632-1635) and leaves the other half to the shadow. A read of
     * 0xC05C takes the TX write pointer from a register that the firmware
     * updates only when it retires a descriptor, so a read-modify-write can
     * publish a TX half that is older than what hwTxSend already wrote here -
     * and the write that follows then moves the TX ring backwards. That cannot
     * happen with the shadow, and it also removes one MMIO read from the drain.
     */
    hwWrite(MW8897_TX_RX_PTR, fSoftc.txWr | (fSoftc.rxRd & 0x7FF));
    /*
     * Read the RX write pointer right after publishing the read pointer,
     * exactly as mwifiex_pcie_process_recv_data() does (pcie.c:1639-1648).
     * It serves two purposes: it flushes the posted write that carries the new
     * read pointer (the 88W8897's known ASPM-sensitive posted-write problem),
     * and it returns the firmware's current write pointer so the drain loop can
     * continue without a second read. ptrflush=0 keeps the old no-read-back
     * behaviour for a single-variable comparison.
     */
    UInt32 wr = fSoftc.rxWr;
    if (fSoftc.ptrFlush != 0) {
        wr = hwRead(MW8897_RX_WR_PTR) & MW8897_RX_PTR_MASK;
        fSoftc.rxWr = wr;
    }
    if (fSoftc.chPtrLock)
        IOLockUnlock(fSoftc.chPtrLock);
    return wr;
}

/*
 * Hand one received Ethernet II frame to the network stack.
 *
 * This is deliberately NOT ieee80211_input(). With ETHERII set in MAC_CONTROL
 * the firmware converts both directions, so what arrives in the RX ring is
 * already 802.3 - feeding it to net80211 (which parses an 802.11 header) would
 * mis-read the destination MAC as a frame-control field. mwifiex does the same
 * thing on Linux: its RX path hands the skb to netif_rx as Ethernet.
 *
 * The delivery call is the exact tail of net80211's own ieee80211_input()
 * (ieee80211_input.c:723-731):
 *
 *     struct mbuf_list ml = MBUF_LIST_INITIALIZER();
 *     ml_enqueue(&ml, m);
 *     if_input(ifp, &ml);
 *
 * and if_input() (itl80211/openbsd/sys/_mbuf.cpp:57) runs that on the
 * net80211 command gate and calls
 *     ifq->iface->inputPacket(m, 0, kInputOptionQueuePacket)
 *     ifq->iface->flushInputQueue()
 * i.e. exactly the IONetworkInterface input path the 802.11 side ends in.
 *
 * The mbuf is a copy: our RX buffers belong to the firmware ring and are
 * overwritten as soon as the read pointer moves. iwn can hand over its DMA
 * buffer because it swaps in a fresh one; we cannot.
 */
bool
ItlMw8897::hwRxDeliver(const UInt8 *frame, UInt32 len)
{
    struct ieee80211com *ic = &fSoftc.ic;
    struct _ifnet *ifp = &ic->ic_ac.ac_if;

    if (frame == NULL || len < 14 || len > MW8897_RX_BUF_SIZE) {
        fSoftc.rxDrop++;
        return false;
    }
    /* Never push into an ifnet the stack has taken down. */
    if (!fSoftc.enabled || !(ifp->if_flags & IFF_UP) || ifp->iface == NULL) {
        fSoftc.rxDrop++;
        return false;
    }

    /* WPA2: EAPOL-Key is ours; do not let it reach the network stack. */
    if (mwWpaHandleEapol(frame, len))
        return true;

    /*
     * Ethernet's minimum frame is 60 bytes (without FCS). The firmware hands
     * us the on-air length, and an ARP frame is 42 bytes; the stack and the
     * peer both expect the driver to pad. Without this, the phone's ARP
     * requests for our address are processed, but our 42-byte ARP reply is
     * dropped by the AP, so it can never resolve our MAC and every NAT reply
     * (TCP SYN-ACK included) is discarded. That was the exact 2026-10-30
     * symptom: DHCP/gateway work, public traffic never comes back.
     */
    UInt32 mlen = (len < 60) ? 60 : len;
    /*
     * Non-blocking allocation, deliberately.
     *
     * IONetworkController::allocatePacket() waits (MBUF_WAITOK underneath) when
     * the system is short of packet buffers, and under sustained memory
     * pressure that wait does not end: the caller parks until memory frees,
     * which under pressure may never happen. This runs on the RX service
     * thread, so a parked allocation stops the whole data path - RX frames stop
     * being drained, the read pointer stops moving and the firmware ring fills
     * up. That is exactly the "memory usage climbs and then no data moves at
     * all" report of 2026-11-02.
     *
     * Dropping the frame is the correct answer: the firmware has already
     * acknowledged it, TCP retransmits, and the driver stays alive. The same
     * mbuf_allocpacket() call is what mwFeedBeacon() already feeds to net80211,
     * so the packet type is known to work on this stack.
     */
    mbuf_t m = NULL;
    unsigned int chunks = 1;
    if (mbuf_allocpacket(MBUF_DONTWAIT, mlen, &chunks, &m) != 0 || m == NULL) {
        if (fSoftc.rxNoBuf++ < 8)
            MWLOG("rx: no packet buffer (memory pressure), dropping frames");
        fSoftc.rxDrop++;
        return false;
    }
    mbuf_setlen(m, mlen);
    mbuf_pkthdr_setlen(m, mlen);
    memcpy(mbuf_data(m), frame, len);
    if (mlen > len)
        memset((UInt8 *)mbuf_data(m) + len, 0, mlen - len);

    struct mbuf_list ml = MBUF_LIST_INITIALIZER();
    ml_enqueue(&ml, m);
    if_input(ifp, &ml);
    fSoftc.rxFed++;
    return true;
}

/*
 * Monotonic milliseconds. Declared here because hwScan() (below) timestamps the
 * last scan for the fast-join path; the definition is further down with the
 * other time helpers.
 */
static inline UInt64 mwAbsMs(void);

/*
 * Scan. Command body and channel list are P3's (Marvell8897.cpp:1890-1934); the
 * parser only logs SSID/BSSID/RSSI/channel because C1a's question is "does a
 * scan issued from this kext return real APs at all". Feeding them into
 * net80211 is C1b (see HANDOFF).
 */
/*
 * Take the firmware off the AP it is associated to (HostCmd 0x0024).
 *
 * Split out of hwScan() on 2026-11-02 so the switch path can deauthenticate
 * *without* following it with a scan: issuing SCAN immediately after a
 * DEAUTHENTICATE, and especially right after a scan that just completed, is
 * what produced `cmd 0x0006: timeout after 15000 ms` on 2026-11-05 18:01 and
 * left "network could not be joined" (-3905) on every attempt to leave the
 * hotspot the machine was on.
 *
 * Runs with the chip gate held, no other command in flight.
 */
bool
ItlMw8897::mwDeauthCurrent()
{
    if (fSoftc.assocAid == 0)
        return true;

    MwDeauthCmd da;
    memset(&da, 0, sizeof(da));
    struct ieee80211com *dic = &fSoftc.ic;
    if (dic->ic_bss != NULL)
        memcpy(da.mac_addr, dic->ic_bss->ni_bssid, 6);
    da.reason_code = 3;             /* IEEE80211_REASON_AUTH_LEAVE */

    UInt8 *dresp = NULL;
    UInt16 dsize = 0, dres = 0;
    bool dok = hwSendCommand(HOSTCMD_802_11_DEAUTHENTICATE, 1,
                             (UInt16)sizeof(da), &da, 2000,
                             &dresp, &dsize, &dres);
    if (!dok) {
        /*
         * One retry before anyone gives up (2026-11-06).
         *
         * This firmware drops the occasional command while associated - the
         * 0x0006 sweeps do it too - and measured 22:56 that single miss was
         * enough to abort a network switch: `deauth.fail=3, deauth.ok=0`, the
         * join thread returned "deauth before the switch failed, giving up", and
         * the UI reported -3912 with the old link still up. A second 2 s attempt
         * costs nothing when the first one worked and rescues the switch when it
         * did not.
         */
        MWLOG("deauth: timeout, retrying once (aid=0x%04x)", fSoftc.assocAid);
        dresp = NULL; dsize = 0; dres = 0;
        dok = hwSendCommand(HOSTCMD_802_11_DEAUTHENTICATE, 1,
                            (UInt16)sizeof(da), &da, 2000,
                            &dresp, &dsize, &dres);
    }
    MWLOG("deauth: %s (result=0x%04x aid=0x%04x)",
          dok ? "ok" : "timeout", dres, fSoftc.assocAid);
    if (!dok) {
        fSoftc.swDeauthFail++;
        mwTrace("deauth FAIL");
        return false;
    }

    fSoftc.swDeauthOk++;
    mwTrace("deauth ok");
    /* The previous network's keys belong to an association that no longer
     * exists; dropping them here is what makes switching to an open network
     * safe. */
    mwWpaClearKeys();
    /*
     * Report the link down while the old association is gone: DHCP is driven by
     * the DLIL link transition, and the raise happens in hwAssocTask(), which
     * gives configd the down->up edge that restarts the DHCP client
     * (measured 2026-10-30 21:03).
     */
    ieee80211_set_link_state(&fSoftc.ic, LINK_STATE_DOWN);
    mwTrace("link down");
    /*
     * Forget the association only when the firmware actually took it down.
     * Clearing it on a timeout left the HAL claiming "unassociated" while the
     * chip was still associated (2026-10-29), and put the post-association
     * probe gate out of step with reality.
     */
    fSoftc.assocAid = 0;
    return true;
}

bool
ItlMw8897::hwScan(bool full)
{
    /*
     * `full` is kept in the signature because callers still distinguish the
     * boot/restart sweep from a refresh sweep, but it no longer narrows the
     * channel list: skipping the passive DFS channels cost coverage (APs on
     * DFS disappeared and were pruned), which is not a trade this driver
     * makes. See the channel loop below.
     */
    (void)full;
    /* No scan while the chip is being re-initialised or was left down. The
     * resume init's own scan sets resumeInitActive and is allowed. */
    if ((fSoftc.resumeReinit && !fSoftc.resumeInitActive) ||
        fSoftc.radioDegraded)
        return false;
    const UInt64 scanT0 = mwAbsMs();
    fSoftc.scanCount++;
    fSoftc.scanSeenCount = 0;
    fSoftc.scanSsidPendCount = 0;
    static UInt8 body[512];
    memset(body, 0, sizeof(body));

    MwScanCmd *sc = (MwScanCmd *)body;
    sc->bss_mode = 1;                          /* MWIFIEX_BSS_MODE_INFRA */
    /*
     * Probe count first, channel list second - mwifiex's order, where
     * mwifiex_cmd_802_11_scan() appends TLV_TYPE_NUMPROBES before
     * *chan_list_out (scan.c:1012-1027, 1052).
     *
     * This HAL never sent it, so the firmware used its own default of one probe
     * per channel. With the 40 ms dwell that is a single probe request per
     * channel, which is enough for a strong AP and marginal for a phone hotspot
     * at the edge: "带中文的那个 AP 搜不到" is exactly the shape of that, and the
     * descriptor list in the log confirms the firmware never reported the BSS at
     * all (so it is not an SSID-encoding problem on our side - mwFeedBeacon()
     * copies the SSID IE byte for byte and 2026-11-05 listed that same
     * non-ASCII SSID correctly).
     */
    {
        MwTlvHdr *probes = (MwTlvHdr *)(body + sizeof(MwScanCmd));
        probes->type = MW8897_TLV_TYPE_NUMPROBES;
        probes->len  = 2;
        UInt16 np = (UInt16)MW8897_SCAN_PROBES;
        memcpy((UInt8 *)(probes + 1), &np, 2);
    }
    MwTlvHdr *tlv = (MwTlvHdr *)(body + sizeof(MwScanCmd) +
                                 sizeof(MwTlvHdr) + 2);
    tlv->type = MW8897_TLV_TYPE_CHANLIST;

    static const UInt8 ch24[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 };
    static const UInt8 ch5[]  = { 36, 40, 44, 48, 52, 56, 60, 64, 100, 104,
                                  108, 112, 116, 120, 124, 128, 132, 136,
                                  140, 144, 149, 153, 157, 161, 165 };
    MwChanParam *cp = (MwChanParam *)(tlv + 1);
    UInt32 ci = 0;
    /*
     * Dwell times, restored on 2026-11-02 22:1x.
     *
     * A 60 ms active / 120 ms DFS sweep (the "faster scan" experiment) made
     * APs disappear from the list: a busy AP can delay its probe response past
     * 60 ms, and one beacon interval is 100 ms, so 120 ms on a passive channel
     * leaves no margin for the channel switch. These are the values that were
     * in use while the scan listed every AP in range.
     *
     * The connection-time win does not depend on them any more: hwJoinTask now
     * reuses a recent scan instead of sweeping twice (fast join), and a
     * rate-limited scan request is deferred instead of dropped. mw8897.scan_dwell
     * still allows a deliberate experiment (30..500 ms).
     */
    /*
     * Dwell times, taken from upstream (2026-11-06).
     *
     * mwifiex sets active 40 ms, passive 110 ms and a 50 ms gap between
     * channels (main.h:105-108, applied in scan.c:478-496) - on this very chip.
     * This HAL used 120/300, i.e. 38 channels cost 7.6 s per sweep (measured
     * every boot: "38 channels, 7623..7695 ms"), and since a scan while
     * associated does not exist yet, a 7.6 s sweep is also a 7.6 s outage.
     * 26 x 40 + 12 x 110 = 2.4 s, three times faster with the same channel
     * list.
     *
     * The 60 ms / 120 ms experiment of 2026-11-02 is NOT what is being restored:
     * that one also skipped the 12 passive DFS channels, and the APs that
     * disappeared were the ones only reachable there. The channel list below is
     * unchanged and still sweeps all 38.
     *
     * mw8897.scan_dwell still overrides the active dwell (30..500 ms); the
     * passive dwell follows it, since a passive channel needs strictly longer.
     */
    const UInt16 dwell = fSoftc.scanDwellMs ? fSoftc.scanDwellMs : 40;
    const UInt16 dwellPassive = fSoftc.scanDwellMs
                              ? (UInt16)(fSoftc.scanDwellMs + 70) : 110;

    for (UInt32 i = 0; i < sizeof(ch24); i++, ci++) {
        cp[ci].radio_type  = 0;                /* BG */
        cp[ci].chan_number = ch24[i];
        cp[ci].scan_mode   = MW8897_DISABLE_CHAN_FILT | MW8897_HIDDEN_SSID_REPORT;
        cp[ci].min_time    = 0;
        cp[ci].max_time    = dwell;
    }
    for (UInt32 i = 0; i < sizeof(ch5); i++) {
        const UInt8 ch = ch5[i];
        /*
         * DFS (radar) channels must be scanned passively: mwifiex sets
         * MWIFIEX_PASSIVE_SCAN and a longer dwell for channels flagged
         * IEEE80211_CHAN_NO_IR/RADAR (scan.c:482-496). Ours probed actively on
         * every channel with a 120 ms dwell, and a 5 GHz AP on a radar channel
         * simply never showed up - measured 2026-11-01, the iQOO hotspot was on
         * the air (a USB adapter was associated to it) while our scan listed
         * only the campus APs and one DIRECT- AP.
         */
        const bool dfs = (ch >= 52 && ch <= 64) || (ch >= 100 && ch <= 144);
        /*
         * Every channel is scanned, DFS included, in every sweep.
         *
         * 2026-11-02: skipping the 12 passive DFS channels on refresh/join scans
         * made those APs disappear from the list entirely - and because
         * mwPruneScanNodes() deletes nodes a scan did not see, an AP that is
         * only reachable on a DFS channel became unconnectable. The saving was
         * ~1.4 s; the cost was coverage, so the skip is gone.
         */
        cp[ci].radio_type  = 1;                /* A */
        cp[ci].chan_number = ch;
        cp[ci].scan_mode   = MW8897_DISABLE_CHAN_FILT |
                             MW8897_HIDDEN_SSID_REPORT |
                             (dfs ? MW8897_PASSIVE_SCAN : 0u);
        cp[ci].min_time    = 0;
        cp[ci].max_time    = dfs ? dwellPassive : dwell;
        ci++;
    }
    tlv->len = (UInt16)(ci * sizeof(MwChanParam));

    UInt32 bodyLen = sizeof(MwScanCmd) + sizeof(MwTlvHdr) + 2 +
                     sizeof(MwTlvHdr) + tlv->len;
    if (bodyLen > sizeof(body)) {
        MWLOG("scan: body overflow (%u)", bodyLen);
        return false;
    }

    /*
     * PROBE A (2026-10-29 21:1x): while associated, is the HostCmd channel dead
     * as a whole, or are only the radio-control commands (deauth / scan)
     * refused?
     *
     * Every post-association command tried so far has been either 0x0024
     * (DEAUTHENTICATE) or 0x0006 (SCAN) - both change radio state. GET_HW_SPEC
     * (0x0003) is a pure read that the boot path already uses successfully, so
     * its outcome splits the two explanations cleanly:
     *   ok=1 => the channel works while associated; scan/deauth specifically fail
     *   ok=0 => no HostCmd completes after S_RUN, whatever it is
     *
     * Bounded at 800 ms and only issued when associated, so the boot scan that
     * currently works is untouched. On failure this consumes one of the three
     * cmdTimeouts slots shared with deauth/scan, so the "degraded" latch may
     * arrive one command earlier than before - deliberate in this build.
     */
    if (fSoftc.assocAid != 0) {
        UInt8 *pr = NULL;
        UInt16 psz = 0, pres = 0;
        const bool pok = hwSendCommand(HOSTCMD_GET_HW_SPEC, 0, sizeof(MwHwSpec),
                                       NULL, 800, &pr, &psz, &pres);
        MWLOG("probe: post-assoc GET_HW_SPEC ok=%u result=0x%04x size=%u",
              pok ? 1u : 0u, pres, psz);
    }

    /*
     * C2c: take the firmware's association down before scanning again.
     *
     * Measured 2026-10-29 over three boots: the boot-time scan (not associated)
     * always answers, and the first scan issued after S_RUN always ended in
     * `cmd 0x0006: timeout after 15000 ms (status 0x00000000)` - deterministic,
     * not a race. mwifiex does not scan out of a connected state either; it
     * tears the link down with HostCmd_CMD_802_11_DEAUTHENTICATE (fw.h:353,
     * body struct fw.h:1169) first. Reason 3 is IEEE80211_REASON_AUTH_LEAVE.
     *
     * A timeout here is not fatal: the scan that follows is what matters, and a
     * firmware that was not really associated simply ignores the command.
     */
    /*
     * A plain scan (the one airportd issues to fill in the Wi-Fi list) must not
     * drop the connection (2026-11-06).
     *
     * Until now every scan deauthenticated first, because "the first 0x0006
     * after S_RUN always timed out" (2026-10-29). The consequence was hidden
     * until now: opening the Wi-Fi menu while associated tore the link down for
     * a whole 7.6 s sweep plus a re-association and a new 4-way handshake.
     * Upstream does not do this - mwifiex never deauthenticates for a scan
     * (`mwifiex_scan_networks` just sends HostCmd_CMD_802_11_SCAN, scan.c:602),
     * the firmware schedules the sweep around the association itself, and iwx
     * does the same through `begin_cache_bgscan`.
     *
     * So: a refresh scan (scanKeepLink, set by hwRefreshTask) tries the command
     * with the link up. Only a join keeps the old behaviour, because it is about
     * to associate somewhere else anyway. If the keep-link attempt gets no
     * answer, the fallback below deauthenticates and retries once - that is
     * exactly the sequence that has always worked, so a firmware that really
     * cannot scan while associated still ends up with results.
     */
    if (fSoftc.assocAid != 0 && !fSoftc.scanKeepLink) {
        (void)mwDeauthCurrent();
        if (fSoftc.radioDegraded) {
            MWLOG("scan: giving up, radio degraded after the deauthenticate");
            return false;
        }
    } else if (fSoftc.assocAid != 0) {
        MWLOG("scan: background sweep with the link up (aid=0x%04x)",
              fSoftc.assocAid);
    }

    /*
     * Start the command with a clean interrupt state: acknowledge whatever the
     * firmware has already signalled, and drain the rings from HERE only if we
     * are not about to enter the wait loop. Delivery is left to the service
     * thread (see the deadlock note in the wait loop below).
     */
    hwPollEvents(true);
    hwAckHostInt();

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    /*
     * Timeout is P3's value, not a guess. P3 sends the same 38-channel body with
     * 15000 ms (Marvell8897.cpp:1937) and it succeeds; C1a used 4000 ms, which
     * is arithmetically too short for 38 channels x 120 ms dwell (~4.6 s
     * minimum) and produced "cmd 0x0006: timeout ... status 0x00000000".
     */
    /*
     * A sweep the driver started on its own clock (or one airportd asked for
     * without the user waiting on it) must not be able to latch radioDegraded -
     * see the cmdNoLatch block in hwSendCommand().
     */
    fSoftc.cmdNoLatch = fSoftc.scanKeepLink;
    bool answered = hwSendCommand(HOSTCMD_802_11_SCAN, 1, (UInt16)bodyLen, body,
                                  15000, &resp, &size, &result);
    if (!answered && fSoftc.scanKeepLink && fSoftc.assocAid != 0 &&
        !fSoftc.radioDegraded) {
        /*
         * Bounded fallback for the keep-link scan: the firmware may refuse to
         * sweep while a station is associated. Tearing the link down and asking
         * again is the path that worked before this change, so a firmware that
         * needs it costs one 15 s timeout rather than a broken AP list.
         */
        MWLOG("scan: no answer with the link up, deauthenticating and retrying once");
        if (mwDeauthCurrent()) {
            resp = NULL; size = 0; result = 0;
            answered = hwSendCommand(HOSTCMD_802_11_SCAN, 1, (UInt16)bodyLen,
                                     body, 15000, &resp, &size, &result);
        }
    }
    fSoftc.cmdNoLatch = false;
    if (!answered) {
        MWLOG("scan: no response");
        if (fSoftc.scanKeepLink) {
            /*
             * Do not hammer a firmware that just dropped a sweep: skip the next
             * few periodic ones instead of retrying a minute later and turning a
             * 15 s stall into a permanent hole in the link.
             */
            fSoftc.autoScanHoldUntil = mwAbsMs() + MW8897_AUTO_SCAN_BACKOFF_MS;
            MWLOG("refresh: periodic sweeps paused for %u s",
                  (unsigned)(MW8897_AUTO_SCAN_BACKOFF_MS / 1000));
        }
        return false;
    }
    MWLOG("scan: body=%u resp=%u result=0x%04x", bodyLen, size, result);
    if (result != 0 || resp == NULL || size < sizeof(MwScanRspHdr))
        return false;

    const MwScanRspHdr *h = (const MwScanRspHdr *)resp;
    MWLOG("scan: bss_descript_size=%u number_of_sets=%u",
          h->bss_descript_size, h->number_of_sets);

    const UInt8 *p = resp + sizeof(MwScanRspHdr);
    UInt32 avail = size - sizeof(MwScanRspHdr);

    /* Optional band list TLV: one {band, channel} pair per AP, same order. */
    const UInt8 *chanList = NULL;
    UInt32 chanListLen = 0;
    if (h->bss_descript_size <= avail) {
        const UInt8 *tl = resp + sizeof(MwScanRspHdr) + h->bss_descript_size;
        UInt32 tlen = avail - h->bss_descript_size;
        while (tlen >= sizeof(MwTlvHdr)) {
            const MwTlvHdr *th = (const MwTlvHdr *)tl;
            if ((UInt32)th->len + sizeof(MwTlvHdr) > tlen)
                break;
            if (th->type == MW8897_TLV_TYPE_CHANNELBANDLIST) {
                chanList = tl + sizeof(MwTlvHdr);
                chanListLen = th->len;
                break;
            }
            tl += sizeof(MwTlvHdr) + th->len;
            tlen -= sizeof(MwTlvHdr) + th->len;
        }
    }

    UInt32 count = 0;
    /*
     * net80211 files beacons into its scan cache only while ic_state is SCAN
     * (ieee80211_input.c:1839 and the sibling checks at :415/:490/:518/:535).
     * Entering SCAN through ieee80211_begin_scan() is not usable here: it would
     * immediately walk the channel bitmap and end the scan before we have fed
     * anything, so the state field is set directly. It is then LEFT at S_SCAN
     * on purpose - see the tail of this function.
     *
     * ieee80211_new_state() is only a macro over ic_newstate (proto.h:130), so
     * nothing in net80211 assigns ic_state for us: whoever handles the call
     * must do it. That is why the state stalled at INIT until now.
     */
    struct ieee80211com *ic = &fSoftc.ic;
    /*
     * A keep-link sweep must NOT move ic_state (2026-11-06).
     *
     * hwScan() has always set S_SCAN so that net80211 files the beacons we feed
     * into its tree (ieee80211_input.c:2014 accepts them while
     * `ic_state == S_SCAN || F_BGSCAN`). For an associated station that is
     * wrong: measured after the first periodic sweep, `mw8897.ic.state = 1`
     * while port.open was 1 - and with the state at S_SCAN, airportd's
     * ieee80211_begin_cache_bgscan() refuses to arm a scan at all (it requires
     * S_RUN, ieee80211.c:136), and net80211's own S_SCAN paths start probing.
     *
     * F_BGSCAN is the sanctioned way to say "a sweep is running, do not
     * reassociate": it gates the beacon filing, it makes ieee80211_end_scan()
     * take its background branch, and F_DISABLE_BG_AUTO_CONNECT (which
     * begin_cache_bgscan sets and we set here for our own sweeps) keeps that
     * branch from roaming or re-joining.
     */
    if (fSoftc.scanKeepLink) {
        ic->ic_flags |= IEEE80211_F_BGSCAN;
        ic->ic_flags |= IEEE80211_F_DISABLE_BG_AUTO_CONNECT;
    } else {
        ic->ic_state = IEEE80211_S_SCAN;
    }
    UInt32 fed = 0;
    for (UInt32 i = 0; i < h->number_of_sets && avail >= 2; i++) {
        UInt16 bcn = *(const UInt16 *)p;
        p += 2;
        avail -= 2;
        if (!bcn || bcn > avail)
            break;
        const UInt8 *cur = p;
        p += bcn;
        avail -= bcn;
        if (bcn < 19)
            continue;

        const UInt8 *bssid = cur;
        UInt8 rssi = cur[6];
        const UInt8 *ie = cur + 19;
        UInt32 ielen = bcn - 19;
        UInt8 dsChan = 0;
        bool hasRsn = false;
        bool hasHtcap = false, hasVhtcap = false, hasVhtop = false;
        char ssid[33];
        UInt32 slen = 0;
        while (ielen >= 2) {
            UInt8 id = ie[0], l = ie[1];
            if ((UInt32)l + 2 > ielen)
                break;
            if (id == 0 && l <= 32) {
                memcpy(ssid, ie + 2, l);
                slen = l;
            }
            if (id == 3 && l >= 1)
                dsChan = ie[2];
            if (id == 48)                      /* RSN: decides C2a vs C2b */
                hasRsn = true;
            if (id == 45)                      /* HT Capabilities */
                hasHtcap = true;
            if (id == 191)                     /* VHT Capabilities */
                hasVhtcap = true;
            if (id == 192)                     /* VHT Operation */
                hasVhtop = true;
            ie += 2 + l;
            ielen -= 2 + l;
        }
        ssid[slen] = 0;

        UInt8 chan = dsChan, band = 0;
        if (chanList && (count + 1) * 2 <= chanListLen) {
            band = chanList[count * 2];
            chan = chanList[count * 2 + 1];
        }
        /*
         * ht/vht flags are logged because the Wi-Fi chip in the menu reads its
         * "Wi-Fi 4/5/6" label from these IEs: an AP that does not put VHT in its
         * descriptor can only ever be reported as 802.11n, no matter what our
         * association request negotiates.
         */
        MWLOG("scan: AP%u \"%s\" %02x:%02x:%02x:%02x:%02x:%02x rssi=-%u band=%u chan=%u rsn=%u ht=%u vht=%u/%u",
              count, ssid, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4],
              bssid[5], rssi, band, chan, hasRsn ? 1 : 0,
              hasHtcap ? 1 : 0, hasVhtcap ? 1 : 0, hasVhtop ? 1 : 0);
        /* C1b: hand this BSS to net80211 as a beacon (see mwFeedBeacon). */
        mwFeedBeacon(cur, bcn, rssi, chan ? chan : 1, hasRsn);
        fed++;
        count++;
    }
    /*
     * Stay in S_SCAN deliberately. AirportItlwm::setSCAN_REQ refuses to run
     * while ic_state <= IEEE80211_S_INIT (AirportSTAIOCTL.cpp:1339); only when
     * it does run does it arm the 100 ms fakeScanDone timer that posts
     * APPLE80211_M_SCAN_DONE, after which airportd pulls the BSS list out of
     * ic->ic_tree with getSCAN_RESULT. Leaving the state at INIT is exactly why
     * every scan returned 22 and the menu stayed empty.
     *
     * ieee80211_end_scan() is still NOT called: it can auto-join a BSS we have
     * no TX path for yet.
     */
    fSoftc.scanAps = count;

    /* Direct proof that getSCAN_RESULT() will have something to read. */
    UInt32 nodes = 0, withSsid = 0;
    struct ieee80211_node *ni = NULL;
    RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
        nodes++;
        if (ni->ni_esslen)
            withSsid++;
        if (nodes <= 6) {
            MWLOG("scan: node%u essid=\"%.*s\" chan=%u rssi=%d esslen=%u",
                  nodes, (int)ni->ni_esslen, (const char *)ni->ni_essid,
                  ieee80211_chan2ieee(ic, ni->ni_chan), (int)ni->ni_rssi,
                  (unsigned)ni->ni_esslen);
        }
    }
    /*
     * AirportItlwm's own contract for a HAL that is mid-scan. Its
     * setSCANCACHE_CLEAR() (AirportSTAIOCTL.cpp:1177) does
     *
     *     if ((ic->ic_flags & IEEE80211_F_BGSCAN) ||
     *         (ic->ic_flags & IEEE80211_F_ASCAN))
     *             return kIOReturnSuccess;      // keep the nodes
     *     ieee80211_free_allnodes(ic, 0);       // wipe ic_tree
     *
     * airportd asks for that clear constantly, so without the flag the five
     * nodes built above are deleted long before getSCAN_RESULT() is called -
     * measured: nodes=5 right after the scan, 0 networks by the time CoreWLAN
     * asked. net80211 sets ASCAN itself inside ieee80211_begin_scan(), but that
     * also arms the per-channel walk with ic_scan_timer, which this HAL does not
     * service (the firmware scans all channels in one command). Setting the flag
     * is therefore the stock mechanism used for its documented purpose: "a scan
     * is in progress here, do not free the BSS cache".
     */
    ic->ic_flags |= IEEE80211_F_ASCAN;
    fSoftc.scanNodes = nodes;
    /* Publish this scan's SSIDs and timestamp together, so a join running
     * concurrently never sees a half-built list (see the pending arrays). */
    if (count > 0) {
        const UInt32 n = fSoftc.scanSsidPendCount < MW8897_SCAN_SSID_SLOTS
                       ? fSoftc.scanSsidPendCount : MW8897_SCAN_SSID_SLOTS;
        for (UInt32 i = 0; i < n; i++) {
            memcpy(fSoftc.scanSsid[i], fSoftc.scanSsidPend[i],
                   fSoftc.scanSsidPendLen[i]);
            fSoftc.scanSsidLen[i] = fSoftc.scanSsidPendLen[i];
        }
        fSoftc.scanSsidCount = n;
        fSoftc.lastScanMs = mwAbsMs();
    }
    fSoftc.scanLastMs = (UInt32)(mwAbsMs() - scanT0);
    MWLOG("scan: parsed %u APs, fed %u beacons, ic_tree nodes=%u (with ssid %u); "
          "ASCAN set so setSCANCACHE_CLEAR keeps them, state left at S_SCAN; "
          "%u channels, %u ms", count, fed, nodes, withSsid, ci,
          (unsigned)fSoftc.scanLastMs);
    /*
     * Drop the APs this scan did not see - but only when it actually saw
     * something.
     *
     * Measured 2026-11-06 19:52 and again 20:16: a scan whose response carried
     * `number_of_sets=251` of garbage parsed 0 APs, and this call then deleted
     * every node: `airport -s` answered "No networks found" (and, worse,
     * `networksetup -setairportnetwork` answered "Could not find network" for
     * APs that were on the air). An empty result is not evidence that the air is
     * empty; a firmware that is busy, a sweep that lost its response, or a
     * regulatory refusal all look like that. Keep the last good list instead and
     * let the next successful sweep age it out.
     */
    if (count > 0) {
        mwPruneScanNodes();
    } else {
        MWLOG("scan: empty result, keeping the cached AP list (no pruning)");
    }
    return count > 0;
}

/*
 * Cheap stall recovery: republish the read pointer only.
 *
 * The full re-arm rewrites all 32 descriptors, including any the firmware is
 * currently filling; when the stall repeats during a download that is more
 * than it is worth. Empty in the 8897 phase encoding is rd = wr ^ 0x400, not
 * rd = wr: the host pointer carries the opposite rollover bit from the
 * firmware's write pointer. "One slot behind" was tried on 2026-10-31 18:20
 * and made the firmware stop; that was a different (invalid) encoding, not
 * the upstream phase relationship.
 */
void
ItlMw8897::mwRxNudge()
{
    fSoftc.rxRd = (fSoftc.rxWr ^ MW8897_RX_WRAP_BIT) & MW8897_RX_PTR_MASK;
    fSoftc.rxWrLast = fSoftc.rxWr;
    hwPublishPtrs();

    fSoftc.rxNudges++;
    fSoftc.rxStallTicks = 0;
    fSoftc.rxTxAtStall = fSoftc.txSent;
    mwTrace("rx nudge");
}

/*
 * Re-arm the RX ring after a stall.
 *
 * Every descriptor is rewritten with the buffer it always owns (same paddr,
 * full length, SOP|EOP) and the read pointer is set to the firmware's write
 * pointer - anything before it is by definition consumed. Bounded: only the
 * 32 descriptors of the ring, no allocation, no chip access beyond the pointer
 * publish.
 */
void
ItlMw8897::mwRxResync()
{
    UInt8 *ring = fSoftc.rxRing ? (UInt8 *)fSoftc.rxRing->getBytesNoCopy() : NULL;
    if (ring == NULL || fSoftc.rxBufs == NULL)
        return;
    const IOPhysicalAddress pa = fSoftc.rxBufsAddr ? fSoftc.rxBufsAddr
        : fSoftc.rxBufs->getPhysicalAddress();

    for (UInt32 i = 0; i < MW8897_MAX_TXRX_BD; i++) {
        MwPfuDesc *d = (MwPfuDesc *)(ring + i * MW8897_TXRX_BD_SIZE);
        d->paddr    = (UInt32)(pa + i * MW8897_RX_BUF_SIZE);
        d->len      = (UInt16)MW8897_RX_BUF_SIZE;
        d->frag_len = (UInt16)MW8897_RX_BUF_SIZE;
        d->offset   = 0;
        d->flags    = MW8897_RX_BD_FLAGS;
    }
    __sync_synchronize();

    /*
     * Empty in the 8897 phase encoding: rd = wr ^ rollover bit. The host
     * pointer must carry the opposite wrap bit from the firmware's write
     * pointer, exactly as mwifiex's initial 0x400/0x000 pair does.
     * "One behind" was tried on 2026-10-31 18:20 and made the firmware stop;
     * that was a different invalid encoding (see mwRxNudge).
     */
    if (fSoftc.rxRingMap != NULL)
        fSoftc.rxRingMap->writeBytes(0, ring,
            MW8897_MAX_TXRX_BD * MW8897_TXRX_BD_SIZE);
    fSoftc.rxRd = (fSoftc.rxWr ^ MW8897_RX_WRAP_BIT) & MW8897_RX_PTR_MASK;
    fSoftc.rxWrLast = fSoftc.rxWr;
    hwPublishPtrs();

    fSoftc.rxResyncs++;
    fSoftc.rxStallTicks = 0;
    fSoftc.rxTxAtStall = fSoftc.txSent;
    MWLOG("rx: ring re-armed after a stall (#%u, wr=0x%x rd=0x%x tx=%u)",
          (unsigned)fSoftc.rxResyncs, fSoftc.rxWr, fSoftc.rxRd,
          (unsigned)fSoftc.txSent);
    mwTrace("rx resync");
}

/*
 * Last-resort recovery: re-arm the firmware data path.
 *
 * MAC_CONTROL with RX|TX|ETHERII is what enables the data path after firmware
 * download (hwEnableDataPath). Sending it right after every association was
 * tried on 2026-10-30 (8f478ef2) and cost the boot case its connectivity, so it
 * is only used here - when the ring re-arm has failed three times in a row on a
 * link that is demonstrably sending - and after a firmware-reported link loss,
 * where the firmware has already dropped its side anyway.
 */
void
ItlMw8897::mwRxEscalate()
{
    fSoftc.rxStallStreak = 0;
    fSoftc.rxStallTicks = 0;
    fSoftc.rxTxAtStall = fSoftc.txSent;

    /*
     * rxauto=0 (2026-11-10): leave a stalled ring exactly as the firmware left
     * it. Every snapshot so far was taken after this ladder had already
     * rewritten the descriptors or the read pointer, so the pristine stall
     * state has never been captured; with the ladder off the freeze snapshot
     * is the firmware's own state and nothing else.
     */
    if (!fSoftc.rxAuto) {
        fSoftc.rxHeld++;
        return;
    }

    /*
     * MAC_CONTROL is a bring-up command upstream: it is prepared once from the
     * init path and never re-sent to a running station. Re-sending it was this
     * HAL's own idea of "re-arm the data path", and the 2026-11-07 12:10 capture
     * shows what it looks like when the firmware's data engine is gone rather
     * than merely stalled: rxEscalations reached 20 in 12 minutes, every
     * re-send was accepted by the command CPU (SCRATCH_3 READY, RSSI answers
     * arriving, cmd.timeouts 0) and the RX write pointer never moved again.
     *
     * Two per association is the whole budget. The transient stalls this
     * watchdog exists for recovered on the first or second escalation in every
     * capture where the link came back (2026-10-31 16:20 and 18:20, switch
     * instant), so the budget costs nothing in the case that works. Past it the
     * pointer-only nudge is used instead: it cannot disturb the firmware and it
     * still recovers the case where only our read pointer lost sync.
     */
    if (fSoftc.escThisAssoc >= MW8897_ESC_PER_ASSOC) {
        mwRxNudge();
        return;
    }
    fSoftc.escThisAssoc++;
    fSoftc.rxEscalations++;
    MWLOG("rx: stall survived three re-arms, re-sending MAC_CONTROL (#%u, this assoc %u/%u)",
          (unsigned)fSoftc.rxEscalations, (unsigned)fSoftc.escThisAssoc,
          (unsigned)MW8897_ESC_PER_ASSOC);
    mwTrace("rx escalate");
    if (hwEnableDataPath())
        mwRxResync();
}

/*
 * Remove scan-table nodes the most recent scan did not return.
 *
 * Same traversal as net80211's own ieee80211_clean_inactive_nodes()
 * (ieee80211_node.c:2333-2355): save the next pointer before freeing, never
 * touch a node someone holds a reference to, and never touch ic_bss - that is
 * the association, not a scan result.
 */
void
ItlMw8897::mwPruneScanNodes()
{
    struct ieee80211com *ic = &fSoftc.ic;
    struct ieee80211_node *ni, *next;
    UInt32 removed = 0;

    for (ni = RB_MIN(ieee80211_tree, &ic->ic_tree); ni != NULL; ni = next) {
        next = RB_NEXT(ieee80211_tree, &ic->ic_tree, ni);
        if (ni == ic->ic_bss || ni->ni_refcnt > 0)
            continue;
        bool seen = false;
        for (UInt32 i = 0; i < fSoftc.scanSeenCount; i++) {
            if (IEEE80211_ADDR_EQ(fSoftc.scanSeen[i], ni->ni_bssid)) {
                seen = true;
                break;
            }
        }
        if (!seen) {
            ieee80211_free_node(ic, ni);
            removed++;
        }
    }
    if (removed)
        MWLOG("scan: pruned %u node(s) not present in this scan", removed);
}

/*
 * net80211/iwm RSSI convention: the drivers store 100 + dBm (a 0..~100
 * percentage-style value) and the overlay converts back with -100 on the way
 * out. Anything outside a sane dBm range is clamped instead of wrapping.
 */
static UInt8
mwNormRssi(int dbm)
{
    if (dbm > -10)
        dbm = -10;
    if (dbm < -95)
        dbm = -95;
    return (UInt8)(100 + dbm);
}

/*
 * Ask the firmware for the live RSSI and put it where the UI reads it.
 *
 * HostCmd 0x00a4 (RSSI_INFO) is the command P3 used on this same firmware after
 * association. Without it the interface kept showing whatever RSSI the last
 * scan produced - which is why the bars were either full or empty and never
 * followed the device moving.
 *
 * Response layout (reference/mwifiex/src/fw.h:1139-1153):
 *   action, ndata, nbcn, data_rssi_last, data_nf_last, data_rssi_avg,
 *   data_nf_avg, bcn_rssi_last, bcn_nf_last, bcn_rssi_avg, bcn_nf_avg
 * so bcn_rssi_avg sits at offset 18 (little endian).
 */
void
ItlMw8897::mwRefreshRssi()
{
    struct ieee80211com *ic = &fSoftc.ic;
    if (!fSoftc.radioUp || fSoftc.radioDegraded || fSoftc.cmdInFlight)
        return;
    if (fSoftc.assocAid == 0 || ic->ic_bss == NULL)
        return;
    if (fSoftc.rssiFails >= 3)
        return;                 /* this AP does not answer 0x00a4 */

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(0x00a4, 0, 0, NULL, 300, &resp, &size, &result)) {
        /*
         * This probe must never take the radio down. hwSendCommand counts a
         * failure towards the three-in-a-row threshold that latches
         * radioDegraded, and a radio latch costs the whole session (including
         * SSH, which may run over this interface). Clear the counter and back
         * off after a few misses; the next association resets it.
         */
        fSoftc.cmdTimeouts = 0;
        if (fSoftc.rssiFails < 3)
            fSoftc.rssiFails++;
        return;
    }
    if (resp == NULL || size < 20 || result != 0)
        return;
    fSoftc.rssiFails = 0;

    /*
     * Which field carries the beacon RSSI differs between firmware builds, and
     * the first deployment read 0 from bcn_rssi_avg (offset 18) while the link
     * was clearly fine. Take all four candidates in the order that makes sense
     * for a station (beacon last, beacon average, data last, data average) and
     * use the first non-zero one; keep them all in ioreg so the right one is
     * identifiable without another rebuild.
     */
    const UInt16 vDataLast = (UInt16)(resp[6]  | (resp[7]  << 8));
    const UInt16 vDataAvg  = (UInt16)(resp[10] | (resp[11] << 8));
    const UInt16 vBcnLast  = (UInt16)(resp[14] | (resp[15] << 8));
    const UInt16 vBcnAvg   = (UInt16)(resp[18] | (resp[19] << 8));
    fSoftc.rssiField[0] = vDataLast;
    fSoftc.rssiField[1] = vDataAvg;
    fSoftc.rssiField[2] = vBcnLast;
    fSoftc.rssiField[3] = vBcnAvg;

    UInt16 raw = vBcnLast ? vBcnLast :
                 vBcnAvg  ? vBcnAvg  :
                 vDataLast ? vDataLast : vDataAvg;
    if (raw == 0 && fSoftc.rssiUpdates < 40) {
        MWLOG("rssi: response has no rssi field (size=%u bytes %02x %02x %02x %02x "
              "%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x)",
              size, resp[0], resp[1], resp[2], resp[3], resp[4], resp[5],
              resp[6], resp[7], resp[8], resp[9], resp[10], resp[11], resp[12],
              resp[13], resp[14], resp[15]);
    }

    int dbm = (int)(SInt16)raw;
    if (dbm > 0)
        dbm = -dbm;                 /* firmware reports magnitude */
    if (dbm < -95) dbm = -95;
    if (dbm > -10) dbm = -10;

    fSoftc.rssiRaw = raw;
    /* Signed dBm, not a byte-sized magnitude: -49 has to stay -49. */
    fSoftc.rssiDbm = (UInt32)(SInt32)dbm;
    fSoftc.rssiUpdates++;
    /*
     * net80211 stores RSSI normalised, not as dBm: iwm does
     *   rssi = (0 - IWM_MIN_DBM) + rssi;        /* 100 + dBm *\/
     * before handing it to rxi_rssi (hal_iwm/rx.cpp:421), and the overlay's
     * getRSSI() converts back with `-100 + ni_rssi`
     * (AirportSTAIOCTL.cpp:884). Writing the raw signed byte here made the
     * ioctl report +110 dBm for a -46 dBm link, which is why the signal
     * attenuation readout stayed wrong.
     */
    ic->ic_bss->ni_rssi = mwNormRssi(dbm);
}

/*
 * HostCmd 0x0086 MEM_ACCESS: the last remaining view into a wedged firmware
 * (2026-11-11).
 *
 * The PCIe-side dump (0xEE into SCRATCH_13, memory back through
 * 0xCF8..0xCFF) dies WITH the firmware: two captures 40 s apart on a wedged
 * chip differed in 94% of their bytes and the region table read
 * "60:809334881", i.e. nothing was being served (docs/FIRMWARE-DUMP.md §4).
 * Commands, however, keep being answered after the wedge - RSSI polling,
 * scanning and HostCmd all still work, which is the whole reason the loss is
 * hard to see. So the only observation channel left is a command that reads
 * firmware memory through the command CPU.
 *
 * mwifiex has exactly that command (fw.h:367 HostCmd_CMD_MEM_ACCESS 0x0086,
 * sta_cmd.c:1085-1115, response sta_cmdresp.c:767-776): payload
 * {u16 action, u16 reserved, u32 addr, u32 value}, action 0 = GET, and the
 * response echoes {addr, value}. This HAL never sent it.
 *
 * Safety comes from the address table, not from the firmware: every address is
 * inside the first 64 KB of ITCM, the region the healthy dump captured in full
 * (artifacts/fwdump/fwdump-1-224314.bin). An unmapped address could fault the
 * firmware side, so nothing outside that snapshot is ever touched. The healthy
 * word at each address is in the comment, so a wedged read is comparable
 * without another reference run.
 */
static const UInt32 kMwMemProbeAddr[16] = {
    0x00000, 0x00004,   /* 0xE59FF01C 0xE59FF01C  vector table (1c f0 9f e5) */
    0x00010, 0x00014,   /* 0xE59FF01C 0xE59FF01C                            */
    0x00030, 0x00034,   /* 0xFFD56CFC 0xFFD56D0C  relocated handler literals */
    0x01000, 0x02000,   /* 0x69DB6A5A 0x00000000                            */
    0x0239C, 0x04000,   /* 0x00000600 0x00800428                            */
    0x06000, 0x08000,   /* 0x000E8040 0x00000000                            */
    0x0C000, 0x0F000,   /* 0x06E80400 0x903636BF                            */
    0x0FFF0, 0x0FFFC    /* 0x07070707 0x00000000                            */
};

#define MW_MEMPROBE_WALL_MS   900u   /* whole probe (AGENTS rule 11)          */
#define MW_MEMPROBE_CMD_MS    150u   /* one MEM_ACCESS command                */
#define MW_MEMPROBE_MAX_FAIL  4u     /* stop before the channel looks dead    */

/*
 * One 0x0086 GET, counted nowhere: mwMemRead() wraps it for the 16-word probe
 * and the chunked scan counts its own reads, so the two instruments do not
 * pollute each other's counters in ioreg.
 */
bool
ItlMw8897::mwMemReadEx(UInt32 addr, UInt32 *val)
{
    if (val != NULL)
        *val = 0xFFFFFFFFu;
    if (fSoftc.cmdDma == NULL || fSoftc.rspDma == NULL)
        return false;
    if (fSoftc.radioDegraded || fSoftc.cmdInFlight)
        return false;

    /* {u16 action, u16 reserved, u32 addr, u32 value} - fw.h:1910-1915 */
    UInt8 body[12];
    memset(body, 0, sizeof(body));
    *(UInt16 *)(body + 0) = 0;              /* HostCmd_ACT_GEN_GET (fw.h:455) */
    *(UInt32 *)(body + 4) = addr;
    *(UInt32 *)(body + 8) = 0;

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_MEM_ACCESS, 0, sizeof(body), body,
                       MW_MEMPROBE_CMD_MS, &resp, &size, &result))
        return false;
    if (resp == NULL || size < sizeof(body) || result != 0)
        return false;
    if (val != NULL)
        *val = *(UInt32 *)(resp + 8);
    return true;
}

bool
ItlMw8897::mwMemRead(UInt32 addr, UInt32 *val)
{
    if (mwMemReadEx(addr, val)) {
        fSoftc.memProbeOk++;
        return true;
    }
    /*
     * A diagnostic must never latch the radio. hwSendCommand counts a
     * failure towards the three-in-a-row threshold that sets radioDegraded -
     * and a latched radio would also block the recovery this probe exists to
     * inform. Same treatment as mwRefreshRssi().
     */
    fSoftc.cmdTimeouts = 0;
    fSoftc.memProbeFail++;
    return false;
}

void
ItlMw8897::mwMemProbe(const char *why, bool force)
{
    if (!force && fSoftc.memProbeOn == 0)
        return;
    if (fSoftc.radioDegraded)
        return;

    const UInt64 t0 = mwAbsMs();
    fSoftc.memProbeSeq++;
    fSoftc.memProbeOk = 0;
    fSoftc.memProbeFail = 0;
    fSoftc.memProbeWhy = (why != NULL) ? why : "?";
    UInt32 n = 0;
    for (UInt32 i = 0; i < 16; i++) {
        if ((mwAbsMs() - t0) >= MW_MEMPROBE_WALL_MS)
            break;                          /* wall-clock budget, not a count */
        if (fSoftc.memProbeFail >= MW_MEMPROBE_MAX_FAIL)
            break;
        fSoftc.memAddr[i] = kMwMemProbeAddr[i];
        fSoftc.memVal[i] = 0xFFFFFFFFu;
        (void)mwMemRead(kMwMemProbeAddr[i], &fSoftc.memVal[i]);
        n++;
    }
    fSoftc.memProbeN = n;
    /*
     * One line with the first four words. Healthy, [0] must read 0xE59FF01C
     * (the ARM vector instruction 1c f0 9f e5): that single value proves the
     * command really reached firmware memory rather than echoing our buffer.
     */
    MWLOG("mem: probe #%u (%s) n=%u ok=%u fail=%u [0]=0x%08x [1]=0x%08x "
          "[2]=0x%08x [3]=0x%08x",
          (unsigned)fSoftc.memProbeSeq, fSoftc.memProbeWhy, (unsigned)n,
          (unsigned)fSoftc.memProbeOk, (unsigned)fSoftc.memProbeFail,
          fSoftc.memVal[0], fSoftc.memVal[1], fSoftc.memVal[2],
          fSoftc.memVal[3]);
    mwTrace("mem probe");
}

/*
 * Chunked ITCM scan (2026-11-20): the read-only instrument the wedge needs.
 *
 * The 16-word probe above answers "can the command CPU still read ITCM?". It
 * cannot answer "what changed", because its addresses were picked for being
 * stable. This walks the whole 64 KB the healthy dump covers, 64 words (256 B)
 * per chunk, reduces each chunk to a CRC and keeps the words themselves, so a
 * chunk that changed can be reported address by address.
 *
 * Why a recent reference and not the healthy dump file: two healthy dumps 21
 * minutes apart already differ in 0/256 words on the code pages but 163-227/256
 * on the stack pages (artifacts/fwdump/fwdump-1-222204.bin vs
 * fwdump-1-224314.bin). Comparing against an old image would report the stack,
 * not the wedge. So each chunk carries memScanStable[c] = passes in a row
 * without a change, and a capture pass only re-reads the chunks above
 * memscan_stable. That makes the question sharp: "which word had been stable
 * for N passes and changed in the pass after RX died?"
 *
 * Bounds (AGENTS.md rule 11): one chunk per service tick, MW_MEMSCAN_SLICE_MS
 * per tick, 4 consecutive read failures abort, one pass per memscan_period, at
 * most 8 capture passes per boot (the freeze ring's own limit), and a capture
 * stops at memscan_capture ms. Nothing here writes firmware memory.
 */
static inline UInt32
mwMemScanSeed(UInt32 chunk)
{
    return 0x811C9DC5u ^ chunk;
}

static inline UInt32
mwMemScanMix(UInt32 crc, UInt32 word)
{
    return (crc * 33u) ^ word;
}

/*
 * Read one chunk, compare it with the stored reference, log the word-level
 * difference and roll the reference forward.
 *
 * flags: 1 = may log the diff (up to memscan_dump chunks per pass), 2 = record
 * the first candidate's words for ioreg.
 * Return: 1 = complete, 0 = gave up (chip gate or repeated read failures),
 *        -1 = the caller's wall-clock budget ran out mid-chunk.
 */
int
ItlMw8897::mwMemScanChunk(UInt32 chunk, UInt64 t0, UInt64 budgetMs,
                          UInt32 flags, UInt32 *diffWords)
{
    UInt32 cur[MW_MEMSCAN_CHUNK_WORDS];
    const UInt32 base = chunk * MW_MEMSCAN_CHUNK_WORDS;
    UInt32 crc = mwMemScanSeed(chunk);
    UInt32 fails = 0;
    UInt32 i = 0;

    if (diffWords != NULL)
        *diffWords = 0;
    while (i < MW_MEMSCAN_CHUNK_WORDS) {
        if (budgetMs != 0 && (mwAbsMs() - t0) >= budgetMs)
            return -1;
        if (fSoftc.cmdInFlight || fSoftc.radioDegraded)
            return 0;
        UInt32 val = 0;
        if (!mwMemReadEx(fSoftc.memScanBase + (base + i) * 4u, &val)) {
            fSoftc.cmdTimeouts = 0;         /* a diagnostic never latches */
            fSoftc.memScanFail++;
            if (++fails >= MW_MEMSCAN_MAX_FAIL)
                return 0;
            IOSleep(1);
            /* Same word again: skipping it would look like a change. */
            continue;
        }
        fails = 0;
        fSoftc.memScanOk++;
        fSoftc.memScanWords++;
        cur[i] = val;
        crc = mwMemScanMix(crc, val);
        i++;
    }

    UInt32 diffs = 0;
    if (fSoftc.memScanPass != 0 && crc != fSoftc.memScanCrc[chunk]) {
        for (UInt32 k = 0; k < MW_MEMSCAN_CHUNK_WORDS; k++) {
            if (cur[k] != fSoftc.memScanRef[base + k])
                diffs++;
        }
    }
    if (diffWords != NULL)
        *diffWords = diffs;

    const UInt32 stable = fSoftc.memScanStable[chunk];
    const bool interesting = (stable >= fSoftc.memScanStableMin);
    if (diffs != 0) {
        /*
         * Recording (capture) is independent of the stability filter: an
         * unfiltered capture still has to publish something, otherwise a boot
         * with only one completed pass reports "cand=0" and the reader cannot
         * tell "nothing moved" from "nothing was compared". The most stable
         * changing chunk wins; the periodic pass never records (flags has no
         * bit 2).
         */
        if ((flags & 2u) != 0 &&
            (fSoftc.memScanCandChunk == 0xFFFFFFFFu ||
             stable > fSoftc.memScanCandStable)) {
            for (UInt32 k = 0; k < MW_MEMSCAN_CHUNK_WORDS; k++) {
                fSoftc.memScanCandBase[k] = fSoftc.memScanRef[base + k];
                fSoftc.memScanCandVal[k] = cur[k];
            }
            fSoftc.memScanCandChunk = chunk;
            fSoftc.memScanCandStable = stable;
        }
        /*
         * Logging stays filtered: printing the stack pages every pass is the
         * noise the stability counter exists to remove.
         */
        if ((flags & 1u) != 0 && interesting &&
            fSoftc.memScanLogged < fSoftc.memScanDump) {
            UInt32 shown = 0;
            fSoftc.memScanLogged++;
            MWLOG("memscan: chunk 0x%05x changed after %u stable passes "
                  "(diffs=%u of %u)",
                  (unsigned)(fSoftc.memScanBase + base * 4u),
                  (unsigned)stable, (unsigned)diffs,
                  (unsigned)MW_MEMSCAN_CHUNK_WORDS);
            for (UInt32 k = 0; k < MW_MEMSCAN_CHUNK_WORDS &&
                               shown < MW_MEMSCAN_LOG_WORDS; k++) {
                if (cur[k] == fSoftc.memScanRef[base + k])
                    continue;
                MWLOG("memscan:   0x%05x 0x%08x -> 0x%08x",
                      (unsigned)(fSoftc.memScanBase + (base + k) * 4u),
                      fSoftc.memScanRef[base + k], cur[k]);
                shown++;
            }
            if (diffs > shown)
                MWLOG("memscan:   ... %u more changed words in this chunk",
                      (unsigned)(diffs - shown));
        }
    }

    for (UInt32 k = 0; k < MW_MEMSCAN_CHUNK_WORDS; k++)
        fSoftc.memScanRef[base + k] = cur[k];
    fSoftc.memScanCrc[chunk] = crc;
    if (fSoftc.memScanPass == 0 || diffs != 0) {
        fSoftc.memScanStable[chunk] = 0;
    } else if (fSoftc.memScanStable[chunk] < 0xFFFFu) {
        fSoftc.memScanStable[chunk]++;
    }
    return 1;
}

/*
 * Paced pass: one chunk per service tick, and only while the link is quiet.
 *
 * The idle gate is the point. A chunk blocks this thread for the duration of 64
 * commands, and the RX drain shares this thread; gating on rxIdleTicks > 25
 * (~0.5 s without a frame) means a link that carries data is never slowed by
 * the instrument, while a link that has stopped delivering is exactly when it
 * runs. The scan pauses, it does not queue up: the next tick re-checks the gate.
 */
void
ItlMw8897::mwMemScanTick()
{
    if (fSoftc.memScanOn == 0 || fSoftc.radioDegraded)
        return;
    if (fSoftc.memScanBaseBad != 0)
        return;                            /* window base unreadable */
    /*
     * Checked on entry, not only after a good chunk: the failure path returns
     * before the old check, so a region that answers for a while and then
     * errors never tripped it (measured 2026-11-22 00:52: 471 failures on
     * 0x04000000 without the scan ever disabling itself).
     */
    if ((fSoftc.memScanFail - fSoftc.memScanPassFails) >
        MW_MEMSCAN_PASS_FAIL_MAX) {
        fSoftc.memScanBaseBad = 1;
        MWLOG("memscan: %u read failures on base 0x%08x - scan disabled",
              (unsigned)(fSoftc.memScanFail - fSoftc.memScanPassFails),
              fSoftc.memScanBase);
        return;
    }
    if (fSoftc.memScanPauseUntil != 0) {   /* mid-pass gap between windows */
        if (mwAbsMs() < fSoftc.memScanPauseUntil)
            return;
        fSoftc.memScanPauseUntil = 0;
    }
    if (fSoftc.assocAid == 0 || fSoftc.enabled == 0 || fSoftc.cmdInFlight ||
        fSoftc.joinPending || fSoftc.assocPending)
        return;
    if (fSoftc.memScanChunk == 0 && fSoftc.memScanStartMs == 0 &&
        mwAbsMs() < fSoftc.memScanNextMs)
        return;                            /* pacing between passes */
    if (fSoftc.rxIdleTicks <= 25)
        return;                            /* real traffic first */

    if (fSoftc.memScanChunk == 0 && fSoftc.memScanStartMs == 0) {
        /*
         * Smoke-test the window base once before committing to 16k reads.
         *
         * memscan_base selects which 64 KB window the scan walks (ITCM by
         * default, a DRAM region for the 2026-11-21 experiment). A wrong base
         * would otherwise mean a whole pass of failures against whatever is
         * unmapped there, and on this part a bad read can cost the firmware
         * its command CPU. One read decides, and a failure disables the scan
         * for the rest of the boot instead of retrying forever.
         */
        if (fSoftc.memScanBase != MW_MEMSCAN_BASE) {
            UInt32 probe = 0;
            if (!mwMemReadEx(fSoftc.memScanBase, &probe)) {
                fSoftc.memScanBaseBad = 1;
                MWLOG("memscan: base 0x%08x not readable, scan disabled for "
                      "this boot", fSoftc.memScanBase);
                return;
            }
            MWLOG("memscan: base 0x%08x readable, first word 0x%08x",
                  fSoftc.memScanBase, probe);
        }
        fSoftc.memScanStartMs = mwAbsMs();
        fSoftc.memScanChanged = 0;
        fSoftc.memScanLogged = 0;
        fSoftc.memScanPassFails = fSoftc.memScanFail;
        /*
         * memScanCandChunk is deliberately NOT cleared here: only a capture
         * pass writes it, and the 2 s publisher may not have seen the previous
         * one yet. Losing the wedge answer to a pass boundary would be silly.
         */
    }

    UInt32 diffs = 0;
    const int rc = mwMemScanChunk(fSoftc.memScanChunk, mwAbsMs(),
                                  MW_MEMSCAN_SLICE_MS, 1u, &diffs);
    if (rc != 1) {
        /*
         * A slice that runs out mid-chunk means the next tick re-reads this
         * chunk from word 0. Counting it is what makes that visible: 2026-11-21
         * the counter was absent and `words` grew while `pass` stayed 0.
         */
        if (rc < 0)
            fSoftc.memScanStalls++;
        return;
    }
    if (diffs != 0)
        fSoftc.memScanChanged++;
    fSoftc.memScanChunk++;
    /*
     * Damage control for a region that answers for a while and then stops
     * (measured 2026-11-21 on 0x04000000: reads were fine up to ~8192 words,
     * then every 0x0086 timed out and the ITCM probe failed too). One pass of
     * blind retries is what kills the command CPU, so a pass that accumulates
     * more than MW_MEMSCAN_PASS_FAIL_MAX failures is abandoned and the scan
     * disabled for the boot.
     */
    if (fSoftc.memScanGapMs != 0 && fSoftc.memScanWindow != 0 &&
        fSoftc.memScanChunk < fSoftc.memScanChunks &&
        (fSoftc.memScanChunk % (fSoftc.memScanWindow /
                                MW_MEMSCAN_CHUNK_WORDS)) == 0) {
        fSoftc.memScanPauseUntil = mwAbsMs() + (UInt64)fSoftc.memScanGapMs;
    }
    if (fSoftc.memScanChunk >= fSoftc.memScanChunks)
        mwMemScanPassDone();
}

void
ItlMw8897::mwMemScanPassDone()
{
    UInt32 stableN = 0;
    for (UInt32 c = 0; c < fSoftc.memScanChunks; c++) {
        if (fSoftc.memScanStable[c] >= fSoftc.memScanStableMin)
            stableN++;
    }
    fSoftc.memScanPass++;
    fSoftc.memScanPassMs = mwAbsMs() - fSoftc.memScanStartMs;
    fSoftc.memScanStableN = stableN;
    fSoftc.memScanChunk = 0;
    fSoftc.memScanStartMs = 0;
    fSoftc.memScanNextMs = mwAbsMs() + (UInt64)fSoftc.memScanPeriodMs;
    /*
     * Link power state once per pass (2026-11-21). The bring-up survey alone
     * cannot answer whether macOS turns ASPM/L1.1/L1.2 on later; mwAspmSurvey
     * logs only transitions, so this is a time series at memscan_period.
     */
    mwAspmSurvey("memscan");
    MWLOG("memscan: pass #%u (base 0x%08x) done in %u ms, %u/%u chunks changed, "
          "%u stable>=%u, words=%u ok=%u fail=%u",
          (unsigned)fSoftc.memScanPass, fSoftc.memScanBase,
          (unsigned)fSoftc.memScanPassMs,
          (unsigned)fSoftc.memScanChanged, (unsigned)fSoftc.memScanChunks,
          (unsigned)stableN, (unsigned)fSoftc.memScanStableMin,
          (unsigned)fSoftc.memScanWords, (unsigned)fSoftc.memScanOk,
          (unsigned)fSoftc.memScanFail);
    mwTrace("memscan pass");
}

/*
 * Capture pass at a declared loss (or any diagnostic capture): re-read only the
 * chunks that had been quiet, and report the ones that moved.
 *
 * This runs before the rebuild touches the command channel, so it is the last
 * view of the firmware state that killed RX. It is bounded by memscan_capture
 * ms and by the read retry cap; on a wedged chip a command can cost its full
 * timeout, so an incomplete pass is expected and is reported as such rather
 * than silently looking like "nothing changed".
 */
void
ItlMw8897::mwMemScanCapture(const char *why)
{
    if (fSoftc.memScanOn == 0 || fSoftc.radioDegraded ||
        fSoftc.memScanBaseBad != 0)
        return;
    if (fSoftc.memScanPass == 0) {
        MWLOG("memscan: capture (%s) skipped - no completed pass to compare",
              (why != NULL) ? why : "?");
        return;
    }
    /*
     * Capped at the freeze ring's own limit (8 per boot, gFrz.seq >= 8): a
     * capture costs up to memscan_capture ms, so the instrument must never be
     * able to run longer than the recovery it precedes.
     */
    if (fSoftc.memScanCaptureN >= 8)
        return;
    if (fSoftc.assocAid == 0 || fSoftc.enabled == 0)
        return;

    /*
     * A command may be in flight (the RSSI poll shares this channel). Wait for
     * it, bounded: starting mid-command would read four failures and abort.
     */
    for (UInt32 wait = 0; wait < 20 && fSoftc.cmdInFlight; wait++)
        IOSleep(1);
    if (fSoftc.cmdInFlight)
        return;

    fSoftc.memScanCaptureN++;
    fSoftc.memScanCand = 0;
    fSoftc.memScanCandChunk = 0xFFFFFFFFu;
    fSoftc.memScanLogged = 0;

    /*
     * Which chunks to re-read.
     *
     * The stable filter is what makes the answer sharp, but it must never be
     * able to return "nothing" when there IS a reference: measured 2026-11-21
     * 13:18, the first real stall produced
     *   capture (...) scanned=0/0 cand=0 skipped=256
     * because only one pass had completed and every chunk's stable counter was
     * still 0. The instrument was blind at the exact moment it was built for.
     * So: use the stable subset when it is non-empty, otherwise scan every
     * chunk and say so (the report carries stable= values, so the reader can
     * tell a filtered capture from an unfiltered one).
     */
    UInt32 qualify = 0;
    for (UInt32 q = 0; q < fSoftc.memScanChunks; q++) {
        if (fSoftc.memScanStable[q] >= fSoftc.memScanStableMin)
            qualify++;
    }
    const bool scanAll = (qualify == 0);

    const UInt64 t0 = mwAbsMs();
    const UInt64 budget = (UInt64)fSoftc.memScanCaptureMs;
    const UInt32 fail0 = fSoftc.memScanFail;
    UInt32 scanned = 0, cand = 0, skipped = 0, gaveUp = 0;
    int partial = 0;

    UInt32 c = 0;
    while (c < fSoftc.memScanChunks) {
        if (!scanAll && fSoftc.memScanStable[c] < fSoftc.memScanStableMin) {
            skipped++;
            c++;
            continue;
        }
        UInt32 diffs = 0;
        const int rc = mwMemScanChunk(c, t0, budget, 3u, &diffs);
        if (rc < 0) {
            partial = 1;                   /* wall budget exhausted */
            break;
        }
        if (rc == 0) {
            /*
             * A command from another thread (join/assoc/restart) held the
             * channel, or the read kept failing. Retry the same chunk twice
             * with a gap; give up on the third so a dead chip cannot turn the
             * capture into the wedge.
             */
            if (++gaveUp >= 3) {
                partial = 2;
                break;
            }
            IOSleep(5);
            continue;
        }
        gaveUp = 0;
        scanned++;
        if (diffs != 0)
            cand++;
        c++;
    }
    fSoftc.memScanCand = cand;
    MWLOG("memscan: capture (%s) scanned=%u/%u cand=%u skipped=%u filtered=%d "
          "partial=%d fails=%u elapsed=%u ms budget=%u ms",
          (why != NULL) ? why : "?", (unsigned)scanned,
          (unsigned)(scanAll ? fSoftc.memScanChunks
                             : fSoftc.memScanChunks - skipped),
          (unsigned)cand, (unsigned)skipped, scanAll ? 0 : 1, partial,
          (unsigned)(fSoftc.memScanFail - fail0), (unsigned)(mwAbsMs() - t0),
          (unsigned)fSoftc.memScanCaptureMs);
    if (scanned == 0)
        MWLOG("memscan: capture (%s) read no chunk - not evidence of silence",
              (why != NULL) ? why : "?");
    mwTrace("memscan capture");
}

/*
 * PCIe link power state survey (2026-11-20): read-only, logged at bring-up and
 * at every capture.
 *
 * Why it exists: the 88W8897 is famous for dying after minutes-to-hours of
 * normal traffic, and every investigation that ever named a mechanism named
 * PCIe link power management - kernel bug 109681 pinned it on ASPM L1 / L1.1 /
 * L1.2, and linux-surface's fix list is per Surface model (Surface 3 "L1 and
 * all substates", SP3 "L1.1+L1.2", SP5 and Surface Book 2 "L1.2"). Our own
 * 2026-10-30 attempt only cleared the classic ASPM enable bits in Link
 * Control, which is NOT where L1 substates live: those are an extended
 * capability (ID 0x001E) with its own control word. Before anything is
 * disabled the state has to be observable - and observable AT THE WEDGE,
 * which is why mwFreezeCapture calls this too.
 *
 * Everything here is config-space reads. Nothing writes, nothing touches BAR2.
 */
/*
 * Config-space offsets used by the survey (no dependency on SDK spellings).
 * The names match the ones mwPciPmCap() already uses further down, and there is
 * exactly one definition of each.
 */
#define MW_PCI_STATUS_REG  0x06    /* Status: bit 4 = capability list present */
#define MW_PCI_CAP_PTR     0x34    /* Capabilities Pointer                   */

static UInt8
mwPciExpCapOffset(IOPCIDevice *dev)
{
    if (dev == NULL)
        return 0;
    /*
     * The casts are not cosmetic: IOPCIDevice declares both a UInt8 (standard
     * config space) and an IOByteCount (extended) overload of every accessor,
     * and an unsigned-int argument would be ambiguous between them.
     */
    if ((dev->configRead16((UInt8)MW_PCI_STATUS_REG) & 0x0010) == 0)
        return 0;
    UInt8 off = (UInt8)(dev->configRead8((UInt8)MW_PCI_CAP_PTR) & 0xFCu);
    for (UInt32 i = 0; i < 48 && off >= 0x40; i++) {
        const UInt8 id = dev->configRead8(off);
        if (id == 0x10)                 /* PCI_CAP_ID_EXP */
            return off;
        off = (UInt8)(dev->configRead8((UInt8)(off + 1u)) & 0xFCu);
    }
    return 0;
}

/*
 * Extended-capability walk. IOPCIDevice only exposes the first 256 bytes
 * through the UInt8 overloads; the IOByteCount overloads forward to
 * extendedConfigRead32() and reach the rest (this is the only way to see the
 * L1SS control word). A platform that cannot serve extended config returns 0
 * or all-ones, which is treated as "capability absent" rather than guessed at.
 */
static UInt32
mwPciExtCapOffset(IOPCIDevice *dev, UInt16 id)
{
    if (dev == NULL)
        return 0;
    /*
     * extendedConfigRead32() is the only accessor that reaches past 0xFF:
     * configRead32(UInt8) is the standard-space accessor. Calling the
     * extended one by name avoids the overload resolution trap between the
     * UInt8 and IOByteCount forms of configRead32().
     */
    UInt32 off = 0x100;
    UInt32 hdr = dev->extendedConfigRead32((IOByteCount)off);
    for (UInt32 i = 0; i < 32; i++) {
        if (hdr == 0 || hdr == 0xFFFFFFFFu)
            return 0;
        if ((hdr & 0xFFFFu) == id)
            return off;
        off = (hdr >> 20) & 0xFFCu;
        if (off < 0x100)
            return 0;
        hdr = dev->extendedConfigRead32((IOByteCount)off);
    }
    return 0;
}

void
ItlMw8897::mwAspmSurvey(const char *why)
{
    if (fSoftc.aspmSurveyOff != 0 || fSoftc.dev == NULL)
        return;
    fSoftc.aspmSurveyN++;

    /*
     * The card, then up to two upstream PCI devices. That covers the pair the
     * mwifiex D3cold quirk has to power-cycle together (card + bridge); more
     * levels would only repeat the root port.
     */
    IOPCIDevice *nodes[3];
    UInt32 nodeN = 0;
    nodes[nodeN++] = fSoftc.dev;
    IORegistryEntry *p = fSoftc.dev->getParentEntry(gIOServicePlane);
    while (p != NULL && nodeN < 3) {
        if (OSDynamicCast(IOPCIDevice, p) != NULL)
            nodes[nodeN++] = (IOPCIDevice *)p;
        p = p->getParentEntry(gIOServicePlane);
    }

    /*
     * Read first, log afterwards: the decision to log depends on the whole set
     * (device + parent), and the point of the surviving lines is a time series
     * of CHANGES. From 2026-11-21 the survey also runs once per ITCM pass, so a
     * line per pass would be the same numbers 240 times a night; ioreg already
     * carries the current value, so only a transition needs a line.
     */
    UInt32 vLnkCap[3] = {0, 0, 0}, vLnkSta[3] = {0, 0, 0};
    UInt32 vDevCap2[3] = {0, 0, 0}, vL1ssCap[3] = {0, 0, 0};
    UInt32 vL1ssCtl[3] = {0, 0, 0}, vL1ssOn[3] = {0, 0, 0};
    UInt16 vLnkCtl[3] = {0, 0, 0}, vLnkCtl2[3] = {0, 0, 0};

    for (UInt32 n = 0; n < nodeN; n++) {
        IOPCIDevice *d = nodes[n];
        const UInt8 cap = mwPciExpCapOffset(d);
        UInt32 lnkCap = 0, lnkSta = 0, devCap2 = 0;
        UInt16 lnkCtl = 0, lnkCtl2 = 0;
        if (cap != 0 && cap <= 0xE0u) {  /* keep every read inside 0..0xFF */
            lnkCap  = d->configRead32((UInt8)(cap + 0x0Cu));
            lnkCtl  = d->configRead16((UInt8)(cap + 0x10u));
            lnkSta  = d->configRead16((UInt8)(cap + 0x12u));
            lnkCtl2 = d->configRead16((UInt8)(cap + 0x20u));
            devCap2 = d->configRead32((UInt8)(cap + 0x24u));
        }
        const UInt32 l1ssOff = mwPciExtCapOffset(d, 0x001Eu);
        UInt32 l1ssCap = 0xFFFFFFFFu, l1ssCtl = 0xFFFFFFFFu;
        if (l1ssOff != 0) {
            l1ssCap = d->extendedConfigRead32((IOByteCount)(l1ssOff + 0x04u));
            l1ssCtl = d->extendedConfigRead32((IOByteCount)(l1ssOff + 0x08u));
        }
        vLnkCap[n] = lnkCap; vLnkSta[n] = lnkSta; vDevCap2[n] = devCap2;
        vLnkCtl[n] = lnkCtl; vLnkCtl2[n] = lnkCtl2;
        vL1ssCap[n] = l1ssCap; vL1ssCtl[n] = l1ssCtl;
        vL1ssOn[n] = (l1ssOff != 0) ? 1u : 0u;
        if (n == 0) {
            fSoftc.aspmDevLnkCap  = lnkCap;
            fSoftc.aspmDevLnkCtl  = lnkCtl;
            fSoftc.aspmDevLnkSta  = lnkSta;
            fSoftc.aspmDevLnkCtl2 = lnkCtl2;
            fSoftc.aspmDevCap2    = devCap2;
            fSoftc.aspmL1ssCap    = l1ssCap;
            fSoftc.aspmL1ssCtl    = l1ssCtl;
        } else if (n == 1) {
            fSoftc.aspmParentLnkCtl  = lnkCtl;
            fSoftc.aspmParentL1ssCtl = l1ssCtl;
        }
    }
    /*
     * Only the four values that decide the mechanism take part in the hash; the
     * rest (link status, DevCap2) are informational and change on their own.
     */
    const UInt32 hash = vLnkCtl[0]
                      ^ (vL1ssCtl[0] * 31u)
                      ^ (vL1ssOn[0] * 131u)
                      ^ ((UInt32)vLnkCtl[1] << 16)
                      ^ (vL1ssCtl[1] * 7u)
                      ^ (vL1ssOn[1] * 8191u);
    if (hash == fSoftc.aspmLastHash && fSoftc.aspmSurveyN > 1)
        return;                         /* steady state: ioreg already has it */
    fSoftc.aspmLastHash = hash;

    for (UInt32 n = 0; n < nodeN; n++) {
        /*
         * aspm= is Link Control bits 1:0 (0 = disabled, 1 = L0s, 2 = L1,
         * 3 = L0s|L1); l1ss= says whether the L1 substates capability exists at
         * all, ctl is its control word (bit0 PCIPM-L1.2, bit1 ASPM-L1.1,
         * bit2 ASPM-L1.2).
         */
        MWLOG("aspm: %s node%u %s lnkcap=0x%08x lnkctl=0x%04x aspm=%u "
              "lnksta=0x%04x lnkctl2=0x%04x devcap2=0x%08x l1ss=%s "
              "cap=0x%08x ctl=0x%08x",
              (why != NULL) ? why : "?", (unsigned)n,
              (n == 0) ? "wifi" : "parent", vLnkCap[n], (unsigned)vLnkCtl[n],
              (unsigned)(vLnkCtl[n] & 0x3u), (unsigned)vLnkSta[n],
              (unsigned)vLnkCtl2[n], vDevCap2[n], vL1ssOn[n] ? "yes" : "no",
              vL1ssCap[n], vL1ssCtl[n]);
    }
    mwTrace("aspm survey");
}

/*
 * System sleep, upstream order (mwifiex pcie.c mwifiex_pcie_suspend/resume).
 *
 * Upstream masks the host interrupt in _suspend and re-enables it in _resume;
 * that alone is enough there because Linux keeps the device powered in D3hot.
 * On this platform the rail is cut while asleep (hibernatemode=25 works, and
 * the DSDT's PRWF really switches the pins), so resume finds a boot ROM with no
 * firmware: SCRATCH_3 is no longer the ready cookie, the BAR is back to 0 and
 * the RX/TX rings are gone. Resume therefore re-runs the bring-up sequence:
 * restore the BAR if enumeration lost it, re-map, re-download the firmware,
 * re-issue MAC_CONTROL and re-publish the ring pointers. Without this the
 * interface comes back up and then never receives a frame.
 */
void
ItlMw8897::hwSuspendPrep()
{
    /*
     * P7 Host Sleep is opt-in twice: hs=1 builds the command path and hs_suspend=1
     * lets the suspend callback use it. Keeping the second key separate means a
     * later hs=1 experiment cannot silently change the verified S4 path.
     */
    if (fSoftc.hsOn && fSoftc.hsSuspendOn && !fSoftc.resumeReinit)
        (void)mwHsEnable();
    /*
     * Quiet the device before the hibernation image is written.
     *
     * The interface stays up on purpose: 2026-10-31 showed that disabling the
     * adapter on a power-state cycle leaves en4 down for the rest of the boot,
     * and that path is indistinguishable from this one. What must stop is the
     * device's own bus activity - the firmware reads the RX ring out of host
     * memory continuously, and those reads crossing the image are exactly the
     * state a restore cannot reconstruct.
     */
    hwWrite(MW8897_HOST_INT_MASK, 0);
    /*
     * Give an in-flight HostCmd time to retire. Bounded: a wedged command must
     * not hold sleep hostage, and the chip is about to be reset anyway.
     */
    for (UInt32 i = 0; i < 20 && fSoftc.cmdInFlight != 0; i++)
        IOSleep(10);
    /* Bus mastering off: no firmware DMA may cross the image. The BAR stays
     * programmed; the resume path re-enables both switches. */
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    MWLOG("pm: suspend prep (int mask 0, bus master off, inflight=%u rxWr=0x%x txWr=0x%x)",
          (unsigned)fSoftc.cmdInFlight, fSoftc.rxWr, fSoftc.txWr);
}

bool
ItlMw8897::hwResumeInit()
{
    /*
     * Nothing but a flag.
     *
     * This callback runs during the S4 image restore, before the platform has
     * finished bringing the link back, and setPowerState() gives the system a
     * 5 s acknowledge window. Any register access here can either stall (the
     * device is not ready yet) or overrun that window, and the machine then
     * hangs on the progress bar - measured twice on 2026-11-22 (full download
     * in the callback at 22:32, and a 2 s SCRATCH_3 poll plus BAR restore at
     * 22:46); the same machine resumes normally with the driver removed.
     * Upstream's mwifiex_pcie_resume() likewise only re-enables host interrupts
     * and leaves re-initialisation to a work item, so the whole sequence runs on
     * the service thread instead (see the resumeReinit block in the tick).
     */
    fSoftc.resumeAtMs = (UInt32)mwAbsMs();
    fSoftc.resumeTries = 0;
    fSoftc.resumeReinit = 1;
    MWLOG("pm: resume queued for the service thread (grace 5 s)");
    return true;
}

/*
 * Raw physical dword access for the GPIO rail.
 *
 * The DSDT reaches these registers through an OperationRegion it builds on the
 * fly (SGOV: OperationRegion (PDW0, SystemMemory, SBRG + ..., 4)), so they are
 * plain MMIO. A kext cannot evaluate ACPI methods, so the same two windows are
 * mapped here. Both live in PCH MMIO space, where a wrong address reads
 * 0xFFFFFFFF instead of faulting, and mwGpioProbe() refuses to arm the write
 * path unless SBRG lands inside the window the DSDT itself declares for the
 * chipset (Device PRRE, PNP0C02 "PCHRESV": 0xFD000000 + 0xAC0000, plus
 * 0xFDAD0000 and 0xFDB00000).
 */
static bool
mwPhysRead32(UInt64 pa, UInt32 *out)
{
    IOMemoryDescriptor *md = IOMemoryDescriptor::withPhysicalAddress(
        (IOPhysicalAddress)(pa & ~0xFFFull), 0x1000, kIODirectionNone);
    if (md == NULL)
        return false;
    bool ok = false;
    IOMemoryMap *m = md->map();
    if (m != NULL) {
        *out = *(volatile UInt32 *)((UInt8 *)m->getVirtualAddress() +
                                    (pa & 0xFFFull));
        ok = true;
        m->release();
    }
    md->release();
    return ok;
}

static bool
mwPhysWrite32(UInt64 pa, UInt32 val)
{
    IOMemoryDescriptor *md = IOMemoryDescriptor::withPhysicalAddress(
        (IOPhysicalAddress)(pa & ~0xFFFull), 0x1000, kIODirectionNone);
    if (md == NULL)
        return false;
    bool ok = false;
    IOMemoryMap *m = md->map();
    if (m != NULL) {
        *(volatile UInt32 *)((UInt8 *)m->getVirtualAddress() + (pa & 0xFFFull)) = val;
        ok = true;
        m->release();
    }
    md->release();
    return ok;
}

/*
 * Read SBRG and the two rail pins, validate pad ownership/mode and only then
 * arm the write path. Read-only: the probe itself never writes.
 */
bool
ItlMw8897::mwGpioProbe()
{
    /* SBRG is the 32-bit field at PNVA + 0x74; PNVA begins at 0x8BEC4018. */
    UInt32 sbrg = 0;
    if (!mwPhysRead32(0x8BEC4018ull + 0x74ull, &sbrg)) {
        MWLOG("gpio: PNVA unreadable, rail path disabled");
        return false;
    }
    fSoftc.gpioSbrg = sbrg;
    const bool plausible = (sbrg >= 0xFD000000u && sbrg < 0xFDC00000u &&
                            (sbrg & 0xFFFu) == 0);
    /* GPCL[2] = {0x00AE0000, 0x18, 0x0400, ...}: the page SGOV writes. */
    const UInt32 com  = sbrg + 0x00AE0000u;
    const UInt32 page = sbrg + 0x00AE0400u;
    UInt32 p12 = 0, p15 = 0, p12b = 0, p15b = 0;
    bool r12 = mwPhysRead32((UInt64)page + 0x12u * 8u, &p12);
    if (r12)
        r12 = mwPhysRead32((UInt64)page + 0x12u * 8u, &p12b);
    bool r15 = mwPhysRead32((UInt64)page + 0x15u * 8u, &p15);
    if (r15)
        r15 = mwPhysRead32((UInt64)page + 0x15u * 8u, &p15b);
    fSoftc.gpioP12 = p12;
    fSoftc.gpioP15 = p15;

    /*
     * A rail pin is only writable if its pad is in GPIO mode and owned by
     * ACPI. Linux pinctrl-sunrisepoint is the reference:
     *
     *   PADCFG0 bits 13:10 PMODE      0 = GPIO
     *   PADCFG0 bit  8    GPIOTXDIS   1 = output disabled
     *   PADCFG0 bit  9    GPIORXDIS
     *   PAD_OWN 4 bits/pad            0 = host GPIO, non-zero = native
     *   HOSTSW_OWN 1 bit/pad          1 = host driver, 0 = ACPI
     *   PADCFGLOCK / PADCFGLOCKTX     per-pad lock bits
     *
     * Measured on this machine (2026-11-23 00:15 bring-up):
     *   pin 0x12 = 0x44000700  PMODE=1, TX disabled   -> native function
     *   pin 0x15 = 0x44000102  PMODE=0, TX disabled, RX=1 -> GPIO input
     * i.e. the ACPI PRWF pins are not outputs in the state macOS leaves them,
     * so writing SGOV bit0 cannot cut the rail. Windows can because its GPIO
     * driver reconfigures the pads. Keep the write path disarmed unless every
     * check below passes.
     */
    UInt32 own = 0, hostsw = 0, lock = 0, locktx = 0;
    const bool ro = mwPhysRead32((UInt64)com + 0x020u + (0x12u / 8u) * 4u, &own);
    const bool rh = mwPhysRead32((UInt64)com + 0x0D0u, &hostsw);
    const bool rl = mwPhysRead32((UInt64)com + 0x0A0u, &lock) &&
                    mwPhysRead32((UInt64)com + 0x0A4u, &locktx);
    UInt32 canary = 0;
    const bool rc = mwPhysRead32((UInt64)sbrg + 0x01000000ull, &canary);

    const UInt32 mode12 = (p12 >> 10) & 0xFu, mode15 = (p15 >> 10) & 0xFu;
    const UInt32 txdis12 = (p12 >> 8) & 1u, txdis15 = (p15 >> 8) & 1u;
    const UInt32 rxdis12 = (p12 >> 9) & 1u, rxdis15 = (p15 >> 9) & 1u;
    const UInt32 own12 = (own >> ((0x12u % 8u) * 4u)) & 0xFu;
    const UInt32 own15 = (own >> ((0x15u % 8u) * 4u)) & 0xFu;
    const UInt32 hs12 = (hostsw >> 0x12u) & 1u;
    const UInt32 hs15 = (hostsw >> 0x15u) & 1u;
    const UInt32 lkt12 = (locktx >> 0x12u) & 1u, lkt15 = (locktx >> 0x15u) & 1u;

    char reason[160];
    reason[0] = '\0';
    if (!plausible) {
        snprintf(reason, sizeof(reason), "SBRG outside the PCH window");
    } else if (!r12 || !r15 || !ro || !rh || !rl || !rc) {
        snprintf(reason, sizeof(reason), "one or more registers unreadable");
    } else if (canary != 0xFFFFFFFFu) {
        snprintf(reason, sizeof(reason), "canary is 0x%08x, not 0xffffffff",
                 canary);
    } else if (p12 != p12b || p15 != p15b) {
        snprintf(reason, sizeof(reason), "pad registers are not stable");
    } else if (mode12 != 0u || mode15 != 0u) {
        snprintf(reason, sizeof(reason), "pad mode %u/%u is not GPIO",
                 (unsigned)mode12, (unsigned)mode15);
    } else if (txdis12 != 0u || txdis15 != 0u) {
        snprintf(reason, sizeof(reason), "TX output disabled (%u/%u)",
                 (unsigned)txdis12, (unsigned)txdis15);
    } else if (own12 != 0u || own15 != 0u) {
        snprintf(reason, sizeof(reason), "PAD_OWN %u/%u is not host GPIO",
                 (unsigned)own12, (unsigned)own15);
    } else if (hs12 != 0u || hs15 != 0u) {
        snprintf(reason, sizeof(reason), "HOSTSW_OWN held by a host driver (%u/%u)",
                 (unsigned)hs12, (unsigned)hs15);
    } else if (lkt12 != 0u || lkt15 != 0u) {
        snprintf(reason, sizeof(reason), "PADCFGLOCKTX set (%u/%u)",
                 (unsigned)lkt12, (unsigned)lkt15);
    }
    fSoftc.gpioOk = (reason[0] == '\0') ? 1u : 0u;

    MWLOG("gpio: sbrg=0x%08x %s page=0x%08x p12=0x%08x p15=0x%08x "
          "mode=%u/%u txdis=%u/%u rxdis=%u/%u",
          sbrg, plausible ? "in-window" : "REJECTED", page, p12, p15,
          (unsigned)mode12, (unsigned)mode15, (unsigned)txdis12,
          (unsigned)txdis15, (unsigned)rxdis12, (unsigned)rxdis15);
    MWLOG("gpio: own=%08x hostsw=%08x lock=%08x/%08x txlock=%u/%u -> %s",
          own, hostsw, lock, locktx, (unsigned)lkt12, (unsigned)lkt15,
          fSoftc.gpioOk ? "armed" : "writes disabled");
    if (!fSoftc.gpioOk)
        MWLOG("gpio: reason: %s", reason);

    /*
     * Read-only page dump, kept for the record: ten dwords spanning the SGOV
     * entry of each pin. The 10-dword window shows the neighbouring pad
     * configs and the per-pin index dword, which is what made the
     * "PADCFG0 is at community+pin*8" assumption visibly wrong.
     */
    for (UInt32 k = 0; k < 2; k++) {
        const UInt32 pin = (k == 0) ? 0x0012u : 0x0015u;
        UInt32 w[10];
        for (UInt32 j = 0; j < 10; j++) {
            w[j] = 0xDEADBEEFu;
            (void)mwPhysRead32((UInt64)page + (UInt64)pin * 8ull - 0x10ull +
                               (UInt64)j * 4ull, &w[j]);
        }
        MWLOG("gpio: pin 0x020000%02x sgov %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x",
              pin, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9]);

        char buf[160];
        snprintf(buf, sizeof(buf),
                 "%08x %08x %08x %08x %08x %08x %08x %08x %08x %08x",
                 w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9]);
        fSoftc.dev->setProperty((k == 0) ? "mw8897.gpio.sgov12"
                                         : "mw8897.gpio.sgov15", buf);
        UInt32 cfg1 = 0;
        (void)mwPhysRead32((UInt64)page + (UInt64)pin * 8ull + 4ull, &cfg1);
        snprintf(buf, sizeof(buf), "%08x %08x", (k == 0) ? p12 : p15, cfg1);
        fSoftc.dev->setProperty((k == 0) ? "mw8897.gpio.pad12"
                                         : "mw8897.gpio.pad15", buf);
    }
    {
        char buf[160];
        snprintf(buf, sizeof(buf), "%08x", own);
        fSoftc.dev->setProperty("mw8897.gpio.own", buf);
        snprintf(buf, sizeof(buf), "%08x", hostsw);
        fSoftc.dev->setProperty("mw8897.gpio.hostsw", buf);
        snprintf(buf, sizeof(buf), "%08x %08x", lock, locktx);
        fSoftc.dev->setProperty("mw8897.gpio.lock", buf);
        snprintf(buf, sizeof(buf), "%08x", canary);
        fSoftc.dev->setProperty("mw8897.gpio.canary", buf);
        fSoftc.dev->setProperty("mw8897.gpio.reason",
                                fSoftc.gpioOk ? "pads drivable" : reason);
    }
    return fSoftc.gpioOk != 0;
}

/*
 * One rail pin, bit 0 (the TX/RX page SGOV uses: bit0 is the output latch).
 * Refuses to act unless the probe armed the path.
 */
bool
ItlMw8897::mwGpioSet(UInt32 pin, UInt32 v)
{
    if (!fSoftc.gpioOk)
        return false;
    const UInt64 addr = (UInt64)fSoftc.gpioSbrg + 0x00AE0400ull +
                        (UInt64)(pin & 0xFFFFu) * 8ull;
    UInt32 cur = 0;
    if (!mwPhysRead32(addr, &cur))
        return false;
    const UInt32 next = (v != 0) ? (cur | 1u) : (cur & ~1u);
    if (next == cur)
        return true;
    return mwPhysWrite32(addr, next);
}

/*
 * D3cold-equivalent recovery: the rail cycle the platform would perform if the
 * OS could enter D3cold. Mirrors PRWF exactly - _OFF clears 0x02000012, waits
 * 150 ms, clears 0x02000015, waits 100 ms; _ON sets the same two in the same
 * order. The device keeps no state across the cut, so the BAR and the command
 * register are restored and BAR2 is re-mapped before anything touches the
 * chip again; a stale mapping would read the old window and look like a
 * successful reset.
 *
 * Success is judged by the firmware cookie, not by a return code: after a real
 * power cycle SCRATCH_3 can no longer be 0xFEDCBA00.
 */
bool
ItlMw8897::mwGpioRailCycle()
{
    if (!fSoftc.gpioOk) {
        MWLOG("gpio: rail cycle refused (probe not validated)");
        return false;
    }
    const UInt32 bar2 = fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    const UInt16 cmd  = fSoftc.dev->configRead16(kIOPCIConfigCommand);

    (void)mwGpioSet(0x02000012u, 0); IOSleep(150);
    (void)mwGpioSet(0x02000015u, 0); IOSleep(100);
    MWLOG("gpio: rail DOWN (p15=0x%08x p12=0x%08x bar2=0x%08x cmd=0x%04x)",
          fSoftc.gpioP15, fSoftc.gpioP12, bar2, cmd);
    IOSleep(300);

    (void)mwGpioSet(0x02000012u, 1); IOSleep(150);
    (void)mwGpioSet(0x02000015u, 1); IOSleep(100);

    fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, bar2);
    fSoftc.dev->setMemoryEnable(true);
    fSoftc.dev->setBusMasterEnable(true);
    IOSleep(100);

    if (fSoftc.bar2Map != NULL) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
    }
    fSoftc.bar2Map = fSoftc.dev->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress2);
    if (fSoftc.bar2Map == NULL) {
        MWLOG("gpio: rail up but BAR2 re-map FAILED - reboot required");
        fSoftc.regs = NULL;
        return false;
    }
    fSoftc.regs   = (volatile UInt32 *)fSoftc.bar2Map->getVirtualAddress();
    fSoftc.regLen = fSoftc.bar2Map->getLength();

    fSoftc.gpioCycles++;
    const UInt32 sc3 = hwRead(MW8897_SCRATCH_3);
    MWLOG("gpio: rail UP, scratch3=0x%08x (0xfedcba00 = the old firmware survived)",
          sc3);
    return (sc3 != 0xFEDCBA00u);
}


/*
 * Raw rail-pin write for the boot test: unlike mwGpioSet() it does not require
 * gpioOk, because the test reconfigures the pads itself. Bit 0 of the SGOV
 * dword is the TX latch; the read-back is part of the primitive.
 */
bool
ItlMw8897::mwGpioBitRaw(UInt32 pin, UInt32 v)
{
    const UInt64 addr = (UInt64)fSoftc.gpioSbrg + 0x00AE0400ull +
                        (UInt64)(pin & 0xFFFFu) * 8ull;
    UInt32 cur = 0, rb = 0;
    if (!mwPhysRead32(addr, &cur))
        return false;
    const UInt32 next = (v != 0) ? (cur | 1u) : (cur & ~1u);
    if (next != cur && !mwPhysWrite32(addr, next))
        return false;
    if (!mwPhysRead32(addr, &rb))
        return false;
    return (rb & 1u) == (v & 1u);
}

/*
 * One-shot boot-time D3cold experiment (tune rail_test=1).
 *
 * Runs before the firmware download, when the chip is still the boot ROM, so a
 * power cut cannot corrupt a live firmware or ring. It:
 *   1. re-reads SBRG/canary/PAD_OWN/PADCFGLOCK and refuses unless the two pads
 *      are unlocked, not native-owned, and stable;
 *   2. writes a sentinel to SCRATCH_12 (before hwWaitFirmwareReady rewrites it);
 *   3. quiesces the endpoint (host int mask 0, bus master/memory off);
 *   4. temporarily sets PADCFG0 PMODE=GPIO and clears GPIOTXDIS (and GPIORXDIS
 *      on pin 0x12), with read-back verification;
 *   5. pulses exactly like PRWF._OFF/_ON (0x12=0/150 ms, 0x15=0/100 ms,
 *      300 ms, 0x12=1/150 ms, 0x15=1/100 ms);
 *   6. restores the original PADCFG0 dwords, BAR, command, memory/bus master
 *      and the BAR2 mapping;
 *   7. reads the sentinel back: it must be gone (and not 0xffffffff) for a real
 *      power cut. An unchanged sentinel means these pins are not the rail.
 *
 * Any read-back mismatch before the pulse aborts without touching the rail; a
 * mismatch during/after it restores everything, logs "reboot required" and
 * returns false. Default is off; this is the only function that writes a pad.
 */
bool
ItlMw8897::mwGpioRailTest()
{
    if (fSoftc.dev == NULL || fSoftc.regs == NULL || fSoftc.gpioSbrg == 0)
        return false;

    const UInt32 com  = fSoftc.gpioSbrg + 0x00AE0000u;
    const UInt32 page = fSoftc.gpioSbrg + 0x00AE0400u;
    UInt32 sbrg = 0, canary = 0, own = 0, hostsw = 0, lock = 0, locktx = 0;
    UInt32 cfg12 = 0, cfg15 = 0, cfg12b = 0, cfg15b = 0;

    if (!mwPhysRead32(0x8BEC4018ull + 0x74ull, &sbrg) ||
        sbrg != fSoftc.gpioSbrg ||
        sbrg < 0xFD000000u || sbrg >= 0xFDC00000u ||
        (sbrg & 0xFFFu) != 0) {
        MWLOG("rail: refused, SBRG check failed");
        return false;
    }
    if (!mwPhysRead32((UInt64)sbrg + 0x01000000ull, &canary) ||
        canary != 0xFFFFFFFFu ||
        !mwPhysRead32((UInt64)com + 0x028u, &own) ||
        !mwPhysRead32((UInt64)com + 0x0D0u, &hostsw) ||
        !mwPhysRead32((UInt64)com + 0x0A0u, &lock) ||
        !mwPhysRead32((UInt64)com + 0x0A4u, &locktx) ||
        !mwPhysRead32((UInt64)page + 0x12u * 8u, &cfg12) ||
        !mwPhysRead32((UInt64)page + 0x15u * 8u, &cfg15) ||
        !mwPhysRead32((UInt64)page + 0x12u * 8u, &cfg12b) ||
        !mwPhysRead32((UInt64)page + 0x15u * 8u, &cfg15b)) {
        MWLOG("rail: refused, register read failed");
        return false;
    }
    const UInt32 own12 = (own >> ((0x12u % 8u) * 4u)) & 0xFu;
    const UInt32 own15 = (own >> ((0x15u % 8u) * 4u)) & 0xFu;
    const UInt32 lkt12 = (locktx >> 0x12u) & 1u;
    const UInt32 lkt15 = (locktx >> 0x15u) & 1u;
    if (cfg12 != cfg12b || cfg15 != cfg15b ||
        own12 != 0 || own15 != 0 || lkt12 != 0 || lkt15 != 0) {
        MWLOG("rail: refused (stable=%d own=%u/%u txlock=%u/%u)",
              (cfg12 == cfg12b && cfg15 == cfg15b) ? 1 : 0,
              (unsigned)own12, (unsigned)own15,
              (unsigned)lkt12, (unsigned)lkt15);
        return false;
    }
    MWLOG("rail: pre cfg12=0x%08x cfg15=0x%08x own=%08x hostsw=%08x "
          "lock=%08x/%08x", cfg12, cfg15, own, hostsw, lock, locktx);

    const UInt32 sentinel = 0xA5A55A5Au;
    hwWrite(MW8897_SCRATCH_12, sentinel);
    IOSleep(2);
    const UInt32 pre = hwRead(MW8897_SCRATCH_12);
    if (pre != sentinel) {
        MWLOG("rail: refused, SCRATCH_12 readback 0x%08x", pre);
        return false;
    }
    const UInt32 bar2 = fSoftc.bar2Base ? fSoftc.bar2Base
        : fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);

    /* Quiesce: no host interrupt, no bus master, no memory decode. */
    hwWrite(MW8897_HOST_INT_MASK, 0);
    for (UInt32 i = 0; i < 20 && fSoftc.cmdInFlight != 0; i++)
        IOSleep(10);
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    bool padsChanged = false;
    bool ok = true;
    UInt32 n12 = cfg12, n15 = cfg15;
    n12 &= ~(0xFu << 10);          /* PMODE = GPIO */
    n12 &= ~(1u << 8);             /* GPIOTXDIS = 0 */
    n12 &= ~(1u << 9);             /* GPIORXDIS = 0 */
    n15 &= ~(0xFu << 10);
    n15 &= ~(1u << 8);
    const bool w12 = mwPhysWrite32((UInt64)page + 0x12u * 8u, n12);
    const bool w15 = mwPhysWrite32((UInt64)page + 0x15u * 8u, n15);
    padsChanged = w12 || w15;
    if (!w12 || !w15) {
        ok = false;
    } else if (!mwPhysRead32((UInt64)page + 0x12u * 8u, &cfg12b) ||
               !mwPhysRead32((UInt64)page + 0x15u * 8u, &cfg15b)) {
        ok = false;
    } else if ((cfg12b & (0xFu << 10)) != 0 || (cfg12b & (1u << 8)) != 0 ||
               (cfg15b & (0xFu << 10)) != 0 || (cfg15b & (1u << 8)) != 0) {
        MWLOG("rail: pad reconfig readback 0x%08x/0x%08x - abort",
              cfg12b, cfg15b);
        ok = false;
    }

    if (ok) {
        MWLOG("rail: pads as GPIO (0x%08x/0x%08x), pulsing", cfg12b, cfg15b);
        if (!mwGpioBitRaw(0x12u, 0)) ok = false;
        IOSleep(150);
        if (ok && !mwGpioBitRaw(0x15u, 0)) ok = false;
        IOSleep(100);
        IOSleep(300);
        if (ok && !mwGpioBitRaw(0x12u, 1)) ok = false;
        IOSleep(150);
        if (ok && !mwGpioBitRaw(0x15u, 1)) ok = false;
        IOSleep(100);
        if (!ok) {
            /* Best effort: leave both latches high before restoring. */
            (void)mwGpioBitRaw(0x12u, 1);
            (void)mwGpioBitRaw(0x15u, 1);
            MWLOG("rail: PULSE FAILED - power state unknown, reboot required");
        }
    }

    if (padsChanged) {
        (void)mwPhysWrite32((UInt64)page + 0x12u * 8u, cfg12);
        (void)mwPhysWrite32((UInt64)page + 0x15u * 8u, cfg15);
        UInt32 r12 = 0, r15 = 0;
        (void)mwPhysRead32((UInt64)page + 0x12u * 8u, &r12);
        (void)mwPhysRead32((UInt64)page + 0x15u * 8u, &r15);
        if (r12 != cfg12 || r15 != cfg15) {
            MWLOG("rail: PADCFG0 restore mismatch 0x%08x/0x%08x "
                  "(want 0x%08x/0x%08x) - reboot required",
                  r12, r15, cfg12, cfg15);
            ok = false;
        }
    }

    /* Restore the endpoint: BAR, command, memory/bus master, mapping. */
    fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, bar2);
    fSoftc.dev->setMemoryEnable(true);
    fSoftc.dev->setBusMasterEnable(true);
    IOSleep(20);
    if (fSoftc.bar2Map != NULL) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
    }
    fSoftc.regs = NULL;
    fSoftc.bar2Map = fSoftc.dev->mapDeviceMemoryWithRegister(
        kIOPCIConfigBaseAddress2);
    if (fSoftc.bar2Map == NULL) {
        MWLOG("rail: BAR2 re-map FAILED - reboot required");
        return false;
    }
    fSoftc.regs = (volatile UInt32 *)fSoftc.bar2Map->getVirtualAddress();
    fSoftc.regLen = fSoftc.bar2Map->getLength();
    IOSleep(20);

    const UInt32 after = hwRead(MW8897_SCRATCH_12);
    const UInt32 sc3 = hwRead(MW8897_SCRATCH_3);
    const bool responded = (after != 0xFFFFFFFFu);
    const bool cut = responded && (after != sentinel) && ok;
    MWLOG("rail: result pre=0x%08x after=0x%08x sc3=0x%08x ok=%d cut=%s",
          pre, after, sc3, ok ? 1 : 0, cut ? "YES" : "NO");
    if (!responded)
        MWLOG("rail: chip did not answer after the pulse - reboot required");
    return cut;
}


/*
 * ACPI D3cold request, the macOS analogue of mwifiex's
 * pci_set_power_state(PCI_D3cold) (pcie_quirks.c:94-147).
 *
 * mwifiex asks the PCI core; macOS has no pci_set_power_state and no public
 * IOPCIDevice D3cold API.  The only path that actually evaluates _PR3 is the
 * ACPI namespace, and AppleACPIPlatform exports the ACPICA entry points, so
 * this test calls the PowerResource methods directly:
 *
 *   \_SB.PCI0.RP09.PXSX.PRWF._OFF   (_PR3 of the endpoint: the rail)
 *   \_SB.PCI0.RP09.PXP._OFF         (root port link resource)
 *
 * then _ON in the reverse order.  This is exactly what _PR3/PRWF._OFF would
 * do; it bypasses the OS power-resource reference counting, so it is
 * test-only and default-off.  Success is judged by a SCRATCH_12 sentinel,
 * as in the GPIO rail test: if the chip lost power the sentinel is gone.
 * Runs before the firmware download, on the boot ROM, bus mastering off.
 */
extern "C" {
typedef void *      ACPI_HANDLE;
typedef UInt32      ACPI_STATUS;
extern ACPI_STATUS  AcpiGetHandle(ACPI_HANDLE parent, const char *path,
                                  ACPI_HANDLE *ret);
extern ACPI_STATUS  AcpiEvaluateObject(ACPI_HANDLE obj, const char *path,
                                       void *params, void *ret);
}

bool
ItlMw8897::mwAcpiD3coldTest()
{
    if (fSoftc.dev == NULL || fSoftc.regs == NULL)
        return false;

    ACPI_HANDLE prwf = NULL, pxp = NULL;
    const ACPI_STATUS r1 = AcpiGetHandle(NULL, "\\_SB.PCI0.RP09.PXSX.PRWF", &prwf);
    const ACPI_STATUS r2 = AcpiGetHandle(NULL, "\\_SB.PCI0.RP09.PXP", &pxp);
    MWLOG("d3cold: AcpiGetHandle prwf=0x%x (%p) pxp=0x%x (%p)",
          (unsigned)r1, (void *)prwf, (unsigned)r2, (void *)pxp);
    if (prwf == NULL) {
        MWLOG("d3cold: PRWF not found, no ACPI request");
        return false;
    }

    const UInt32 sentinel = 0xA5A55A5Au;
    hwWrite(MW8897_SCRATCH_12, sentinel);
    IOSleep(2);
    const UInt32 pre = hwRead(MW8897_SCRATCH_12);
    if (pre != sentinel) {
        MWLOG("d3cold: SCRATCH_12 readback 0x%08x, refused", pre);
        return false;
    }
    const UInt32 bar2 = fSoftc.bar2Base ? fSoftc.bar2Base
        : fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);

    hwWrite(MW8897_HOST_INT_MASK, 0);
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    /* mwifiex order: device D3cold, then parent; _ON in reverse. */
    const ACPI_STATUS offR = AcpiEvaluateObject(prwf, "_OFF", NULL, NULL);
    const ACPI_STATUS offP = (pxp != NULL)
        ? AcpiEvaluateObject(pxp, "_OFF", NULL, NULL) : 0xFFFFFFFFu;
    MWLOG("d3cold: _OFF prwf=0x%x pxp=0x%x", (unsigned)offR, (unsigned)offP);
    IOSleep(300);
    const ACPI_STATUS onP = (pxp != NULL)
        ? AcpiEvaluateObject(pxp, "_ON", NULL, NULL) : 0xFFFFFFFFu;
    const ACPI_STATUS onR = AcpiEvaluateObject(prwf, "_ON", NULL, NULL);
    MWLOG("d3cold: _ON prwf=0x%x pxp=0x%x", (unsigned)onR, (unsigned)onP);
    IOSleep(100);

    fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, bar2);
    fSoftc.dev->setMemoryEnable(true);
    fSoftc.dev->setBusMasterEnable(true);
    IOSleep(20);
    if (fSoftc.bar2Map != NULL) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
    }
    fSoftc.regs = NULL;
    fSoftc.bar2Map = fSoftc.dev->mapDeviceMemoryWithRegister(
        kIOPCIConfigBaseAddress2);
    if (fSoftc.bar2Map == NULL) {
        MWLOG("d3cold: BAR2 re-map FAILED - reboot required");
        return false;
    }
    fSoftc.regs = (volatile UInt32 *)fSoftc.bar2Map->getVirtualAddress();
    fSoftc.regLen = fSoftc.bar2Map->getLength();
    IOSleep(20);

    const UInt32 after = hwRead(MW8897_SCRATCH_12);
    const UInt32 sc3 = hwRead(MW8897_SCRATCH_3);
    const bool responded = (after != 0xFFFFFFFFu);
    const bool cut = responded && (after != sentinel) &&
                     offR == 0 && onR == 0;
    MWLOG("d3cold: result pre=0x%08x after=0x%08x sc3=0x%08x cut=%s",
          pre, after, sc3, cut ? "YES" : "NO");
    if (!responded)
        MWLOG("d3cold: chip did not answer after _ON - reboot required");
    if (fSoftc.dev != NULL)
        fSoftc.dev->setProperty("mw8897.d3cold", cut ? "cut" : "no-cut");
    return cut;
}


/*
 * PCIe Function Level Reset, the macOS replacement for the FLR step Linux'
 * pci_try_reset_function() performs.
 *
 * macOS exposes no IOKit FLR API; the PCIe Device Control register's Initiate
 * Function Level Reset bit (cap+0x08 bit 15) is the hardware operation.
 * FLR resets the PCI function (BAR/command/MSI state) but on this Surface it
 * does not necessarily reset the firmware CPU - upstream's D3cold quirk exists
 * because FLR alone cannot recover a hung firmware.  The state machine handles
 * both outcomes: after this function the caller goes through mwRecover(),
 * which re-maps the BAR (including the 0x0000000c SBR/FLR case) and branches
 * on SCRATCH_3.
 *
 * Returns true only if the FLR bit self-cleared and config space answers
 * again.  Memory/bus master are deliberately left off; mwTransportUp()
 * restores them.
 */
bool
ItlMw8897::mwFlrReset()
{
    if (fSoftc.dev == NULL || fSoftc.regs == NULL)
        return false;

    const UInt8 cap = mwPciExpCapOffset(fSoftc.dev);
    if (cap == 0) {
        MWLOG("flr: no PCIe capability");
        return false;
    }
    const UInt32 devcap = fSoftc.dev->configRead32((UInt8)(cap + 0x04u));
    if ((devcap & 0x10000000u) == 0) {
        MWLOG("flr: device reports no FLR capability (devcap=0x%08x)", devcap);
        return false;
    }

    hwWrite(MW8897_HOST_INT_MASK, 0);
    for (UInt32 i = 0; i < 20 && fSoftc.cmdInFlight != 0; i++)
        IOSleep(10);
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    const UInt16 ctl = fSoftc.dev->configRead16((UInt8)(cap + 0x08u));
    fSoftc.dev->configWrite16((UInt8)(cap + 0x08u), (UInt16)(ctl | 0x8000u));
    bool cleared = false;
    for (UInt32 i = 0; i < 100; i++) {       /* 100 ms */
        if ((fSoftc.dev->configRead16((UInt8)(cap + 0x08u)) & 0x8000u) == 0) {
            cleared = true;
            break;
        }
        IODelay(1000);
    }
    IOSleep(100);

    UInt16 vid = 0xFFFFu;
    for (UInt32 i = 0; i < 20; i++) {        /* 200 ms */
        vid = fSoftc.dev->configRead16(kIOPCIConfigVendorID);
        if (vid != 0xFFFFu)
            break;
        IOSleep(10);
    }
    MWLOG("flr: cap=0x%02x devcap=0x%08x ctl=0x%04x cleared=%d vendor=0x%04x",
          cap, devcap, ctl, cleared ? 1 : 0, vid);
    return cleared && vid != 0xFFFFu;
}

/*
 * Take the PCIe link out of ASPM L1 and its L1.1/L1.2 substates.
 *
 * mwifiex commit e5f4eb82 ("Read a PCI register after writing the TX ring write
 * pointer") states the mechanism for this part: "On the 88W8897 PCIe+USB card
 * the firmware randomly crashes after setting the TX ring write pointer ...
 * This fixes a bug where during RX/TX traffic and with ASPM L1 substates
 * enabled ... the firmware crashes and eventually a command timeout appears in
 * the logs." linux-surface reaches the same conclusion as per-machine quirks
 * (Surface Book 2 / Pro 5: disable L1.2; Surface 3 / Pro 3: disable L1 and all
 * substates).
 *
 * Our own survey has always shown the substates enabled - card 0x40A0440F and
 * root port 0x40A04C0F, both with the ASPM L1.0/L1.1/L1.2 bits set - and the
 * root port also has Link Control ASPM = L0s|L1 (0x0043). The downstream port
 * decides whether the link enters L1, so clearing the card's Link Control alone
 * (the 2026-10-30 attempt) could not have helped.
 *
 * One idempotent write per node: L1SS Control 1 bit 2 (ASPM L1.2) <- 0.
 * Link Control is deliberately left alone - see the note inside the loop.
 * The caller's follow-up survey re-reads the values, logs the transition and
 * republishes ioreg.
 *
 * Default is OFF (aspm_fix=0). Three variants were deployed on 2026-11-22 and
 * every one of them brought the RX engine down faster than the baseline:
 * full disable wedged downstream TLP delivery immediately, L1.2-only froze
 * rx.frames at 27,142, and L1.2-only with a link retrain froze it at 35,140
 * (rxWr=0x4) three minutes after boot. The control run with aspm_fix=0 reached
 * 67,677 frames under the same load. This firmware manages its own L1SS, so a
 * host-side write after the link is up fights it; keep the path only as a
 * documented experiment, never as the default.
 */
void
ItlMw8897::mwAspmQuiesce(const char *why)
{
    if ((!fSoftc.aspmFix && !fSoftc.aspmParentOnly) || fSoftc.dev == NULL)
        return;

    IOPCIDevice *nodes[3];
    UInt32 nodeN = 0;
    nodes[nodeN++] = fSoftc.dev;
    IORegistryEntry *p = fSoftc.dev->getParentEntry(gIOServicePlane);
    while (p != NULL && nodeN < 3) {
        if (OSDynamicCast(IOPCIDevice, p) != NULL)
            nodes[nodeN++] = (IOPCIDevice *)p;
        p = p->getParentEntry(gIOServicePlane);
    }

    /*
     * aspm_parent (2026-11-24, E4) is deliberately narrower than aspm_fix:
     * only the immediate upstream root port (nodes[1]), only the two ASPM
     * substate enables (L1.1 bit 1, L1.2 bit 2). The card's own L1SS control
     * and the PCI-PM L1.2 bit stay as the firmware left them. This is the
     * single-variable form of the linux-surface "disable L1.2 / L1.1" quirk;
     * aspm_fix's all-node variant was measured worse on 2026-11-22.
     */
    const UInt32 first = fSoftc.aspmParentOnly ? 1u : 0u;
    const UInt32 last  = fSoftc.aspmParentOnly
                         ? ((nodeN > 1u) ? 2u : 1u) : nodeN;
    const UInt32 clearMask = fSoftc.aspmParentOnly ? 0x0006u : 0x0004u;
    if (fSoftc.aspmParentOnly)
        fSoftc.aspmParentFixed++;
    else
        fSoftc.aspmFixed++;

    for (UInt32 n = first; n < last; n++) {
        IOPCIDevice *d = nodes[n];
        bool l1ss = false;

        /*
         * L1.2 only in the historical aspm_fix path. Measured 2026-11-22
         * 20:10: clearing Link Control [1:0] and all substate bits together
         * wedged downstream TLP delivery on this platform - association
         * succeeded, the AP was never heard again, RX froze with tx and
         * HostCmd healthy, and the control run with the same binary and
         * aspm_fix=0 was fine. Disabling ASPM on a live root port is the part
         * that cannot be done after the link is up, so this stays with the
         * smallest change linux-surface actually ships for the closest
         * machines (Surface Book 2 / Pro 5: "disable L1.2").
         */
        const UInt32 l1ssOff = mwPciExtCapOffset(d, 0x001Eu);
        if (l1ssOff != 0) {
            const IOByteCount c1 = (IOByteCount)(l1ssOff + 0x08u);
            const UInt32 ctl = d->extendedConfigRead32(c1);
            if ((ctl & clearMask) != 0) {
                d->extendedConfigWrite32(c1, ctl & ~clearMask);
                l1ss = true;
            }
        }
        MWLOG("aspm: %s node%u %s %s=%s",
              (why != NULL) ? why : "?", (unsigned)n,
              (n == 0) ? "wifi" : "parent",
              fSoftc.aspmParentOnly ? "l1.1|l1.2" : "l1.2",
              l1ss ? "cleared" : "off");
    }
    /*
     * Retrain the link once both ends agree.
     *
     * Changing substate enables on a live link needs a renegotiation; without
     * it the two ports can end up in a mixed view of which substates exist and
     * the downstream direction stops delivering TLPs. Measured 2026-11-22:
     * 20:10 (LnkCtl cleared as well) association succeeded but the AP was never
     * heard again, and 20:32 (L1.2 only, no retrain) rx.frames froze at 27,142
     * about three minutes into the boot while the control run with aspm_fix=0
     * reached 67,677 under the same load. Linux retrains after touching these
     * registers (pcie_retrain_link), so do the same and bound the wait.
     */
    if (nodeN >= 2) {
        IOPCIDevice *up = nodes[1];
        const UInt8 cap = mwPciExpCapOffset(up);
        if (cap != 0 && cap <= 0xE0u) {
            const UInt16 ctl = up->configRead16((UInt8)(cap + 0x10u));
            up->configWrite16((UInt8)(cap + 0x10u), (UInt16)(ctl | 0x0020u));
            for (int i = 0; i < 20; i++) {          /* Link Training, 20 ms cap */
                if ((up->configRead16((UInt8)(cap + 0x12u)) & 0x0800u) == 0)
                    break;
                IODelay(1000);
            }
            MWLOG("aspm: %s retrained (lnksta=0x%04x)",
                  (why != NULL) ? why : "?",
                  (unsigned)up->configRead16((UInt8)(cap + 0x12u)));
        }
    }
    mwAspmSurvey("aspm-fix");
    mwTrace(fSoftc.aspmParentOnly ? "aspm parent l1.1/l1.2 disabled"
                                  : "aspm l1ss disabled");
}


/*
 * IE scanner with the same contract as P3's findIe() (Marvell8897.cpp:2078):
 * returns the element header and its length byte, NULL when absent.
 */
static const UInt8 *
mwFindIe(const UInt8 *ies, UInt32 len, UInt8 id, UInt32 *outLen)
{
    UInt32 off = 0;

    if (ies == NULL) {
        if (outLen)
            *outLen = 0;
        return NULL;
    }
    while (off + 2 <= len) {
        const UInt8 tid = ies[off];
        const UInt8 l   = ies[off + 1];
        if (off + 2u + l > len)
            break;
        if (tid == id) {
            if (outLen)
                *outLen = l;
            return ies + off;
        }
        off += 2u + l;
    }
    if (outLen)
        *outLen = 0;
    return NULL;
}

/*
 * C2a: 802_11_ASSOCIATE.
 *
 * This is a transcription of the association request that the P3 kext already
 * got accepted by real hardware (kext/Marvell8897/Marvell8897.cpp:3667-3804):
 * same command id (0x0012), same action (1), same body order, same capability
 * mask, same TLV ids. The only change is where the inputs come from - net80211
 * has already parsed the selected AP into ic->ic_bss, so SSID, rates, channel,
 * beacon interval and capability are read from that node instead of from P3's
 * captured target descriptor.
 *
 * C2a sends an OPEN_SYSTEM request and no RSN TLV, so it can complete against an
 * open network without a TX data path. C2b adds the RSN element, and that one
 * must come from ic->ic_rsn_ie_override (installed by Apple's supplicant)
 * rather than a hand-built IE.
 */
bool
ItlMw8897::mwAssociate()
{
    struct ieee80211com *ic = &fSoftc.ic;
    struct ieee80211_node *ni = ic->ic_bss;

    if (ni == NULL) {
        MWLOG("assoc: no ic_bss yet");
        return false;
    }
    if (ni->ni_esslen == 0 || ni->ni_chan == NULL || ni->ni_chan == IEEE80211_CHAN_ANYC) {
        MWLOG("assoc: net80211 has not selected a BSS (esslen=%u chan=%p)",
              (unsigned)ni->ni_esslen, (void *)ni->ni_chan);
        return false;
    }
    if (IEEE80211_ADDR_EQ(ni->ni_bssid, etheranyaddr)) {
        MWLOG("assoc: selected node has no BSSID yet");
        return false;
    }

    /* WPA2-PSK: derive the PMK from the boot-arg PSK and this BSS's SSID. */
    mwWpaPrepare();

    const UInt8 chan = (UInt8)ieee80211_chan2ieee(ic, ni->ni_chan);
    if (chan == 0) {
        MWLOG("assoc: cannot map ni_chan to a channel number");
        return false;
    }

    static UInt8 body[400];
    memset(body, 0, sizeof(body));
    UInt8 *p = body;

    /* ---- P3 associate() body, field for field ---- */
    memcpy(p, ni->ni_bssid, 6); p += 6;

    /* mwifiex CAPINFO_MASK: bits 15/14 are reserved and 12/11/9/8 describe the
     * AP's features, not the STA's (P3 comment at Marvell8897.cpp:3690). */
    const UInt16 capMask = (UInt16)~((1u << 15) | (1u << 14) | (1u << 12) |
                                     (1u << 11) | (1u << 9)  | (1u << 8));
    const UInt16 capSent = (UInt16)(ni->ni_capinfo & capMask);
    *(UInt16 *)p = capSent; p += 2;
    *(UInt16 *)p = 10; p += 2;                              /* listen interval */
    *(UInt16 *)p = ni->ni_intval ? ni->ni_intval : 100; p += 2;
    *p++ = 1;                                               /* dtim period */

    /* SSID TLV (id 0) - the configured target, compared byte for byte. */
    *(UInt16 *)p = 0;
    *(UInt16 *)(p + 2) = (UInt16)ni->ni_esslen;
    p += 4;
    memcpy(p, ni->ni_essid, ni->ni_esslen); p += ni->ni_esslen;

    *(UInt16 *)p = 3;                                       /* DS params */
    *(UInt16 *)(p + 2) = 1;
    p += 4;
    *p++ = chan;

    *(UInt16 *)p = 2;                                       /* CF params */
    *(UInt16 *)(p + 2) = 2;
    p += 4;
    *(UInt16 *)p = 0; p += 2;

    /* P3 copies the AP's supported-rates IE; net80211 already parsed it into
     * ni_rates, which is the same data without re-walking frames. */
    UInt32 rn = ni->ni_rates.rs_nrates;
    if (rn > IEEE80211_RATE_MAXSIZE)
        rn = IEEE80211_RATE_MAXSIZE;
    if (rn == 0) {
        MWLOG("assoc: selected node has no rates");
        return false;
    }
    *(UInt16 *)p = 1;                                       /* supported rates */
    *(UInt16 *)(p + 2) = (UInt16)rn;
    p += 4;
    memcpy(p, ni->ni_rates.rs_rates, rn); p += rn;

    *(UInt16 *)p = 0x011F;                                  /* TLV_TYPE_AUTH_TYPE */
    *(UInt16 *)(p + 2) = 2;
    p += 4;
    *(UInt16 *)p = 0;                                       /* OPEN_SYSTEM */
    p += 2;

    /*
     * WPA2-PSK: append our RSN IE (CCMP group/pairwise, PSK AKM, no PMF).
     * net80211 still runs with RSNON clear; the firmware owns the 802.11
     * encryption and the HAL owns the 4-way handshake (wpa/WpaNative.cpp).
     */
    {
        UInt8 rsn[40];
        UInt32 rsnLen = mwWpaRsnIe(rsn, sizeof(rsn));
        if (rsnLen && (UInt32)(p - body) + 4 + rsnLen < sizeof(body)) {
            *(UInt16 *)p = 0x0030;                         /* WLAN_EID_RSN */
            *(UInt16 *)(p + 2) = (UInt16)rsnLen;
            p += 4;
            memcpy(p, rsn, rsnLen);
            p += rsnLen;
            MWLOG("assoc: WPA2 RSN IE %u bytes (AKM=PSK only)", rsnLen);
        }
    }

    MWLOG("assoc: C2a request \"%.*s\" %02x:%02x:%02x:%02x:%02x:%02x chan=%u "
          "cap=0x%04x bcn=%u rates=%u rsn=%s",
          (int)ni->ni_esslen, (const char *)ni->ni_essid,
          ni->ni_bssid[0], ni->ni_bssid[1], ni->ni_bssid[2],
          ni->ni_bssid[3], ni->ni_bssid[4], ni->ni_bssid[5],
          chan, capSent, (unsigned)ni->ni_intval, (unsigned)rn,
          ni->ni_rsnie_tlv ? "present (deferred to C2b)" : "absent");

    /*
     * Append the AP's HT / VHT / extended-rates elements, exactly the set P3
     * appends (Marvell8897.cpp:3751-3763) and for the same reason: 5 GHz APs
     * reject an association request that omits them.
     *
     * The cached IEs are also kept for the channel TLV below, which needs the
     * AP's HT Operation to tell the firmware whether this BSS is 40 MHz and on
     * which side the extension channel sits.
     */
    const UInt8 *ies = NULL;
    UInt32 iesLen = 0;
    for (UInt32 i = 0; i < fSoftc.ieCount && i < MW8897_IE_CACHE_SLOTS; i++) {
        if (IEEE80211_ADDR_EQ(fSoftc.ieBssid[i], ni->ni_bssid)) {
            ies = fSoftc.ieBuf[i];
            iesLen = fSoftc.ieLen[i];
            break;
        }
    }
    /*
     * HT Operation body is {primary channel, HT parameter, MCS set[16],
     * extended HT capabilities[2], ...}; bit 2 of the HT parameter is the STA
     * channel width and bits 0-1 are the secondary channel offset
     * (0 = none, 1 = above, 3 = below).
     */
    UInt8 secOffset = 0;
    bool  apHt40    = false;
    if (ies != NULL) {
        UInt32 opLen = 0;
        const UInt8 *op = mwFindIe(ies, iesLen, 0x3D, &opLen);
        if (op != NULL && opLen >= 22) {
            const UInt8 htParam = op[3];
            if (htParam & 0x04) {
                secOffset = (UInt8)(htParam & 0x03);
                apHt40    = (secOffset != 0);
            }
        }
    }
    {
        /*
         * 0xBF (VHT Capabilities) is deliberately NOT in this list: those bits
         * describe the transmitter, so echoing the AP's own VHT capabilities
         * negotiated nothing. Ours is built below from ic_vhtcaps.
         * 0x32 (extended rates) and 0x2D (HT Capabilities, corrected below) are
         * echoed - P3 proved that shape on this firmware.
         *
         * 0x3D (HT Operation) was in this list until 2026-11-02 and must not be:
         * an HT Operation element describes the *BSS* and belongs in beacons and
         * (re)association responses, not in a station's association request.
         * mwifiex only ever sends it for ad-hoc (11n.c:367-391); the 40 MHz
         * intent travels in the channel TLV's secondary-channel nibble instead.
         */
        static const UInt8 extraIds[] = { 0x32, 0x2D };
        UInt32 appended = 0;
        for (UInt32 k = 0; ies != NULL && k < sizeof(extraIds); k++) {
            UInt32 l2 = 0;
            const UInt8 *ie2 = mwFindIe(ies, iesLen, extraIds[k], &l2);
            if (ie2 != NULL && (UInt32)(p - body) + 4 + l2 < sizeof(body)) {
                *(UInt16 *)p = extraIds[k];
                *(UInt16 *)(p + 2) = (UInt16)l2;
                p += 4;
                memcpy(p, ie2 + 2, l2);
                /*
                 * HT Capabilities describe the transmitter, not the AP.
                 *
                 * mwifiex copies the AP's element and then overwrites
                 * cap_info, the A-MPDU parameters and the whole MCS set with
                 * the STA's own (11n.c:319-329 -> mwifiex_fill_cap_info, which
                 * reads the band capabilities cfg80211 negotiated for this
                 * device). Echoing the AP's cap_info - what this HAL did until
                 * 2026-11-01 - advertises the AP's SM Power Save mode, channel
                 * width and TX STBC as if they were ours. A peer in "static SM
                 * power save" is addressed with a single spatial stream, i.e.
                 * half the link rate on this 2x2 part.
                 *
                 * Fixed bits for the 88W8897 radio: LDPC, 20/40 MHz, SM PS
                 * disabled (mode 3), short GI both widths, TX STBC, and the
                 * 7935-byte A-MSDU limit. The 40 MHz bits are cleared when the
                 * AP's HT Operation says 20 MHz, which is mwifiex's rule when
                 * the channel cannot do HT40 (11n.c:341-361).
                 * mw8897.ht_self=0 restores the verbatim echo.
                 */
                if (fSoftc.htSelfIe && extraIds[k] == 0x2D && l2 >= 26) {
                    UInt16 htCap = 0x0001 |   /* LDPC coding             */
                                   0x0002 |   /* supported width 20/40   */
                                   0x000C |   /* SM power save disabled  */
                                   0x0020 |   /* short GI, 20 MHz        */
                                   0x0040 |   /* short GI, 40 MHz        */
                                   0x0080 |   /* TX STBC                 */
                                   0x0800;    /* max A-MSDU 7935         */
                    if (!apHt40)
                        htCap &= (UInt16)~(0x0002 | 0x0040);
                    p[0] = (UInt8)(htCap & 0xFF);
                    p[1] = (UInt8)(htCap >> 8);
                }
                p += l2;
                appended++;
            }
        }
        /*
         * Our own VHT Capabilities IE (191), 12-byte body, little endian:
         * cap(4), rx_mcs_map(2), rx_highest(2), tx_mcs_map(2), tx_highest(2)
         * - same order as net80211's ieee80211_add_vhtcaps().
         */
        if (fSoftc.ic.ic_flags & IEEE80211_F_VHTON) {
            if ((UInt32)(p - body) + 4 + 12 < sizeof(body)) {
                *(UInt16 *)p = 0x00BF;
                *(UInt16 *)(p + 2) = 12;
                p += 4;
                const UInt32 caps = fSoftc.ic.ic_vhtcaps;
                *(UInt16 *)p = (UInt16)(caps & 0xFFFF);
                *(UInt16 *)(p + 2) = (UInt16)(caps >> 16);
                p += 4;
                *(UInt16 *)p = fSoftc.ic.ic_vht_rx_mcs_map; p += 2;
                *(UInt16 *)p = fSoftc.ic.ic_vht_rx_highest; p += 2;
                *(UInt16 *)p = fSoftc.ic.ic_vht_tx_mcs_map; p += 2;
                *(UInt16 *)p = fSoftc.ic.ic_vht_tx_highest; p += 2;
                appended++;
            }
            /* VHT Operation describes the AP's BSS and does belong in a VHT
             * association request, so it is echoed verbatim - but only when we
             * advertise VHT at all (mw8897.vht=1). */
            {
                UInt32 l4 = 0;
                const UInt8 *op = mwFindIe(ies, iesLen, 0xC0, &l4);
                if (op != NULL && (UInt32)(p - body) + 4 + l4 < sizeof(body)) {
                    *(UInt16 *)p = 0x00C0;
                    *(UInt16 *)(p + 2) = (UInt16)l4;
                    p += 4;
                    memcpy(p, op + 2, l4);
                    /*
                     * Channel width is a negotiation, not an echo (2026-11-08,
                     * mwifiex 11ac.c:200-230): upstream writes
                     *     min(our supported width, bss_desc->bcn_vht_oper->chan_width)
                     * because echoing an AP that advertises 160 MHz would claim a
                     * width this chip (2x2, 80 MHz max) cannot use. Width codes:
                     * 0 = use the HT width, 1 = 80, 2 = 160, 3 = 80+80.
                     */
                    if (l4 >= 1) {
                        const UInt8 apw = p[0];
                        const UInt8 ours = 1;              /* 80 MHz at most */
                        p[0] = (apw == 0) ? 0
                             : (UInt8)((apw < ours) ? apw : ours);
                        if (p[0] != apw)
                            MWLOG("assoc: vht operation width %u -> %u (our cap)",
                                  (unsigned)apw, (unsigned)p[0]);
                    }
                    p += l4;
                    appended++;
                }
            }
        }
        /*
         * WMM Information IE (mwifiex wmm.c:47-50, appended by
         * mwifiex_wmm_process_association_req, wmm.c:1004-1048).
         *
         * 802.11n requires WMM: an HT association without QoS gets no A-MPDU
         * and, on most APs, no HT at all. This HAL has never sent the element,
         * which is visible in the field: the link that carried 25 Mbit/s while
         * the USB adapter on the same AP carried 168 Mbit/s (2026-11-02).
         * The bytes are mwifiex's, verbatim: OUI 00:50:F2, OUI type 2,
         * subtype 0 (Information), version 1, QoS info 0 (no U-APSD).
         * Only added when the AP advertised a vendor IE of its own.
         */
        if (fSoftc.wmmIe) {
            UInt32 vl = 0;
            const UInt8 *vend = mwFindIe(ies, iesLen, 0xDD, &vl);
            if (vend != NULL && (UInt32)(p - body) + 4 + 7 < sizeof(body)) {
                static const UInt8 wmmInfo[7] = { 0x00, 0x50, 0xF2, 0x02,
                                                  0x00, 0x01, 0x00 };
                *(UInt16 *)p = 0x00DD;
                *(UInt16 *)(p + 2) = 7;
                p += 4;
                memcpy(p, wmmInfo, 7);
                p += 7;
                appended++;
            }
            MWLOG("assoc: wmm ie %s (ap vendor ie len=%u)", vend != NULL
                  ? "added" : "absent (AP has no vendor IE)", (unsigned)vl);
        }
        MWLOG("assoc: extra IEs appended=%u (cache %s, vht=%d, ht40=%d sec=%u "
              "ht_self=%d wmm=%d)", appended, ies != NULL ? "hit" : "miss",
              (fSoftc.ic.ic_flags & IEEE80211_F_VHTON) ? 1 : 0,
              apHt40 ? 1 : 0, (unsigned)secOffset, fSoftc.htSelfIe ? 1 : 0,
              fSoftc.wmmIe ? 1 : 0);
        /*
         * Which elements the scan actually cached for this BSSID. The
         * association path can only echo what is here, so when a rate stays
         * low this single line separates "the AP never sent an HT/WMM element"
         * from "we did not pass it on".
         */
        {
            char ids[64];
            UInt32 n = 0, off = 0, guard = 0;
            static const char hx[] = "0123456789abcdef";
            while (ies != NULL && off + 2 <= iesLen && guard < 12) {
                const UInt8 id = ies[off], l = ies[off + 1];
                if (off + 2u + l > iesLen || n + 4 >= sizeof(ids))
                    break;
                ids[n++] = hx[(id >> 4) & 0xF];
                ids[n++] = hx[id & 0xF];
                ids[n++] = ' ';
                off += 2u + l;
                guard++;
            }
            ids[n] = '\0';
            MWLOG("assoc: ap ie ids=[%s]", n ? ids : "none");
        }
    }

    /*
     * Channel TLV, P3 layout (Marvell8897.cpp:3766-3775), with mwifiex's
     * secondary-channel hint in the upper nibble of radio_type
     * (SET_SECONDARYCHAN, fw.h:308; 11n.c:404-410 sets it only when the STA
     * supports 20/40 and the AP's HT Operation carries it). Without the nibble
     * the firmware associates on the primary channel only, which pins an 11n
     * link to 20 MHz - half the rate the same AP offers at 40 MHz.
     */
    *(UInt16 *)p = MW8897_TLV_TYPE_CHANLIST;
    *(UInt16 *)(p + 2) = 7;
    p += 4;
    p[0] = (UInt8)(((chan > 14) ? 1 : 0) |      /* 0 = 2.4G, 1 = 5G */
                   (fSoftc.htSelfIe ? (UInt32)(secOffset << 4) : 0u));
    p[1] = chan;
    p[2] = 0;
    *(UInt16 *)(p + 3) = 0;
    *(UInt16 *)(p + 5) = 0;
    p += 7;

    const UInt32 bodyLen = (UInt32)(p - body);
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;

    /*
     * No PS hint here any more (2026-11-06).
     *
     * It was advisory, it was already sent at bring-up and again after every
     * successful association, and on 2026-11-06 11:59 this one timed out at its
     * 300 ms budget *immediately before* the association request - which then
     * timed out too, and a third timeout latched radioDegraded for the rest of
     * the boot (`join-thread: refused (up=1 scanDone=1 degraded=1)`), i.e. "no
     * AP connects at all". An advisory command must not be able to spend the
     * retry budget of the command that actually matters.
     */

    if (!hwSendCommand(0x0012, 1, (UInt16)bodyLen, body, 10000,
                       &resp, &size, &result)) {
        MWLOG("assoc: no response (body=%u)", bodyLen);
        return false;
    }

    MWLOG("assoc: resp size=%u result=0x%04x", size, result);
    if (size < 4 || resp == NULL)
        return false;

    const UInt16 cap    = *(UInt16 *)resp;
    const UInt16 status = *(UInt16 *)(resp + 2);
    const UInt16 aid    = (size >= 6) ? *(UInt16 *)(resp + 4) : 0;
    fSoftc.assocStatus = (UInt8)(status & 0xFF);
    /*
     * Only a successful response carries a meaningful AID. Storing the field
     * regardless left assocAid != 0 after a rejected association (measured
     * 2026-10-31: status=18 with aid=0xc000), which made the scan path think we
     * were still associated - so the next switch neither deauthenticated nor
     * cleared keys, and the AP kept answering "rejected temporarily".
     */
    fSoftc.assocAid    = (status == 0) ? aid : 0;
    /*
     * Start the stalled-handshake clock here, at the exact moment the
     * association exists - not in hwAssocTask() after this function returns.
     *
     * Measured 2026-11-06 19:16:55.142: the association succeeded (aid=0xc008),
     * and the very same millisecond the service loop printed "wpa: port still
     * closed 6000 ms after association - the handshake is stuck; deauth". It
     * then deauthenticated us at 19:16:56.345, 1.2 s after the association and
     * 0.005 s AFTER the AP's msg1 arrived - so the handshake was killed before
     * it could run. The counters showed assoc.aid=0 and msg3=0 while msg2ok
     * kept climbing.
     *
     * The cause is ordering, not timing: assocDoneMs is written by hwAssocTask()
     * only after mwAssociate() returns, and the watchdog guards on
     * `assocDoneMs != 0`. The first association of a boot is therefore safe
     * (assocDoneMs is still 0), but every LATER association - switch, rejoin,
     * link-loss recovery - inherits the timestamp of the previous one, which is
     * minutes old, so the watchdog fires on its first tick. It only ever
     * recovered because it rewrites assocDoneMs after deauthenticating, giving
     * the next attempt a fresh 6 s window; that is why the failure looked like
     * "connects, but only on the second try and it takes 20 s".
     */
    if (fSoftc.assocAid != 0) {
        fSoftc.assocDoneMs = mwAbsMs();
        fSoftc.wpaStall = 0;
        /*
         * Both RX watchdogs measure from the moment the data path came up. The
         * MAC_CONTROL budget is per association, and the data-path loss watchdog
         * must not fire on an association that has not had a chance to receive
         * anything yet (its window is absolute, so a stale start would make it
         * fire on the first tick).
         */
        fSoftc.escThisAssoc = 0;
        fSoftc.rxProgressAbsMs = mwAbsMs();
        fSoftc.txAtRxProgress = fSoftc.txSent;
        fSoftc.rxFramesAtProgress = fSoftc.rxFrames;
        fSoftc.rxFramesAtAssoc = fSoftc.rxFrames;
        fSoftc.dataLostProbeMs = 0;    /* a new association opens a fresh window */
        fSoftc.slowSampleMs = 0;       /* and a fresh 60 s traffic snapshot */
        fSoftc.rxStallTicks = 0;
        fSoftc.rxStallStreak = 0;
        fSoftc.rxTxAtStall = fSoftc.txSent;
    } else {
        fSoftc.assocDoneMs = 0;    /* no association, no handshake deadline */
    }
    MWLOG("assoc: cap=0x%04x status=%u aid=0x%04x", cap, status, aid);

    /*
     * What the AP answered with. The response is {cap, status, aid} followed by
     * the association response frame's own information elements - raw 802.11
     * IEs ({u8 id, u8 len, body}), NOT the {u16 type, u16 len} TLV encoding the
     * request body uses. The first attempt at this parsed u16 TLVs and found
     * nothing ("[none] (6 of 140 bytes)"), which is what a raw IE walk looks
     * like when it is read the wrong way round.
     *
     * This is the only direct evidence available on the target for "did the AP
     * grant HT, and at what channel width": measured size is 140 bytes, i.e.
     * 134 bytes nobody had ever looked at.
     */
    if (resp != NULL && size > 6) {
        const UInt8 *ies = resp + 6;
        const UInt32 iesLen = (UInt32)size - 6;
        char ids[80];
        UInt32 n = 0, off = 0, guard = 0;
        static const char hx[] = "0123456789abcdef";
        while (off + 2 <= iesLen && guard < 12) {
            const UInt8 id = ies[off], l = ies[off + 1];
            if (off + 2u + l > iesLen || n + 4 >= sizeof(ids))
                break;
            ids[n++] = hx[(id >> 4) & 0xF];
            ids[n++] = hx[id & 0xF];
            ids[n++] = ' ';
            off += 2u + l;
            guard++;
        }
        ids[n] = '\0';
        MWLOG("assoc: resp raw ie ids=[%s] (%u of %u bytes)", n ? ids : "none",
              off, (unsigned)size);

        UInt32 hl = 0;
        const UInt8 *hop = mwFindIe(ies, iesLen, 0x3D, &hl);
        if (hop != NULL && hl >= 2) {
            /* HT Operation body: [0] primary channel, [1] HT parameter where
             * bits 0-1 are the secondary-channel offset (0 none, 1 above,
             * 3 below) and bit 2 is STA channel width (0 = 20 MHz). */
            MWLOG("assoc: resp ht-op primary=%u htparam=0x%02x width=%s sec=%u",
                  hop[2], hop[3],
                  (hop[3] & 0x04) ? "20/40" : "20MHz", (unsigned)(hop[3] & 0x03));
        } else {
            MWLOG("assoc: resp carries no HT Operation (hl=%u)", (unsigned)hl);
        }

        /*
         * Protocol promotion, ported from ieee80211_input.c:2868-2876.
         *
         * This is why the UI said "802.11a" on a 40 MHz HT link. Upstream hands
         * the association response frame to net80211, whose parse path runs
         *     ieee80211_setup_htcaps/htop -> ieee80211_ht_negotiate
         *     -> if (ni_flags & NODE_HT) ieee80211_setmode(ic, MODE_11N)
         * and only then does ic_curmode stop being whatever
         * ieee80211_chan2mode() said during end_scan. That function is
         * legacy-only on purpose (ieee80211.c:1323-1361: 5 GHz -> 11A,
         * 2.4 GHz OFDM -> 11G), so without this block ic_curmode stays 11A for
         * the whole association and getPHY_MODE() reports active_phy_mode 11A
         * (AirportSTAIOCTL.cpp:832-858) even though maxRate is an HT MCS.
         *
         * This HAL associates through HostCmd 0x0012 and never feeds the
         * response to net80211, so the block above never ran for us. Doing the
         * same steps here restores both the reported protocol and the state
         * net80211 derives from it (ni_chw, ni_htrates, ERP).
         */
        {
            struct ieee80211_node *ni = ic->ic_bss;
            /*
             * Pointer conventions, checked against the implementations before
             * this was written (2026-11-08):
             *
             *   setup_htcaps(ni, data, len)  - `data` is the IE BODY, the cap
             *       word is data[0..1] and it insists on len == 26
             *       (ieee80211_node.c:2382-2390); upstream calls it with
             *       `htcaps + 2`.
             *   setup_htop(ni, data, len, isprobe) - likewise the BODY.
             *   setup_vhtcaps(ic, ni, ie)    - `ie` is the IE HEADER, it reads
             *       ie+2..ie+12 (ieee80211_node.c:2499-2515).
             *   setup_vhtopmode(ni, ie)      - IE HEADER; the struct starts
             *       with {ie, len} (ieee80211.h:1321-1328).
             *
             * The HT half of this block shipped on 2026-11-08 00:37 passing the
             * IE HEADER to setup_htcaps/setup_htop, i.e. two bytes off: the node
             * got a capability word built from {EID, len} and consequently wrong
             * HT rates and A-MPDU parameters. Fixed here.
             */
            UInt32 hcl = 0, vcl = 0, vol = 0, oml = 0;
            const UInt8 *htc  = mwFindIe(ies, iesLen, 0x2D, &hcl);   /* HT Cap   */
            const UInt8 *vhtc = mwFindIe(ies, iesLen, 0xBF, &vcl);   /* VHT Cap  */
            const UInt8 *vhto = mwFindIe(ies, iesLen, 0xC0, &vol);   /* VHT Op   */
            const UInt8 *opmod = mwFindIe(ies, iesLen, 0xC1, &oml);  /* oper mode */
            if (ni != NULL && htc != NULL && hcl >= 2)
                ieee80211_setup_htcaps(ni, htc + 2, (uint8_t)hcl);
            if (ni != NULL && hop != NULL && hl >= 2)
                (void)ieee80211_setup_htop(ni, hop + 2, (uint8_t)hl, 0);
            if (ni != NULL && vhtc != NULL && vcl >= 12)
                ieee80211_setup_vhtcaps(ic, ni, vhtc);
            if (ni != NULL && vhto != NULL && vol >= 5)
                ieee80211_setup_vhtopmode(ni, vhto);
            if (ni != NULL && opmod != NULL && oml >= 1)
                ieee80211_setup_vhtopmode(ni, opmod);
            if (ni != NULL) {
                ieee80211_ht_negotiate(ic, ni);
                ieee80211_vht_negotiate(ic, ni);
                /* Same order as ieee80211_input.c:2868-2876. */
                if (ni->ni_flags & IEEE80211_NODE_HE)
                    (void)ieee80211_setmode(ic, IEEE80211_MODE_11AX);
                else if (ni->ni_flags & IEEE80211_NODE_VHT)
                    (void)ieee80211_setmode(ic, IEEE80211_MODE_11AC);
                else if (ni->ni_flags & IEEE80211_NODE_HT)
                    (void)ieee80211_setmode(ic, IEEE80211_MODE_11N);
                else
                    (void)ieee80211_setmode(ic, ieee80211_chan2mode(ic, ni->ni_chan));
                ieee80211_reset_erp(ic);
                MWLOG("assoc: mode=%d chw=%d htcaps=0x%04x vhtcaps=0x%08x "
                      "(HT=%d VHT=%d, protocol now from the negotiated node)",
                      (int)ic->ic_curmode, (int)ni->ni_chw,
                      (unsigned)(ni->ni_htcaps & 0xffff),
                      (unsigned)ni->ni_vhtcaps,
                      (ni->ni_flags & IEEE80211_NODE_HT) ? 1 : 0,
                      (ni->ni_flags & IEEE80211_NODE_VHT) ? 1 : 0);
            }
            fSoftc.assocMode = (UInt32)ic->ic_curmode;
            fSoftc.assocChw = (UInt32)(ni != NULL ? ni->ni_chw : 0);
        }
    }

    /*
     * N4 probe: is the command path alive once the firmware is associated?
     * A read-only GET_HW_SPEC immediately after the association response is the
     * cleanest signal we have, and it runs under the chip gate that this thread
     * already holds. mw8897.re_probe=0 turns it off (e.g. once N4 is fixed).
     */
    if (result == 0 && status == 0 && fSoftc.reBatch && fSoftc.reProbe) {
        UInt8 *presp = NULL;
        UInt16 psize = 0, presult = 0;
        const bool pok = hwSendCommand(HOSTCMD_GET_HW_SPEC, 0, sizeof(MwHwSpec),
                                       NULL, 400, &presp, &psize, &presult);
        MWLOG("probe: post-assoc GET_HW_SPEC %s (size=%u result=0x%04x)",
              pok ? "ok" : "NO RESPONSE", psize, presult);
    }

    /*
     * Do NOT re-send MAC_CONTROL here.
     *
     * Tried on 2026-10-30 22:54 (8f478ef2): re-arming the data path inside the
     * association path made even the boot case lose connectivity (associated,
     * lease kept, AP answered nothing; trace showed "mac-control rearmed"
     * before "assoc-done"). The firmware does not want it at this point, so the
     * switch-back TX problem must be solved elsewhere.
     */

    /*
     * No post-association PS command here.
     *
     * Tried on 2026-10-30 23:16 (c7b264a8): DIS_AUTO_PS re-sent right after a
     * successful association, to test whether the firmware turns PS back on at
     * association and that is why the uplink dies minutes later. Both boots on
     * that build were silent end to end - zero inbound frames, gateway ARP
     * unanswered, DHCP DISCOVER repeated with no OFFER - while the same AP had
     * carried the previous build (76b02896) minutes earlier. Reverted so the
     * next boot isolates the GTK-removal fix; if 76b02896's link survives, the
     * PS command at this point is the regression, and if it dies the same way,
     * the AP or the firmware link supervision is the cause.
     */

    /*
     * Disable PS once associated, the way both references do it.
     *
     * mwifiex brings a connected station up in CAM (mwifiex_drv_set_power with
     * ps off -> PS_MODE_ENH / DIS_AUTO_PS), and the Windows driver's PSM keeps
     * the device in AWAKE while associated (docs/WINDOWS-DRIVER-RE.md §3.1).
     * The 88W8897 firmware re-arms its own power save at association: measured
     * 2026-10-31, a boot that carried traffic fine went RX-dead a few minutes
     * later while TX kept working, which is what the chip entering PS looks
     * like from the host.
     *
     * An earlier attempt at this placement (c7b264a8) coincided with two silent
     * boots, but those boots were already broken by the RX read-pointer bug
     * (rx.fed grew at ~1200 frames/s with nothing on the air), so PS was never
     * the cause. With the pointer fixed this is the Linux/Windows behaviour.
     */
    if (result == 0 && status == 0 && fSoftc.pendingMacCtrl) {
        /*
         * The firmware dropped the link and, with it, its data path; a plain
         * re-association leaves RX dead (measured 2026-10-31: DHCP DISCOVER out,
         * rx.wr frozen, ring re-arms ineffective). Re-enable it now that the new
         * association exists.
         */
        fSoftc.pendingMacCtrl = 0;
        if (hwEnableDataPath())
            mwTrace("mac-ctrl after link loss");
        else
            MWLOG("assoc: MAC_CONTROL after link loss failed");
    }

    if (result == 0 && status == 0 && fSoftc.rePsMode) {
        /*
         * P7: a new association starts from CAM again. If a feature is armed,
         * the tick below enables exactly that one after this DIS pair; the
         * counters are reset so Auto DS gets one fresh attempt per link.
         */
        if (fSoftc.autoDsOn || fSoftc.psModeOn) {
            fSoftc.autoDsEnables = 0;
            fSoftc.autoDsFails = 0;
            fSoftc.psModeApplied = 0;
        }
        if (mwReDisablePs())
            mwTrace("ps-off post-assoc");
        else
            MWLOG("assoc: PS disable after association failed");
    }

    return (result == 0 && status == 0);
}

/*
 * Single-flight gate for chip access. See the note on chipGate in the header:
 * the 2026-10-29 09:59 boot panic came from a join thread entering hwScan()
 * while the boot radio thread was still programming the rings.
 *
 * Token, not flag: the 30 s watchdog may free the gate under a holder that is
 * gone, and that holder must not then release somebody else's hold.
 */
enum {
    MW_GATE_BOOT    = 1,
    MW_GATE_JOIN    = 2,
    MW_GATE_ASSOC   = 3,
    MW_GATE_REFRESH = 4,
    MW_GATE_RESTART = 5,
    MW_GATE_PROBE   = 6,
};

/*
 * Monotonic milliseconds, independent of the service loop.
 *
 * The old watchdog counted in fSoftc.msNow, which only advances inside
 * hwServiceLoop() - so a gate held by a wedged thread could never age, and the
 * 30 s timeout was unreachable in exactly the case it existed for.
 */
static inline UInt64
mwAbsMs(void)
{
    uint64_t uptime = 0, ns = 0;
    clock_get_uptime(&uptime);
    absolutetime_to_nanoseconds(uptime, &ns);
    return ns / 1000000ULL;
}

static const char *
mwGateName(UInt32 owner)
{
    switch (owner) {
    case MW_GATE_BOOT:    return "boot";
    case MW_GATE_JOIN:    return "join";
    case MW_GATE_ASSOC:   return "assoc";
    case MW_GATE_REFRESH: return "refresh";
    case MW_GATE_RESTART: return "restart";
    case MW_GATE_PROBE:   return "probe";
    default:              return "?";
    }
}

/*
 * Put the scan state machine back into a usable state after a forced release.
 *
 * Only flags are reset. The firmware may still hold a half-finished command;
 * clearing cmdInFlight here would let a second command be issued on top of it,
 * so that is left to the existing 20 s in-flight watchdog.
 */
static void
mwGateResetScanState(struct mw8897_softc *sc)
{
    sc->scanDone        = true;
    sc->scanStop        = false;
    sc->refreshPending  = 0;
    sc->refreshCooldown = 0;
}

/*
 * Take the gate. waitMs == 0 means "try once". Waiters poll every 20 ms and
 * steal the gate from a holder older than MW8897_GATE_TIMEOUT_MS.
 */
static UInt32
mwChipTake(struct mw8897_softc *sc, UInt32 owner, UInt32 waitMs, const char *who)
{
    /*
     * Fixed number of passes, not a time loop: AGENTS.md rule 11 forbids an
     * unbounded loop in this kext, and the bound is exact - one try every
     * 20 ms, so 15 s is 751 passes.
     */
    const UInt32 passes = waitMs / 20u + 1u;
    bool waited = false;

    for (UInt32 pass = 0; pass < passes; pass++) {
        UInt32 tok = sc->gateSeq + 1;
        if (tok == 0)
            tok = 1;
        sc->gateSeq = tok;
        if (OSCompareAndSwap(0, tok, (volatile UInt32 *)&sc->chipGate)) {
            sc->chipBusy     = 1;
            sc->gateOwner    = owner;
            sc->gateSinceAbs = mwAbsMs();
            if (waited) {
                sc->gateWaits++;
                MWLOG("gate: %s took the gate after waiting", who);
            }
            return tok;
        }

        const UInt32 cur = sc->chipGate;
        if (cur != 0) {
            const UInt64 held = mwAbsMs() - sc->gateSinceAbs;
            if (held > MW8897_GATE_TIMEOUT_MS) {
                MWLOG("gate: %s held the gate for %llu ms, forcing release "
                      "for %s", mwGateName(sc->gateOwner), held, who);
                if (OSCompareAndSwap(cur, 0,
                                     (volatile UInt32 *)&sc->chipGate)) {
                    sc->chipBusy = 0;
                    sc->gateForceReleases++;
                    mwGateResetScanState(sc);
                }
            }
        }
        if (pass + 1 < passes) {
            waited = true;
            IOSleep(20);
        }
    }
    sc->gateTimeouts++;
    MWLOG("gate: %s gave up after %u ms (held by %s)",
          who, waitMs, mwGateName(sc->gateOwner));
    return 0;
}

static void
mwChipPut(struct mw8897_softc *sc, UInt32 tok)
{
    if (tok == 0)
        return;
    if (sc->chipGate == tok) {          /* a stolen token must not clear ours */
        sc->chipGate = 0;
        sc->chipBusy = 0;
    }
}

void
ItlMw8897::hwAssocThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->hwAssocTask();
}

void
ItlMw8897::hwAssocTask()
{
    struct ieee80211com *ic = &fSoftc.ic;

    /* Same preconditions as the join thread: never touch the chip before the
     * boot bring-up finished, and never overlap another user of the rings. */
    if (!fSoftc.radioUp || !fSoftc.scanDone || fSoftc.radioDegraded) {
        MWLOG("assoc-thread: refused (up=%d scanDone=%d degraded=%d)",
              (int)fSoftc.radioUp, (int)fSoftc.scanDone, (int)fSoftc.radioDegraded);
        fSoftc.assocPending = 0;
        return;
    }
    /*
     * Blocking wait, 15 s: an association outranks a scan, and a request that
     * arrived while a 4-6 s firmware scan was running used to be discarded
     * outright (`chip busy for 6 s`) with nothing left to retry it.
     */
    const UInt32 gate = mwChipTake(&fSoftc, MW_GATE_ASSOC,
                                   MW8897_ASSOC_GATE_WAIT_MS, "assoc");
    if (gate == 0) {
        MWLOG("assoc-thread: chip gate unavailable for %u ms, request dropped",
              (unsigned)MW8897_ASSOC_GATE_WAIT_MS);
        fSoftc.assocPending = 0;
        return;
    }

    const bool ok = mwAssociate();
    mwChipPut(&fSoftc, gate);

    fSoftc.assocResult = ok ? 0 : -1;
    fSoftc.assocPending = 0;
    if (ok) {
        /* Start the stalled-handshake clock (see MW8897_WPA_STALL_MS). */
        fSoftc.assocDoneMs = mwAbsMs();
        fSoftc.wpaStall = 0;
    }

    if (!ok) {
        fSoftc.assocFailCount++;
        MWLOG("assoc-thread: failed (status=%u, #%u), back to scan",
              fSoftc.assocStatus, (unsigned)fSoftc.assocFailCount);
        /*
         * Back off, and stop retrying a target this AP keeps rejecting.
         *
         * Without the sleep this path re-scans within milliseconds: measured
         * 2026-10-31 with two network changes 3 s apart, 110 scans and 110
         * declined end_scans in 7 s, and a HostCmd was still in flight when the
         * next one was issued - which froze RX (cmd.inflight=1, rx.fed static,
         * no DHCP).
         *
         * The delay grows exponentially because the AP is the one that asked
         * for it: status 18 is IEEE80211_STATUS_ASSOC_REJECTED_TEMPORARILY, and
         * the S23 hotspot hands it out after a burst of associations. Retrying
         * in half a second only refreshes the burst; mwifiex leaves the retry
         * to the connect state machine, which is what the 10 s case mirrors.
         */
        {
            const UInt16 st = fSoftc.assocStatus;
            UInt32 delayMs;
            if (st == 18) {
                delayMs = 10000;                 /* rejected temporarily */
            } else {
                const UInt32 n = fSoftc.assocFailCount > 4 ? 4
                                                          : fSoftc.assocFailCount;
                delayMs = 500u << (n > 0 ? n - 1 : 0);   /* .5,1,2,4,8 s */
            }
            MWLOG("assoc-thread: backing off %u ms", (unsigned)delayMs);
            IOSleep(delayMs);
        }
        if (fSoftc.assocFailCount >= 5) {
            MWLOG("assoc-thread: %u failures for \"%.*s\", dropping the target",
                  (unsigned)fSoftc.assocFailCount,
                  (int)ic->ic_des_esslen, (const char *)ic->ic_des_essid);
            ic->ic_des_esslen = 0;
            bzero(ic->ic_des_essid, sizeof(ic->ic_des_essid));
            fSoftc.assocFailCount = 0;
        }
        ieee80211_new_state(ic, IEEE80211_S_SCAN, -1);
        return;
    }
    fSoftc.assocFailCount = 0;

    /*
     * Order matters, and it is the opposite of what iwn does - because our
     * transition is AUTH -> RUN, not ASSOC -> RUN.
     *
     * ieee80211_newstate() sets LINK_STATE_DOWN unconditionally on entry
     * (ieee80211_proto.c:1333) and re-raises it only inside
     * `case IEEE80211_S_RUN: switch (ostate) { case S_SCAN: case S_ASSOC: ... }`
     * (ieee80211_proto.c:1605). The firmware performs auth+assoc in one
     * 802_11_ASSOCIATE command, so ic_state here is S_AUTH and that inner case
     * does not match: raising the link before the call was overwritten 1 ms
     * later. Measured 2026-10-29 11:26:23.781 `LINK_STATE_IS_UP` /
     * `setLinkStatus status=0x3`, 11:26:23.782 `LINK_STATE_IS_DOWN` /
     * `setLinkStatus status=0x1` - en4 stayed "inactive", the output thread never
     * started, and outputPacket() was called 0 times in the entire boot.
     *
     * Doing the transition first and raising the link afterwards is the same
     * "down on entry, up on success" ordering net80211 itself uses, just
     * performed by the driver because the successful transition does not exist
     * in its state table for this path.
     */
    /*
     * The firmware performed auth+assoc, so net80211's ieee80211_node_join()
     * never ran. For a non-RSN association that function does two things the
     * transmit path depends on:
     *
     *     ni->ni_port_valid = 1;                             (node.c:3149-3152)
     *     ni->ni_rsncipher  = IEEE80211_CIPHER_USEGROUP;
     *
     * Without the first, ieee80211_encap() discards every frame that is not
     * EAPOL while RSNON is set (output.c:614-619), and no data frame ever reaches
     * the driver. Measured 2026-10-29 11:35 with the link fix in place:
     * outputPacket called 16x returning kIOReturnSuccess, yet en4 counters stayed
     * Opkts=0 / Oerrs=0 and our own tx: counter stayed 0 - i.e. the frame died
     * inside encap, before if_start could hand it to the ring.
     *
     * RSNON is deliberately not forced: for a WPA2 network the port stays
     * invalid until the 4-way handshake installs keys (C2b), which is correct.
     */
    if (ic->ic_bss != NULL && !(ic->ic_flags & IEEE80211_F_RSNON)) {
        if (mwWpaActive()) {
            /*
             * Own WPA2 path: leave the local port closed until wpa/WpaNative.cpp
             * has verified msg3, sent msg4 in the clear and installed PTK+GTK.
             * net80211 stays in USEGROUP so it hands plaintext Ethernet to the
             * firmware; the firmware does the CCMP encryption with the keys we
             * install through HostCmd 0x005E.
             */
            ic->ic_bss->ni_port_valid = 0;
            ic->ic_bss->ni_rsncipher  = IEEE80211_CIPHER_USEGROUP;
            MWLOG("assoc-thread: WPA2 configured, port closed until 4-way completes");
        } else {
            /*
             * Open network: the firmware performed auth+assoc, so net80211's
             * ieee80211_node_join() never ran; open the port the way it would.
             */
            if (ic->ic_bss->ni_rsnie_tlv != NULL) {
                MWLOG("assoc-thread: NOTE RSN IE present but RSNON clear - port left "
                      "open (diagnostic only, see 2026-10-29 HANDOFF)");
            }
            ic->ic_bss->ni_port_valid = 1;
            ic->ic_bss->ni_rsncipher  = IEEE80211_CIPHER_USEGROUP;
        }
    }
    MWLOG("assoc-thread: port_valid=%d rsn=%d cipher=%d ic_myaddr=%02x:%02x:%02x:%02x:%02x:%02x bssid=%02x:%02x:%02x:%02x:%02x:%02x",
          ic->ic_bss ? (int)ic->ic_bss->ni_port_valid : -1,
          (ic->ic_flags & IEEE80211_F_RSNON) ? 1 : 0,
          ic->ic_bss ? (int)ic->ic_bss->ni_rsncipher : -1,
          ic->ic_myaddr[0], ic->ic_myaddr[1], ic->ic_myaddr[2],
          ic->ic_myaddr[3], ic->ic_myaddr[4], ic->ic_myaddr[5],
          ic->ic_bss ? ic->ic_bss->ni_bssid[0] : 0,
          ic->ic_bss ? ic->ic_bss->ni_bssid[1] : 0,
          ic->ic_bss ? ic->ic_bss->ni_bssid[2] : 0,
          ic->ic_bss ? ic->ic_bss->ni_bssid[3] : 0,
          ic->ic_bss ? ic->ic_bss->ni_bssid[4] : 0,
          ic->ic_bss ? ic->ic_bss->ni_bssid[5] : 0);

    ieee80211_new_state(ic, IEEE80211_S_RUN, -1);
    ieee80211_set_link_state(ic, LINK_STATE_UP);
    MWLOG("assoc-thread: associated, aid=0x%04x -> S_RUN, link up", fSoftc.assocAid);

    /*
     * Tell the upper layers the network changed, so configd restarts DHCP.
     * Without this a switch completed at the 802.11 layer but left en4 with no
     * IPv4 until reboot (measured 2026-10-30 20:49).
     */
    itlwm_post_ssid_changed();
    itlwm_post_assoc_done();
    mwTrace("assoc-done posted");

    /*
     * N4 timing probe. The probe inside mwAssociate() runs 0.45 s after the
     * association response and always times out; this second one runs 20 s
     * later, after DHCP and the first TX/RX traffic, and answers a different
     * question: does the command path recover once the post-association burst
     * settles, or is it dead for the rest of the boot?
     *
     * Two deliberate timeouts stay below the three-in-a-row threshold that
     * latches radioDegraded, so this cannot cost the boot its radio.
     */
    if (fSoftc.reBatch && fSoftc.reProbe && !fSoftc.radioDegraded) {
        IOSleep(20000);
        const UInt32 probeGate = mwChipTake(&fSoftc, MW_GATE_PROBE, 0, "probe");
        if (probeGate != 0) {
            UInt8 *resp = NULL;
            UInt16 size = 0, result = 0;
            /*
             * Command identity matters. GET_HW_SPEC (0x0003) is an init-time
             * command and always times out once associated; P3, on this same
             * firmware and chip, used 0x00a4 (RSSI_INFO) and 0x007f
             * (TX_RATE_QUERY) after association successfully. If either of
             * these answers here, the channel is alive and only some commands
             * are refused - which would leave 0x005E (WPA2 keys) reachable.
             * 0x007f is only sent when 0x00a4 answers, so a dead channel costs
             * at most two cmdTimeouts (threshold for radioDegraded is three).
             */
            const bool rssi = hwSendCommand(0x00a4, 0, 0, NULL, 400,
                                            &resp, &size, &result);
            /*
             * The bodies are the whole point of the probe: 0x00a4 answers with
             * the bcn/data RSSI fields and 0x007f with the rate the firmware is
             * actually transmitting at, so a two-byte dump turns "the link feels
             * slow" into a number.
             */
            MWLOG("probe: t=20s RSSI_INFO(0x00a4) %s (size=%u result=0x%04x "
                  "w=%04x %04x %04x %04x)",
                  rssi ? "ok" : "NO RESPONSE", size, result,
                  (resp && size >= 2) ? *(const UInt16 *)(resp + 0) : 0,
                  (resp && size >= 4) ? *(const UInt16 *)(resp + 2) : 0,
                  (resp && size >= 6) ? *(const UInt16 *)(resp + 4) : 0,
                  (resp && size >= 8) ? *(const UInt16 *)(resp + 6) : 0);
            if (rssi) {
                size = 0; result = 0;
                const bool rate = hwSendCommand(0x007f, 0, 0, NULL, 400,
                                                &resp, &size, &result);
                MWLOG("probe: t=20s TX_RATE_QUERY(0x007f) %s (size=%u result=0x%04x "
                      "rate=0x%04x)",
                      rate ? "ok" : "NO RESPONSE", size, result,
                      (resp && size >= 2) ? *(const UInt16 *)(resp + 0) : 0);
            }
            mwChipPut(&fSoftc, probeGate);
        } else {
            MWLOG("probe: t=20s skipped, chip busy");
        }
    }
}

void
ItlMw8897::hwJoinThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->hwJoinTask();
}

/*
 * C2a join: one firmware scan, then the stock end-of-scan path.
 *
 * ieee80211_end_scan() is the function that makes net80211 pick a BSS out of
 * ic_tree and drive S_AUTH (it is what iwn calls from iwn_scan_done,
 * ItlIwn.cpp:3115). We have to call it ourselves only because the scan is done
 * by the firmware in one command instead of net80211's channel walk.
 */
void
ItlMw8897::hwJoinTask()
{
    struct ieee80211com *ic = &fSoftc.ic;

    /*
     * Snapshot the join target.
     *
     * Measured 2026-10-30 19:59 switching from a WPA2 network to an open one:
     * the join was requested with esslen=14, the firmware scan took ~4.7 s, and
     * 1.6 s in airportd issued its periodic target-less scan which cleared
     * ic_des_esslen to 0. end_scan then had no BSS to pick, the join silently
     * turned into a plain scan, and the system fell back to the preferred
     * network - the user-visible symptom is `-3905` / "could not find network"
     * while the SSID is clearly present in the scan list.
     *
     * Restoring the snapshot right before end_scan keeps the request alive
     * across that race without changing net80211 itself.
     */
    const UInt32 joinGen = fSoftc.joinGen;
    UInt8  wantSsid[IEEE80211_NWID_LEN];
    UInt32 wantLen = ic->ic_des_esslen;
    if (wantLen > sizeof(wantSsid))
        wantLen = sizeof(wantSsid);
    if (wantLen)
        memcpy(wantSsid, ic->ic_des_essid, wantLen);

    if (!fSoftc.radioUp || !fSoftc.scanDone || fSoftc.radioDegraded) {
        MWLOG("join-thread: radio not usable (up=%d scanDone=%d degraded=%d)",
              (int)fSoftc.radioUp, (int)fSoftc.scanDone, (int)fSoftc.radioDegraded);
        fSoftc.joinPending = 0;
        return;
    }
    /*
     * Blocking wait for the chip gate, 15 s (task 2).
     *
     * A firmware scan (refresh or the previous join) holds this gate for a few
     * seconds; airportd asks to join on a ~10 s timer, so a request that landed
     * in that window used to be discarded after 6 s and nothing retried it
     * until the next tick - measured at boot: `join-thread: chip busy for 6 s,
     * request dropped` 6 s after the radio thread started. A join outranks a
     * scan: a refresh that is queued but has not entered the chip yet sees
     * joinPending and steps aside (hwRefreshTask), and a refresh already inside
     * the chip finishes its bounded single command well within this wait.
     */
    MWLOG("join-thread: queued gen=%u ssid=\"%.*s\" state=%d gate=%s",
          (unsigned)joinGen, (int)wantLen, (const char *)wantSsid,
          (int)ic->ic_state, mwGateName(fSoftc.gateOwner));
    /*
     * Fast join: reuse a scan that is only a few seconds old.
     *
     * Measured 2026-11-02 (boot timeline): radio up at T+2 s, the boot scan
     * finished at T+9.7 s, airportd asked to join at T+13 s and this thread then
     * ran *another* full 38-channel sweep for 7.7 s - for an SSID the scan at
     * T+9.7 s had already reported. That second sweep was 8-10 s of the "takes
     * 20 s to connect".
     *
     * end_scan() picks from ic_tree, and ic_tree still holds the boot scan's
     * nodes, so the join only needs to know that the target is on the air. If
     * it is in the last scan and that scan is younger than
     * MW8897_JOIN_SCAN_MAX_AGE_MS, skip the sweep and the chip gate entirely;
     * if end_scan then declines, the ordinary path runs as the fallback.
     */
    bool reuseScan = false;
    /*
     * ... and it is allowed while associated too: in that case the only extra
     * step is the deauthenticate of the current AP, done below the same way
     * hwScan() does it. Skipping the *sweep* is what matters - issuing SCAN
     * immediately after DEAUTHENTICATE is the combination that timed out.
     */
    if (fSoftc.fastJoin && fSoftc.lastScanMs != 0 && wantLen > 0) {
        const UInt64 now = mwAbsMs();
        if (now >= fSoftc.lastScanMs &&
            (now - fSoftc.lastScanMs) <= MW8897_JOIN_SCAN_MAX_AGE_MS) {
            for (UInt32 i = 0; i < fSoftc.scanSsidCount; i++) {
                if (fSoftc.scanSsidLen[i] == wantLen &&
                    memcmp(fSoftc.scanSsid[i], wantSsid, wantLen) == 0) {
                    reuseScan = true;
                    break;
                }
            }
        }
    }
    /*
     * Publish the decision to the ioreg trace as well: the unified log loses
     * whole boots on this machine, and this is the one number that explains the
     * connection time.
     */
    {
        char why[96];
        const UInt64 now2 = mwAbsMs();
        snprintf(why, sizeof(why), "join fast=%d age=%u ssids=%u hit=%d",
                 fSoftc.fastJoin ? 1 : 0,
                 (unsigned)((fSoftc.lastScanMs && now2 >= fSoftc.lastScanMs)
                                ? (now2 - fSoftc.lastScanMs) : 0),
                 (unsigned)fSoftc.scanSsidCount, reuseScan ? 1 : 0);
        mwTrace(why);
    }
    if (reuseScan) {
        MWLOG("join-thread: reusing the scan from %llu ms ago (target \"%.*s\" "
              "already there), skipping the rescan",
              (unsigned long long)(mwAbsMs() - fSoftc.lastScanMs),
              (int)wantLen, (const char *)wantSsid);
        fSoftc.joinsReused++;
        if (fSoftc.assocAid != 0) {
            /*
             * Reusing a scan means skipping hwScan(), and hwScan() is where the
             * deauthenticate lives. Switching networks while associated still
             * has to take the firmware off the current AP, otherwise the new
             * association cannot take - but only the deauth, no scan behind it:
             * a SCAN issued straight after a DEAUTHENTICATE (or right after the
             * sweep that just finished) is exactly the command that timed out
             * after 15 s on 2026-11-05 18:01 and left every switch failing with
             * -3905.
             */
            const UInt32 dgate = mwChipTake(&fSoftc, MW_GATE_JOIN,
                                            MW8897_JOIN_GATE_WAIT_MS, "join-deauth");
            if (dgate == 0) {
                MWLOG("join-thread: gate unavailable for the switch deauth");
                fSoftc.joinPending = 0;
                return;
            }
            const bool dok = mwDeauthCurrent();
            mwChipPut(&fSoftc, dgate);
            if (!dok) {
                /*
                 * Keep going instead of giving up (2026-11-06).
                 *
                 * A failed DEAUTHENTICATE used to abort the whole switch: the
                 * UI showed -3912 ("connection failed") while the old link was
                 * still up and perfectly usable, and nothing retried until
                 * airportd's next poll. The firmware replaces the station entry
                 * when HostCmd 0x0012 names a different BSSID, so the honest
                 * fallback is to try the association anyway - if the stale
                 * association really blocks it, mwAssociate() returns the AP's
                 * status and the normal retry/backoff path runs.
                 */
                MWLOG("join-thread: deauth before the switch failed - trying the "
                      "association anyway");
                mwTrace("switch without deauth");
            }
        }
        fSoftc.joinPending = 0;
    } else {    const UInt32 gate = mwChipTake(&fSoftc, MW_GATE_JOIN,
                                   MW8897_JOIN_GATE_WAIT_MS, "join");
    if (gate == 0) {
        MWLOG("join-thread: chip gate unavailable for 15 s, request dropped");
        fSoftc.joinPending = 0;
        return;
    }
    if (!hwScan(false)) {
        MWLOG("join-thread: scan failed");
        mwChipPut(&fSoftc, gate);
        fSoftc.joinPending = 0;
        return;
    }
    MWLOG("join-thread: scan done (aps=%u)", fSoftc.scanAps);
    /*
     * Chip work is over: release before end_scan, because end_scan can drive
     * net80211 into S_AUTH and that spawns the association thread, which needs
     * the gate.
     */
    mwChipPut(&fSoftc, gate);
    fSoftc.joinPending = 0;
    }

    /*
     * A newer request arrived while this scan was running (fast switching, or
     * airportd overwriting the target). The scan we just did was for the old
     * target, so starting from it would associate to the wrong network - that
     * spin produced 110 declined end_scans in 7 s on 2026-10-31. Re-run for
     * the current target instead; each request bumps joinGen, so this cannot
     * repeat for the same request.
     */
    if (fSoftc.joinGen != joinGen) {
        MWLOG("join-thread: superseded by a newer request, rescanning");
        hwStartJoinThread();
        return;
    }

    /*
     * end_scan dereferences ic_bss / ic_media.ifm_cur and walks ic_tree, so it
     * must not run on a half-initialised interface.
     */
    if (ic->ic_bss == NULL || ic->ic_media.ifm_cur == NULL || RB_EMPTY(&ic->ic_tree)) {
        MWLOG("join-thread: end_scan skipped (bss=%p media=%p empty=%d)",
              (void *)ic->ic_bss, (void *)ic->ic_media.ifm_cur,
              RB_EMPTY(&ic->ic_tree) ? 1 : 0);
        return;
    }
    /*
     * The desired SSID can be cleared while the firmware scan runs (see the
     * snapshot at the top). Put it back so end_scan still picks the network the
     * user asked for instead of degenerating into a plain scan.
     */
    /*
     * Restore whenever the current target differs - not only when it is empty.
     *
     * Measured 2026-10-30 20:15: joining iQOO started at :11, the firmware scan
     * finished at :15.8, and by then airportd had already overwritten
     * ic_des_essid with the preferred WPA2 network: end_scan therefore
     * associated to 枫 and networksetup reported -3905 even though the user
     * asked for iQOO and iQOO was in the scan list.
     *
     * This thread exists only to serve the join that requested it; if a newer
     * request arrives later, airportd re-issues it on its own timer.
     */
    if (wantLen != 0 &&
        (ic->ic_des_esslen != wantLen ||
         memcmp(ic->ic_des_essid, wantSsid, wantLen) != 0)) {
        MWLOG("join-thread: target changed to \"%.*s\" during the scan; "
              "restoring \"%.*s\"",
              (int)ic->ic_des_esslen, (const char *)ic->ic_des_essid,
              (int)wantLen, wantSsid);
        memcpy(ic->ic_des_essid, wantSsid, wantLen);
        ic->ic_des_esslen = (u_int)wantLen;
    }

    MWLOG("join-thread: calling ieee80211_end_scan()");
    ieee80211_end_scan(&ic->ic_ac.ac_if);
    /*
     * Re-arm the scan-cache guard that end_scan() just cleared (2026-11-06).
     *
     * ieee80211_end_scan() does `if (ic->ic_scan_count) ic->ic_flags &=
     * ~IEEE80211_F_ASCAN;` (node.c:1416), and from that moment on airportd's
     * periodic setSCANCACHE_CLEAR (AirportSTAIOCTL.cpp:1178) sees neither ASCAN
     * nor BGSCAN and runs ieee80211_free_allnodes(ic, 0) - which keeps only
     * ic_bss, i.e. exactly the AP we are associated to. That is the whole of
     * "除了已连接的 AP 其余 AP 都搜不到": measured 2026-11-06 21:0x, right after
     * boot `airport -s` listed 6 APs, and after one join+end_scan it listed
     * only the connected one.
     *
     * Keeping ASCAN set is safe in this stack while associated: besides this
     * guard, net80211 only consults it in ieee80211_next_scan() and in the
     * S_SCAN probe-request path (ieee80211_proto.c:1445), neither of which runs
     * here. The cache is not immortal either - mwPruneScanNodes() deletes every
     * node the newest sweep did not see.
     */
    ic->ic_flags |= IEEE80211_F_ASCAN;
    if (ic->ic_state != IEEE80211_S_SCAN) {
        fSoftc.swEndSelected++;
        mwTrace("endscan selected");
        MWLOG("join-thread: end_scan selected a BSS, state=%d", (int)ic->ic_state);
    } else {
        fSoftc.swEndDeclined++;
        fSoftc.joinDeclinedAt = mwAbsMs();
        mwTrace("endscan declined");
        /*
         * Task 1: the driver no longer picks an AP on its own.
         *
         * end_scan is net80211's own selection and the only path that drives
         * S_AUTH here; when it declines, the BSS it refused is reported with
         * the exact reason (ieee80211_match_bss() bits) and the request stops.
         * airportd re-issues the join on its own timer, and mwNewState()
         * refuses to rescan from inside end_scan for MW8897_DECLINE_BACKOFF_MS,
         * so a decline cannot spin the join thread through firmware scans.
         */
        mwLogJoinCandidates(wantSsid, wantLen);
    }
    mwPublishStatus();
}

/*
 * Why ieee80211_end_scan() refused to pick a BSS.
 *
 * The bits are ieee80211_node.h:453-460 (IEEE80211_NODE_ASSOCFAIL_*). Calling
 * ieee80211_match_bss() here is a diagnostic, not a decision: it is the same
 * function end_scan ran a moment ago, and it also records ni_assoc_fail, which
 * is what net80211 itself keeps for the UI.
 */
void
ItlMw8897::mwLogJoinCandidates(const UInt8 *wantSsid, UInt32 wantLen)
{
    struct ieee80211com *ic = &fSoftc.ic;

    MWLOG("join: declined - state=%d flags=0x%x curmode=%d des_esslen=%u "
          "des_bssid=%d rsnon=%d protos=0x%x akms=0x%x ciphers=0x%x",
          (int)ic->ic_state, (unsigned)ic->ic_flags, (int)ic->ic_curmode,
          (unsigned)ic->ic_des_esslen,
          (ic->ic_flags & IEEE80211_F_DESBSSID) ? 1 : 0,
          (ic->ic_flags & IEEE80211_F_RSNON) ? 1 : 0,
          (unsigned)ic->ic_rsnprotos, (unsigned)ic->ic_rsnakms,
          (unsigned)ic->ic_rsnciphers);

    struct ieee80211_node *ni = NULL;
    UInt32 n = 0, matched = 0;
    RB_FOREACH(ni, ieee80211_tree, &ic->ic_tree) {
        if (n >= 8)
            break;
        const int fail = ieee80211_match_bss(ic, ni, 0);
        const bool isTarget = (wantLen != 0 && ni->ni_esslen == wantLen &&
                               memcmp(ni->ni_essid, wantSsid, wantLen) == 0);
        if (isTarget)
            matched++;
        MWLOG("join: node%u \"%.*s\" chan=%u flags=0x%x cap=0x%04x rssi=%d "
              "esslen=%u fail=0x%x%s",
              n, (int)ni->ni_esslen, (const char *)ni->ni_essid,
              ieee80211_chan2ieee(ic, ni->ni_chan),
              (ni->ni_chan != NULL && ni->ni_chan != IEEE80211_CHAN_ANYC)
                  ? (unsigned)ni->ni_chan->ic_flags : 0xffffffffu,
              (unsigned)ni->ni_capinfo, (int)ni->ni_rssi,
              (unsigned)ni->ni_esslen, (unsigned)fail,
              isTarget ? " <target>" : "");
        n++;
    }
    MWLOG("join: declined - nodes=%u matching=\"%.*s\"=%u "
          "(fail bits: 1=chan 2=ibss 4=privacy 8=basicrate 10=essid "
          "20=bssid 40=wpa-proto)", n, (int)wantLen, (const char *)wantSsid,
          matched);
}

bool
ItlMw8897::hwStartJoinThread()
{
    /*
     * Hard precondition, added after the boot panic: the boot radio thread owns
     * the chip until it has finished bring-up + first scan and set scanDone. A
     * join that started earlier would re-enter hwScan() concurrently.
     */
    if (fSoftc.joinHoldUntil != 0) {
        const UInt64 nowh = mwAbsMs();
        if (nowh < fSoftc.joinHoldUntil) {
            MWLOG("join-thread: held for another %u ms (the AP stopped answering "
                  "our handshakes; see the loop breaker)",
                  (unsigned)(fSoftc.joinHoldUntil - nowh));
            return false;
        }
        fSoftc.joinHoldUntil = 0;
    }
    if (!fSoftc.radioUp || !fSoftc.scanDone || fSoftc.radioDegraded) {
        MWLOG("join-thread: refused (up=%d scanDone=%d degraded=%d)",
              (int)fSoftc.radioUp, (int)fSoftc.scanDone, (int)fSoftc.radioDegraded);
        return false;
    }
    /*
     * Every request supersedes the one in flight (fast switching).
     *
     * Measured 2026-10-31 with two network changes 3 s apart: this function
     * returned true without doing anything because a join was already pending,
     * so the second request was silently swallowed while the first thread kept
     * working on the OLD target - scan, end_scan, self-select and a rejected
     * association, 110 times in 7 s, with a command left in flight that stopped
     * RX (endscan.declined=110, scan.count=116, assoc.status=18,
     * cmd.inflight=1). The generation counter lets the running thread notice
     * that a newer target exists and re-scan for it instead of finishing the
     * stale one.
     */
    fSoftc.joinGen++;
    if (fSoftc.joinPending)
        return true;

    fSoftc.joinPending = 1;
    thread_t th = NULL;
    const kern_return_t kr =
        kernel_thread_start(&ItlMw8897::hwJoinThreadEntry, this, &th);
    if (kr != KERN_SUCCESS) {
        fSoftc.joinPending = 0;
        MWLOG("join-thread: start failed 0x%x", kr);
        return false;
    }
    thread_deallocate(th);
    return true;
}

void
ItlMw8897::hwScanThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->hwScanTask();
}

/*
 * Radio restart: re-initialise the chip after the firmware stopped delivering.
 *
 * Measured 2026-10-31 23:47 on iQOO: TX still left the interface (tx.sent moved
 * with each ping, tx.dropped 0) but rx.wr had not advanced for minutes, the
 * gateway never answered ARP, a scan returned only the associated BSS and even
 * a forced re-association left port.open at 0. Only a reboot recovered it, so
 * the recovery here is the same sequence a reboot performs: download the
 * firmware again, re-init the rings, re-enable the data path, rescan, rejoin.
 *
 * Runs on its own thread because it has to stop the service thread, which owns
 * the rings. Bounded to MW8897_MAX_RESTARTS per boot; every step is one of the
 * calls the boot path already uses.
 */
/*
 * Chip hard reset.
 *
 * History that leads here: a bus-master/memory toggle does not reach the
 * firmware CPU (2026-11-01 00:0x, bring-up failed in 0.7 s after it), and the
 * D3 route is a dead end on this host - setPowerState(0) returns success but
 * only takes the device to D3hot, so SCRATCH_3 still read the 0xfedcba00 we
 * write at init and the re-download failed the same way.
 *
 * What is left is the firmware's own reset doorbell plus, as a fallback, a
 * secondary bus reset on the parent port:
 *   1. quiesce: mask host interrupts, clear the doorbell, drop bus mastering
 *      and memory decoding;
 *   2. pulse the reset bit in CPU_INT_EVENT (0x1) for 10 ms, then clear it and
 *      give the firmware 200 ms to come up;
 *   3. re-enable memory/bus mastering and verify BAR2 still answers;
 *   4. poll SCRATCH_3 until it stops reading all-ones (bootrom up) and return
 *      an IOReturn: kIOReturnSuccess, or the failure that was seen.
 *
 * SBR (mwSbrReset) is used by the caller once this has failed twice in a row.
 */
IOReturn
ItlMw8897::mwPcieHardReset()
{
    if (fSoftc.dev == NULL || fSoftc.regs == NULL)
        return kIOReturnNotReady;

    const UInt32 scr3Before = hwRead(MW8897_SCRATCH_3);
    MWLOG("reset: CPU_INTR_RESET start (scr3 before=0x%08x)", scr3Before);

    /* --- 1. quiesce ------------------------------------------------------ */
    hwWrite(MW8897_HOST_INT_MASK, 0);
    hwWrite(MW8897_CPU_INT_EVENT, 0);
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    /* --- 2. pulse the reset bit ----------------------------------------- */
    hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_RESET_PULSE);
    IOSleep(10);
    hwWrite(MW8897_CPU_INT_EVENT, 0);
    IOSleep(200);

    /* --- 3. bus back on, BAR2 must still answer ------------------------- */
    fSoftc.dev->setMemoryEnable(true);
    fSoftc.dev->setBusMasterEnable(true);
    IOSleep(20);
    hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);

    const UInt32 probe = hwRead(MW8897_SCRATCH_3);
    if (probe == 0xFFFFFFFFu) {
        MWLOG("reset: CPU_INTR_RESET failed (scr3=0x%08x, BAR dead)", probe);
        return kIOReturnNoDevice;
    }

    /* --- 4. wait for the bootrom ---------------------------------------- */
    UInt32 st = probe;
    for (UInt32 i = 0; i < 40; i++) {
        st = hwRead(MW8897_SCRATCH_3);
        if (st != 0xFFFFFFFFu && st != scr3Before)
            break;
        IOSleep(50);
    }
    MWLOG("reset: CPU_INTR_RESET done (scr3 before=0x%08x after=0x%08x, scr2=0x%08x)",
          scr3Before, st, hwRead(MW8897_SCRATCH_2));

    hwWrite(MW8897_HOST_INT_STATUS_MASK, MW8897_HOST_INTR_MASK);
    /*
     * The pulse only counts if the firmware state actually moved.
     *
     * Measured 2026-11-01 01:5x: SCRATCH_3 read 0xfedcba00 before and after the
     * pulse, i.e. nothing was reset, and the follow-up bring-up failed in 0.7 s.
     * Reporting that as success also kept the SBR fallback from ever running,
     * so an unchanged value is a failure.
     */
    if (st == scr3Before) {
        MWLOG("reset: CPU_INTR_RESET had no effect (scr3 unchanged)");
        return kIOReturnTimeout;
    }
    return kIOReturnSuccess;
}

/*
 * Secondary bus reset on the parent port.
 *
 * Fallback for the case the CPU reset cannot clear: toggling the bridge's
 * Secondary Bus Reset bit resets every device below the port, which includes
 * this chip's firmware CPU. The bridge is the IOPCIDevice above ours; its
 * config space is reachable without ACPI. After the reset the BAR decode may
 * have been re-arbitrated, so BAR2 is re-read and re-mapped when the address
 * changed before the caller is told the reset worked.
 */
IOReturn
ItlMw8897::mwSbrReset()
{
    if (fSoftc.dev == NULL)
        return kIOReturnNotReady;

    /*
     * The device tree is  rootport(IOPCIDevice) -> IOPCIBridge -> our device,
     * so the bridge control register lives one or two levels up, not in the
     * immediate parent (which is the bus provider). Walk up until an
     * IOPCIDevice that is not us shows up.
     */
    IOPCIDevice *bridge = NULL;
    IORegistryEntry *p = fSoftc.dev->getParentEntry(gIOServicePlane);
    for (int i = 0; i < 4 && p != NULL; i++) {
        IOPCIDevice *cand = OSDynamicCast(IOPCIDevice, p);
        if (cand != NULL && cand != fSoftc.dev) {
            bridge = cand;
            break;
        }
        p = p->getParentEntry(gIOServicePlane);
    }
    if (bridge == NULL) {
        MWLOG("reset: SBR unavailable (no IOPCIDevice above us)");
        return kIOReturnUnsupported;
    }

    const UInt32 bar2Before = fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    const UInt32 scr3Before = hwRead(MW8897_SCRATCH_3);
    MWLOG("reset: SBR start (scr3 before=0x%08x bar2=0x%08x)", scr3Before, bar2Before);

    hwWrite(MW8897_HOST_INT_MASK, 0);
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    UInt16 brc = bridge->configRead16(kPCI2PCIBridgeControl);
    bridge->configWrite16(kPCI2PCIBridgeControl, (UInt16)(brc | 0x0040));
    IOSleep(200);
    bridge->configWrite16(kPCI2PCIBridgeControl, brc);
    IOSleep(200);

    const UInt32 bar2After = fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    if (bar2After != bar2Before) {
        /*
         * SBR resets the whole secondary bus, and the BAR decode does not come
         * back on its own: measured 2026-11-01 02:1x, BAR2 read 0x9150000c
         * before and 0x0000000c after, so the remap had no address to map.
         * The bridge window is unchanged, so writing the saved address back is
         * the same assignment PCI enumeration would have made.
         */
        MWLOG("reset: SBR moved BAR2 (0x%08x -> 0x%08x), restoring",
              bar2Before, bar2After);
        fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, bar2Before);
        IOSleep(20);
        if (fSoftc.bar2Map != NULL) {
            fSoftc.bar2Map->release();
            fSoftc.bar2Map = NULL;
            fSoftc.regs = NULL;
        }
        if (!hwBringUp(fSoftc.dev)) {
            MWLOG("reset: SBR remap failed");
            return kIOReturnNoDevice;
        }
        MWLOG("reset: SBR BAR2 restored (0x%08x)",
              fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2));
    } else {
        fSoftc.dev->setMemoryEnable(true);
        fSoftc.dev->setBusMasterEnable(true);
        IOSleep(20);
        hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);
    }

    /*
     * Give the bootrom time to answer again.
     *
     * Measured 2026-11-01 02:2x: the BAR was restored correctly but the very
     * next read returned 0xffffffff, i.e. the device was still coming out of
     * reset. 2 s, the same budget the CPU path uses, before calling it failed.
     */
    UInt32 st = 0xFFFFFFFFu;
    for (UInt32 i = 0; i < 40; i++) {
        st = hwRead(MW8897_SCRATCH_3);
        if (st != 0xFFFFFFFFu)
            break;
        IOSleep(50);
    }
    MWLOG("reset: SBR done (scr3 before=0x%08x after=0x%08x)",
          scr3Before, st);
    if (st == 0xFFFFFFFFu)
        return kIOReturnNoDevice;
    hwWrite(MW8897_HOST_INT_STATUS_MASK, MW8897_HOST_INTR_MASK);
    return kIOReturnSuccess;
}

/*
 * PMCSR power cycle: upstream's Surface Pro 4 ladder (2026-11-11).
 *
 * mwifiex carries a DMI quirk whose first table entry is this exact machine
 * (pcie_quirks.c:8-16, "Surface Pro 4" -> QUIRK_FW_RST_D3COLD) and whose
 * comment says why: "On MS Surface gen4+ devices FLR isn't effective to
 * recover from hangups, so we power-cycle the card instead." The
 * implementation (pcie_quirks.c:121) puts the endpoint AND its upstream
 * bridge through D3cold and back, then re-downloads the firmware.
 *
 * macOS has no pci_set_power_state(), so the portable lever is the PM
 * capability's PMCSR. That reaches D3hot, not D3cold, and whether D3hot is
 * enough on this platform is exactly what resetmode=2/3 measures. Success is
 * judged the way mwPcieHardReset() judges it: the chip must stop reporting
 * SCRATCH_3 = FIRMWARE_READY, because a real power cycle leaves it without a
 * firmware until hwRadioBringUp() downloads one again. If it still reads
 * READY afterwards, nothing was reset and that is reported as a failure
 * instead of being papered over.
 */
/* MW_PCI_STATUS_REG / MW_PCI_CAP_PTR are defined once, above mwAspmSurvey(). */
#define MW_PCI_PM_CAP_ID    0x01
#define MW_PCI_PMCSR_REG    0x04        /* relative to the PM capability */
#define MW_PCI_PM_D0        0x00u
#define MW_PCI_PM_D3HOT     0x03u

UInt8
ItlMw8897::mwPciPmCap(IOPCIDevice *dev)
{
    if (dev == NULL)
        return 0;
    if ((dev->configRead16(MW_PCI_STATUS_REG) & 0x0010) == 0)
        return 0;                       /* no capability list */
    UInt8 cap = (UInt8)(dev->configRead8(MW_PCI_CAP_PTR) & 0xFC);
    for (int i = 0; cap != 0 && i < 48; i++) {
        const UInt8 id = dev->configRead8(cap);
        if (id == MW_PCI_PM_CAP_ID)
            return cap;
        if (id == 0xFF)                 /* unpopulated config space */
            break;
        cap = (UInt8)(dev->configRead8(cap + 1) & 0xFC);
    }
    return 0;
}

bool
ItlMw8897::mwSetPmState(IOPCIDevice *dev, UInt16 state, const char *who)
{
    const UInt8 cap = mwPciPmCap(dev);
    if (cap == 0) {
        MWLOG("reset: %s has no PM capability, cannot request D%u", who,
              (unsigned)(state == MW_PCI_PM_D3HOT ? 3 : 0));
        return false;
    }
    const UInt16 csr = dev->configRead16(cap + MW_PCI_PMCSR_REG);
    const UInt16 before = (UInt16)(csr & 0x3u);
    if (before != state) {
        dev->configWrite16(cap + MW_PCI_PMCSR_REG,
                           (UInt16)((csr & ~0x3u) | state));
        IOSleep(50);
    }
    const UInt16 after = (UInt16)(dev->configRead16(cap + MW_PCI_PMCSR_REG) & 0x3u);
    MWLOG("reset: %s PMCSR@0x%02x D%u -> D%u (readback D%u)", who,
          (unsigned)cap, (unsigned)before,
          (unsigned)(state == MW_PCI_PM_D3HOT ? 3 : 0), (unsigned)after);
    return after == state;
}

/*
 * Ask the firmware to stop before the reset pulls the power (2026-11-11).
 *
 * Every upstream implementation does this and we did not: mwifiex's
 * mwifiex_shutdown_sw() waits for fw_done, deauthenticates, sends
 * mwifiex_init_shutdown_fw(priv, MWIFIEX_FUNC_SHUTDOWN) - HostCmd 0x00AA with
 * an empty body - and only then tears the driver down (main.c:1500-1524).
 * mwifiex_pcie_remove()/reset_prepare() repeat the same order before the
 * hardware reset (pcie.c:446-460). Our ladder went straight from "data path
 * declared lost" to CPU_INTR_RESET / SBR / PMCSR, i.e. it reset a firmware
 * that was never asked to stop.
 *
 * The body is empty on purpose: FUNC_INIT is sent the same way at bring-up
 * (hwSendCommand(HOSTCMD_FUNC_INIT, 1, 0, NULL, 500, ...)), and sta_cmd.c
 * gives FUNC_SHUTDOWN nothing to fill in.
 *
 * Bounded: mwDeauthCurrent() is 2 s with one retry, the shutdown itself 500 ms.
 * A failure is logged and does NOT abort the reset - the command channel is
 * alive at this wedge by definition of the trigger, so a timeout here is a
 * finding of its own, and the power cycle is still worth attempting. Every
 * failure clears cmdTimeouts, so asking the firmware to stop can never latch
 * radioDegraded (same treatment as mwMemRead/mwRefreshRssi).
 *
 * This is only safe when the chosen reset can re-download firmware. With the
 * historical ladder (resetMode 1) it cannot: CPU_INTR_RESET is not a reset
 * command and SBR never brought the chip back, so a halted firmware would stay
 * halted until reboot - and the 0x0086 probe would lose its channel too. The
 * caller only reaches this with fwShutdownOn set, which defaults to 0 except
 * for resetMode 3.
 */
#define MW_FWSHUTDOWN_CMD_MS  500u

void
ItlMw8897::mwFwShutdown(const char *why)
{
    if (fSoftc.fwShutdownOn == 0)
        return;
    if (fSoftc.cmdDma == NULL || fSoftc.rspDma == NULL)
        return;
    /*
     * radioDegraded would make hwRead/hwWrite inert, so the command could not
     * be delivered at all. It is also the one state where the chip has already
     * missed three commands: sending a fourth teaches nobody anything, and the
     * reset below is the right move.
     */
    if (fSoftc.radioDegraded) {
        MWLOG("shutdown: radio degraded, skipping FUNC_SHUTDOWN before the reset");
        return;
    }

    if (fSoftc.resetMode != 3)
        MWLOG("shutdown: resetmode=%u cannot re-download firmware - the chip "
              "will stay halted until reboot if 0x00AA is accepted",
              (unsigned)fSoftc.resetMode);

    /* ① leave the AP first (HostCmd 0x0024), as mwifiex_shutdown_sw does. */
    const UInt32 scr3Before = hwRead(MW8897_SCRATCH_3);
    const bool deauthed = mwDeauthCurrent();

    /* ② stop the firmware itself (HostCmd 0x00AA, empty body). */
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    const bool ok = hwSendCommand(HOSTCMD_FUNC_SHUTDOWN, 1, 0, NULL,
                                  MW_FWSHUTDOWN_CMD_MS, &resp, &size, &result);
    if (!ok) {
        fSoftc.cmdTimeouts = 0;         /* a recovery step must not latch */
        fSoftc.fwShutdownFails++;
    } else if (result != 0) {
        fSoftc.fwShutdownFails++;
    } else {
        fSoftc.fwShutdowns++;
    }
    /*
     * SCRATCH_3 is the only firmware-state register we can read, and the reset
     * below judges success by whether it still reads FIRMWARE_READY. Record it
     * before and after, so "the shutdown changed nothing" and "the shutdown
     * already took the chip down" cannot be confused with a failed reset.
     * SCRATCH_2 is the download handshake (the boot ROM writes the next block
     * length there), so its value after the shutdown says whether a re-download
     * can even start - which is exactly what resetmode=4 tests.
     */
    MWLOG("shutdown: %s deauth=%s func_shutdown=%s result=0x%04x rsp=%u "
          "scr3 0x%08x -> 0x%08x scr2=0x%08x",
          (why != NULL) ? why : "?", deauthed ? "ok" : "FAILED",
          !ok ? "timeout" : "ok", result, (unsigned)size, scr3Before,
          hwRead(MW8897_SCRATCH_3), hwRead(MW8897_SCRATCH_2));
    mwTrace(ok ? "fw shutdown" : "fw shutdown FAIL");
}

/*
 * Is this PCI-to-PCI bridge a root port?
 *
 * Structural test, not a name lookup: walk up from the bridge and see whether
 * another IOPCIDevice sits above it. A switch port always has one (the
 * upstream port or the host bridge); a root port has only non-PCI parents
 * (the ACPI/platform plane). It matters because a root port is where a raw
 * PMCSR D3hot write stops being a local device reset and becomes a change to
 * the platform's PCIe topology - see the guard in mwPmCycle().
 */
static bool
mwIsRootPort(IOPCIDevice *bridge)
{
    IORegistryEntry *p = bridge->getParentEntry(gIOServicePlane);
    for (int i = 0; i < 8 && p != NULL; i++) {
        if (OSDynamicCast(IOPCIDevice, p) != NULL)
            return false;               /* a switch port: a PCI parent exists */
        p = p->getParentEntry(gIOServicePlane);
    }
    return true;
}

IOReturn
ItlMw8897::mwPmCycle(bool includeDevice)
{
    if (fSoftc.dev == NULL)
        return kIOReturnNotReady;

    /* Same upstream-bridge hunt as mwSbrReset(): the bridge control register
     * lives one or two levels up, not in the immediate parent. */
    IOPCIDevice *bridge = NULL;
    IORegistryEntry *p = fSoftc.dev->getParentEntry(gIOServicePlane);
    for (int i = 0; i < 4 && p != NULL; i++) {
        IOPCIDevice *cand = OSDynamicCast(IOPCIDevice, p);
        if (cand != NULL && cand != fSoftc.dev) {
            bridge = cand;
            break;
        }
        p = p->getParentEntry(gIOServicePlane);
    }
    if (bridge == NULL) {
        MWLOG("reset: no upstream IOPCIDevice above us, PM cycle unavailable");
        return kIOReturnUnsupported;
    }

    /*
     * Root-port guard (2026-11-11, after a machine-wide freeze).
     *
     * Measured that day: with resetmode=3 the box froze hard - no panic, no
     * hang report, the unified log of that boot never reached the disk - inside
     * the window where the ladder could first have run. The ladder never
     * declared itself in that boot (no snapshot, datalost 0), so the freeze is
     * not proven to be ours; but writing PMCSR directly on a ROOT PORT is the
     * one platform-level operation this driver has ever performed, it bypasses
     * IOPCIBridge's own power management, and that is a well-known way to hang
     * a machine. So: a root port is refused unless the operator says
     * `pmcsrforce=1` explicitly. Mode 4 exists so the recovery can be tested
     * without touching this path at all.
     */
    const bool rootPort = mwIsRootPort(bridge);
    const UInt32 cls = bridge->configRead32(0x08) >> 8;   /* class+subclass */
    MWLOG("reset: PM bridge %s class=0x%06x rootport=%d pmcsrforce=%d",
          "upstream", (unsigned)cls, (int)rootPort, (int)fSoftc.pmcsrForce);
    if (rootPort && !fSoftc.pmcsrForce) {
        MWLOG("reset: refusing PMCSR D3 on a root port (would touch the platform, "
              "not just the card); pmcsrforce=1 overrides, resetmode=4 avoids it");
        return kIOReturnUnsupported;
    }

    const UInt32 scr3Before = (fSoftc.regs != NULL) ? hwRead(MW8897_SCRATCH_3)
                                                   : 0;
    const UInt32 bar2Before = fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    MWLOG("reset: PM cycle start (%s, scr3=0x%08x bar2=0x%08x)",
          includeDevice ? "device+bridge" : "bridge only", scr3Before, bar2Before);

    fSoftc.pmCycles++;
    /*
     * Quiesce first. Behind a bridge in D3 every BAR access returns all ones,
     * and leaving DMA enabled across a link-down is how a reset turns into a
     * machine-wide PCIe error instead of a recovery.
     */
    if (fSoftc.regs != NULL) {
        hwWrite(MW8897_HOST_INT_MASK, 0);
        hwWrite(MW8897_CPU_INT_EVENT, 0);
    }
    fSoftc.dev->setBusMasterEnable(false);
    fSoftc.dev->setMemoryEnable(false);
    IOSleep(20);

    bool ok = true;
    if (includeDevice)
        ok = mwSetPmState(fSoftc.dev, (UInt16)MW_PCI_PM_D3HOT, "wifi") && ok;
    ok = mwSetPmState(bridge, (UInt16)MW_PCI_PM_D3HOT, "bridge") && ok;
    IOSleep(100);
    ok = mwSetPmState(bridge, (UInt16)MW_PCI_PM_D0, "bridge") && ok;
    IOSleep(50);
    if (includeDevice) {
        ok = mwSetPmState(fSoftc.dev, (UInt16)MW_PCI_PM_D0, "wifi") && ok;
        IOSleep(50);
    }

    /* BAR2 has to decode again before anything reads the chip. */
    fSoftc.dev->setMemoryEnable(true);
    fSoftc.dev->setBusMasterEnable(true);
    IOSleep(20);
    const UInt32 bar2After = fSoftc.dev->configRead32(kIOPCIConfigBaseAddress2);
    if (bar2After != bar2Before) {
        MWLOG("reset: PM cycle moved BAR2 (0x%08x -> 0x%08x), restoring",
              bar2Before, bar2After);
        fSoftc.dev->configWrite32(kIOPCIConfigBaseAddress2, bar2Before);
        IOSleep(20);
    }
    if (fSoftc.bar2Map != NULL) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
        fSoftc.regs = NULL;
    }
    if (!hwBringUp(fSoftc.dev)) {
        MWLOG("reset: PM cycle BAR2 remap failed");
        return kIOReturnNoDevice;
    }

    UInt32 st = 0xFFFFFFFFu;
    for (UInt32 i = 0; i < 40; i++) {
        st = hwRead(MW8897_SCRATCH_3);
        if (st != 0xFFFFFFFFu)
            break;
        IOSleep(50);
    }
    MWLOG("reset: PM cycle done (scr3 before=0x%08x after=0x%08x, pm=%s)",
          scr3Before, st, ok ? "ok" : "partial");
    if (st == 0xFFFFFFFFu)
        return kIOReturnNoDevice;
    if (st == MW8897_FIRMWARE_READY) {
        MWLOG("reset: PM cycle left the firmware READY - the chip was not reset");
        return kIOReturnTimeout;
    }
    return kIOReturnSuccess;
}

/* ------------------------------------------------------------------ */
/* Recovery pipeline (2026-11-20): the upstream template, by name      */
/* ------------------------------------------------------------------ */

/*
 * Stage identifiers, named after the mwifiex functions they stand for. The
 * point is that a boot log can be read against drivers/net/wireless/marvell/
 * mwifiex without a translation table:
 *
 *   QUIESCE   mwifiex_uninit_sw()/down_dev()      stop the service thread
 *   STOP_FW   mwifiex_shutdown_sw()               deauth + HostCmd 0x00AA
 *   RESET     pci_try_reset_function() (+ Surface D3cold quirk)
 *   DOWNLOAD  mwifiex_reinit_sw()                 firmware + rings + HW spec
 *   DATA_PATH init_fw_port() / enable data path   MAC_CONTROL
 *   MLME      ieee80211_restart_hw()              scan + re-associate
 */
enum {
    MW_RST_STAGE_IDLE = 0,
    MW_RST_STAGE_QUIESCE,
    MW_RST_STAGE_STOP_FW,
    MW_RST_STAGE_RESET,
    MW_RST_STAGE_DOWNLOAD,
    MW_RST_STAGE_DATA_PATH,
    MW_RST_STAGE_MLME,
    MW_RST_STAGE_DONE,
    MW_RST_STAGE_FAILED
};

/*
 * Why a restart was started. Upstream has exactly three triggers
 * (cmdevt.c:935 command timeout, main.c:1042 TX timeout, init.c:51 wakeup
 * failure); ours are the data-path ladder it cannot see, plus those two.
 */
enum {
    MW_RST_TRIG_WATCHDOG = 0,   /* 30 s of "TX out, nothing in"   */
    MW_RST_TRIG_DATALOSS = 1,   /* second declared loss, same rxWr */
    MW_RST_TRIG_CMD_TIMEOUT = 2,/* radioDegraded: 3 command timeouts */
    MW_RST_TRIG_WAKE = 3,       /* firmware stopped answering wakeups */
    MW_RST_TRIG_OTHER = 4
};

/* Consecutive wakeup failures that mean the firmware is not coming back. */
#define MW8897_WAKE_FAIL_RESET 3u

static const char *
mwRstStageName(UInt32 s)
{
    switch (s) {
    case MW_RST_STAGE_QUIESCE:   return "quiesce";
    case MW_RST_STAGE_STOP_FW:   return "stop-fw";
    case MW_RST_STAGE_RESET:     return "reset";
    case MW_RST_STAGE_DOWNLOAD:  return "download";
    case MW_RST_STAGE_DATA_PATH: return "data-path";
    case MW_RST_STAGE_MLME:      return "mlme";
    case MW_RST_STAGE_DONE:      return "done";
    case MW_RST_STAGE_FAILED:    return "failed";
    default:                     return "idle";
    }
}

static const char *
mwRstTrigName(UInt32 t)
{
    switch (t) {
    case MW_RST_TRIG_DATALOSS:    return "data-loss";
    case MW_RST_TRIG_CMD_TIMEOUT: return "cmd-timeout";
    case MW_RST_TRIG_WAKE:        return "wake-fail";
    case MW_RST_TRIG_OTHER:       return "other";
    default:                      return "watchdog";
    }
}

void
ItlMw8897::mwRestartStage(UInt32 stage, IOReturn rc)
{
    fSoftc.restartStage = stage;
    fSoftc.restartRc = (UInt32)rc;
    fSoftc.restartStageMs = (fSoftc.restartStartMs != 0)
        ? (UInt32)(mwAbsMs() - fSoftc.restartStartMs) : 0;
    /*
     * One line per stage. The pipeline is the only thing that can bring a
     * wedged chip back, so its trace is worth more than any other log line in
     * this driver - but it is also bounded: at most eight per attempt, at most
     * MW8897_MAX_RESTARTS attempts per boot.
     */
    MWLOG("restart: stage=%s rc=0x%08x t+%u ms (trigger=%s)",
          mwRstStageName(stage), (unsigned)rc,
          (unsigned)fSoftc.restartStageMs, mwRstTrigName(fSoftc.restartTrig));
    /*
     * Publish here, not only from mwPublishStatus(). The pipeline stops the
     * service thread - the only caller of mwPublishStatus - so a pipeline that
     * hangs (measured 2026-11-21 13:09: a hard freeze during the firmware
     * re-download) left no stage at all in ioreg, and the crash could not be
     * attributed to a step.
     */
    if (fSoftc.dev != NULL) {
        fSoftc.dev->setProperty("mw8897.restart.stage",
                                (unsigned long long)stage, 32);
        fSoftc.dev->setProperty("mw8897.restart.stage.name",
                                mwRstStageName(stage));
        fSoftc.dev->setProperty("mw8897.restart.stage.rc",
                                (unsigned long long)(UInt32)rc, 32);
        fSoftc.dev->setProperty("mw8897.restart.stage.ms",
                                (unsigned long long)fSoftc.restartStageMs, 32);
        fSoftc.dev->setProperty("mw8897.restart.trigger",
                                mwRstTrigName(fSoftc.restartTrig));
    }
}

/*
 * Start the pipeline on its own thread. Every trigger goes through here:
 * mwRadioRestart() waits for the service thread to exit and takes the chip
 * gate, so it can never run on the service thread itself.
 */
void
ItlMw8897::mwStartRestart(UInt32 trig, const char *why)
{
    if (fSoftc.restartPending != 0)
        return;
    if (fSoftc.restarts >= MW8897_MAX_RESTARTS)
        return;
    if (fSoftc.restartEnabled == 0) {
        /* Detection stays on, recovery is opt-in (mw8897.restart=1). */
        return;
    }
    /*
     * resetmode=4 means "keep the link, do not touch the hardware, just
     * re-download the firmware". Measured 2026-11-21 13:09: with it armed, a
     * load-induced RX stall triggered the pipeline and the machine hard-froze
     * during that re-download; the same stall with restart=0 left the machine
     * alive and even tolerated two full capture passes. A mode that cannot
     * reset the chip must therefore never be selected automatically - it stays
     * reachable only by hand, with the owner present.
     */
    if (fSoftc.resetMode == 4) {
        MWLOG("restart: not scheduling (%s) - resetmode=4 cannot recover a dead "
              "chip and must not run unattended", (why != NULL) ? why : "?");
        return;
    }
    fSoftc.restartTrig = trig;
    fSoftc.restartPending = 1;
    MWLOG("restart: scheduling (%s, trigger=%s, attempt #%u)",
          (why != NULL) ? why : "?", mwRstTrigName(trig),
          (unsigned)fSoftc.restarts + 1);
    thread_t th = NULL;
    if (kernel_thread_start(&ItlMw8897::hwRestartThreadEntry, this, &th)
            == KERN_SUCCESS && th != NULL) {
        thread_deallocate(th);
    } else {
        MWLOG("restart: kernel_thread_start failed");
        fSoftc.restartPending = 0;
    }
}

void
ItlMw8897::mwRadioRestart()
{
    if (fSoftc.restarts >= MW8897_MAX_RESTARTS) {
        MWLOG("restart: already restarted %u times, giving up",
              (unsigned)fSoftc.restarts);
        fSoftc.restartPending = 0;
        return;
    }
    /*
     * Entry line. The stage lines that follow carry the per-step result; this
     * one names the trigger, because the same pipeline runs for all of them
     * and a wedged boot has to say which detector fired.
     */
    MWLOG("restart: pipeline start (trigger=%s, rx.wr=0x%x tx=%u, rx.frames=%u, "
          "cmd.timeouts=%u, attempt #%u)",
          mwRstTrigName(fSoftc.restartTrig), fSoftc.rxWr, (unsigned)fSoftc.txSent,
          (unsigned)fSoftc.rxFrames, (unsigned)fSoftc.cmdTimeouts,
          (unsigned)fSoftc.restarts + 1);
    mwTrace("radio restart");
    fSoftc.restartStartMs = mwAbsMs();
    fSoftc.restartStage = MW_RST_STAGE_IDLE;

    struct ieee80211com *ic = &fSoftc.ic;

    /*
     * The service thread polls the chip every millisecond, so it has to be out
     * of the way before the power state changes - but stopping it must not
     * touch the interface: if the reset fails the link is left exactly as it
     * was (port open, association intact) instead of degrading to closed.
     */
    hwStopServiceThread();
    mwRestartStage(MW_RST_STAGE_QUIESCE, kIOReturnSuccess);

    /*
     * The restart owns the chip from here to the end of the function: it
     * re-downloads firmware and reprograms every ring, so a join or refresh
     * that slipped in would corrupt the bring-up. Waits like a join does.
     */
    const UInt32 rgate = mwChipTake(&fSoftc, MW_GATE_RESTART,
                                    MW8897_JOIN_GATE_WAIT_MS, "restart");
    if (rgate == 0) {
        MWLOG("restart: chip gate unavailable, abandoning this attempt");
        mwRestartStage(MW_RST_STAGE_FAILED, kIOReturnBusy);
        fSoftc.restartPending = 0;
        hwStartServiceThread();
        return;
    }
    /*
     * A command-timeout trigger arrives with radioDegraded set, and hwRead()/
     * hwWrite() refuse to touch the chip while it is set - which would make
     * every reset method a no-op. Upstream has the same situation and simply
     * resets the card (pci_try_reset_function), so clear the flag for the
     * duration of the pipeline and put it back if the pipeline fails. With
     * resetmode=4 there is no hardware reset to justify this, so that
     * combination is left alone.
     */
    const bool wasDegraded = (fSoftc.radioDegraded != 0);
    if (wasDegraded && fSoftc.resetMode != 4) {
        fSoftc.radioDegraded = false;
        MWLOG("restart: radio was degraded (trigger=%s), clearing it for the reset",
              mwRstTrigName(fSoftc.restartTrig));
    }

    /*
     * Orderly stop first (2026-11-11): deauth -> HostCmd 0x00AA -> the reset
     * below -> firmware re-download, i.e. mwifiex_shutdown_sw() followed by
     * reset_prepare(). Opt-in through the tune key `fwshutdown`; off by
     * default, and defaults to on only for resetMode 3, the one rung that can
     * actually bring the chip back. See mwFwShutdown().
     */
    {
        const UInt32 shutOk0 = fSoftc.fwShutdowns;
        const UInt32 shutFail0 = fSoftc.fwShutdownFails;
        IOReturn stopRc = kIOReturnUnsupported;   /* fwshutdown=0: not attempted */
        mwFwShutdown("restart");
        if (fSoftc.fwShutdowns != shutOk0)
            stopRc = kIOReturnSuccess;
        else if (fSoftc.fwShutdownFails != shutFail0)
            stopRc = kIOReturnError;
        mwRestartStage(MW_RST_STAGE_STOP_FW, stopRc);
    }

    /*
     * --- reset: the method is selected by resetmode (2026-11-11) ----------
     *
     * 1 (default) = the historical ladder: pulse CPU_INTR_RESET, then a
     * secondary bus reset. Both were measured to fail here, and the upstream
     * reason is now known: CPU_INTR_RESET (bit 3) is defined in mwifiex's
     * pcie.h and written by no code path at all, so it is not a reset
     * command; SBR resets bus logic without removing power, and mwifiex's
     * Surface Pro 4 quirk exists precisely because FLR-style resets are not
     * effective on this platform.
     * 2 = bridge PMCSR D3 -> D0 only: the single-variable probe that answers
     * whether the bridge transition alone moves the card.
     * 3 = device and bridge PMCSR D3 -> D0, i.e. upstream's ladder as far as
     * config space can take it, followed by the firmware re-download below.
     * 4 = NO hardware reset at all (2026-11-11): the 0x00AA FUNC_SHUTDOWN above
     * is the only stop, and the firmware is re-downloaded over the still-live
     * PCIe link. This is the safe rung: it never touches PMCSR, a bridge or a
     * bus, so it cannot move the platform's topology - and it is exactly the
     * question worth answering, because a firmware that halted itself on
     * command may be replaceable without cutting power (mwifiex's reinit_sw
     * does that after its reset; we are testing whether the reset is needed at
     * all). Requires `fwshutdown` on, which is the default for this mode.
     */
    IOReturn resetRc = kIOReturnError;
    const char *resetType = "cpu";
    if (fSoftc.flr) {
        resetType = "flr";
        resetRc = mwFlrReset() ? kIOReturnSuccess : kIOReturnError;
        fSoftc.cpuResetFails = 0;
    } else if (fSoftc.resetMode == 5) {
        resetType = "gpio rail";
        resetRc = mwGpioRailCycle() ? kIOReturnSuccess : kIOReturnError;
        /* The chip lost power: everything below is rebuilt from scratch. */
        fSoftc.cpuResetFails = 0;
    } else if (fSoftc.resetMode == 4) {
        resetType = "firmware only";
        resetRc = kIOReturnSuccess;
        MWLOG("restart: resetmode=4 - no hardware reset, relying on FUNC_SHUTDOWN "
              "and the firmware re-download");
    } else if (fSoftc.resetMode == 2 || fSoftc.resetMode == 3) {
        const bool withDev = (fSoftc.resetMode == 3);
        resetType = withDev ? "pm dev+bridge" : "pm bridge";
        resetRc = mwPmCycle(withDev);
    } else {
        if (fSoftc.cpuResetFails < MW8897_CPU_RESET_MAX_FAILS) {
            resetRc = mwPcieHardReset();
            if (resetRc != kIOReturnSuccess)
                fSoftc.cpuResetFails++;
        }
        if (resetRc != kIOReturnSuccess &&
            fSoftc.cpuResetFails >= MW8897_CPU_RESET_MAX_FAILS) {
            resetType = "sbr";
            resetRc = mwSbrReset();
        }
    }
    const bool resetOk = (resetRc == kIOReturnSuccess);
    MWLOG("restart: %s reset -> 0x%08x", resetType, resetRc);
    mwRestartStage(MW_RST_STAGE_RESET, resetRc);
    if (!resetOk) {
        if (wasDegraded)
            fSoftc.radioDegraded = true;    /* the chip is still not answering */
        fSoftc.resetFails++;
        MWLOG("restart: power reset FAILED (#%u of %u), interface left as it was",
              (unsigned)fSoftc.resetFails, (unsigned)MW8897_RESET_MAX_FAILS);
        if (fSoftc.resetFails >= MW8897_RESET_MAX_FAILS) {
            fSoftc.restartEnabled = false;
            MWLOG("restart: %u consecutive reset failures, giving up for this boot",
                  (unsigned)fSoftc.resetFails);
        }
        hwStartServiceThread();
        fSoftc.restartPending = 0;
        mwChipPut(&fSoftc, rgate);
        mwPublishStatus();
        return;
    }
    /*
     * Single recovery entry point: transport, then the firmware cookie,
     * then a full cold init or the "firmware alive" path.  This replaces
     * the old local reset of rx/tx phases, which was wrong for the
     * resetmode=4 case (FUNC_SHUTDOWN but no power cycle).
     */
    const bool ok = mwRecover(MW_REC_T_RESTART);
    MWLOG("restart: recover=%s state=%s", ok ? "ok" : "FAILED",
          mwRecName(fSoftc.recoveryState));
    mwRestartStage(MW_RST_STAGE_DOWNLOAD,
                   ok ? kIOReturnSuccess : kIOReturnNoDevice);
    if (!ok) {
        if (wasDegraded)
            fSoftc.radioDegraded = true;
        /*
         * The chip did not come back. Leave net80211 exactly where it was -
         * the association and the port stay as they were instead of degrading
         * to "closed" - and count this as a failed attempt so three of them
         * in a row stop the recovery for the rest of the boot.
         */
        fSoftc.resetFails++;
        if (fSoftc.resetFails >= MW8897_RESET_MAX_FAILS) {
            fSoftc.restartEnabled = false;
            MWLOG("restart: %u attempts failed, giving up for this boot",
                  (unsigned)fSoftc.resetFails);
        }
        hwStartServiceThread();
        /*
         * Restart the 30 s window, otherwise the watchdog fires again on the
         * next service tick (measured 2026-11-01 01:5x: three attempts within
         * two seconds, which can never succeed).
         */
        fSoftc.rxProgressMs = fSoftc.msNow;
        fSoftc.rxDeadS = 0;
        fSoftc.restartPending = 0;
        mwChipPut(&fSoftc, rgate);
        mwPublishStatus();
        return;
    }
    fSoftc.resetFails = 0;
    fSoftc.cpuResetFails = 0;
    fSoftc.wakeFails = 0;       /* the wake trigger is irrelevant now */
    fSoftc.restarts++;

    /* --- the chip is back: rebuild the link ------------------------------- */
    mwRestartStage(MW_RST_STAGE_DATA_PATH, kIOReturnSuccess);
    mwRestartStage(MW_RST_STAGE_MLME,
                   (fSoftc.scanAps != 0) ? kIOReturnSuccess
                                         : kIOReturnNoResources);
    MWLOG("restart: bring-up done (rx.wr=0x%x state=%s aps=%u)",
          fSoftc.rxWr, mwRecName(fSoftc.recoveryState), fSoftc.scanAps);

    fSoftc.scanDone = true;
    hwStartServiceThread();
    if (ok && ic->ic_des_esslen > 0)
        hwStartJoinThread();

    fSoftc.rxProgressMs = fSoftc.msNow;
    fSoftc.rxDeadS = 0;
    fSoftc.restartPending = 0;
    mwRestartStage(MW_RST_STAGE_DONE, ok ? kIOReturnSuccess : kIOReturnError);
    mwChipPut(&fSoftc, rgate);
    mwPublishStatus();
}

void
ItlMw8897::hwRestartThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->mwRadioRestart();
}

void
ItlMw8897::hwScanTask()
{
    /*
     * ENTIRE radio bring-up lives here, not in attach(). Reason, measured twice
     * (2026-10-28 23:43 and 23:57): anything that blocks on the chip while the
     * kext-loading thread is waiting hangs the boot. Off-loading everything
     * means the worst case is a stuck thread plus a log line - the machine still
     * boots, the interface still appears, SSH survives.
     *
     * Order is P3's runBringUp, not a re-invention:
     *   fw -> ready -> rings/DESC_DETAILS -> GET_HW_SPEC -> FUNC_INIT ->
     *   MAC_ADDRESS -> RECONF_TX_BUFF -> MAC_CONTROL -> scan.
     */
    /*
     * Boot bring-up is not abortable and not stealable: it owns the chip from
     * firmware download to the first scan. It takes the gate without waiting
     * because it is the first user, and the watchdog exemption is implicit -
     * a holder that long would mean the chip is gone, and stealing the gate
     * from a live bring-up would put two threads inside the rings.
     */
    const UInt32 gate = mwChipTake(&fSoftc, MW_GATE_BOOT, 0, "boot");
    if (gate == 0) {
        MWLOG("radio-thread: chip gate busy at bring-up, staying off the air");
        fSoftc.scanDone = true;
        return;
    }
    if (!hwRadioBringUp()) {
        MWLOG("radio-thread: bring-up failed, staying off the air");
        fSoftc.scanDone = true;
        mwChipPut(&fSoftc, gate);
        return;
    }
    /*
     * Drain between steps, as P3's poll thread does continuously
     * (Marvell8897.cpp:1262-1266: pollRx, pollEvents, drainTx, updateLink every
     * tick). A command path that never acknowledges the event ring leaves the
     * firmware waiting, and that is exactly the state we must not enter.
     */
    hwPollEvents(true);
    if (!hwEnableDataPath()) {
        MWLOG("radio-thread: data path not enabled, skipping scan");
        hwPollEvents(true);
        fSoftc.scanDone = true;
        mwChipPut(&fSoftc, gate);
        return;
    }
    hwPollEvents(true);

    hwPollEvents(true);
    bool ok = hwScan();
    MWLOG("radio-thread: scan=%s aps=%u", ok ? "ok" : "none/empty", fSoftc.scanAps);

    /* Drain only when the scan actually answered: poking the rings while an
     * abandoned command is in flight is what the C1a boot hang did. */
    if (ok && !fSoftc.radioDegraded) {
        for (int i = 0; i < 20 && !fSoftc.scanStop; i++) {
            IOSleep(50);
            if (fSoftc.radioDegraded)
                break;
            hwPollEvents(true);
            /*
             * Deliberately NOT hwPollRx() here any more.
             *
             * Frame delivery ends in if_input(), which runs on itl80211's global
             * command gate. During boot the IO80211 subsystem is still bringing
             * itself up while holding that gate; doing delivery from this thread
             * is what hung the machine at "Creating all peerManager reporters"
             * on 2026-10-29 19:51. The service thread starts a few lines below
             * and does the same work from its own context, so nothing is lost.
             */
        }
    }
    MWLOG("radio-thread: summary events=%u rxFrames=%u aps=%u degraded=%d",
          fSoftc.evtCount, fSoftc.rxFrames, fSoftc.scanAps,
          fSoftc.radioDegraded ? 1 : 0);
    fSoftc.scanDone = true;
    /*
     * C3b: hand the rings to the service thread. Started even when the scan
     * failed - the loop checks radioUp/radioDegraded itself, and the previous
     * code left the RX ring with no consumer at all once this thread exited,
     * which is why no frame was ever delivered to net80211.
     */
    hwStartServiceThread();
    if (fSoftc.flrTest && !fSoftc.flrTestDone) {
        fSoftc.flrTestDone = 1;
        if (fSoftc.restartEnabled) {
            MWLOG("flr: scheduling one-shot FLR test");
            mwStartRestart(MW_RST_TRIG_OTHER, "flr test");
        } else {
            MWLOG("flr: flr_test ignored (restart=0; set restart=1)");
        }
    }
    /* Release last: everything above touches the rings. */
    mwChipPut(&fSoftc, gate);
}

bool
ItlMw8897::hwStartScanThread()
{
    if (fSoftc.scanThread != NULL)
        return true;
    fSoftc.scanStop = false;
    fSoftc.scanDone = false;
    fSoftc.radioDegraded = false;
    /*
     * P3's ring initialisation (Marvell8897.cpp:778-779): the event read
     * pointer starts at 0x80, not 0, because the ring index carries a phase bit
     * that the firmware flips when it wraps. Starting at 0 makes
     * hwPollEvents()'s phase comparison report "no events" forever, so the
     * firmware never gets an event-ring acknowledgement - which is a plausible
     * cause of the abnormal firmware path seen on 2026-10-28 23:57.
     */
    fSoftc.evtRd = 0x80;
    /*
     * Same idea for the RX read pointer, straight from mwifiex
     * (pcie.c:1061/1112 `card->rxbd_rdptr = 0 | reg->rx_rollover_ind`): the
     * 8897 encoding is index in bits 0..9 plus a wrap marker in bit 10, and the
     * host starts with the marker SET so an empty ring ("same index, different
     * marker") is not mistaken for a full one.
     */
    fSoftc.rxRd  = MW8897_RX_WRAP_BIT;
    /*
     * C3a: the TX write pointer is the packed mwifiex value, not a slot index
     * (P3 fTxWr = 0, TxRingArith.h). The submission credit is renewed here, at
     * the same point the ring pointers are, so a re-attach gets a fresh one.
     * txRd starts at 0 because that is what the firmware reports for an empty
     * TX ring before it consumes anything (mwifiex txbd_rdptr = 0).
     */
    fSoftc.txWr        = 0;
    fSoftc.txRd        = 0;
    fSoftc.txBatchOpen = false;
    fSoftc.txStalled   = false;
    fSoftc.txPending   = 0;
    fSoftc.txStallTicks = 0;
    fSoftc.txBudget    = MW8897_TX_BUDGET;
    fSoftc.eapolBudget = MW8897_EAPOL_BUDGET;

    thread_t th = NULL;
    kern_return_t kr = kernel_thread_start(&ItlMw8897::hwScanThreadEntry, this, &th);
    if (kr != KERN_SUCCESS || th == NULL) {
        MWLOG("radio-thread: kernel_thread_start failed 0x%x", kr);
        fSoftc.scanDone = true;
        return false;
    }
    fSoftc.scanThread = th;
    MWLOG("radio-thread: started (evtRd=0x80, rxRd=0x400)");
    return true;
}

/* ------------------------------------------------------------------ */
/* stage C3b: runtime RX service thread                               */
/* ------------------------------------------------------------------ */

void
ItlMw8897::hwServiceThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->hwServiceLoop();
}

/*
 * Drain the RX and event rings for the lifetime of the driver.
 *
 * Why a thread and not an IOTimerEventSource: the collected frame goes through
 * ieee80211_input() -> if_input() -> DLIL, which may sleep, and the workloop
 * must never be blocked on that. iwn runs its RX in thread context too.
 *
 * Every iteration is bounded (hwPollRx: 8 descriptors, hwPollEvents: 8 events)
 * and always ends in IOSleep(), so a wedged ring costs one 4 ms tick, not a
 * spin - the 2026-10-22 boot-hang lesson from AGENTS.md rule 11.
 */
void
ItlMw8897::hwServiceLoop()
{
    MWLOG("service: thread started (tick=%u ms)", (unsigned)MW8897_RX_TICK_MS);
    fSoftc.serviceStartMs = mwAbsMs();

    while (!fSoftc.serviceStop) {
        /*
         * A HostCmd owns the chip for its whole transaction.
         *
         * This thread used to keep reading the RX ring, publishing the event
         * read pointer and writing CPU_INT_EVENT while a command was in flight;
         * only the final interrupt acknowledge was gated on cmdInFlight.
         * Measured 2026-10-30 (build 4471763a): every command sent before S_RUN
         * succeeds, and every command after S_RUN - exactly when this thread
         * starts touching the chip every 4 ms - times out with the doorbell
         * consumed and no completion, at t=0.45 s and again at t=20 s.
         * mwifiex keeps all chip work on one main thread; do the same and let
         * the command finish before draining again. hwSendCommand is bounded
         * (fixed timeout), and 32 RX descriptors absorb a 400 ms pause; TX
         * queues on its own path and is unaffected.
         */
        if (fSoftc.radioUp && !fSoftc.radioDegraded && !fSoftc.cmdInFlight) {
            /*
             * Periodic healthy-state probe (mw8897.frzprobe=<ms>, 2026-11-10).
             *
             * Every freeze snapshot was taken on a link that had already
             * stalled and showed both pointer registers bit-equal; a healthy
             * sample proved that equality is simply the drained state, so the
             * pointer face cannot diagnose the wedge at all.
             *
             * What is left is time itself: the freeze arrives after ~100 s with
             * aggregation and after ~45 min without it, which looks like
             * something accumulating inside the firmware. This probe now repeats
             * every <ms> (up to the snapshot ring's 8 slots per boot) so the
             * register set can be read as a time series - 0xCF8 in particular,
             * which differs in every snapshot (0x007B0072 healthy vs
             * 0x00AB00A5 / 0x00CC0093 / 0x005100DD frozen), while 0xCFC stays
             * constant. A monotonic drift there would be the first host-visible
             * sign of what runs out.
             *
             * Only fires once frames have actually arrived, and the first one has
             * an overdue fallback so a link that never associates still yields a
             * sample.
             */
            if (fSoftc.frzProbeMs != 0 && fSoftc.frzProbeN < 8 &&
                !fSoftc.resumeReinit &&
                fSoftc.serviceStartMs != 0) {
                if (fSoftc.frzProbeNextMs == 0)
                    fSoftc.frzProbeNextMs = fSoftc.serviceStartMs +
                                            (UInt64)fSoftc.frzProbeMs;
                const UInt64 nowMs = mwAbsMs();
                if (nowMs >= fSoftc.frzProbeNextMs) {
                    const bool moving = fSoftc.assocAid != 0 && fSoftc.rxFrames > 0;
                    const bool overdue = fSoftc.frzProbeN == 0 &&
                        nowMs >= fSoftc.serviceStartMs +
                                  (UInt64)fSoftc.frzProbeMs * 3u;
                    if (moving || overdue) {
                        fSoftc.frzProbeN++;
                        fSoftc.frzProbeNextMs = nowMs +
                                                (UInt64)fSoftc.frzProbeMs;
                        mwFreezeCapture(moving ? "probe (healthy, moving data)"
                                               : "probe (timeout, no traffic)");
                    }
                }
            }
            /*
             * fwdumptest=<ms>: run the firmware dump once on a HEALTHY chip, N ms
             * after the service thread starts. The point is to prove the protocol
             * plumbing (byte window, handshake, publishing, file) before it is
             * needed on a wedged chip, where a mistake would be indistinguishable
             * from the wedge itself.
             */
            if (fSoftc.fwDumpTestMs != 0 && !fSoftc.fwDumpTestDone &&
                !fSoftc.resumeReinit &&
                fSoftc.serviceStartMs != 0 &&
                mwAbsMs() - fSoftc.serviceStartMs >= (UInt64)fSoftc.fwDumpTestMs) {
                fSoftc.fwDumpTestDone = true;
                mwFwDumpCapture("fwdumptest (healthy)");
            }
            /*
             * memprobetest=<ms>: run the 0x0086 probe once on a HEALTHY chip.
             *
             * Same reasoning as fwdumptest: prove the command, the payload and
             * the address table while everything still works, so that a wedged
             * capture cannot be mistaken for a broken probe. Healthy, [0] must
             * read 0xE59FF01C (the vector instruction 1c f0 9f e5).
             */
            if (fSoftc.memProbeTestMs != 0 && !fSoftc.memProbeTestDone &&
                !fSoftc.resumeReinit &&
                fSoftc.serviceStartMs != 0 &&
                mwAbsMs() - fSoftc.serviceStartMs >=
                    (UInt64)fSoftc.memProbeTestMs) {
                fSoftc.memProbeTestDone = true;
                mwMemProbe("memprobetest (healthy)", true);
            }
            /*
             * frzstall=<s>: the capture trigger that does not depend on traffic.
             *
             * The production rungs all need submissions to notice a dead link,
             * and a wedged RX also stops TX (the stack has nothing to send once
             * nothing is acked), so the wedge can sit there with
             * link.datalost=0 and never be captured - measured 2026-11-10 22:14,
             * rx.frames and tx.sent both pinned while datalost stayed 0.
             *
             * "RX has not advanced for N seconds, and this link has carried
             * frames before" is the honest diagnostic condition. Twice per boot,
             * so a transient stall is not multiplied into a pile of dumps.
             */
            if (fSoftc.frzStallSec != 0 && fSoftc.frzStallN < 2 &&
                !fSoftc.resumeReinit &&
                fSoftc.assocAid != 0 && fSoftc.rxFrames > 0 &&
                fSoftc.rxProgressAbsMs != 0) {
                const UInt64 stalledFor = mwAbsMs() - fSoftc.rxProgressAbsMs;
                if (fSoftc.frzStallNextMs == 0 &&
                    stalledFor >= (UInt64)fSoftc.frzStallSec * 1000u)
                    fSoftc.frzStallNextMs = mwAbsMs();
                /*
                 * Spaced, not back-to-back: two captures in the same tick say
                 * nothing about whether a wedged firmware hands out a stable
                 * image. Taking them N seconds apart does - identical bytes
                 * would mean the read is a real snapshot of stuck memory.
                 */
                if (fSoftc.frzStallNextMs != 0 && mwAbsMs() >= fSoftc.frzStallNextMs) {
                    fSoftc.frzStallN++;
                    fSoftc.frzStallNextMs = mwAbsMs() +
                                            (UInt64)fSoftc.frzStallSec * 1000u;
                    MWLOG("rx: no progress for %u s - diagnostic capture #%u",
                          (unsigned)(stalledFor / 1000u),
                          (unsigned)fSoftc.frzStallN);
                    mwFreezeCapture("RX stalled (diagnostic)");
                }
            }
            /*
             * The firmware may ask for a sleep confirmation while the link is
             * idle; answer it before the generic acknowledge clears the bit.
             * Gated on "no command in flight" (2026-11-12): with a command
             * outstanding that completion belongs to hwSendCommand(), and
             * handling it here classified our own RSSI response as an
             * unsolicited completion and re-armed the mask on every stale bit.
             */
            /*
             * Deferred resume re-init (see hwResumeInit).
             *
             * Upstream mwifiex_reinit_sw(): firmware -> PCIE_DESC_DETAILS ->
             * GET_HW_SPEC -> MAC_CONTROL. hwRadioBringUp() is that whole
             * sequence (the restart pipeline already uses it); the old wake
             * path stopped after hwEnableDataPath(), so a re-downloaded
             * firmware never received the ring base addresses. The first
             * scan/assoc then made it DMA into a zero ring base and the
             * machine hard-froze at "connecting to AP" (2026-11-22 23:21).
             *
             * The gate keeps the join/assoc/scan/refresh/probe threads off the
             * chip; resumeInitActive lets this thread's own HostCmds through
             * the resumeReinit guard. Everything else stays blocked.
             */
            if (fSoftc.resumeReinit &&
                ((UInt32)mwAbsMs() - fSoftc.resumeAtMs) > 5000u) {
                const UInt32 rgate = mwChipTake(&fSoftc, MW_GATE_BOOT, 2000,
                                                "resume");
                if (rgate == 0) {
                    MWLOG("pm: resume init waiting for the chip gate (held by %s)",
                          mwGateName(fSoftc.gateOwner));
                } else {
                    fSoftc.resumeInitActive = 1;
                    MWLOG("pm: resume init on the service thread (attempt %u)",
                          (unsigned)fSoftc.resumeTries + 1u);
                    /*
                     * One recovery entry point: transport (BAR restore,
                     * memory/bus master), firmware cookie, then either the
                     * alive path (no re-download, no phase reset) or the full
                     * cold path (fw + rings + HW spec + MAC_CONTROL + scan).
                     */
                    const bool ok = mwRecover(MW_REC_T_RESUME);
                    fSoftc.resumeInitActive = 0;
                    if (ok) {
                        hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);
                        fSoftc.resumeReinit = 0;
                        MWLOG("pm: re-init done, state=%s aps=%u",
                              mwRecName(fSoftc.recoveryState), fSoftc.scanAps);
                    } else if (++fSoftc.resumeTries >= 3u) {
                        /*
                         * Never hand a half-initialised firmware to the
                         * association path: keep the radio down for this boot.
                         */
                        fSoftc.resumeReinit = 0;
                        fSoftc.radioDegraded = true;
                        fSoftc.scanDone = true;
                        fSoftc.joinPending = 0;
                        fSoftc.assocPending = 0;
                        ieee80211_set_link_state(&fSoftc.ic, LINK_STATE_DOWN);
                        hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);
                        MWLOG("pm: resume re-init gave up after 3 attempts - "
                              "radio left down");
                    } else {
                        MWLOG("pm: resume re-init failed, retrying next tick");
                    }
                    mwChipPut(&fSoftc, rgate);
                }
            }
            /*
             * P7 state machine: only runs when a feature key is on, and only
             * with no command in flight. With all keys at 0 this is a no-op.
             */
            if (!fSoftc.resumeReinit && !fSoftc.cmdInFlight)
                mwPsTick();
            UInt32 drained = 0;
            /*
             * No chip access at all while a resume re-init is pending or
             * running. The device may still be unpowered; reading
             * HOST_INT_STATUS here on the first tick after wake is the contact
             * that hard-froze the 2026-11-22 23:21 resume.
             */
            if (!fSoftc.resumeReinit) {
                if (!fSoftc.cmdInFlight &&
                    (hwRead(MW8897_HOST_INT_STATUS) & MW8897_HOST_INTR_CMD_DONE))
                    mwHandleSleepConfirm();
                /*
                 * Bounded multi-round drain. A budget full of 32 descriptors is
                 * exactly what a fast AP can hand over during one 1 ms tick, and
                 * the old single round then slept before touching the ring again -
                 * half of every ring's worth sat idle until the next tick. The
                 * rounds are a fixed cap (AGENTS.md rule 11), not a spin: each
                 * round only consumes descriptors the firmware already published.
                 */
                const UInt32 nobuf0 = fSoftc.rxNoBuf;
                for (int round = 0; round < MW8897_RX_ROUNDS; round++) {
                    const UInt32 n = hwPollRx();
                    drained += n;
                    if (n < MW8897_MAX_TXRX_BD)
                        break;
                    /*
                     * Under packet-buffer pressure, one round per tick is enough:
                     * asking for another 32 frames would only drop them (each
                     * allocation is non-blocking now, so it returns fast, but there
                     * is no point churning through the ring either).
                     */
                    if (fSoftc.rxNoBuf != nobuf0)
                        break;
                }
                hwPollEvents(false);
                hwAckHostInt();
            }
            /*
             * Link-loss events are queued by hwPollEvents() and applied here,
             * where no command owns the chip and net80211 state can be touched.
             */
            if (fSoftc.linkLostPending && !fSoftc.cmdInFlight &&
                !fSoftc.resumeReinit)
                mwHandleLinkLost();
            /*
             * Block-Ack setup runs here, not in hwPollEvents(): it is a
             * HostCmd, and hwPollEvents is also called from hwSendCommand's
             * own wait loop.
             */
            if (fSoftc.addbaPending && !fSoftc.cmdInFlight &&
                !fSoftc.resumeReinit) {
                fSoftc.addbaPending = 0;
                mwHandleAddba();
            }
            /*
             * Open a TX Block Ack for each TID that has actually carried
             * traffic. mwifiex waits for a few queued packets first
             * (wmm.c:1449, ba_pkt_count > ba_packet_thr); one frame is enough
             * here, because the second frame of the same TID is precisely what
             * this is trying to enable.
             */
            if (fSoftc.txBaOn && fSoftc.assocAid != 0 && !fSoftc.cmdInFlight &&
                !fSoftc.txBaDead && !fSoftc.resumeReinit) {
                const UInt32 want = fSoftc.txTidSeen & ~fSoftc.txBaDone & 0x7u;
                if (want != 0) {
                    UInt32 tid = 0;
                    while (tid < 8 && !(want & (1u << tid)))
                        tid++;
                    if (tid < 8)
                        mwSendTxAddba((UInt8)tid);
                }
            }
            /*
             * TX BA kill switch.
             *
             * The session above is the one change in this driver that has
             * already broken the data path once (2026-11-02: associated, no
             * DHCP, scan dead). If RX stops moving shortly after a session came
             * up, the session is the prime suspect: tear it down with DELBA,
             * turn the feature off for this boot, and let the data-path
             * watchdog below rebuild the link. Losing A-MPDU costs throughput;
             * a wedged firmware costs the machine.
             */
            if (fSoftc.txBaTids != 0 && fSoftc.assocAid != 0 && !fSoftc.cmdInFlight &&
                !fSoftc.resumeReinit) {
                const UInt64 nowk = mwAbsMs();
                if (fSoftc.rxProgressAbsMs != 0 && nowk >= fSoftc.rxProgressAbsMs &&
                    (nowk - fSoftc.rxProgressAbsMs) >= MW8897_TXBA_KILL_MS) {
                    UInt32 live = fSoftc.txBaTids;
                    fSoftc.txBaTids = 0;
                    fSoftc.txBaDead = true;
                    fSoftc.txBaKills++;
                    MWLOG("addba: RX frozen %u ms after the TX session came up - "
                          "DELBA on all TIDs and uplink A-MPDU disabled for this "
                          "boot (kill switch, #%u)",
                          (unsigned)MW8897_TXBA_KILL_MS, (unsigned)fSoftc.txBaKills);
                    mwTrace("txba kill switch");
                    mwFreezeCapture("TX BA kill switch");
                    for (UInt32 t = 0; t < 8; t++) {
                        if (live & (1u << t))
                            (void)mwSendDelba((UInt8)t, 1);
                    }
                }
            }
            /*
             * Adaptive tick. Measured 2026-10-31 with a local HTTP download:
             * en4 delivered 302 KB/s while the same AP through the USB adapter
             * gave 18.6 MB/s, and the ring only ever yielded about one frame
             * per 4 ms tick - i.e. the drain loop, not the radio, was the
             * ceiling (~250 frames/s). While frames are actually arriving the
             * thread now ticks every 1 ms; after ~25 empty ticks (~100 ms) it
             * falls back to the idle cadence so an idle link costs what it did
             * before (AGENTS rule 11 bounds both loops, and each iteration is
             * still a fixed amount of work).
             */
            fSoftc.rxIdleTicks = drained ? 0 : fSoftc.rxIdleTicks + 1;
        }
        /*
         * RX is gated on cmdInFlight, so a command that never clears it freezes
         * the receive path for the rest of the boot while TX (which does not
         * take the gate) keeps working. hwSendCommand is bounded and clears the
         * flag on every exit, so a set flag older than any command's timeout
         * means the thread that set it is gone. Clear it and say so: 20 s is
         * larger than the longest timeout in use (15 s).
         */
        if (fSoftc.cmdInFlight) {
            if (++fSoftc.cmdStuckTicks >= (20000 / MW8897_RX_TICK_MS)) {
                MWLOG("service: cmdInFlight stuck for 20 s, clearing (RX was blocked)");
                fSoftc.cmdInFlight = 0;
                fSoftc.cmdStuckTicks = 0;
            }
        } else {
            fSoftc.cmdStuckTicks = 0;
        }
        /*
         * S_RUN without an association (2026-11-08 00:35).
         *
         * The stalled-handshake handler deauthenticates on purpose so the join
         * can retry, but net80211 only enters the join path from S_SCAN. When
         * that deauthenticate is self-initiated the firmware sends no link-loss
         * event, nothing moves the state machine back to S_SCAN, and the machine
         * ends up "running" with assocAid=0, port.open=0 and no address - with
         * airportd showing no network and no retry (measured 00:35 on the first
         * boot with the data-path watchdog: the watchdog rebuilt the link, the
         * AP sent no msg1, the stall handler deauthed at t=106 s, and nothing
         * happened again).
         *
         * Restarting the join from here is exactly what mwHandleLinkLost() does
         * for a firmware-declared loss: drop to S_SCAN and let the join thread
         * run. Bounded per boot, and skipped whenever anything is already in
         * flight, so the normal switch path (airportd drives S_SCAN itself) is
         * untouched.
         */
        {
            /*
             * Two states, one recovery (2026-11-08 20:44).
             *
             * S_RUN without an association is the stalled-handshake aftermath.
             * S_SCAN with nothing pending is the aftermath of the re-join hold:
             * measured the same evening, the loop breaker paused the re-join for
             * 120 s as designed, the pause expired - and nothing ever tried
             * again, because hwStartJoinThread() had already refused once and the
             * only caller was the state transition that had already happened.
             * The machine sat in S_SCAN with no association until a reboot.
             *
             * The hold itself is respected: while it is armed this block does not
             * even try, so the 120 s pause cannot turn into a 8 s poll of a
             * thread that keeps refusing.
             */
            const UInt64 nows2 = mwAbsMs();
            const bool idleState = (fSoftc.ic.ic_state == IEEE80211_S_RUN ||
                                    fSoftc.ic.ic_state == IEEE80211_S_SCAN);
            const bool holdClear = (fSoftc.joinHoldUntil == 0) ||
                                   (nows2 >= fSoftc.joinHoldUntil);
            if (fSoftc.enabled && !fSoftc.radioDegraded && !fSoftc.cmdInFlight &&
                fSoftc.assocAid == 0 && !fSoftc.joinPending &&
                !fSoftc.assocPending && idleState && holdClear &&
                fSoftc.noAssocRetries < MW8897_NOASSOC_MAX) {
                if (fSoftc.noAssocSinceMs == 0) {
                    fSoftc.noAssocSinceMs = nows2;
                } else if (nows2 >= fSoftc.noAssocSinceMs &&
                           (nows2 - fSoftc.noAssocSinceMs) >= MW8897_NOASSOC_MS) {
                    fSoftc.noAssocSinceMs = nows2;
                    fSoftc.noAssocRetries++;
                    MWLOG("link: no association for %u ms in state %d - restarting "
                          "the join (#%u/%u)", (unsigned)MW8897_NOASSOC_MS,
                          (int)fSoftc.ic.ic_state,
                          (unsigned)fSoftc.noAssocRetries,
                          (unsigned)MW8897_NOASSOC_MAX);
                    mwTrace("no-assoc rejoin");
                    if (fSoftc.ic.ic_state != IEEE80211_S_SCAN)
                        ieee80211_new_state(&fSoftc.ic, IEEE80211_S_SCAN, -1);
                    if (!hwStartJoinThread())
                        MWLOG("link: join thread refused to start");
                }
            } else if (fSoftc.assocAid != 0 || !idleState) {
                fSoftc.noAssocSinceMs = 0;
            }
        }
        if (fSoftc.refreshCooldown)
            fSoftc.refreshCooldown--;
        /*
         * Serve a scan request that the rate limit turned away. It is honoured
         * only when no join/association is waiting, so a user's connect still
         * outranks filling in the network list.
         */
        if (fSoftc.refreshWanted && !fSoftc.refreshPending &&
            !fSoftc.joinPending && !fSoftc.assocPending &&
            !fSoftc.cmdInFlight && fSoftc.lastScanMs != 0) {
            const UInt64 nowr = mwAbsMs();
            if (nowr >= fSoftc.lastScanMs && (nowr - fSoftc.lastScanMs) >= 1000) {
                if (hwStartRefreshThread())
                    MWLOG("refresh: served the deferred scan request");
                else
                    fSoftc.refreshWanted = 0;
            }
        }
        /*
         * Net80211's background-scan request: THE way the Wi-Fi menu refreshes
         * its list (2026-11-06).
         *
         * AirportItlwm::setSCAN_REQ() (AirportSTAIOCTL.cpp:1339-1360) does not
         * change state and does not call the HAL - it only calls
         * ieee80211_begin_cache_bgscan(), which sets IEEE80211_F_BGSCAN plus
         * F_DISABLE_BG_AUTO_CONNECT and leaves a comment for the driver:
         *
         *     "Driver calls ieee80211_end_scan() when done."
         *     (itl80211/openbsd/net80211/ieee80211.c:127)
         *
         * This HAL never looked at that flag, so every scan the menu asked for
         * went nowhere: measured 2026-11-06 20:32, three `airport -s` calls
         * returned in 145..184 ms with scan.count unchanged, i.e. airportd
         * answered from a cache that only the boot scan and joins had ever
         * filled. That is what "AP 扫描不到 / 列表不刷新" is.
         *
         * begin_cache_bgscan() only proceeds while ic_state == S_RUN and the
         * port is valid, so this path is inherently "associated, keep the link":
         * run the refresh sweep (scanKeepLink) and complete the net80211 side
         * with end_scan() from hwRefreshTask(). F_DISABLE_BG_AUTO_CONNECT makes
         * end_scan() take its background (not roam) branch, so it refreshes the
         * node cache without touching the association.
         */
        /*
         * Periodic cache refresh while associated (2026-11-06).
         *
         * Measured with the Wi-Fi menu open: scan.bgreq stayed 0, i.e. airportd
         * never reached ieee80211_begin_cache_bgscan() - upstream's setSCAN_REQ()
         * answers APPLE80211_SCAN_TYPE_FAST and the "result still being handed
         * over" case (fScanResultWrapping) with a 100 ms timer and no scan at all
         * (AirportSTAIOCTL.cpp:1343-1355). That is deliberate in itlwm, and it
         * works for the Intel drivers because their HAL sweeps the air on its own
         * timer; this HAL only ever scanned when a join or a request asked it to,
         * so the menu's list was whatever the boot scan left behind.
         *
         * Only while the link is idle: rxIdleTicks > 25 means no frame for about
         * 100 ms, so a transfer is never interrupted by a sweep the user cannot
         * see anyway (the menu reads the cache, not a live scan).
         */
        /*
         * Periodic sweeps while associated: DISABLED (2026-11-06 23:04).
         *
         * This firmware cannot scan with a station associated. Measured with the
         * periodic sweep enabled (142bf681): every 0x0006 issued in S_RUN timed
         * out after its full 15 s, and - far worse - it left the command channel
         * dead: the deauthenticate that a network switch needs then timed out too
         * (0x0024), and so did a plain GET_HW_SPEC (0x0003), all with
         * host_int=0, cpu_int=0 and SCRATCH_3 still READY. Data kept flowing, so
         * the interface looked connected while every switch attempt ended in
         * -3912 "connection failed".
         *
         * That is the 2026-10-29 observation ("the first 0x0006 after S_RUN always
         * times out") coming back; it was never fully explained by the N4 wait-loop
         * bug, and the deauth-first rule in hwScan() was working around exactly
         * this. The upstream way to scan while associated is the firmware's own
         * background-scan command (HostCmd_CMD_802_11_BG_SCAN_CONFIG / _QUERY),
         * which this HAL does not implement yet - a feature, not a setting.
         *
         * So the AP cache is refreshed only when it is safe: before a join (which
         * deauthenticates first) and whenever the station is not associated. The
         * cache itself survives airportd's clears because ASCAN is re-armed after
         * every end_scan().
         */
        /* MW8897_AUTO_SCAN_MS is intentionally unused: see the note above. */
        /*
         * net80211's background-scan request is ACCEPTED BUT NOT SERVED
         * (2026-11-06 23:04).
         *
         * Serving it would mean sweeping with a station associated, and this
         * firmware cannot do that: measured, the associated 0x0006 times out and
         * wedges the command channel, which is what breaks the next network
         * switch. So the flag is acknowledged and cleared, with the attempt
         * counted, and the AP list is refreshed by the next join instead (that
         * path deauthenticates first, which is the state the firmware scans in).
         *
         * The moment the BG-scan HostCmd pair exists (HostCmd_CMD_802_11_BG_SCAN_
         * CONFIG + _QUERY, mwifiex scan.c:2293-2360), this is where it belongs.
         */
        if ((fSoftc.ic.ic_flags & IEEE80211_F_BGSCAN) != 0 &&
            !fSoftc.refreshPending && !fSoftc.cmdInFlight) {
            fSoftc.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
            fSoftc.ic.ic_flags |= IEEE80211_F_ASCAN;   /* keep the cached nodes */
            fSoftc.bgReqs++;
            if (fSoftc.bgReqs <= 4) {
                MWLOG("refresh: background-scan request acknowledged but not served "
                      "(associated sweeps wedge this firmware; the next join refreshes "
                      "the list)");
            }
        }
        /*
         * Refill the TX submission credit.
         *
         * Since 2026-11-01 the data path is bounded by the 32-slot ring, not by
         * a frame rate: a slot is reused only after the firmware consumed it
         * (mwTxBdNotFull). This credit is a second, much looser bound so that
         * even a caller that keeps the ifq full cannot make the driver spin;
         * 65536 per 250 ticks is far above what this host can push, so it never
         * shapes real traffic. History: as a 256/s allowance it also bricked
         * the interface when DHCP/ARP retransmits burned it (2026-10-30 23:54).
         */
        if (++fSoftc.txCreditTicks >= 250) {
            fSoftc.txCreditTicks = 0;
            fSoftc.txBudget = MW8897_TX_BUDGET;
            /*
             * Refill the EAPOL allowance on the same tick.
             *
             * It used to be set once at bring-up and only ever decremented, so
             * the 64th EAPOL frame of a boot was the last one the link could
             * ever send - msg2/msg4 for roughly 30 handshakes, after which every
             * reconnection associated, answered nothing, and closed the port
             * until a reboot (the exact "it worked this morning" shape). The cap
             * still bounds the write burst; it just no longer expires.
             */
            if (fSoftc.eapolBudget < MW8897_EAPOL_BUDGET)
                fSoftc.eapolBudget = MW8897_EAPOL_BUDGET;
        }
        /*
         * Live signal strength every ~2 s while associated. Without this the UI
         * keeps showing the RSSI of the last scan, which is why the bars were
         * either full or empty and never followed the device.
         *
         * Only on an idle link: RX is gated on !cmdInFlight, so a HostCmd
         * issued in the middle of a transfer stops the receive path for the
         * whole command - twice a second, which is exactly the stutter the
         * adaptive tick above is trying to remove. The value shown while busy
         * is the last one measured; it does not change during a download.
         */
        /*
         * Absolute-millisecond cadence, not ticks (2026-11-18).
         *
         * The service tick is 1 ms while frames flow, 4 ms when idle and 20 ms
         * after the idle backoff introduced with fix12, so "500 ticks" stopped
         * meaning 2 s and started meaning 2-10 s depending on load. The poll is
         * now scheduled on the absolute clock and its interval is the tune key
         * `rssi_ms` (0 = no poll at all). That key is the single variable of
         * the 6-2 experiment: the RSSI command is the only periodic HostCmd
         * left on an associated link, so if RX submission shares a resource
         * with the command path, removing this traffic is what moves the first
         * stall.
         */
        fSoftc.rssiTicks++;
        if (fSoftc.rssiPeriodMs != 0 && fSoftc.assocAid != 0 &&
            (mwAbsMs() - fSoftc.rssiLastMs) >= (UInt64)fSoftc.rssiPeriodMs) {
            fSoftc.rssiLastMs = mwAbsMs();
            if (fSoftc.rxIdleTicks > 25)
                mwRefreshRssi();
        }
        /*
         * Chunked ITCM scan (memscan=1): one chunk per tick while the link is
         * quiet. Outside the RSSI block on purpose - its pacing is the absolute
         * clock, not the poll interval.
         */
        mwMemScanTick();
        /*
         * PSM probe: one host-memory read per tick, no device access.
         *
         * The COOKIE is what the firmware writes when it dozes; anything other
         * than FW_AWAKE_COOKIE means "asleep right now". Two counters, because
         * the ratio is the answer: a link that is asleep for most ticks cannot
         * carry a bulk transfer however good the PHY negotiation was, and it
         * explains high RTT. Diagnostic only - nothing here changes state.
         */
        if (fSoftc.sleepCookie != NULL && fSoftc.assocAid != 0) {
            if (mwFwAsleep()) {
                fSoftc.psAsleepTicks++;
                if (fSoftc.psAsleepTicks == 1 && fSoftc.psAsleepLogs < 4) {
                    fSoftc.psAsleepLogs++;
                    MWLOG("psm: firmware reported asleep (cookie=0x%08x); "
                          "sampling per tick from now on",
                          fSoftc.sleepCookie
                            ? *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy()
                            : 0);
                }
            } else {
                fSoftc.psAwakeTicks++;
            }
        }
        /*
         * Stalled 4-way handshake.
         *
         * When the AP never sends msg3 the port stays shut, and this driver used
         * to keep that association indefinitely: the UI said "connected", the
         * interface had no address, and nothing ever retried - measured
         * 2026-11-05 (assoc.status=0, wpa.msg1=2, wpa.msg3=0, port.open=0), which
         * is what "now no AP connects at all" looks like from the outside.
         *
         * Once a WPA handshake has been stuck for MW8897_WPA_STALL_MS, drop the
         * association ourselves so the join/scan cycle (and airportd) can move
         * on. Bounded to three episodes per association, and only when no
         * command is in flight and the chip gate is free.
         */
        if (fSoftc.assocAid != 0 && fSoftc.assocDoneMs != 0 &&
            !fSoftc.cmdInFlight && mwWpaActive() &&
            fSoftc.ic.ic_bss != NULL && !fSoftc.ic.ic_bss->ni_port_valid) {
            const UInt64 nows = mwAbsMs();
            if (nows >= fSoftc.assocDoneMs &&
                (nows - fSoftc.assocDoneMs) >= MW8897_WPA_STALL_MS) {
                if (fSoftc.wpaStall < 3) {
                    fSoftc.wpaStall++;
                    /*
                     * Loop breaker (2026-11-08): an association whose whole
                     * lifetime delivered zero frames is not a key problem - the
                     * AP's msg1 never reached us. Count those, and once the AP
                     * has failed this way MW8897_RXDEAD_ASSOC_MAX times in a row,
                     * stop re-joining for MW8897_JOIN_HOLD_MS instead of
                     * thrashing it every 4 s. A single received frame resets the
                     * streak (see the RX progress branch).
                     */
                    if (fSoftc.rxFrames == fSoftc.rxFramesAtAssoc) {
                        fSoftc.rxDeadAssocs++;
                        if (fSoftc.rxDeadAssocs >= MW8897_RXDEAD_ASSOC_MAX &&
                            fSoftc.joinHoldUntil == 0) {
                            fSoftc.joinHoldUntil = mwAbsMs() + MW8897_JOIN_HOLD_MS;
                            MWLOG("link: %u associations in a row received nothing - "
                                  "pausing the re-join for %u s so the AP can drop "
                                  "its stale station entry",
                                  (unsigned)fSoftc.rxDeadAssocs,
                                  (unsigned)(MW8897_JOIN_HOLD_MS / 1000));
                            mwTrace("rejoin hold");
                        }
                    } else {
                        fSoftc.rxDeadAssocs = 0;
                    }
                    /*
                     * Line up the PSK-file key for the retry before dropping the
                     * association: the system PMK is what just failed, and the
                     * file is the only other key source (2026-11-06).
                     */
                    mwWpaRetryWithFileKey();
                    if (fSoftc.wpaStallLogs < 4) {
                        fSoftc.wpaStallLogs++;
                        MWLOG("wpa: port still closed %u ms after association - the "
                              "handshake is stuck; deauth so the join can retry",
                              (unsigned)MW8897_WPA_STALL_MS);
                        mwTrace("wpa stall: deauth");
                    }
                    const UInt32 sg = mwChipTake(&fSoftc, MW_GATE_PROBE, 3000,
                                                 "wpa-stall");
                    if (sg != 0) {
                        (void)mwDeauthCurrent();
                        mwChipPut(&fSoftc, sg);
                    }
                }
                /* The next association sets a fresh deadline. */
                fSoftc.assocDoneMs = nows;
            }
        }
        /*
         * Recover from radioDegraded without a reboot (2026-11-06).
         *
         * The latch exists so a wedged chip cannot block the boot, and it works
         * - but it is otherwise permanent: hwRead/hwWrite go inert and the only
         * way back is a restart. Three command timeouts in a row were enough to
         * reach it (measured 11:59: a PS hint, the association, and another hint),
         * after which `join-thread: refused (... degraded=1)` meant no AP could
         * be joined at all until the machine was rebooted.
         *
         * The firmware's own ready register is read directly here, on purpose:
         * hwRead() is inert while degraded. If it still reports READY the chip
         * is alive and only our command channel lost sync, so the latch is
         * cleared and the counters are reset. Bounded to three recoveries per
         * boot; if the register does not read READY, nothing is touched.
         */
        /*
         * Keep probing - the cap of three recoveries per boot made the latch
         * permanent for the rest of a long session (2026-11-06: `join-thread:
         * refused (... degraded=1)` for half an hour, which is what "switching to
         * another AP fails immediately" looks like). The probe is one register
         * read every ~5 s and changes nothing when the firmware is really gone,
         * so there is no reason to stop trying; degradedRecoveries is now only a
         * counter for the log.
         */
        if (fSoftc.radioDegraded && fSoftc.regs != NULL && !fSoftc.cmdInFlight) {
            if (++fSoftc.degradedTicks >= 1250) {
                fSoftc.degradedTicks = 0;
                const UInt32 fws2 = fSoftc.regs[MW8897_SCRATCH_3 / 4];
                if (fws2 == MW8897_FIRMWARE_READY) {
                    fSoftc.degradedRecoveries++;
                    fSoftc.radioDegraded = false;
                    fSoftc.cmdTimeouts = 0;
                    fSoftc.scanDone = true;
                    MWLOG("fw: SCRATCH_3 reads READY while degraded - clearing the "
                          "latch (#%u), radio usable again",
                          (unsigned)fSoftc.degradedRecoveries);
                    mwTrace("recovered from degraded");
                }
            }
        }
        /*
         * TX completion and ring recovery.
         *
         * mwifiex collects the firmware's TX read pointer from its interrupt
         * handler (mwifiex_pcie_send_data_complete, pcie.c:1312) and stops the
         * queue when the ring is full. This HAL has no interrupt handler on
         * this path, so the service loop is the collector: one register read
         * per tick, then whatever the advance made possible.
         *
         * The stall test is deliberately non-latching. The old code set
         * txStalled for the rest of the boot after 8 missing read-pointer
         * moves, which turned a transient firmware hiccup into "TX is dead
         * until reboot" (measured 2026-11-01 02:34). Here the flag only
         * reports the current state and clears itself as soon as the ring
         * moves, and a frozen ring cannot overrun anything anyway: hwTxSend
         * refuses frames once all 32 slots are owned by the chip.
         */
        if (fSoftc.txRing != NULL && !fSoftc.radioDegraded && !fSoftc.cmdInFlight) {
            const UInt32 rdBefore = fSoftc.txRd;
            mwTxReclaim();
            if (fSoftc.txRd != rdBefore) {
                fSoftc.txStallTicks = 0;
                if (fSoftc.txStalled) {
                    fSoftc.txStalled = false;
                    mwTrace("tx ring moving again");
                }
                if (fSoftc.txPending) {
                    /*
                     * A burst stopped because the ring was full. Slots are free
                     * again, so run the output task once more - through the
                     * same gate if_start uses, never inline: mwStartTask packs
                     * frames through net80211's encap, which belongs to the
                     * workloop/gate context.
                     *
                     * The flag is cleared BEFORE the call so a fresh "full ring
                     * again" raised by that run survives; if the gate is busy
                     * nothing ran and the flag goes back for the next tick.
                     */
                    IOCommandGate *gate = getMainCommandGate();
                    if (gate != NULL) {
                        fSoftc.txPending = 0;
                        if (gate->attemptAction(&ItlMw8897::mwStartThunk, this,
                                                NULL, NULL, NULL) != kIOReturnSuccess)
                            fSoftc.txPending = 1;
                    }
                }
            } else if (!mwTxBdEmpty(fSoftc.txRd)) {
                if (++fSoftc.txStallTicks >= 250) {
                    fSoftc.txStallTicks = 0;
                    if (!fSoftc.txStalled) {
                        fSoftc.txStalled = true;
                        if (fSoftc.txStallLogs < 8) {
                            fSoftc.txStallLogs++;
                            MWLOG("tx: read pointer frozen with frames outstanding "
                                  "(rd=0x%08x wr=0x%08x sent=%u)",
                                  fSoftc.txRd, fSoftc.txWr,
                                  (unsigned)fSoftc.txSent);
                        }
                        /*
                         * Safety net for the conditional wake above.
                         *
                         * The DNLD_RDY doorbell is now written without the
                         * 200 us settle that used to precede it. If the firmware
                         * was dozing and the cookie did not say so, the frames
                         * sit in the ring until this tick notices the read
                         * pointer has not moved for a second. Re-ringing the
                         * same doorbell is idempotent (mwifiex does exactly this
                         * when it re-sends DNLD_RDY for a full ring,
                         * pcie.c:1510-1515) and bounded per boot, so a firmware
                         * that has genuinely stopped cannot make this spin.
                         */
                        if (fSoftc.txStallKicks < 8) {
                            fSoftc.txStallKicks++;
                            hwWrite(MW8897_CPU_INT_EVENT, 0x1);
                            MWLOG("tx: re-rang DNLD_RDY for the frozen ring (%u/8)",
                                  (unsigned)fSoftc.txStallKicks);
                        }
                    }
                }
            } else {
                fSoftc.txStallTicks = 0;
            }
        }
        /*
         * RX stall watchdog (500 ms at 4 ms).
         *
         * Measured 2026-10-31: with a 5 s window the link "works" but only at
         * about 1 Mbps (120 KB/s vs 1.7 MB/s on the same AP through the USB
         * adapter): the firmware stops writing the RX ring for a few hundred
         * milliseconds at a time, TCP backs off during the gap, and the 5 s
         * recovery arrived far too late to matter. 125 ticks is short enough
         * that a stalled burst is resumed before the sender's retransmit timer
         * fires, and the TX-delta test keeps an idle link (static write
         * pointer, no traffic) from triggering it at all.
         */
        if (fSoftc.assocAid != 0 && fSoftc.enabled && !fSoftc.cmdInFlight) {
            if (fSoftc.rxWr != fSoftc.rxWrLast) {
                fSoftc.rxWrLast = fSoftc.rxWr;
                fSoftc.rxProgressAbsMs = mwAbsMs();
                fSoftc.txAtRxProgress = fSoftc.txSent;
                fSoftc.rxFramesAtProgress = fSoftc.rxFrames;
                fSoftc.rxDeadAssocs = 0;
                fSoftc.rxStallTicks = 0;
                fSoftc.rxStallStreak = 0;
                fSoftc.rxTxAtStall = fSoftc.txSent;
            } else if (++fSoftc.rxStallTicks >= 125) {
                /*
                 * Only act when frames are actually pending: a single TX
                 * (mDNS/ARP) on an otherwise idle link must not be read as a
                 * stall.
                 */
                /*
                 * Eight frames, not one.
                 *
                 * The threshold used to be "more than one frame since the RX
                 * pointer last moved", which an idle link reaches with two mDNS
                 * or ARP retries and no reply - measured this boot: nudges=32,
                 * resyncs=14 and one escalation on a link that was delivering
                 * frames normally the whole time. Every one of those does a
                 * read-modify-write of the read pointer while the firmware may
                 * be mid-write. A real stall has a burst behind it, so require
                 * one.
                 */
                if (fSoftc.txSent > fSoftc.rxTxAtStall + 8 &&
                    fSoftc.rxResyncs < 600) {
                    /*
                     * Two levels. The cheap one only republishes the read
                     * pointer, which cannot corrupt descriptors the firmware
                     * currently owns; the full re-arm rewrites all 32 and is
                     * reserved for a stall that survives it. MAC_CONTROL is the
                     * last resort.
                     */
                    fSoftc.rxStallStreak++;
                    if (!fSoftc.rxAuto) {
                        /* rxauto=0: capture the pristine stall, touch nothing. */
                        fSoftc.rxHeld++;
                    } else if (fSoftc.rxStallStreak >= 6) {
                        mwRxEscalate();
                    } else if (fSoftc.rxStallStreak % 2 == 1) {
                        mwRxNudge();
                    } else {
                        mwRxResync();
                    }
                } else {
                    fSoftc.rxStallTicks = 0;      /* idle link, nothing pending */
                    fSoftc.rxTxAtStall = fSoftc.txSent;
                }
            }
        }
        /*
         * Data-path loss watchdog (2026-11-07).
         *
         * The RX ring stopping while the command channel keeps answering is the
         * failure this driver has hit most often (2026-10-31 21:40 / 23:47,
         * 2026-11-06 16:50, 2026-11-07 12:10). Nothing in the stack notices it
         * on its own:
         *
         *  - the firmware sends no link-loss event for it (mw8897.link.lost was
         *    still 0 in the 12:10 capture, taken with the ring dead for good);
         *  - net80211 cannot notice either, because MAC_CONTROL puts the chip in
         *    Ethernet-II mode, so the driver hands net80211 no beacons at all -
         *    its inactivity timer has nothing to time;
         *  - the RX stall watchdog above only re-arms the ring; when the firmware
         *    has stopped producing frames there is nothing to re-arm.
         *
         * mac80211 covers exactly this hole with beacon loss and then a
         * disconnect/reconnect. The equivalent here is the link-rebuild path that
         * already exists for the firmware's own loss event (mwHandleLinkLost):
         * drop the association, clear the keys, come down to S_SCAN and let the
         * join path - which deauthenticates first and associates from an
         * unassociated state, the only state this firmware scans in - bring the
         * data path back. Measured behaviour of that path: every network switch
         * since 2026-11-06 ends in a working association, so it is the one
         * recovery this chip is known to accept.
         *
         * Conditions, all of them necessary:
         *  - the frozen write pointer is measured on the absolute clock, so a
         *    stalled service loop cannot stall the watchdog as well;
         *  - the freeze must happen during traffic: "frames going out, nothing
         *    coming in" is the signature, and a genuinely idle link (no traffic
         *    in either direction) must never be rebuilt. That is a two-step
         *    test - frozen for 20 s opens a 5 s probe window, and only a burst
         *    of at least 32 frames inside that window counts (an idle station
         *    sends a handful of mDNS/ARP frames in minutes, and anything the
         *    user would call "using the network" is two orders of magnitude
         *    above it; an upload receives ACKs, so its RX counter moves);
         *  - no command, join or association is in flight, so the rebuild never
         *    interrupts work that is already using the chip;
         *  - at most MW8897_DATA_LOST_MAX rebuilds per boot with
         *    MW8897_DATA_LOST_QUIET_MS between them. A firmware degraded past
         *    recovery (the resp=7 / number_of_sets=251 state of 2026-11-06)
         *    must not turn this into a deauth/join loop on a link the owner may
         *    be using for SSH; after the budget it is back to "reboot needed".
         */
        /*
         * The probe window must not outlive the block being skipped (fix14,
         * 2026-11-19).
         *
         * Measured on the fix13 boot: three declarations in 108 minutes, each
         * printed with a *short* freeze - `RX frozen 587 ms`, `RX frozen 28 ms`
         * and `RX frozen 181 ms` - although every criterion below requires at
         * least MW8897_DATA_LOST_MS (20 s). The mechanism:
         *
         *   - the window is opened only while RX has been frozen for >= 20 s;
         *   - it is cleared by `if (!frozen) dataLostProbeMs = 0;`, which lives
         *     *inside* this block;
         *   - this whole block is skipped while a command, a join or an
         *     association is pending, so the one tick where RX moved and
         *     `frozen` was false can be missed entirely. On re-entry RX had
         *     already stopped again 0.5 s earlier, `frozen` was true, the stale
         *     timestamp survived, `nowd - dataLostProbeMs >= 5000` was true at
         *     once, and `burst` had accumulated over the whole skipped interval
         *     (41-86 submissions per minute) - hence a declaration at 28 ms of
         *     freeze.
         *
         * Reset from OUTSIDE the gate, and require a fresh 20 s freeze at the
         * moment of firing (below). Both are needed: the reset alone cannot
         * cover a tick that is skipped, and the fresh-freeze test alone would
         * still let the burst counter drift.
         */
        {
            const bool dlEligible =
                fSoftc.assocAid != 0 && fSoftc.enabled && !fSoftc.radioDegraded &&
                !fSoftc.cmdInFlight && !fSoftc.joinPending && !fSoftc.assocPending &&
                fSoftc.dataLostCount < MW8897_DATA_LOST_MAX;
            if (!dlEligible)
                fSoftc.dataLostProbeMs = 0;
        }
        if (fSoftc.assocAid != 0 && fSoftc.enabled && !fSoftc.radioDegraded &&
            !fSoftc.cmdInFlight && !fSoftc.joinPending && !fSoftc.assocPending &&
            fSoftc.dataLostCount < MW8897_DATA_LOST_MAX) {
            const UInt64 nowd = mwAbsMs();
            /*
             * 60 s traffic snapshots. Both the "died mid-traffic" and the
             * "long dead" tests are expressed as rates over this window, so an
             * idle-but-healthy link (a couple of mDNS/ARP frames a minute) never
             * qualifies, while anything the user would call "using the network"
             * does.
             */
            if (fSoftc.slowSampleMs == 0 ||
                (nowd >= fSoftc.slowSampleMs &&
                 (nowd - fSoftc.slowSampleMs) >= 60000u)) {
                fSoftc.slowSampleMs   = nowd;
                fSoftc.slowRxFrames   = fSoftc.rxFrames;
                fSoftc.slowTxSent     = fSoftc.txSent;
            }
            const UInt32 txLastMin = fSoftc.txSent - fSoftc.slowTxSent;
            /* Frames that arrived between the last snapshot and the moment RX
             * stopped - i.e. was this link carrying traffic when it died? */
            const UInt32 rxBeforeFreeze =
                (fSoftc.rxFramesAtProgress >= fSoftc.slowRxFrames)
                    ? (fSoftc.rxFramesAtProgress - fSoftc.slowRxFrames) : 0;

            const bool frozen = (fSoftc.rxProgressAbsMs != 0) &&
                                (nowd >= fSoftc.rxProgressAbsMs);
            const UInt64 frozenMs = frozen ? (nowd - fSoftc.rxProgressAbsMs) : 0;
            const bool quiet = (fSoftc.dataLostAtMs == 0) ||
                               ((nowd >= fSoftc.dataLostAtMs) &&
                                ((nowd - fSoftc.dataLostAtMs) >= MW8897_DATA_LOST_QUIET_MS));

            if (!frozen)
                fSoftc.dataLostProbeMs = 0;   /* RX moved: no window open */

            const char *reason = NULL;
            bool slowReason = false;
            if (frozen && frozenMs >= MW8897_DATA_LOST_MS && fSoftc.dataLostProbeMs == 0) {
                /* Phase A: start measuring the submission rate. */
                fSoftc.dataLostProbeMs = nowd;
                fSoftc.dataLostProbeTx = fSoftc.txSent;
            }
            /*
             * `frozenMs >= MW8897_DATA_LOST_MS` is the fix14 guard: the window
             * may only be judged while the freeze that opened it is still the
             * current one. Without it a stale timestamp plus a drift-free burst
             * counter produced a declaration at 28 ms of freeze.
             */
            /*
             * fix15 (2026-11-19 23:26): the window must belong to the CURRENT
             * freeze.
             *
             * fix14 added the `frozenMs >= 20 s` test and that removed the
             * 28 ms/181 ms/587 ms declarations, but the very next reverse-control
             * boot still declared loss with `RX frozen 20007 ms` - arithmetically
             * impossible for a legitimate window, because the window can only
             * open once the freeze has lasted 20 s and it must then be watched
             * for another 5 s (so >= ~25 s of freeze). What happened instead:
             * the window was still the one opened during an EARLIER freeze
             * (cleared only on a tick where the block runs AND `frozen` is
             * false, and that single tick had been skipped by the
             * cmd/join/assoc gate), so on the new freeze the age test passed
             * immediately and `burst` counted submissions accumulated across
             * the whole stale interval.
             *
             * The invariant is therefore: the window's timestamp can never
             * precede the start of the current freeze. `rxProgressAbsMs` is
             * exactly that start, so requiring
             * `dataLostProbeMs >= rxProgressAbsMs` rejects every stale window in
             * one comparison, without moving the progress bookkeeping out of
             * its existing block.
             */
            if (frozen && frozenMs >= MW8897_DATA_LOST_MS &&
                fSoftc.dataLostProbeMs != 0 &&
                fSoftc.dataLostProbeMs >= fSoftc.rxProgressAbsMs &&
                (nowd - fSoftc.dataLostProbeMs) >= MW8897_DATA_LOST_PROBE_MS) {
                const UInt32 burst = fSoftc.txSent - fSoftc.dataLostProbeTx;
                if (burst >= MW8897_DATA_LOST_PROBE_TX) {
                    reason = "bulk transfer died";
                } else {
                    /* Idle, not dead at this rate: slide the window. */
                    fSoftc.dataLostProbeMs = nowd;
                    fSoftc.dataLostProbeTx = fSoftc.txSent;
                }
            }
            if (reason == NULL && frozen && frozenMs >= MW8897_DATA_LOST_MID_MS &&
                rxBeforeFreeze >= MW8897_DATA_LOST_MID_RX &&
                txLastMin >= MW8897_DATA_LOST_MID_TX) {
                reason = "traffic stopped";
            }
            if (reason == NULL && frozen && frozenMs >= MW8897_DATA_LOST_SLOW_MS &&
                txLastMin >= MW8897_DATA_LOST_SLOW_TX && !fSoftc.dataLostSlowDone) {
                reason = "long dead link";
                slowReason = true;
            }
            /*
             * Last resort (2026-11-08 20:22): six minutes of silence with any
             * submission at all, once per boot. See MW8897_DATA_LOST_IDLE_MS -
             * measured on the 80 MHz boot, where the link was dead for minutes
             * while the host only managed ~5 submissions a minute and every rate
             * test above stayed quiet.
             */
            if (reason == NULL && frozen && frozenMs >= MW8897_DATA_LOST_IDLE_MS &&
                txLastMin >= 1 && !fSoftc.dataLostIdleDone) {
                reason = "RX silent (last resort)";
                fSoftc.dataLostIdleDone = 1;
            }

            if (reason != NULL && quiet) {
                fSoftc.dataLostCount++;
                fSoftc.dataLostAtMs = nowd;
                fSoftc.dataLostProbeMs = 0;
                if (slowReason)
                    fSoftc.dataLostSlowDone = 1;
                MWLOG("link: %s (RX frozen %u ms, %u frames in, %u out/min, "
                      "wr=0x%x rd=0x%x cmd.timeouts=%u) - rebuilding the link (#%u/%u)",
                      reason, (unsigned)frozenMs, (unsigned)rxBeforeFreeze,
                      (unsigned)txLastMin, fSoftc.rxWr, fSoftc.rxRd,
                      (unsigned)fSoftc.cmdTimeouts,
                      (unsigned)fSoftc.dataLostCount,
                      (unsigned)MW8897_DATA_LOST_MAX);
                mwTrace("data link lost: rebuild");
                /*
                 * Before anything rebuilds: the chip state as it was found.
                 * mwFreezeCapture() now does the 0x0086 probe, the ASPM
                 * survey, the ITCM capture and the 0xCF4 dump in that order,
                 * so there is exactly one place that decides what a capture is.
                 */
                mwFreezeCapture(reason);
                mwHandleLinkLost();
                /*
                 * Escalate to a firmware restart when rebuilding the link did
                 * not bring RX back (2026-11-11, "solution 1").
                 *
                 * The 30 s latch further down cannot cover this case: its
                 * condition is txSent > txAtStallStart, and mwHandleLinkLost()
                 * has just set the link DOWN, after which hwTxSend() stops
                 * submitting - measured 13:52 (tx frozen the moment the ladder
                 * declared) and 17:28-19:05, where eight latches in a row all
                 * logged "radio restart disabled" on a chip that never came
                 * back. So the ladder is the only place that sees this wedge,
                 * and the rule is: the same frozen rxWr at a *second* declared
                 * loss means the previous rebuild did nothing.
                 *
                 * The restart runs on its own thread: mwRadioRestart() waits
                 * for the service thread to exit, and this is the service
                 * thread.
                 */
                if (fSoftc.restartEnabled && !fSoftc.restartPending &&
                    fSoftc.restarts < MW8897_MAX_RESTARTS) {
                    if (fSoftc.dataLostRxWrValid != 0 &&
                        fSoftc.rxWr == fSoftc.dataLostRxWr) {
                        fSoftc.dataLostEscalations++;
                        MWLOG("link: RX still at 0x%x after the previous rebuild - "
                              "escalating (#%u)", fSoftc.rxWr,
                              (unsigned)fSoftc.dataLostEscalations);
                        mwTrace("escalate: fw restart");
                        mwStartRestart(MW_RST_TRIG_DATALOSS,
                                       "RX still frozen after the rebuild");
                    }
                    fSoftc.dataLostRxWr = fSoftc.rxWr;
                    fSoftc.dataLostRxWrValid = 1;
                }
            }
        }
        /*
         * Refresh the ioreg counters every ~2 s. Without this they only move
         * when a switch/EAPOL event fires, so a link that went quiet after boot
         * still showed the boot-time numbers - which is exactly the measurement
         * that was missing on 2026-10-30. 500 ticks at 4 ms; the property
         * writes are cheap and this thread is not on the packet path.
         */
        if (++fSoftc.statusTicks >= 500) {
            fSoftc.statusTicks = 0;
            mwPublishStatus();
        }
        /*
         * Pointer history for the freeze snapshot: one sample every ~250 ms.
         * 64 samples cover the ~16 s before a freeze, which is the window in
         * which the ring write pointer stops moving.
         */
        if (++fSoftc.frzSampleTicks >= 63) {
            fSoftc.frzSampleTicks = 0;
            mwFreezeSample();
        }
        /*
         * Firmware liveness, once a second.
         *
         * SCRATCH_3 carries FIRMWARE_READY_PCIE while the firmware is alive. A
         * PCIe power transition can leave the function without it - the case
         * behind "on battery it cannot connect to any AP": the driver still
         * thought radioUp was true, so enable() did nothing and every scan and
         * association silently went nowhere.
         *
         * Detection only; the recovery knob stays mw8897.restart. One log line
         * per episode, plus mw8897.fw.dead for the count.
         */
        if (fSoftc.radioUp && fSoftc.dev != NULL) {
            if (++fSoftc.fwCheckTicks >= 1000) {
                fSoftc.fwCheckTicks = 0;
                const UInt32 fws = hwRead(MW8897_SCRATCH_3);
                if (fws != MW8897_FIRMWARE_READY && fws != 0xffffffffu) {
                    fSoftc.fwDeadCount++;
                    if (fSoftc.fwDeadLogs < 4) {
                        fSoftc.fwDeadLogs++;
                        MWLOG("fw: SCRATCH_3=0x%08x is not READY - the chip lost "
                              "its firmware (power transition?); scans and joins "
                              "cannot work until it is restarted",
                              fws);
                        mwTrace("fw lost");
                    }
                }
            }
        }
        /*
         * Radio-restart watchdog.
         *
         * Measured 2026-10-31 23:47 (iQOO): TX still left the interface but
         * rx.wr had not moved for minutes, the gateway stopped answering ARP,
         * a scan returned only the associated BSS and a forced re-association
         * left the port closed. Only a reboot brought it back, so after 30 s of
         * "frames going out, nothing coming in" the boot-time bring-up is rerun
         * on its own thread (mwRadioRestart). Bounded to MW8897_MAX_RESTARTS.
         */
        fSoftc.msNow += (fSoftc.rxIdleTicks > 25) ? MW8897_RX_IDLE_TICK_MS : 1;
        if (fSoftc.rxWr != fSoftc.rxWrLast2) {
            fSoftc.rxWrLast2 = fSoftc.rxWr;
            fSoftc.rxProgressMs = fSoftc.msNow;
            fSoftc.txAtStallStart = fSoftc.txSent;
            fSoftc.rxDeadS = 0;
        }
        if (fSoftc.assocAid != 0 && fSoftc.enabled && !fSoftc.restartPending &&
            fSoftc.restarts < MW8897_MAX_RESTARTS &&
            (fSoftc.msNow - fSoftc.rxProgressMs) > 30000 &&
            fSoftc.txSent > fSoftc.txAtStallStart) {
            /*
             * Detection is always on, recovery is opt-in.
             *
             * Measured 2026-11-01 00:1x twice: after the wedge the restart ran
             * (bus reset, then the boot bring-up) and failed in under a second -
             * the firmware refuses to be re-initialised once it has stopped, so
             * the attempt only closed the port and made things worse. The log
             * line and the counter are what is genuinely useful; the recovery
             * stays behind mw8897.restart=1 for when this chip is understood
             * better. Until then a reboot is the fix.
             */
            if (fSoftc.rxDeadS++ == 0) {
                MWLOG("rx: wedged for 30 s (rx.wr=0x%x tx=%u) - reboot needed; "
                      "radio restart %s", fSoftc.rxWr, (unsigned)fSoftc.txSent,
                      fSoftc.restartEnabled ? "attempting"
                                            : "disabled (mw8897.restart=1 enables it)");
                /*
                 * Inside the latch, not outside it. Measured 2026-11-01 02:5x:
                 * with mwTrace() on the line below, one idle link filled the
                 * whole 16-entry ioreg trace ring with "rx wedged" within
                 * seconds - the ring is the driver's primary diagnostic, and a
                 * marker that repeats every service tick destroys it. One
                 * entry per stall is enough; mw8897.rx/* keeps the totals.
                 */
                mwTrace("rx wedged");
            }
            mwStartRestart(MW_RST_TRIG_WATCHDOG, "rx wedged 30 s, TX still going");
        }
        /*
         * Upstream's other two reset triggers (2026-11-20), same opt-in.
         *
         * mwifiex resets the card on a command timeout (cmdevt.c:935
         * mwifiex_cmd_timeout_func calls if_ops.card_reset) and on a failed
         * firmware wakeup (init.c:51 wakeup_timer_fn). This driver only fed the
         * first into radioDegraded, and radioDegraded stops every chip access -
         * a state it can never leave on its own, which is strictly worse than
         * upstream, where the reset at least gets attempted.
         *
         * Guarded on resetMode != 4 for the timeout case: with no hardware
         * reset there is nothing that could revive a dead command channel, and
         * the pipeline would just log three failures.
         */
        if (fSoftc.restartEnabled && !fSoftc.restartPending &&
            fSoftc.restarts < MW8897_MAX_RESTARTS) {
            if (fSoftc.radioDegraded && fSoftc.resetMode != 4) {
                mwStartRestart(MW_RST_TRIG_CMD_TIMEOUT,
                               "command channel degraded (3 timeouts)");
            } else if (fSoftc.wakeFails >= MW8897_WAKE_FAIL_RESET) {
                mwStartRestart(MW_RST_TRIG_WAKE,
                               "firmware stopped answering wakeups");
            }
        }
        /*
         * Chip-gate watchdog (task 3).
         *
         * Runs on an absolute clock, not on msNow: msNow only advances in this
         * very loop, so the old version could never fire when the thread that
         * wedged the gate was also the thing keeping this loop from running.
         * mwChipTake() does the same check from a waiting thread, which covers
         * a dead service thread; this one covers a wedged service thread
         * itself.
         */
        if (fSoftc.chipGate != 0 &&
            (mwAbsMs() - fSoftc.gateSinceAbs) > MW8897_GATE_TIMEOUT_MS) {
            const UInt32 cur = fSoftc.chipGate;
            MWLOG("gate: %s held it for >30 s, force releasing",
                  mwGateName(fSoftc.gateOwner));
            if (OSCompareAndSwap(cur, 0, (volatile UInt32 *)&fSoftc.chipGate)) {
                fSoftc.chipBusy = 0;
                fSoftc.gateForceReleases++;
                mwGateResetScanState(&fSoftc);
                mwTrace("gate force release");
            }
        }
        /* Busy link: 1 ms. Idle link (>~100 ms without frames): the old 4 ms. */
        IOSleep(fSoftc.rxIdleTicks > 25 ? MW8897_RX_IDLE_TICK_MS : 1);
    }

    MWLOG("service: thread exiting (rxFrames=%u fed=%u drop=%u group=%u ucast=%u other=%u)",
          fSoftc.rxFrames, fSoftc.rxFed, fSoftc.rxDrop,
          fSoftc.rxGroup, fSoftc.rxUcast, fSoftc.rxOther);

    /*
     * Last action: tell detach() it may free DMA. Nothing below this line may
     * touch a ring or a register.
     */
    fSoftc.serviceExited = true;
}

bool
ItlMw8897::hwStartServiceThread()
{
    if (fSoftc.serviceThread != NULL)
        return true;

    fSoftc.serviceStop = false;
    fSoftc.serviceExited = false;
    thread_t th = NULL;
    const kern_return_t kr =
        kernel_thread_start(&ItlMw8897::hwServiceThreadEntry, this, &th);
    if (kr != KERN_SUCCESS || th == NULL) {
        MWLOG("service: kernel_thread_start failed 0x%x", kr);
        return false;
    }
    fSoftc.serviceThread = th;
    thread_deallocate(th);
    return true;
}

bool
ItlMw8897::hwStopServiceThread()
{
    if (fSoftc.serviceThread == NULL)
        return true;

    fSoftc.serviceStop = true;

    /*
     * Wait for the thread to say it left, not for a fixed delay.
     *
     * The old version slept 100 ms and then NULLed the handle. The loop checks
     * serviceStop only at the top, and one iteration can be parked inside
     * hwRxDeliver() -> if_input() -> DLIL, which this file's own comments say
     * may sleep. detach() then released the DMA rings while the thread was
     * still inside them; the resulting call on a freed IOBufferMemoryDescriptor
     * (vtable NULL, `callq *0x28(%rax)`) panicked at CR2=0x28 on 2026-10-30
     * 20:00 in hwTxSend, reached from mwWpaHandleEapol.
     *
     * On timeout the caller must leak rather than free - the same trade-off
     * detach() already documents for the scan thread.
     */
    bool exited = false;
    for (UInt32 waited = 0; waited < 5000; waited += MW8897_RX_TICK_MS) {
        if (fSoftc.serviceExited) {
            exited = true;
            break;
        }
        IOSleep(MW8897_RX_TICK_MS);
    }
    if (!exited)
        MWLOG("service: did not exit in 5 s, caller must not free DMA");

    fSoftc.serviceThread = NULL;
    return exited;
}

/* ------------------------------------------------------------------ */
/* stage C1c: refresh ic_tree on a plain scan request                  */
/* ------------------------------------------------------------------ */

void
ItlMw8897::hwRefreshThreadEntry(void *param, wait_result_t code)
{
    (void)code;
    ItlMw8897 *self = (ItlMw8897 *)param;
    if (self)
        self->hwRefreshTask();
}

/*
 * One firmware scan, off the caller's thread, WITHOUT the end-of-scan handling.
 *
 * hwScan() already does everything needed: it issues HostCmd_CMD_802_11_SCAN,
 * parses the BSS descriptors, feeds them to net80211 as beacons (mwFeedBeacon),
 * sets ASCAN so setSCANCACHE_CLEAR keeps the nodes, and leaves ic_state at
 * S_SCAN. What it deliberately does not do is ieee80211_end_scan(), and neither
 * do we: that is what makes net80211 pick a BSS and start a join, which is the
 * *join* path's job (hwJoinTask), not a plain scan's.
 */
void
ItlMw8897::hwRefreshTask()
{
    /*
     * A join or an association outranks a refresh (task 2). hwStartRefreshThread()
     * already refuses to queue one while either is pending, but a request can
     * arrive between that check and this thread reaching the gate, so it is
     * re-checked here - before the firmware scan is issued, which is the point
     * where "release the gate" is still free of consequences.
     */
    if (fSoftc.joinPending || fSoftc.assocPending) {
        MWLOG("refresh: aborted, a join/association is waiting for the chip");
        fSoftc.refreshPending = 0;
        return;
    }
    const UInt32 gate = mwChipTake(&fSoftc, MW_GATE_REFRESH, 0, "refresh");
    if (gate == 0) {
        MWLOG("refresh: chip busy, scan dropped");
        fSoftc.refreshPending = 0;
        return;
    }
    /*
     * Re-check AFTER taking the gate (2026-11-06 11:50).
     *
     * The check above happens before the gate is taken, and the measured window
     * between "refresh holds the gate" and "join arrives" was 0.3 s - the join
     * then called end_scan, the association thread waited for the gate, and the
     * scan behind it timed out after 15 s, so `assoc gave up after 15000 ms
     * (held by refresh)` and the request was dropped. That is every association
     * failing while a refresh was queued.
     *
     * A refresh is only the network list. A connect in progress - a pending
     * join/association, or a configured target we are not associated to - wins.
     */
    if (fSoftc.joinPending || fSoftc.assocPending ||
        (fSoftc.ic.ic_des_esslen != 0 && fSoftc.assocAid == 0)) {
        mwChipPut(&fSoftc, gate);
        fSoftc.refreshPending = 0;
        MWLOG("refresh: yielding to a connect in progress (join=%u assoc=%u des=%u)",
              fSoftc.joinPending, fSoftc.assocPending,
              (unsigned)fSoftc.ic.ic_des_esslen);
        return;
    }
    /*
     * A refresh is the network list, so it must not drop the link: scan with the
     * association up and let hwScan() fall back to a deauthenticate only if the
     * firmware refuses (see the note there).
     */
    /*
     * A refresh scan deauthenticates first, as it always did (2026-11-06 23:04).
     *
     * Keeping the link up during a sweep is what this firmware cannot do: with
     * scanKeepLink set, the 0x0006 command timed out and left the command channel
     * wedged, so the next network switch could not even deauthenticate. The flag
     * is therefore no longer set here; hwRefreshTask() additionally stands down
     * while associated (see hwStartRefreshThread), so a sweep only ever runs on an
     * idle, unassociated radio.
     */
    fSoftc.scanKeepLink = false;
    const bool ok = hwScan(false);
    fSoftc.scanKeepLink = false;
    mwChipPut(&fSoftc, gate);
    fSoftc.refreshPending = 0;
    /*
     * Complete a background scan for net80211 (see the request site in the
     * service loop). end_scan() reads IEEE80211_F_BGSCAN to pick its
     * background branch, so the flag is cleared only after it returns.
     */
    /*
     * Complete every keep-link sweep with end_scan(), not only the ones airportd
     * asked for. hwScan() marked the sweep with F_BGSCAN, and net80211 expects
     * the driver to call end_scan() when such a scan finishes - otherwise the
     * flag stays set and the next sweep looks like it is already in progress.
     * With S_RUN still in place and F_DISABLE_BG_AUTO_CONNECT set, end_scan()
     * takes its background branch: it refreshes the node cache and leaves the
     * association alone.
     */
    if (fSoftc.bgScanPending || (fSoftc.ic.ic_flags & IEEE80211_F_BGSCAN) != 0) {
        const bool wasBgs = fSoftc.bgScanPending != 0;
        fSoftc.bgScanPending = 0;
        ieee80211_end_scan(&fSoftc.ic.ic_ac.ac_if);
        fSoftc.ic.ic_flags &= ~IEEE80211_F_BGSCAN;
        /* Same reason as in hwJoinTask(): end_scan() clears ASCAN, and without
         * it airportd's next setSCANCACHE_CLEAR wipes every AP but ic_bss. */
        fSoftc.ic.ic_flags |= IEEE80211_F_ASCAN;
        MWLOG("refresh: scan done (aps=%u, %u ms, bgreq=%d), end_scan called",
              fSoftc.scanAps, (unsigned)fSoftc.scanLastMs, wasBgs ? 1 : 0);
    }
    MWLOG("refresh: scan %s, ic_tree aps=%u", ok ? "ok" : "failed", fSoftc.scanAps);
}

/*
 * Called from mwNewState() for a target-less scan request, which is reached from
 * airportd's ioctl thread - so it must only *queue* the scan.
 *
 * Throttled two ways: one refresh at a time (refreshPending) and at most one per
 * MW8897_REFRESH_COOLDOWN_TICKS, decremented by the service thread. That keeps
 * airportd's ~10 s scan poll from ever becoming a back-to-back scan loop.
 */
bool
ItlMw8897::hwStartRefreshThread()
{
    /*
     * Allow a refresh ONLY while there is no association.
     *
     * MW8897_SCAN_REFRESH was turned off for two reasons, and neither applies
     * when assocAid == 0:
     *   - a refresh held the chip gate for the ~5 s a firmware scan takes and
     *     starved joins (2026-10-29 19:15);
     *   - a scan issued after S_RUN never completes (the unresolved
     *     post-association HostCmd deadlock).
     * While unassociated the command channel answers normally - that is exactly
     * how the boot scan works - and airportd needs a target-less scan to fill in
     * the Wi-Fi list.
     *
     * Without this the list goes permanently empty once the associated network
     * is forgotten: measured 2026-10-29 22:0x, airportd asked for a plain scan
     * and got `newstate: S_SCAN -> state set, cached ic_tree aps=6
     * (no refresh: ...)`, after which the owner saw no hotspot at all.
     */
    if (!MW8897_SCAN_REFRESH && fSoftc.assocAid != 0)
        return false;       /* see MW8897_SCAN_REFRESH in the header */
    /*
     * tune `scan_refresh=0` (2026-11-18): refuse the refresh thread outright
     * for this boot. It already stands down while associated, but an
     * experiment that wants "zero optional scans" should not depend on that
     * inference - and a refused request leaves the network list alone instead
     * of starting a sweep behind the test traffic.
     */
    if (fSoftc.scanRefreshOff)
        return false;
    /*
     * Never sweep with a station associated (2026-11-06 23:04).
     *
     * Measured with 142bf681: each associated 0x0006 timed out after 15 s and the
     * timeout left the command channel dead - the following DEAUTHENTICATE and
     * even GET_HW_SPEC timed out too (host_int=0, cpu_int=0, SCRATCH_3 READY),
     * while data kept flowing. The user's symptom was exactly that: "switching to
     * another WPA2 AP fails right after boot", because the switch needs that
     * deauthenticate. A refresh is only the network list, so it simply does not
     * run while associated; the cache stays valid (ASCAN is re-armed after every
     * end_scan) and the next join refreshes it as part of the switch.
     */
    if (fSoftc.assocAid != 0)
        return false;
    if (!fSoftc.radioUp || !fSoftc.scanDone || fSoftc.radioDegraded)
        return false;
    if (fSoftc.refreshPending)
        return false;
    /*
     * Rate limit by time, not by ticks.
     *
     * The tick is 1 ms while frames flow and 4 ms when idle, so the old
     * MW8897_REFRESH_COOLDOWN_TICKS=750 meant 0.75 s or 3 s depending on
     * traffic - and a request inside that window was dropped outright, leaving
     * the user staring at a spinner until airportd's next ~10 s poll. Now the
     * request is remembered and served as soon as the 1 s window opens.
     */
    if (fSoftc.lastScanMs != 0) {
        const UInt64 now = mwAbsMs();
        if (now >= fSoftc.lastScanMs && (now - fSoftc.lastScanMs) < 1000) {
            fSoftc.refreshWanted = 1;
            return false;
        }
    }
    /*
     * A join or an association outranks a refresh: both are user-visible and
     * both are what makes the driver useful, while the refresh only fills in the
     * AP list. Measured 2026-10-29 19:15: without this, the refresh thread held
     * the chip gate for the ~5 s a firmware scan takes and every join that
     * arrived in that window was dropped outright
     * (`join-thread: chip busy, request dropped`), which left en4 unassociated
     * and `status: inactive`.
     */
    if (fSoftc.joinPending || fSoftc.assocPending)
        return false;
    /*
     * ... and not while a connect is in progress: a target is configured and we
     * are not associated to it yet. The refresh would hold the gate for a scan
     * that the association thread then has to wait behind (2026-11-06 11:50:
     * assoc dropped after 15 s, the scan itself timed out afterwards).
     */
    if (fSoftc.ic.ic_des_esslen != 0 && fSoftc.assocAid == 0)
        return false;

    fSoftc.refreshPending  = 1;
    fSoftc.refreshCooldown = MW8897_REFRESH_COOLDOWN_TICKS;
    fSoftc.refreshWanted   = 0;

    thread_t th = NULL;
    const kern_return_t kr =
        kernel_thread_start(&ItlMw8897::hwRefreshThreadEntry, this, &th);
    if (kr != KERN_SUCCESS || th == NULL) {
        fSoftc.refreshPending = 0;
        MWLOG("refresh: kernel_thread_start failed 0x%x", kr);
        return false;
    }
    thread_deallocate(th);
    return true;
}


/*
 * Fill ic_channels[] so net80211 believes this radio has channels.
 *
 * This is not cosmetic. ieee80211_channel_init() only records a channel when
 * ic_channels[i].ic_flags != 0 (ieee80211.c:186), and ieee80211_setmode()
 * rebuilds ic_chan_active from the same table and returns EINVAL when the table
 * is empty (ieee80211.c:1186-1202). With no channels: setmode() fails,
 * ic_chan_active stays all zero, and ieee80211_recv_probe_resp() discards every
 * beacon at its "invalid channel" gate (ieee80211_input.c:1830) - which is
 * exactly why the six fed beacons produced ic_tree nodes=0, and why
 * getSUPPORTED_CHANNELS answered with an empty list to airportd.
 *
 * The 88W8897 reports band+channel per BSS descriptor, so a static table for
 * 2.4 GHz 1-13 and the standard 5 GHz set covers everything the firmware scan
 * can return. Channel index == channel number: ieee80211_chan2ieee() maps a
 * channel back to its index, and channel_init() drops any entry where the two
 * disagree.
 */
void
ItlMw8897::mwChanInit()
{
    struct ieee80211com *ic = &fSoftc.ic;

    for (int ch = 1; ch <= 13; ch++) {
        struct ieee80211_channel *c = &ic->ic_channels[ch];
        c->ic_freq  = (u_int16_t)(2407 + ch * 5);
        /*
         * HT flags, not just the legacy rate set: net80211 derives the node's
         * channel width from IEEE80211_IS_CHAN_HT40(ni->ni_chan) together with
         * ic_htcaps (ieee80211_proto.c:585-588), so a channel without these
         * bits pins the link to 20 MHz no matter what the AP advertises.
         * 2.4 GHz is marked HT20 only: HT40 there needs a free neighbour that
         * this table cannot know about. VHT is 5 GHz only, so no VHT flag here
         * (and IEEE80211_IS_CHAN_AC stays false, which is correct).
         */
        c->ic_flags = IEEE80211_CHAN_2GHZ |
                      IEEE80211_CHAN_CCK  |
                      IEEE80211_CHAN_OFDM |
                      IEEE80211_CHAN_HT20;
    }

    static const UInt8 k5g[] = {
        36, 40, 44, 48, 52, 56, 60, 64,
        100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
        149, 153, 157, 161, 165
    };
    for (unsigned i = 0; i < sizeof(k5g); i++) {
        struct ieee80211_channel *c = &ic->ic_channels[k5g[i]];
        c->ic_freq  = (u_int16_t)(5000 + k5g[i] * 5);
        /*
         * VHT80, and this is what makes 802.11ac possible at all (2026-11-08).
         *
         * ieee80211_vht_negotiate() starts with
         *     if ((ic->ic_modecaps & (1 << IEEE80211_MODE_11AC)) == 0) return;
         * and ic_modecaps gets 11AC only from a channel whose flags satisfy
         * IEEE80211_IS_CHAN_AC(), i.e. carry IEEE80211_CHAN_VHT
         * (= VHT80|VHT160|VHT80_80, ieee80211_var.h:314-319,349). Without the
         * flag below, every VHT capability we advertise was ignored: no
         * IEEE80211_NODE_VHT, no 80 MHz channel, no mode promotion, no matter
         * what the association request contained. Measured consequence: the
         * interface reported 11n and maxRate 289 while the AP offered 80 MHz.
         *
         * Only channels that sit inside a complete 80 MHz block of THIS table
         * get the flag - that is what ieee80211_vht_chandef_usable() checks
         * (ieee80211_proto.c:678-707: it re-derives each 20 MHz sub-channel and
         * requires the same permission bit). Channel 165 is excluded: it is
         * above the 149/153/157/161 block and is not part of a standard 80 MHz
         * channel. 160 MHz and 80+80 are never advertised: the 8897 is a 2x2
         * 80 MHz part (ic_vhtcaps keeps SUPP_CHAN_WIDTH_NONE).
         */
        const bool in80 = (k5g[i] != 165);
        c->ic_flags = IEEE80211_CHAN_5GHZ |
                      IEEE80211_CHAN_OFDM |
                      IEEE80211_CHAN_HT20 |
                      IEEE80211_CHAN_HT40U |
                      IEEE80211_CHAN_HT40D |
                      (in80 ? IEEE80211_CHAN_VHT80 : 0);
    }

    MWLOG("attach: channel table filled (2.4GHz ch1-13, 5GHz %u channels, "
          "VHT80 on all but 165)", (unsigned)sizeof(k5g));
}

/*
 * C1b: turn one BSS descriptor from the firmware's scan response into a beacon
 * frame and hand it to net80211.
 *
 * Why synthesise instead of waiting for real beacons: this firmware answers a
 * scan with BSS descriptors inside the command response (proven: number_of_sets=6,
 * 1399 bytes of descriptors) and does not forward beacons on the RX ring - the
 * C1a drain measured rxFrames=0. net80211 only fills ic_ess from received
 * management frames, so the descriptors have to be replayed as frames.
 *
 * Descriptor layout is P3's (Marvell8897.cpp:1985-1990): [0..5]=bssid,
 * [6]=rssi, [15..16]=beacon interval, [17..18]=capability, [19..]=IEs.
 * Frame built here: 24-byte header + 8 ts + 2 interval + 2 capab + IEs.
 */
void
ItlMw8897::mwFeedBeacon(const UInt8 *bss, UInt32 len, UInt8 rssi, UInt8 chan,
                        bool hasRsn)
{
    if (bss == NULL || len < 19)
        return;

    /* Remember it: mwPruneScanNodes() frees every node this list lacks. */
    if (fSoftc.scanSeenCount < sizeof(fSoftc.scanSeen) / sizeof(fSoftc.scanSeen[0])) {
        IEEE80211_ADDR_COPY(fSoftc.scanSeen[fSoftc.scanSeenCount], bss);
        fSoftc.scanSeenCount++;
    }
    /*
     * Record the SSID as well, so a later join can tell whether the network it
     * was asked for is already in this scan's result (fast join, hwJoinTask).
     * The descriptor layout puts the IEs at +19; id 0 is the SSID.
     */
    if (fSoftc.scanSsidPendCount < MW8897_SCAN_SSID_SLOTS && len > 19) {
        UInt32 sl = 0;
        const UInt8 *ssidIe = mwFindIe(bss + 19, len - 19, 0, &sl);
        if (ssidIe != NULL && sl <= IEEE80211_NWID_LEN) {
            memcpy(fSoftc.scanSsidPend[fSoftc.scanSsidPendCount], ssidIe + 2, sl);
            fSoftc.scanSsidPendLen[fSoftc.scanSsidPendCount] = (UInt8)sl;
            fSoftc.scanSsidPendCount++;
        }
    }

    struct ieee80211com *ic  = &fSoftc.ic;
    struct _ifnet       *ifp = &ic->ic_ac.ac_if;
    const UInt32 ielen = len - 19;
    const UInt32 total = 24 + 8 + 2 + 2 + ielen;

    /*
     * Keep the AP's raw IEs per BSSID: the association request has to echo its
     * HT/VHT/extended-rates elements (P3 did the same with fTargetIes, see
     * Marvell8897.cpp:3751-3763) and net80211 only keeps parsed copies.
     */
    if (ielen <= MW8897_IE_CACHE_LEN) {
        UInt32 slot = MW8897_IE_CACHE_SLOTS;
        for (UInt32 i = 0; i < fSoftc.ieCount && i < MW8897_IE_CACHE_SLOTS; i++) {
            if (IEEE80211_ADDR_EQ(fSoftc.ieBssid[i], bss)) {
                slot = i;
                break;
            }
        }
        if (slot == MW8897_IE_CACHE_SLOTS) {
            /*
             * Evict round-robin once the cache is full.
             *
             * It used to stop writing at MW8897_IE_CACHE_SLOTS entries, and
             * phone hotspots randomise their BSSID, so after a handful of
             * scans every slot held a MAC that no longer exists and the AP the
             * user was switching to was never cached. mwWpaPrepare() then read
             * "no RSN" for a WPA2 AP, the association request went out without
             * the RSN IE, the AP never started the 4-way handshake and the
             * port stayed closed - measured 2026-10-31 13:56: assoc.status=0,
             * assoc.aid=0xc010, port.open=0, wpa.installed=0, DHCP stuck on
             * 169.254.x.
             */
            if (fSoftc.ieCount < MW8897_IE_CACHE_SLOTS) {
                slot = fSoftc.ieCount++;
            } else {
                slot = fSoftc.ieNext % MW8897_IE_CACHE_SLOTS;
                fSoftc.ieNext = (fSoftc.ieNext + 1) % MW8897_IE_CACHE_SLOTS;
            }
        }
        if (slot < MW8897_IE_CACHE_SLOTS) {
            IEEE80211_ADDR_COPY(fSoftc.ieBssid[slot], bss);
            fSoftc.ieRsn[slot] = hasRsn ? 1 : 0;
            fSoftc.ieLen[slot] = (UInt16)ielen;
            memcpy(fSoftc.ieBuf[slot], bss + 19, ielen);
        }
    }

    mbuf_t m = NULL;
    unsigned int maxChunks = 1;
    if (mbuf_allocpacket(MBUF_WAITOK, total, &maxChunks, &m) != 0 || m == NULL) {
        MWLOG("feed: mbuf_allocpacket(%u) failed", total);
        return;
    }
    mbuf_setlen(m, total);
    mbuf_pkthdr_setlen(m, total);

    UInt8 *p = (UInt8 *)mbuf_data(m);
    if (p == NULL) {
        mbuf_freem(m);
        return;
    }
    bzero(p, total);

    /* 802.11 header: management / beacon, broadcast DA, BSSID as SA and BSSID. */
    p[0] = 0x80;
    memset(p + 4, 0xFF, 6);
    memcpy(p + 10, bss, 6);
    memcpy(p + 16, bss, 6);

    UInt16 interval = *(const UInt16 *)(bss + 15);
    UInt16 cap      = *(const UInt16 *)(bss + 17);
    memcpy(p + 32, &interval, 2);          /* timestamp stays zero */
    memcpy(p + 34, &cap, 2);
    memcpy(p + 36, bss + 19, ielen);

    struct ieee80211_node *ni =
        ieee80211_find_rxnode(ic, (const struct ieee80211_frame *)p);
    if (ni == NULL) {
        mbuf_freem(m);
        return;
    }

    struct ieee80211_rxinfo rxi;
    bzero(&rxi, sizeof(rxi));
    /*
     * Same normalisation as the live refresh: net80211 keeps 100 + dBm, and the
     * overlay converts back when it reports the scan result. The descriptor
     * byte is a magnitude (48 for -48 dBm) on this firmware, but accept the
     * signed form too in case a build reports it that way.
     */
    {
        const int mag = (int)rssi;
        const int dbm = (mag > 128) ? (int)(SInt8)mag : -mag;
        rxi.rxi_rssi = mwNormRssi(dbm);
    }
    /*
     * Channel for the synthetic beacon.
     *
     * ieee80211_recv_beacon() rejects a frame whose rxi_chan differs from the
     * beacon's own DS Parameter IE (ieee80211_input.c:1838), so this cannot just
     * be the scan descriptor's channel. But leaving it at 0 (the old code)
     * leaves the node's channel to whatever the IE walk produces, and a 5GHz
     * AP that carries no DS Parameter IE keeps the channel of the previous BSS.
     *
     * Measured 2026-10-31: iQOO was listed by airportd on channel 165 while the
     * node we fed carried chan=6, so mwAssociate() put channel 6 in the
     * association request and the AP answered status 18
     * (ASSOC_REJECTED_TEMPORARILY) on every attempt - while networksetup
     * reported "Could not find network" because the BSSID it could use never
     * matched.
     *
     * Preference: DS Parameter Set, then HT Operation's primary channel (the
     * 5GHz case), then the scan descriptor's channel as last resort.
     */
    UInt8 dsChan = 0, htChan = 0;
    {
        const UInt8 *q = bss + 19;
        UInt32 left = ielen;
        while (left >= 2) {
            const UInt8 id = q[0], l = q[1];
            if ((UInt32)l + 2 > left)
                break;
            if (id == 3 && l >= 1) {
                dsChan = q[2];
            } else if (id == 61 && l >= 1) {
                htChan = q[2];          /* HT Operation: primary channel */
            }
            q += 2 + l;
            left -= 2 + l;
        }
    }
    const UInt8 useChan = dsChan ? dsChan : (htChan ? htChan : chan);
    rxi.rxi_chan = useChan;
    ieee80211_inputm(ifp, m, ni, &rxi, NULL);
    ieee80211_release_node(ic, ni);

    /*
     * getSCAN_RESULT() reports asr_bssid straight from ni->ni_bssid, and
     * CoreWLAN refuses to associate to a CWNetwork whose BSSID is nil
     * (measured: associateToNetwork: -> error -3912, bssid=(null)).
     *
     * The field comes out empty/wrong because beacons deliberately skip the
     * ieee80211_find_rxnode() path (ieee80211_needs_rxnode() returns 0 for
     * SUBTYPE_BEACON, ieee80211_node.c:1938) and that path is where the BSSID is
     * normally copied; ieee80211_recv_probe_resp() allocates the node without
     * it, and ieee80211_alloc_node() may inherit ic_bss->ni_bssid.
     *
     * A beacon's BSSID is addr3 by definition, and the descriptor's first six
     * bytes are that address, so assign it unconditionally rather than only when
     * the field is still zero.
     */
    struct ieee80211_node *created = ieee80211_find_node(ic, bss);
    if (created != NULL) {
        IEEE80211_ADDR_COPY(created->ni_bssid, bss);
        static int shown;
        if (shown < 6) {
            shown++;
            MWLOG("feed: node %02x:%02x:%02x:%02x:%02x:%02x bssid set to "
                  "%02x:%02x:%02x:%02x:%02x:%02x esslen=%u",
                  created->ni_macaddr[0], created->ni_macaddr[1],
                  created->ni_macaddr[2], created->ni_macaddr[3],
                  created->ni_macaddr[4], created->ni_macaddr[5],
                  created->ni_bssid[0], created->ni_bssid[1],
                  created->ni_bssid[2], created->ni_bssid[3],
                  created->ni_bssid[4], created->ni_bssid[5],
                  (unsigned)created->ni_esslen);
        }
    } else {
        MWLOG("feed: no node found for %02x:%02x:%02x:%02x:%02x:%02x",
              bss[0], bss[1], bss[2], bss[3], bss[4], bss[5]);
    }
}

/* ------------------------------------------------------------------ */
/* C3a: TX                                                            */
/* ------------------------------------------------------------------ */

/*
 * TX write-pointer arithmetic. Copied from P3's TxRingArith.h, which is the
 * shipped, host-unit-tested version of mwifiex's rule
 * (pcie.c mwifiex_pcie_send_data):
 *
 *   wrptr += BIT(16);
 *   if ((wrptr & 0x03FF0000) == num_buffs << 16)
 *           wrptr = ((wrptr & BIT(26)) ^ BIT(26));
 *
 * The rollover branch *replaces* the pointer, so the index field goes back to 0
 * rather than walking past the end of the 32-slot ring.
 */
static const UInt32 kMwTxMask        = 0x03ff0000u;
static const UInt32 kMwTxRolloverInd = 0x04000000u;
static const UInt32 kMwTxSlotStep    = 0x00010000u;

static inline UInt32
mwTxRingIndex(UInt32 wr)
{
    return (wr >> 16) & 0x3ffu;
}

static inline UInt32
mwTxRingNext(UInt32 wr, UInt32 numBuffs)
{
    wr += kMwTxSlotStep;
    if ((wr & kMwTxMask) == (numBuffs << 16))
        wr = (wr & kMwTxRolloverInd) ^ kMwTxRolloverInd;
    return wr;
}

/*
 * TX ring bookkeeping, ported from mwifiex's PCIe data path (pcie.c:1312-1509,
 * pcie.h:238-288). The 8897 encodings are mwifiex's own: mwifiex_reg_8897 has
 * tx_mask = 0x03FF0000, tx_start_ptr = 16, tx_rollover_ind = BIT(26), and
 * tx_rdptr = PCIE_RD_DATA_PTR_Q0_Q1 (0xC08C) - which is exactly what P3's
 * TxRingArith.h derived.
 *
 * This replaces "submit one frame, then sleep until the firmware's read pointer
 * moves". That loop cost one 2 ms IOSleep per frame at best (~430-500 frames/s,
 * the 482 KB/s ceiling measured 2026-10-31) and never left more than a single
 * frame in the ring, so the firmware had nothing to aggregate into A-MPDUs.
 */

/* mwifiex_pcie_txbd_empty (pcie.h:251-258, 8897 branch). */
bool
ItlMw8897::mwTxBdEmpty(UInt32 rd)
{
    return ((fSoftc.txWr & kMwTxMask) == (rd & kMwTxMask)) &&
           ((fSoftc.txWr & kMwTxRolloverInd) == (rd & kMwTxRolloverInd));
}

/* mwifiex_pcie_txbd_not_full (pcie.h:277-284, 8897 branch). */
bool
ItlMw8897::mwTxBdNotFull()
{
    const UInt32 rd = fSoftc.txRd;
    return ((fSoftc.txWr & kMwTxMask) != (rd & kMwTxMask)) ||
           ((fSoftc.txWr & kMwTxRolloverInd) == (rd & kMwTxRolloverInd));
}

/*
 * Consume the firmware's TX read pointer.
 *
 * mwifiex does this from its interrupt handler and unmaps/frees one skb per
 * consumed descriptor (mwifiex_pcie_send_data_complete, pcie.c:1325-1387).
 * This HAL's frame buffers are one pool that never moves, so a consumed
 * descriptor only frees a slot - there is nothing to release. Called once per
 * service tick, which is also how the ring gets room again after a burst filled
 * it.
 */
void
ItlMw8897::mwTxReclaim()
{
    if (fSoftc.regs == NULL || fSoftc.txRing == NULL || fSoftc.radioDegraded)
        return;
    /* 0xC08C = PCIE_RD_DATA_PTR_Q0_Q1: RX write pointer in bits 0..10 and the
     * TX read pointer in bits 16..26, in the same packed encoding as txWr. */
    const UInt32 rd = hwRead(MW8897_RX_WR_PTR) & (kMwTxMask | kMwTxRolloverInd);
    if (rd == fSoftc.txRd)
        return;
    fSoftc.txRd = rd;
    fSoftc.txReclaims++;
}

/*
 * The wake P3 sends before touching the ring pointer (Marvell8897.cpp:2395-2400)
 * is kept, because it is part of the sequence that has carried traffic on this
 * firmware, but hoisted out of the per-frame path: once per submission burst.
 */
void
ItlMw8897::mwTxBeginBatch()
{
    if (fSoftc.txBatchOpen)
        return;
    /*
     * Wake the firmware only when it says it is asleep.
     *
     * The DOOR_BELL write is this chip's own workaround (P3 did it before every
     * data submission, Marvell8897.cpp:2404) and it is kept: upstream mwifiex
     * has the same step, only made conditional - `if (!ok_to_access_hw)
     * mwifiex_pm_wakeup_card()` (pcie.c:1427). What is NOT kept is the
     * IODelay(200) that followed it. That busy-wait sat on every submission
     * batch, i.e. once per frame in practice (tx.found1 == tx.batches), and at
     * the measured 2552 frames/s uplink it burned 0.51 s of CPU per second on
     * the stack's own output thread - a hard ceiling around 5.8 MB/s for a link
     * whose PHY negotiated 144 Mbit/s. A posted write to a PCIe doorbell needs
     * no settling time when the device is awake; the firmware-side handshake is
     * complete when it clears the bit, which is not what this delay waited for.
     */
    /*
     * "Stale" means the ring has not been kicked for TX_IDLE_WAKE_MS, i.e. the
     * chip has had a chance to doze. Measured 2026-11-06, and this is why the
     * condition is not just the sleep cookie: with the wake removed entirely
     * the cookie still read FW_AWAKE (ps.asleep=0), yet every EAPOL frame was
     * lost - the AP retransmitted msg1 forever while wpa.msg2ok climbed to 65
     * and wpa.msg3 stayed 0, on two builds in a row. DHCP/ARP bursts on the
     * same build still worked, because a burst's later frames arrive after the
     * chip has woken itself; the handshake sends exactly one frame after an
     * idle period, so it always lost that race. Same correlation on the other
     * side: the build with the unconditional wake completed every handshake.
     */
    const UInt64 nowMs = mwAbsMs();
    const bool stale = (fSoftc.txLastMs == 0) ||
                       (nowMs - fSoftc.txLastMs) >= MW8897_TX_IDLE_WAKE_MS;
    if (stale || mwFwAsleep()) {
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_DOOR_BELL);
        IODelay(200);
        fSoftc.txBatchWoke = true;
        fSoftc.txWakes++;
    }
    fSoftc.txBatchOpen = true;
}

/*
 * One CPU_INTR_DNLD_RDY per burst, like mwifiex deferring the interrupt while
 * the ring can still take more (pcie.c:1494-1504). Deferring it is also what
 * lets the firmware see several frames at once and aggregate them.
 */
bool
ItlMw8897::mwTxKick()
{
    if (!fSoftc.txBatchOpen)
        return false;
    /*
     * Read-back instead of IODelay(50).
     *
     * mwifiex keeps the link busy between publishing the write pointer and
     * ringing DNLD_RDY with a config-space read, because firmware 15.68.19.p21
     * on this very part crashes when ASPM lets the bus go idle there
     * (pcie.c:1487-1492). A register read performs the same function - it
     * flushes the posted write pointer and keeps the link from idling - without
     * spending 50 us per frame in a busy loop. HOST_INT_STATUS is read-only on
     * this path (nothing here acknowledges it), so it has no side effect.
     */
    if (fSoftc.txBatchWoke) {
        /* The chip was just woken: keep P3's exact settle time for that batch
         * (Marvell8897.cpp:2410). Only the first frame after an idle period
         * pays it. */
        IODelay(50);
    } else {
        (void)hwRead(MW8897_HOST_INT_STATUS);
    }
    hwWrite(MW8897_CPU_INT_EVENT, 0x1);        /* CPU_INTR_DNLD_RDY */
    fSoftc.txBatchOpen = false;
    fSoftc.txBatchWoke = false;
    fSoftc.txLastMs = mwAbsMs();
    fSoftc.txKicks++;
    return true;
}

/*
 * Queue one 802.3 frame for the firmware.
 *
 * Wire format unchanged from P3 (the only shape that has carried traffic on
 * this machine):
 *   buffer: [u16 total][u16 type=0 DATA][txpd 20B][pad][802.3 frame]
 *   BD    : paddr, len=frag_len=total, offset=0, flags=FIRST|LAST
 * What changed is the cost per frame: the buffer and its DMA address are
 * permanent (slot `idx` of txBufs), the write pointer is published without
 * waiting for the firmware, and the doorbell is deferred to mwTxKick() at the
 * end of the burst.
 */
bool
ItlMw8897::hwTxSend(const UInt8 *eth, UInt32 len, UInt8 priority)
{
    /* The rings are owned by the resume re-init until it finishes. */
    if (fSoftc.resumeReinit || fSoftc.radioDegraded)
        return false;
    if (eth == NULL || fSoftc.txRing == NULL || fSoftc.txBufs == NULL ||
        fSoftc.regs == NULL)
        return false;
    if (len + MW8897_DMA_ALIGN + 24 > MW8897_TX_DMA)
        return false;

    /*
     * Ring space is the flow-control rule (mwifiex txbd_not_full): a slot is
     * reused only after the firmware's read pointer passed it, so the driver
     * can never rewrite a descriptor the chip still owns. 32 slots in flight is
     * the hard bound AGENTS.md rule 11 asks for, and unlike the old frame
     * credit it cannot cap throughput below the radio.
     */
    mwTxReclaim();
    if (!mwTxBdNotFull()) {
        fSoftc.txRingFull++;
        fSoftc.txPending = 1;
        static int toldFull;
        if (toldFull < 3) {
            toldFull++;
            MWLOG("tx: ring full (rd=0x%08x wr=0x%08x), frame refused",
                  fSoftc.txRd, fSoftc.txWr);
        }
        return false;
    }

    /*
     * EAPOL is not ordinary traffic: if it is refused the link can never come
     * up, and DHCP/ARP retransmits are exactly what would starve the main
     * allowance during network switching. It draws from its own smaller one, so
     * the handshake always has frames left.
     */
    const bool isEapol = (len >= 14 && eth[12] == 0x88 && eth[13] == 0x8e);
    if (isEapol) {
        if (fSoftc.eapolBudget == 0) {
            static int toldEapol;
            if (toldEapol == 0) {
                toldEapol = 1;
                MWLOG("tx: EAPOL budget of %u frames exhausted for this boot",
                      (unsigned)MW8897_EAPOL_BUDGET);
            }
            return false;
        }
        fSoftc.eapolBudget--;
    } else {
        if (fSoftc.txBudget == 0) {
            static int told;
            if (told == 0) {
                told = 1;
                MWLOG("tx: submissions for this second exhausted (%u), refusing "
                      "until the next refill", (unsigned)MW8897_TX_BUDGET);
            }
            return false;
        }
        fSoftc.txBudget--;
    }

    /*
     * One submit at a time.
     *
     * EAPOL frames go out from the RX service thread (mwWpaHandleEapol) while
     * data is submitted from the output task, and both share txWr and the
     * descriptor ring. chPtrLock already serialises the 0xC05C
     * read-modify-write, so it is extended over slot allocation, the descriptor
     * write and the pointer publish - one critical section, like mwifiex's
     * card->tx_lock around mwifiex_pcie_send_data().
     *
     * Two frames sent without it could pick the same slot (both read txWr
     * before either advances it): one descriptor written twice, two frames
     * counted, one frame lost - and the ring's accounting never recovers.
     */
    if (fSoftc.chPtrLock)
        IOLockLock(fSoftc.chPtrLock);

    const UInt32 idx = mwTxRingIndex(fSoftc.txWr);
    UInt8 *pool = (UInt8 *)fSoftc.txBufs->getBytesNoCopy();
    if (pool == NULL) {
        if (fSoftc.chPtrLock)
            IOLockUnlock(fSoftc.chPtrLock);
        return false;
    }
    UInt8 *raw = pool + idx * MW8897_TX_DMA;
    const UInt32 pa = (UInt32)(fSoftc.txBufsAddr
                               ? fSoftc.txBufsAddr
                               : fSoftc.txBufs->getPhysicalAddress()) +
                      idx * MW8897_TX_DMA;

    /*
     * mwifiex aligns the payload after TxPD to MWIFIEX_DMA_ALIGN_SZ (64):
     *   pad = (64 - ((unsigned long)skb->data & 63)) & 63;
     *   tx_pkt_offset = sizeof(txpd) + pad;
     * (decl.h:23, sta_tx.c:45-96). The slot address is fixed now, so `pad`
     * depends only on the slot - cheaper to compute, identical on the wire.
     */
    const UInt32 txpdLen = sizeof(MwTxPd);
    const UInt32 base = (UInt32)(pa + MW8897_INTF_HDR + txpdLen);
    const UInt32 pad = (MW8897_DMA_ALIGN -
                        (base & (MW8897_DMA_ALIGN - 1))) &
                       (MW8897_DMA_ALIGN - 1);
    const UInt32 payloadOff = MW8897_INTF_HDR + txpdLen + pad;
    const UInt32 total = payloadOff + len;
    if (total > MW8897_TX_DMA) {
        if (fSoftc.chPtrLock)
            IOLockUnlock(fSoftc.chPtrLock);
        return false;
    }

    /* Only the header and the alignment padding need clearing; the payload is
     * overwritten by the copy below. */
    memset(raw, 0, payloadOff);
    *(UInt16 *)(raw + 0) = (UInt16)total;
    *(UInt16 *)(raw + 2) = MW8897_TYPE_DATA;

    MwTxPd *pd = (MwTxPd *)(raw + MW8897_INTF_HDR);
    pd->bss_type      = 0;                    /* STA */
    pd->bss_num       = 0;
    pd->tx_pkt_length = (UInt16)len;
    pd->tx_pkt_offset = (UInt16)(txpdLen + pad);
    pd->tx_pkt_type   = 0;                    /* data */
    pd->tx_control    = 0;
    pd->priority      = priority;
    pd->flags         = 0;
    memcpy(raw + payloadOff, eth, len);
    __sync_synchronize();

    MwPfuDesc *d = (MwPfuDesc *)((UInt8 *)fSoftc.txRing->getBytesNoCopy() +
                                 idx * MW8897_TXRX_BD_SIZE);
    d->paddr    = pa;
    d->len      = (UInt16)total;
    d->frag_len = (UInt16)total;
    d->offset   = 0;
    d->flags    = MW8897_TX_BD_FLAGS;
    __sync_synchronize();

    fSoftc.txWr = mwTxRingNext(fSoftc.txWr, MW8897_MAX_TXRX_BD);

    mwTxBeginBatch();
    hwWrite(MW8897_TX_RX_PTR, fSoftc.txWr | (fSoftc.rxRd & 0x7ff));
    if (fSoftc.chPtrLock)
        IOLockUnlock(fSoftc.chPtrLock);

    fSoftc.txSent++;
    fSoftc.txConsecFail = 0;
    /* Remember which TIDs carry traffic: the service loop opens a TX Block Ack
     * for each new one (mwSendTxAddba). */
    fSoftc.txTidSeen |= (1u << (priority & 7));
    /*
     * No hwAckHostInt() here, deliberately. It used to sit on this path and
     * cleared HOST_INTR_CMD_DONE for a firmware scan that was in flight
     * (2026-10-29 16:50 command timeouts). TX does not need the interrupt line:
     * the firmware's read pointer is the completion signal, collected by
     * mwTxReclaim().
     */
    return true;
}

/*
 * 802.11 -> 802.3.
 *
 * Why this direction: the firmware owns the 802.11 header (it is what performs
 * auth/assoc and therefore knows BSSID, rates and sequence numbers) and expects
 * host data as 802.3 - exactly what P3 sent and what mwifiex's Linux TX path
 * hands it. net80211 gives the driver a completed 802.11 frame, so the header and
 * the LLC/SNAP shim have to be removed.
 *
 * The address selection is net80211's own rule from ieee80211_decap()
 * (ieee80211_input.c:1158-1175, the receive-side counterpart), used in reverse:
 * for a ToDS frame the Ethernet destination is addr3 and the source addr2.
 */
bool
ItlMw8897::mwTxDataFrame(mbuf_t m)
{
    /*
     * Use the packet length, not the first mbuf's length. ieee80211_encap()
     * can hand back an mbuf chain whose first segment holds only the 802.11
     * header; mbuf_len() then reports 24-32 bytes, so a 342-byte DHCP frame
     * looked "too short" (dropped) or was sent with a zero-length payload
     * (accepted by the firmware, silently discarded by the AP). Measured
     * 2026-10-30 00:13: the first two frames after S_RUN failed this way and
     * the DISCOVER never reached the phone hotspot.
     *
     * Gather the whole frame into one bounded buffer before parsing it.
     */
    if (m == NULL)
        return false;
    UInt32 len = (UInt32)mbuf_pkthdr_len(m);
    if (len == 0)
        len = (UInt32)mbuf_len(m);
    if (len < sizeof(struct ieee80211_frame) || len > MW8897_TX_DMA)
        return false;
    UInt8 frame[MW8897_TX_DMA];
    if (mbuf_copydata(m, 0, len, frame) != 0)
        return false;
    const struct ieee80211_frame *wh =
        (const struct ieee80211_frame *)frame;
    if (wh == NULL)
        return false;
    if ((wh->i_fc[0] & IEEE80211_FC0_TYPE_MASK) != IEEE80211_FC0_TYPE_DATA)
        return false;
    if (wh->i_fc[1] & IEEE80211_FC1_PROTECTED) {
        /* No key is installed yet (C2b). Sending it in the clear would be worse
         * than dropping it: the AP would discard it and the replay counter would
         * advance. */
        fSoftc.txDropped++;
        return false;
    }

    const UInt32 hdrlen = ieee80211_get_hdrlen(wh);
    if (len < hdrlen + LLC_SNAPFRAMELEN) {
        fSoftc.txDropped++;
        return false;
    }
    const UInt8 *llc = (const UInt8 *)wh + hdrlen;
    if (llc[0] != LLC_SNAP_LSAP || llc[1] != LLC_SNAP_LSAP ||
        llc[2] != LLC_UI || llc[3] != 0 || llc[4] != 0 || llc[5] != 0) {
        /* A non-zero SNAP OUI (bridge-tunnel) has no 802.3 representation:
         * Ethernet's type field cannot carry it. */
        fSoftc.txDropped++;
        if (fSoftc.txDropped <= 3)
            MWLOG("tx: drop non-SNAP/foreign-OUI frame (dsap=0x%02x oui=%02x%02x%02x)",
                  llc[0], llc[3], llc[4], llc[5]);
        return false;
    }

    const UInt32 payloadLen = len - hdrlen - LLC_SNAPFRAMELEN;
    UInt32 ethLen = 14 + payloadLen;
    if (ethLen + 24 > MW8897_TX_DMA)
        return false;

    UInt8 eth[MW8897_TX_DMA];
    IEEE80211_ADDR_COPY(eth + 0, wh->i_addr3);        /* DA (ToDS) */
    IEEE80211_ADDR_COPY(eth + 6, wh->i_addr2);        /* SA */
    eth[12] = llc[6];
    eth[13] = llc[7];
    memcpy(eth + 14, llc + LLC_SNAPFRAMELEN, payloadLen);

    /*
     * Pad to Ethernet's 60-byte minimum (without FCS). ARP and a bare TCP SYN
     * are shorter than that; the AP/NAT drops short frames, which is what kept
     * the phone from resolving our MAC and returning any public traffic.
     */
    if (ethLen < 60) {
        memset(eth + ethLen, 0, 60 - ethLen);
        ethLen = 60;
    }

    UInt8 priority = 0;
    if (wh->i_fc[0] & IEEE80211_FC0_SUBTYPE_QOS) {
        const struct ieee80211_qosframe *qwh =
            (const struct ieee80211_qosframe *)wh;
        priority = qwh->i_qos[0] & IEEE80211_QOS_TID;
    }
    return hwTxSend(eth, ethLen, priority);
}

/*
 * Command-gate body of if_start. Same shape as ItlIwn::_iwn_start_task
 * (ItlIwn.cpp:3766-3825) with three differences, each for a measured reason:
 *   - no ic_mgtq: auth/assoc/deauth are performed by the firmware (that is what
 *     the 802_11_ASSOCIATE command is), so replaying net80211's management
 *     frames would duplicate them on the air;
 *   - bounded burst of MW8897_TX_BURST frames and a per-boot budget, per
 *     AGENTS.md rule 11;
 *   - frames are only sent in S_RUN, because the firmware drops data before it
 *     has a BSS.
 */
IOReturn
ItlMw8897::mwStartTask()
{
    struct ieee80211com *ic = &fSoftc.ic;
    struct _ifnet *ifp = &ic->ic_ac.ac_if;

    fSoftc.txOutCalls++;

    /*
     * Submission cadence, diagnostic only.
     *
     * tx.sent/kicks came out at 1.00 on every build, which says the firmware
     * never saw more than one frame per doorbell and therefore had nothing to
     * aggregate. These two numbers say why: how long apart the entries are, and
     * how many frames each entry found waiting. Cheap - two clock reads and
     * three counters, no device access.
     */
    {
        const UInt64 now = mwAbsMs();
        if (fSoftc.txLastCallMs != 0 && now >= fSoftc.txLastCallMs) {
            const UInt64 gap = now - fSoftc.txLastCallMs;
            if (gap > fSoftc.txGapMaxMs)
                fSoftc.txGapMaxMs = gap;
            fSoftc.txGapSumMs += gap;
            fSoftc.txGapCount++;
        }
        fSoftc.txLastCallMs = now;
    }

    if (!fSoftc.attached || !fSoftc.radioUp || fSoftc.radioDegraded) {
        static int toldA;
        if (toldA < 3) { toldA++;
            MWLOG("tx: task skipped (attached=%d radioUp=%d degraded=%d)",
                  (int)fSoftc.attached, (int)fSoftc.radioUp,
                  (int)fSoftc.radioDegraded); }
        return kIOReturnSuccess;
    }
    /*
     * Only the output-active flag is checked here.
     *
     * ItlIwn::_iwn_start_task also tests IFF_RUNNING, but on this platform that
     * bit belongs to the enet/IO80211 layer and is still clear when the frame is
     * handed to if_start: measured 2026-10-29 13:41:50 with flags=0x8803
     * (UP|BROADCAST|SIMPLEX|MULTICAST, no 0x40) while the interface was already
     * S_RUN and "status: active". That single test rejected every frame:
     * `tx: task skipped (IFF_RUNNING=0 oactive=0 flags=0x8803)`.
     * The real readiness gates are ic_state == S_RUN (already enforced by
     * AirportItlwm::outputPacket before it ever queues) and radioUp above.
     */
    if (ifq_is_oactive(&ifp->if_snd)) {
        static int toldB;
        if (toldB < 3) { toldB++;
            MWLOG("tx: task skipped, output queue marked active"); }
        return kIOReturnSuccess;
    }
    if (ic->ic_state != IEEE80211_S_RUN) {
        static int toldC;
        if (toldC < 3) { toldC++;
            MWLOG("tx: task skipped, state=%d (need S_RUN=%d)",
                  (int)ic->ic_state, (int)IEEE80211_S_RUN); }
        return kIOReturnSuccess;
    }

    /* Bounded: distinguishes "never entered" from "entered and found nothing". */
    {
        static int entried;
        if (entried < 6) {
            entried++;
            MWLOG("tx: task entered (budget=%u state=%d stalled=%d)",
                  (unsigned)fSoftc.txBudget, (int)ic->ic_state,
                  fSoftc.txStalled ? 1 : 0);
        }
    }

    UInt32 sent = 0;
    UInt32 pulled = 0;
    UInt32 encapFails = 0;
    for (int burst = 0; burst < MW8897_TX_BURST && fSoftc.txBudget > 0; burst++) {
        if (ic->ic_state != IEEE80211_S_RUN)
            break;
        /*
         * Look for a free slot BEFORE pulling a frame out of the ifq: a frame
         * dequeued with nowhere to go is dropped, and on TCP that is a
         * retransmit. hwTxSend() checks again because a ring that fills up
         * mid-burst is the same condition.
         */
        if (!mwTxBdNotFull()) {
            mwTxReclaim();
            if (!mwTxBdNotFull()) {
                fSoftc.txPending = 1;
                break;
            }
        }

        mbuf_t m = ifq_dequeue(&ifp->if_snd);
        if (m == NULL) {
            static int dqShown;
            if (dqShown < 3) {
                dqShown++;
                MWLOG("tx: ifq_dequeue returned NULL (budget=%u burst=%d)",
                      (unsigned)fSoftc.txBudget, burst);
            }
            break;
        }
        pulled++;

        struct ieee80211_node *ni = NULL;
        mbuf_t enc = ieee80211_encap(ifp, m, &ni);   /* 802.3 -> 802.11 */
        if (enc == NULL) {
            fSoftc.txDropped++;
            fSoftc.txEncapFail++;
            encapFails++;
            /* Bounded: encap fails silently by design, and that silence is what
             * hid the missing ni_port_valid for a whole boot (2026-10-29 11:35). */
            static int eShown;
            if (eShown < 4) {
                eShown++;
                MWLOG("tx: encap returned NULL (dropped=%u port_valid=%d rsn=%d)",
                      (unsigned)fSoftc.txDropped,
                      (ic->ic_bss != NULL) ? (int)ic->ic_bss->ni_port_valid : -1,
                      (ic->ic_flags & IEEE80211_F_RSNON) ? 1 : 0);
            }
            if (ni != NULL)
                ieee80211_release_node(ic, ni);
            /*
             * Stop the burst after a few consecutive failures.
             *
             * ieee80211_encap() allocates (mbuf_prepend, MBUF_DONTWAIT), so a
             * failure burst is what memory pressure looks like from here. Each
             * attempt can still cost a pull-up, and this runs on the workloop:
             * grinding through the remaining 29 attempts of the burst buys
             * nothing, because the packets stay queued and if_start will be
             * called again as soon as memory returns.
             */
            if (encapFails >= 3) {
                MWLOG("tx: 3 consecutive encap failures (memory pressure?), "
                      "pausing the burst with %u frame(s) queued",
                      (unsigned)(MW8897_TX_BURST - burst));
                break;
            }
            continue;
        }
        encapFails = 0;
        /*
         * Rewrite addr2 to the chip's own address - this is the fix for the
         * "associates but every uplink frame is dropped" failure.
         *
         * ieee80211_encap() fills addr2 from eh.ether_shost, i.e. from the
         * source address the OS put in the packet
         * (itl80211/openbsd/net80211/ieee80211_output.c:691 for the QoS path
         * and :699 for the plain path). It does NOT use ic_myaddr. Since the
         * interface is published before the firmware answers (see attach()),
         * that source address is the placeholder 02:88:97:de:ad:01, while the
         * association was built by the firmware with its permanent address
         * bc:83:85:11:11:f6.
         *
         * With those two different the AP sees data frames arriving from a
         * station it never associated and silently discards them, so the DHCP
         * DISCOVER never reaches its server and no unicast is ever sent back.
         * Measured on build 443a7dc8, 2026-10-29 23:27, associated to
         * SDPT-WEB:
         *
         *   tx: onair a1=f4:e9:75:2e:8d:e3 a2=02:88:97:de:ad:01
         *       a3=33:33:ff:43:a6:88  ic_myaddr=bc:83:85:11:11:f6
         *
         * That line proves the adoption in hwRadioBringUp() reached ic_myaddr
         * but could not reach addr2, because encap never reads ic_myaddr.
         * if_setlladdr() is no help either: itl80211 defines it as a shim
         * that only writes ac_enaddr (_if_ether.h:267), which encap does not
         * read.
         *
         * Six bytes here are the whole difference between one station and
         * two. Skipped when hw_spec gave no address, so a dead firmware can
         * never turn this into a zeroed addr2.
         */
        UInt32 encLen = (UInt32)mbuf_pkthdr_len(enc);
        if (encLen == 0)
            encLen = (UInt32)mbuf_len(enc);
        if (encLen >= 22 && !IEEE80211_ADDR_EQ(etheranyaddr, fSoftc.mac)) {
            UInt8 *wh = (UInt8 *)mbuf_data(enc);
            if (!IEEE80211_ADDR_EQ(wh + 10, fSoftc.mac))
                memcpy(wh + 10, fSoftc.mac, 6);
        }

        /*
         * C4a: print the 802.11 header that is actually about to go on air.
         *
         * Two earlier rounds were spent guessing whether the interface
         * address, the firmware's station address and the addr2 written by
         * ieee80211_encap() agreed. This removes the guess: addr2 is the
         * source of the frame the AP sees, and if it does not match the
         * address the AP associated, every data frame is dropped while
         * broadcast reception keeps working.
         *
         * Bounded to three frames on purpose: the boot IOLog ring rotates
         * within ~40 s on this machine, and the unified log returned zero
         * lines for the whole 2026-10-29 23:16 boot, so dmesg is the only
         * channel left and only a handful of lines fit (see HANDOFF).
         */
        static int hdrShown;
        if (hdrShown < 3 && encLen >= 22) {
            hdrShown++;
            const UInt8 *wh = (const UInt8 *)mbuf_data(enc);
            MWLOG("tx: onair a1=%02x:%02x:%02x:%02x:%02x:%02x "
                  "a2=%02x:%02x:%02x:%02x:%02x:%02x "
                  "a3=%02x:%02x:%02x:%02x:%02x:%02x "
                  "ic_myaddr=%02x:%02x:%02x:%02x:%02x:%02x",
                  wh[4], wh[5], wh[6], wh[7], wh[8], wh[9],
                  wh[10], wh[11], wh[12], wh[13], wh[14], wh[15],
                  wh[16], wh[17], wh[18], wh[19], wh[20], wh[21],
                  ic->ic_myaddr[0], ic->ic_myaddr[1], ic->ic_myaddr[2],
                  ic->ic_myaddr[3], ic->ic_myaddr[4], ic->ic_myaddr[5]);
        }

        const bool ok = mwTxDataFrame(enc);
        mbuf_freem(enc);
        if (ni != NULL)
            ieee80211_release_node(ic, ni);
        if (ok)
            sent++;

        if (ifp->netStat != NULL) {
            if (ok)
                ifp->netStat->outputPackets++;
            else
                ifp->netStat->outputErrors++;
        }
        static int shown;
        if (shown < 6) {
            shown++;
            MWLOG("tx: frame result=%s sent=%u fail=%u dropped=%u wr=0x%08x",
                  ok ? "ok" : "FAIL", (unsigned)fSoftc.txSent,
                  (unsigned)fSoftc.txFail, (unsigned)fSoftc.txDropped,
                  (unsigned)fSoftc.txWr);
        }
    }

    /*
     * One DNLD_RDY for the whole burst (mwifiex pcie.c:1494-1504 defers it
     * while the ring can still take more). The frames and the published write
     * pointer are already in place, so the firmware starts on this write and
     * can build A-MPDUs out of everything the burst queued.
     *
     * If the ring filled up mid-burst the remainder stays in the ifq; txPending
     * makes the service loop re-run this task once mwTxReclaim() frees a slot,
     * so a full ring cannot leave the queue parked with nobody to restart it.
     */
    if (sent) {
        fSoftc.txBatches++;
        mwTxKick();
    }
    /* How many frames arrived per entry: 0 = nothing queued, 1 = the pipelining
     * hypothesis (one frame per if_start), N = frames really are batching and
     * the aggregation problem is elsewhere. */
    if (pulled == 0)
        fSoftc.txFound0++;
    else if (pulled == 1)
        fSoftc.txFound1++;
    else
        fSoftc.txFoundN++;
    /*
     * A full burst may have left frames in the ifq with no new enqueue coming
     * to call if_start again; txPending makes the service loop resume once the
     * ring has room (it is cleared when that attempt actually runs).
     */
    if (sent == (UInt32)MW8897_TX_BURST)
        fSoftc.txPending = 1;
    return kIOReturnSuccess;
}

IOReturn
ItlMw8897::mwStartThunk(OSObject *owner, void *arg0, void *arg1,
                        void *arg2, void *arg3)
{
    (void)arg0; (void)arg1; (void)arg2; (void)arg3;
    /*
     * Bounded proof that the dispatch actually landed. Measured 2026-10-29 11:55:
     * if_start() ran 20 times (our mwStart logged every call) but no line from
     * mwStartTask() ever appeared, so the action was never executed or the cast
     * below returned NULL. Both are now handled instead of failing silently.
     */
    {
        static int thunkShown;
        if (thunkShown < 6) {
            thunkShown++;
            MWLOG("tx: dispatch ran (owner=%p instance=%p)",
                  (void *)owner, (void *)sMwInstance);
        }
    }
    ItlMw8897 *self = OSDynamicCast(ItlMw8897, owner);
    if (self == NULL)
        self = sMwInstance;          /* never lose the queue to a failed cast */
    if (self == NULL)
        return kIOReturnSuccess;
    return self->mwStartTask();
}

void
ItlMw8897::mwStart(struct _ifnet *ifp)
{
    (void)ifp;
    if (fSoftc.txRing == NULL || !fSoftc.attached)
        return;
    IOCommandGate *gate = getMainCommandGate();
    IOReturn r = kIOReturnError;
    if (gate != NULL) {
        /*
         * attemptAction, not runAction: if_start can already be on the workloop,
         * and runAction would deadlock there. iwn uses the same call.
         */
        r = gate->attemptAction(&ItlMw8897::mwStartThunk, this, NULL, NULL, NULL);
    }
    {
        static int seen;
        static int refusedLogged;
        if (seen < 6) {
            seen++;
            MWLOG("start: if_start called (state=%d flags=0x%x gate=0x%x)",
                  (int)fSoftc.ic.ic_state,
                  (unsigned)fSoftc.ic.ic_ac.ac_if.if_flags, r);
        }
        if (r != kIOReturnSuccess && refusedLogged < 3) {
            refusedLogged++;
            MWLOG("start: gate did not take the action (0x%x), running inline", r);
        }
    }
    /*
     * Deferred instead of inline (2026-11-12).
     *
     * This used to call mwStartTask() on the caller's thread whenever the gate
     * would not take the action. The justification was "the task touches only
     * the TX ring and the write-pointer register" - but mwStartTask() packs
     * frames through net80211's encap, which belongs to the workloop/gate
     * context, and the service loop's own retry path says exactly that ("never
     * inline").
     *
     * Why it matters: every machine-wide freeze of 2026-11-11/12 happened while
     * the Wi-Fi menu showed "connecting", i.e. while airportd was driving scans
     * and associations and holding this gate. That made airportd's thread the
     * one place where our code could run driver TX work, and a block there is a
     * frozen UI rather than a log line. Nothing needs it: txPending already
     * means "a burst has frames waiting", the service loop retries it through
     * the gate as soon as the gate is free, and a frame that waits a tick beats
     * a UI that waits forever.
     */
    if (r != kIOReturnSuccess) {
        fSoftc.txPending = 1;
        if (fSoftc.txDeferLogs < 4) {
            fSoftc.txDeferLogs++;
            MWLOG("start: gate busy (0x%x) - frame queued for the service loop "
                  "instead of running inline", r);
        }
    }
}

/* (sMwInstance is declared at the top of this file: if_start needs it.) */

/*
 * net80211 state machine override.
 *
 * Why this exists: in this tree ieee80211_new_state() is a macro that calls
 * ic_newstate and nothing else (proto.h:130), so the driver handler is the only
 * place that can move ic_state. The firmware scan itself runs on the radio
 * thread - see hwScan() - and the BSS list it produces lives in ic->ic_tree, so
 * this hook deliberately does no device I/O: it only keeps ic_state where
 * AirportItlwm::setSCAN_REQ can pass its "ic_state <= IEEE80211_S_INIT" gate
 * and the cached results stay readable by getSCAN_RESULT.
 *
 * All other states go to the original net80211 handler unchanged.
 */
int
ItlMw8897::mwNewState(struct ieee80211com *ic, enum ieee80211_state nstate, int arg)
{
    ItlMw8897 *self = sMwInstance;
    if (self == NULL)
        return 0;

    /*
     * Bounded diagnostic: every state transition, first 80 only.
     *
     * Raised from 20 on 2026-10-29: a single airportd join attempt burns four
     * transitions (DISASSOCIATE -> INIT -> SCAN, then S_AUTH/S_ASSOC), so the
     * original cap was exhausted by background traffic before the interesting
     * transition happened - which is why the 10:39 join timeout looked like
     * "no state changes at all" in the log.
     */
    {
        static int shown;
        if (shown < 80) {
            shown++;
            MWLOG("newstate: %d -> %d (arg %d) esslen=%u",
                  (int)ic->ic_state, (int)nstate, arg,
                  (unsigned)ic->ic_des_esslen);
        }
    }

    /*
     * C2a: net80211 wants to authenticate to the BSS it just selected. The
     * firmware performs auth+assoc in one 802_11_ASSOCIATE command (P3
     * Marvell8897.cpp:3667-3804), and that command must not run on airportd's
     * ioctl thread, so it is queued on a one-shot thread. The default handler
     * still runs, exactly as iwn_newstate() does for S_AUTH before calling
     * sc_newstate (ItlIwn.cpp:1910-1922).
     */
    if (nstate == IEEE80211_S_AUTH) {
        const int ret = self->fSoftc.savedNewState
                            ? self->fSoftc.savedNewState(ic, nstate, arg) : 0;
        if (!self->fSoftc.assocPending &&
            self->fSoftc.radioUp && !self->fSoftc.radioDegraded) {
            self->fSoftc.assocPending = 1;
            thread_t th = NULL;
            const kern_return_t kr =
                kernel_thread_start(&ItlMw8897::hwAssocThreadEntry, self, &th);
            if (kr == KERN_SUCCESS) {
                thread_deallocate(th);
                MWLOG("newstate: S_AUTH -> 802_11_ASSOCIATE queued");
            } else {
                self->fSoftc.assocPending = 0;
                MWLOG("newstate: S_AUTH -> thread start failed 0x%x", kr);
            }
        }
        return ret;
    }

    if (nstate != IEEE80211_S_SCAN)
        return self->fSoftc.savedNewState ? self->fSoftc.savedNewState(ic, nstate, arg) : 0;

    /*
     * A scan request with a desired SSID means the user picked a network:
     * net80211 is waiting for scan results so it can choose a BSS and move to
     * AUTH (this is what ieee80211_end_scan() does). That needs a fresh firmware
     * scan, which must not run here, so it goes to a one-shot thread.
     */
    if (ic->ic_des_esslen > 0) {
        ic->ic_state = IEEE80211_S_SCAN;
        /*
         * end_scan itself asks for S_SCAN when it declines (it calls
         * ieee80211_next_scan()), and that reaches this hook from inside the
         * join thread. Starting another firmware scan right there would loop
         * the join thread through full scans as long as match_bss keeps
         * refusing the BSS. One refusal per MW8897_DECLINE_BACKOFF_MS is
         * enough: airportd re-issues the join on its own ~10 s timer, and the
         * reason was already logged by mwLogJoinCandidates().
         */
        if (self->fSoftc.joinDeclinedAt != 0 &&
            (mwAbsMs() - self->fSoftc.joinDeclinedAt) < MW8897_DECLINE_BACKOFF_MS) {
            MWLOG("newstate: S_SCAN after a declined end_scan, not rescanning "
                  "for %u ms", (unsigned)MW8897_DECLINE_BACKOFF_MS);
            return 0;
        }
        self->fSoftc.joinDeclinedAt = 0;
        MWLOG("newstate: S_SCAN -> join requested for \"%.*s\"",
              (int)ic->ic_des_esslen, (const char *)ic->ic_des_essid);
        if (self->fSoftc.assocAid != 0) {
            self->fSoftc.swRequests++;
            self->mwTrace("switch requested");
        }
        return self->hwStartJoinThread() ? 0 : 0;
    }

    /*
     * Never run the firmware scan on this thread. This hook is reached from
     * airportd's ioctl thread and a scan blocks for seconds on command
     * timeouts; doing it inline stalled the workloop in the first C1 attempt.
     *
     * But it does have to happen: a plain (target-less) scan is how airportd
     * learns which networks exist, and ic_tree used to be refreshed ONLY when a
     * join triggered a scan. Measured 2026-10-29 19:06:
     * `networksetup -setairportnetwork en4 "iQOO Neo10 Pro"` answered "Could not
     * find network" for an AP that was on the air, and there was no way to
     * switch access points without a reboot. So queue the same firmware scan the
     * join path uses, minus end_scan (a plain scan must not start a join).
     */
    ic->ic_state = IEEE80211_S_SCAN;
    if (self->hwStartRefreshThread()) {
        MWLOG("newstate: S_SCAN -> refresh queued (had aps=%u)",
              self->fSoftc.scanAps);
    } else {
        MWLOG("newstate: S_SCAN -> state set, cached ic_tree aps=%u (no refresh: "
              "pending=%u cooldown=%u)", self->fSoftc.scanAps,
              self->fSoftc.refreshPending, self->fSoftc.refreshCooldown);
    }
    return 0;
}

/*
 * Windows-driver batch, item 1/2: boot-arg parsing and PS_MODE_ENH.
 *
 * docs/WINDOWS-DRIVER-RE.md §3.1/§3.2. The Windows driver never lets the chip
 * stay in its own power-save state after association; our HAL had no PSM code
 * at all, and the post-assoc HostCmd deadlock (0x0003/0x0024/0x0006 all timing
 * out) is exactly what a sleeping firmware looks like. Every item is switchable
 * so a bad one can be isolated without a rebuild.
 */
/*
 * Switch observability, IORegistry variant.
 *
 * unified log on this machine intermittently loses an entire boot's kernel
 * messages, which made every switching experiment a guess. These counters and
 * the rolling string live on the PCI device, so `ioreg -l | grep mw8897`
 * always shows the last switch's steps.
 */
void
ItlMw8897::mwPublishStatus()
{
    if (fSoftc.dev == NULL)
        return;
    fSoftc.dev->setProperty("mw8897.switch.requests",
                            (unsigned long long)fSoftc.swRequests, 32);
    fSoftc.dev->setProperty("mw8897.deauth.ok",
                            (unsigned long long)fSoftc.swDeauthOk, 32);
    fSoftc.dev->setProperty("mw8897.deauth.fail",
                            (unsigned long long)fSoftc.swDeauthFail, 32);
    fSoftc.dev->setProperty("mw8897.keyremove",
                            (unsigned long long)fSoftc.swKeyRemove, 32);
    fSoftc.dev->setProperty("mw8897.endscan.declined",
                            (unsigned long long)fSoftc.swEndDeclined, 32);
    fSoftc.dev->setProperty("mw8897.endscan.selected",
                            (unsigned long long)fSoftc.swEndSelected, 32);
    /*
     * TX ring counters (mwifiex model, 2026-11-01). `mw8897.tx.kicks` counts
     * DNLD_RDY doorbells, `mw8897.tx.batches` the bursts that carried at least
     * one frame: their ratio is the frames-per-doorbell the firmware sees, i.e.
     * how much it has to aggregate. `ringfull` rising while `reclaims` does not
     * is a firmware that stopped consuming; both rising is normal backpressure.
     */
    fSoftc.dev->setProperty("mw8897.tx.kicks",
                            (unsigned long long)fSoftc.txKicks, 32);
    /* Wakes are rare by design: they only happen when the sleep cookie says the
     * firmware is dozing. A number close to tx.kicks would mean the cookie is
     * unreadable and the old per-frame doorbell behaviour is back. */
    fSoftc.dev->setProperty("mw8897.tx.wakes",
                            (unsigned long long)fSoftc.txWakes, 32);
    fSoftc.dev->setProperty("mw8897.tx.stallkicks",
                            (unsigned long long)fSoftc.txStallKicks, 32);
    fSoftc.dev->setProperty("mw8897.tx.batches",
                            (unsigned long long)fSoftc.txBatches, 32);
    fSoftc.dev->setProperty("mw8897.tx.ringfull",
                            (unsigned long long)fSoftc.txRingFull, 32);
    fSoftc.dev->setProperty("mw8897.tx.reclaims",
                            (unsigned long long)fSoftc.txReclaims, 32);
    fSoftc.dev->setProperty("mw8897.tx.stalled",
                            (unsigned long long)(fSoftc.txStalled ? 1 : 0), 32);
    fSoftc.dev->setProperty("mw8897.tx.pending",
                            (unsigned long long)fSoftc.txPending, 32);
    fSoftc.dev->setProperty("mw8897.tx.wr",
                            (unsigned long long)fSoftc.txWr, 32);
    fSoftc.dev->setProperty("mw8897.tx.rd",
                            (unsigned long long)fSoftc.txRd, 32);
    fSoftc.dev->setProperty("mw8897.tx.sent",
                            (unsigned long long)fSoftc.txSent, 32);
    /*
     * Submission cadence: the interval between mwStartTask entries and how many
     * frames each entry found. `gapmax` in the tens of milliseconds with
     * `found1` dominating means if_start is one frame per call and the whole
     * uplink is paced by whatever calls it.
     */
    fSoftc.dev->setProperty("mw8897.tx.gapms.max",
                            (unsigned long long)fSoftc.txGapMaxMs, 32);
    fSoftc.dev->setProperty("mw8897.tx.gapms.avg",
                            (unsigned long long)(fSoftc.txGapCount
                                ? fSoftc.txGapSumMs / fSoftc.txGapCount : 0), 32);
    fSoftc.dev->setProperty("mw8897.tx.found0",
                            (unsigned long long)fSoftc.txFound0, 32);
    fSoftc.dev->setProperty("mw8897.tx.found1",
                            (unsigned long long)fSoftc.txFound1, 32);
    fSoftc.dev->setProperty("mw8897.tx.foundN",
                            (unsigned long long)fSoftc.txFoundN, 32);
    /* PSM: asleep-vs-awake tick counts since association. A large asleep share
     * on a link that is moving traffic is the answer to "why is it slow". */
    fSoftc.dev->setProperty("mw8897.ps.asleep",
                            (unsigned long long)fSoftc.psAsleepTicks, 32);
    fSoftc.dev->setProperty("mw8897.ps.awake",
                            (unsigned long long)fSoftc.psAwakeTicks, 32);
    fSoftc.dev->setProperty("mw8897.ps.cookie",
                            (unsigned long long)(fSoftc.sleepCookie
                                ? *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy()
                                : 0), 32);
    /* ADDBA: requests seen vs responses the firmware accepted. reqs rising with
     * rsp.ok flat means the AP asks for A-MPDU and we fail to answer. */
    fSoftc.dev->setProperty("mw8897.addba.reqs",
                            (unsigned long long)fSoftc.addbaReqs, 32);
    fSoftc.dev->setProperty("mw8897.addba.rsp_ok",
                            (unsigned long long)fSoftc.addbaRspOk, 32);
    fSoftc.dev->setProperty("mw8897.addba.rsp_fail",
                            (unsigned long long)fSoftc.addbaRspFail, 32);
    /* Policy refusals (rxba gate) and the mode itself: refused rising with
     * rsp_ok stable and rxba=2 means the AP keeps asking on a gated TID and
     * the link is running on TID 0 aggregation only. */
    fSoftc.dev->setProperty("mw8897.addba.refused",
                            (unsigned long long)fSoftc.addbaRefused, 32);
    fSoftc.dev->setProperty("mw8897.rxba",
                            (unsigned long long)fSoftc.rxbaMode, 32);
    /*
     * Experiment knobs (2026-11-10). rxauto=0 means the recovery ladder has
     * been switched off - the default since 2026-11-11, because with it on the
     * machine hard-froze minutes after a stall; rxheld counts the stalls it
     * deliberately left alone, frzprobe/frzprobe.done say whether
     * a healthy-state probe was requested and whether it fired, and tune says
     * whether the root-only tune file was found at attach.
     */
    fSoftc.dev->setProperty("mw8897.rxauto",
                            (unsigned long long)fSoftc.rxAuto, 32);
    fSoftc.dev->setProperty("mw8897.rxheld",
                            (unsigned long long)fSoftc.rxHeld, 32);
    fSoftc.dev->setProperty("mw8897.frzprobe",
                            (unsigned long long)fSoftc.frzProbeMs, 32);
    fSoftc.dev->setProperty("mw8897.frzprobe.n",
                            (unsigned long long)fSoftc.frzProbeN, 32);
    fSoftc.dev->setProperty("mw8897.tune",
                            (unsigned long long)(fSoftc.tuneFileSeen ? 1 : 0), 32);
    /*
     * 6-2 / 6-3 (2026-11-18). rssi.period is the interval the boot is running
     * with (0 = the poll is off); scan.refresh says whether the background
     * sweep thread is allowed at all. The evt.* counters are the ones that were
     * missing from every earlier capture: if one of them moves while RX is
     * frozen, that event is part of the root cause.
     */
    fSoftc.dev->setProperty("mw8897.rssi.period",
                            (unsigned long long)fSoftc.rssiPeriodMs, 32);
    fSoftc.dev->setProperty("mw8897.scan.refresh",
                            (unsigned long long)(fSoftc.scanRefreshOff ? 0 : 1), 32);
    fSoftc.dev->setProperty("mw8897.evt.psawake",
                            (unsigned long long)fSoftc.evtPsAwake, 32);
    fSoftc.dev->setProperty("mw8897.evt.pssleep",
                            (unsigned long long)fSoftc.evtPsSleep, 32);
    fSoftc.dev->setProperty("mw8897.evt.txpause",
                            (unsigned long long)fSoftc.evtTxPause, 32);
    fSoftc.dev->setProperty("mw8897.evt.hsact",
                            (unsigned long long)fSoftc.evtHsAct, 32);
    fSoftc.dev->setProperty("mw8897.evt.rxbasync",
                            (unsigned long long)fSoftc.evtRxbaSync, 32);
    fSoftc.dev->setProperty("mw8897.evt.portrelease",
                            (unsigned long long)fSoftc.evtPortRelease, 32);
    fSoftc.dev->setProperty("mw8897.evt.wmm",
                            (unsigned long long)fSoftc.evtWmm, 32);
    /*
     * P7 power management (2026-11-24). All zeros/off on a default boot; the
     * state is numeric so a reader does not need the enum: 0 awake, 1 pending,
     * 2 confirm, 3 sleep, 4 wake-pending, 5 recovery.
     */
    fSoftc.dev->setProperty("mw8897.ps.state",
                            (unsigned long long)fSoftc.psState, 32);
    fSoftc.dev->setProperty("mw8897.ps.transitions",
                            (unsigned long long)fSoftc.psTransitions, 32);
    fSoftc.dev->setProperty("mw8897.ps.events.sleep",
                            (unsigned long long)fSoftc.psSleepEvents, 32);
    fSoftc.dev->setProperty("mw8897.ps.events.awake",
                            (unsigned long long)fSoftc.psAwakeEvents, 32);
    fSoftc.dev->setProperty("mw8897.ps.events.deepawake",
                            (unsigned long long)fSoftc.psDeepAwake, 32);
    fSoftc.dev->setProperty("mw8897.ps.recoveries",
                            (unsigned long long)fSoftc.psRecoveries, 32);
    fSoftc.dev->setProperty("mw8897.hs.on",
                            (unsigned long long)fSoftc.hsOn, 32);
    fSoftc.dev->setProperty("mw8897.hs.suspend",
                            (unsigned long long)fSoftc.hsSuspendOn, 32);
    fSoftc.dev->setProperty("mw8897.hs.configured",
                            (unsigned long long)fSoftc.hsConfigured, 32);
    fSoftc.dev->setProperty("mw8897.hs.activated",
                            (unsigned long long)fSoftc.hsActivated, 32);
    fSoftc.dev->setProperty("mw8897.hs.cancelled",
                            (unsigned long long)fSoftc.hsCancelled, 32);
    fSoftc.dev->setProperty("mw8897.hs.actreq",
                            (unsigned long long)fSoftc.hsActReqs, 32);
    fSoftc.dev->setProperty("mw8897.hs.pending",
                            (unsigned long long)fSoftc.hsActPending, 32);
    fSoftc.dev->setProperty("mw8897.autods.on",
                            (unsigned long long)fSoftc.autoDsOn, 32);
    fSoftc.dev->setProperty("mw8897.autods.enables",
                            (unsigned long long)fSoftc.autoDsEnables, 32);
    fSoftc.dev->setProperty("mw8897.autods.awakes",
                            (unsigned long long)fSoftc.autoDsAwakes, 32);
    fSoftc.dev->setProperty("mw8897.autods.fails",
                            (unsigned long long)fSoftc.autoDsFails, 32);
    fSoftc.dev->setProperty("mw8897.psmode.on",
                            (unsigned long long)fSoftc.psModeOn, 32);
    fSoftc.dev->setProperty("mw8897.psmode.applied",
                            (unsigned long long)fSoftc.psModeApplied, 32);
    fSoftc.dev->setProperty("mw8897.psmode.enables",
                            (unsigned long long)fSoftc.psModeEnables, 32);
    fSoftc.dev->setProperty("mw8897.psmode.disables",
                            (unsigned long long)fSoftc.psModeDisables, 32);
    fSoftc.dev->setProperty("mw8897.psmode.uapsd",
                            (unsigned long long)fSoftc.uapsdOn, 32);
    /*
     * Firmware dump (2026-11-10). The blob is published only when a new capture
     * exists, like the freeze snapshot: reallocating up to 64 KB every 2 s would
     * be pure churn, and the userland watcher turns the hex into a .bin file
     * (a kext cannot write one).
     */
    fSoftc.dev->setProperty("mw8897.fwdump.seq",
                            (unsigned long long)fSoftc.fwDumpSeq, 32);
    fSoftc.dev->setProperty("mw8897.fwdump.status",
                            (unsigned long long)fSoftc.fwDumpStatus, 32);
    fSoftc.dev->setProperty("mw8897.fwdump.bytes",
                            (unsigned long long)fSoftc.fwDumpBytes, 32);
    fSoftc.dev->setProperty("mw8897.fwdump.regions",
                            (unsigned long long)fSoftc.fwDumpRegions, 32);
    fSoftc.dev->setProperty("mw8897.fwdump.budget",
                            (unsigned long long)fSoftc.fwDumpBudget, 32);
    /*
     * What the firmware claimed its dump was: the raw region count and the first
     * region lengths as hex "count:size0,size1,...". This is what explains a
     * wedged chip reporting 60 regions where a healthy one reported 9 - the byte
     * image alone cannot.
     */
    fSoftc.dev->setProperty("mw8897.fwdump.count",
                            (unsigned long long)fSoftc.fwdDumpCount, 32);
    {
        char desc[160];
        int n = 0;
        n += snprintf(desc + n, sizeof(desc) - n, "%u:",
                      (unsigned)fSoftc.fwdDumpCount);
        for (UInt32 i = 0; i < 16 && n < (int)sizeof(desc) - 12; i++) {
            if (fSoftc.fwdDumpSize[i] == 0 && i > 0)
                break;
            n += snprintf(desc + n, sizeof(desc) - n, "%s%u",
                          i ? "," : "", (unsigned)fSoftc.fwdDumpSize[i]);
        }
        fSoftc.dev->setProperty("mw8897.fwdump.desc", desc);
    }
    if (fSoftc.fwDumpBytes > 0 && gFwDumpPublishedSeq != fSoftc.fwDumpSeq) {
        OSData *blob = OSData::withBytes(gFwDump, fSoftc.fwDumpBytes);
        if (blob != NULL) {
            fSoftc.dev->setProperty("mw8897.fwdump.data", blob);
            blob->release();
            gFwDumpPublishedSeq = fSoftc.fwDumpSeq;
        }
    }
    fSoftc.dev->setProperty("mw8897.addba.tx_ok",
                            (unsigned long long)fSoftc.txBaOk, 32);
    fSoftc.dev->setProperty("mw8897.addba.tx_fail",
                            (unsigned long long)fSoftc.txBaFail, 32);
    /*
     * tx_tids is now LIVE sessions, not attempts (it used to publish txBaDone,
     * which never shrank, so "1" could mean "asked once, refused").
     * tx_dead: the AP refused, feature off for this boot. tx_kills: the kill
     * switch fired. assoc.mode: ic_curmode after the protocol promotion
     * (net80211 enum: 5=A, 6=B, 7=G, 11=N, 12=AC, 13=AX).
     */
    fSoftc.dev->setProperty("mw8897.addba.tx_tids",
                            (unsigned long long)fSoftc.txBaTids, 32);
    fSoftc.dev->setProperty("mw8897.addba.tx_dead",
                            (unsigned long long)(fSoftc.txBaDead ? 1 : 0), 32);
    fSoftc.dev->setProperty("mw8897.addba.tx_kills",
                            (unsigned long long)fSoftc.txBaKills, 32);
    fSoftc.dev->setProperty("mw8897.assoc.mode",
                            (unsigned long long)fSoftc.assocMode, 32);
    /* ni_chw (0=20, 1=40, 2=80, ...) and the VHT capability word that was
     * actually advertised - the two values that say whether 802.11ac is live. */
    fSoftc.dev->setProperty("mw8897.assoc.chw",
                            (unsigned long long)fSoftc.assocChw, 32);
    fSoftc.dev->setProperty("mw8897.vht.caps",
                            (unsigned long long)fSoftc.vhtCapsEffective, 32);
    /*
     * Freeze snapshot, published only when a new one exists (the status publish
     * runs every 2 s; reallocating three OSData blocks each time would be pure
     * churn). The order matters for the reader: seq, then the three blobs.
     */
    if (gFrz.seq != 0 && gFrz.seq != gFrzPublishedSeq) {
        OSData *d;
        d = OSData::withBytes(gFrz.regAddr, MW_FRZ_REGS * sizeof(UInt32));
        if (d != NULL) {
            fSoftc.dev->setProperty("mw8897.freeze.regaddr", d);
            d->release();
        }
        d = OSData::withBytes(gFrz.regVal, MW_FRZ_REGS * sizeof(UInt32));
        if (d != NULL) {
            fSoftc.dev->setProperty("mw8897.freeze.regval", d);
            d->release();
        }
        d = OSData::withBytes(gFrz.hist, MW_FRZ_HIST * 8u * sizeof(UInt32));
        if (d != NULL) {
            fSoftc.dev->setProperty("mw8897.freeze.hist", d);
            d->release();
        }
        {
            /* events packed as {ms, id, len, body0..3} */
            UInt32 ev[MW_FRZ_EVT][8];
            for (unsigned i = 0; i < MW_FRZ_EVT; i++) {
                ev[i][0] = gFrz.evtMs[i];
                ev[i][1] = gFrz.evtId[i];
                ev[i][2] = gFrz.evtLen[i];
                for (unsigned b = 0; b < 4; b++)
                    ev[i][3 + b] = gFrz.evtBody[i][b];
                ev[i][7] = 0;
            }
            d = OSData::withBytes(ev, sizeof(ev));
            if (d != NULL) {
                fSoftc.dev->setProperty("mw8897.freeze.evt", d);
                d->release();
            }
        }
        fSoftc.dev->setProperty("mw8897.freeze.seq",
                                (unsigned long long)gFrz.seq, 32);
        fSoftc.dev->setProperty("mw8897.freeze.ms",
                                (unsigned long long)gFrz.ms, 64);
        fSoftc.dev->setProperty("mw8897.freeze.nregs",
                                (unsigned long long)gFrz.regN, 32);
        fSoftc.dev->setProperty("mw8897.freeze.nevt",
                                (unsigned long long)gFrz.evtN, 32);
        fSoftc.dev->setProperty("mw8897.freeze.reason", gFrz.reason);
        gFrzPublishedSeq = gFrz.seq;
    }
    /*
     * HostCmd 0x0086 memory probe, published once per new probe.
     *
     * The comparison the reader should make is against the healthy words in the
     * kMwMemProbeAddr comment: [0] reading 0xE59FF01C after a wedge means the
     * command CPU could still read ITCM while the RX engine was dead, which is
     * the difference between "the firmware is gone" and "one engine is stuck".
     */
    if (fSoftc.memProbeSeq != 0 && fSoftc.memProbeSeq != fSoftc.memProbePubSeq) {
        OSData *d;
        d = OSData::withBytes(fSoftc.memAddr, sizeof(fSoftc.memAddr));
        if (d != NULL) {
            fSoftc.dev->setProperty("mw8897.memprobe.addr", d);
            d->release();
        }
        d = OSData::withBytes(fSoftc.memVal, sizeof(fSoftc.memVal));
        if (d != NULL) {
            fSoftc.dev->setProperty("mw8897.memprobe.val", d);
            d->release();
        }
        fSoftc.dev->setProperty("mw8897.memprobe.seq",
                                (unsigned long long)fSoftc.memProbeSeq, 32);
        fSoftc.dev->setProperty("mw8897.memprobe.n",
                                (unsigned long long)fSoftc.memProbeN, 32);
        fSoftc.dev->setProperty("mw8897.memprobe.ok",
                                (unsigned long long)fSoftc.memProbeOk, 32);
        fSoftc.dev->setProperty("mw8897.memprobe.fail",
                                (unsigned long long)fSoftc.memProbeFail, 32);
        if (fSoftc.memProbeWhy != NULL)
            fSoftc.dev->setProperty("mw8897.memprobe.why", fSoftc.memProbeWhy);
        fSoftc.memProbePubSeq = fSoftc.memProbeSeq;
    }
    /*
     * Chunked ITCM scan. The per-chunk arrays are published once per pass (2 KB
     * of OSData every 2 s would be pointless churn); the counters are cheap.
     */
    if (fSoftc.memScanOn != 0) {
        OSData *d;
        fSoftc.dev->setProperty("mw8897.memscan.on",
                                (unsigned long long)1, 32);
        fSoftc.dev->setProperty("mw8897.memscan.period",
                                (unsigned long long)fSoftc.memScanPeriodMs, 32);
        fSoftc.dev->setProperty("mw8897.memscan.pass",
                                (unsigned long long)fSoftc.memScanPass, 32);
        fSoftc.dev->setProperty("mw8897.memscan.words",
                                (unsigned long long)fSoftc.memScanWords, 32);
        fSoftc.dev->setProperty("mw8897.memscan.stalls",
                                (unsigned long long)fSoftc.memScanStalls, 32);
        fSoftc.dev->setProperty("mw8897.memscan.ok",
                                (unsigned long long)fSoftc.memScanOk, 32);
        fSoftc.dev->setProperty("mw8897.memscan.fail",
                                (unsigned long long)fSoftc.memScanFail, 32);
        fSoftc.dev->setProperty("mw8897.memscan.changed",
                                (unsigned long long)fSoftc.memScanChanged, 32);
        fSoftc.dev->setProperty("mw8897.memscan.stablen",
                                (unsigned long long)fSoftc.memScanStableN, 32);
        fSoftc.dev->setProperty("mw8897.memscan.captures",
                                (unsigned long long)fSoftc.memScanCaptureN, 32);
        fSoftc.dev->setProperty("mw8897.memscan.cand",
                                (unsigned long long)fSoftc.memScanCand, 32);
        if (fSoftc.memScanPass != 0 &&
            fSoftc.memScanPass != fSoftc.memScanPubPass) {
            d = OSData::withBytes(fSoftc.memScanCrc,
                                  sizeof(fSoftc.memScanCrc));
            if (d != NULL) {
                fSoftc.dev->setProperty("mw8897.memscan.crc", d);
                d->release();
            }
            d = OSData::withBytes(fSoftc.memScanStable,
                                  sizeof(fSoftc.memScanStable));
            if (d != NULL) {
                fSoftc.dev->setProperty("mw8897.memscan.stable", d);
                d->release();
            }
            fSoftc.memScanPubPass = fSoftc.memScanPass;
        }
        if (fSoftc.memScanCandChunk != 0xFFFFFFFFu) {
            /*
             * One chunk that had been stable and then moved: old and new words,
             * so the "which words changed" answer is readable from ioreg alone.
             */
            d = OSData::withBytes(fSoftc.memScanCandBase,
                                  sizeof(fSoftc.memScanCandBase));
            if (d != NULL) {
                fSoftc.dev->setProperty("mw8897.memscan.candbase", d);
                d->release();
            }
            d = OSData::withBytes(fSoftc.memScanCandVal,
                                  sizeof(fSoftc.memScanCandVal));
            if (d != NULL) {
                fSoftc.dev->setProperty("mw8897.memscan.candval", d);
                d->release();
            }
            fSoftc.dev->setProperty("mw8897.memscan.candchunk",
                                    (unsigned long long)fSoftc.memScanCandChunk,
                                    32);
        }
    }
    /*
     * PCIe link power state, read-only (mwAspmSurvey). `aspm` is Link Control
     * bits 1:0 (0 off, 1 L0s, 2 L1, 3 both); `l1ss` is 0xFFFFFFFF when the L1
     * substates capability is absent, otherwise its control word (bit0
     * PCIPM-L1.2, bit1 ASPM-L1.1, bit2 ASPM-L1.2).
     */
    if (fSoftc.aspmSurveyN != 0) {
        fSoftc.dev->setProperty("mw8897.aspm.surveys",
                                (unsigned long long)fSoftc.aspmSurveyN, 32);
        fSoftc.dev->setProperty("mw8897.aspm.lnkcap",
                                (unsigned long long)fSoftc.aspmDevLnkCap, 32);
        fSoftc.dev->setProperty("mw8897.aspm.lnkctl",
                                (unsigned long long)fSoftc.aspmDevLnkCtl, 32);
        fSoftc.dev->setProperty("mw8897.aspm.lnksta",
                                (unsigned long long)fSoftc.aspmDevLnkSta, 32);
        fSoftc.dev->setProperty("mw8897.aspm.lnkctl2",
                                (unsigned long long)fSoftc.aspmDevLnkCtl2, 32);
        fSoftc.dev->setProperty("mw8897.gpio.sbrg",
                                (unsigned long long)fSoftc.gpioSbrg, 32);
        fSoftc.dev->setProperty("mw8897.gpio.p12",
                                (unsigned long long)fSoftc.gpioP12, 32);
        fSoftc.dev->setProperty("mw8897.gpio.p15",
                                (unsigned long long)fSoftc.gpioP15, 32);
        fSoftc.dev->setProperty("mw8897.gpio.ok",
                                (unsigned long long)fSoftc.gpioOk, 32);
        fSoftc.dev->setProperty("mw8897.gpio.cycles",
                                (unsigned long long)fSoftc.gpioCycles, 32);
        fSoftc.dev->setProperty("mw8897.aspm.devcap2",
                                (unsigned long long)fSoftc.aspmDevCap2, 32);
        fSoftc.dev->setProperty("mw8897.aspm.l1sscap",
                                (unsigned long long)fSoftc.aspmL1ssCap, 32);
        fSoftc.dev->setProperty("mw8897.aspm.l1ssctl",
                                (unsigned long long)fSoftc.aspmL1ssCtl, 32);
        fSoftc.dev->setProperty("mw8897.aspm.parent.lnkctl",
                                (unsigned long long)fSoftc.aspmParentLnkCtl,
                                32);
        fSoftc.dev->setProperty("mw8897.aspm.parent.l1ssctl",
                                (unsigned long long)fSoftc.aspmParentL1ssCtl,
                                32);
    }
    fSoftc.dev->setProperty("mw8897.aspm.fix",
                            (unsigned long long)fSoftc.aspmFixed, 32);
    fSoftc.dev->setProperty("mw8897.aspm.parent.on",
                            (unsigned long long)fSoftc.aspmParentOnly, 32);
    fSoftc.dev->setProperty("mw8897.aspm.parent.fix",
                            (unsigned long long)fSoftc.aspmParentFixed, 32);
    /*
     * Recovery pipeline: where the last attempt stopped. Stages follow the
     * upstream names (quiesce -> stop-fw -> reset -> download -> data-path ->
     * mlme -> done/failed), so "the chip came back but the station never
     * rejoined" is distinguishable from "the reset did nothing".
     */
    if (fSoftc.restartStage != 0 || fSoftc.restarts != 0) {
        fSoftc.dev->setProperty("mw8897.restart.stage",
                                (unsigned long long)fSoftc.restartStage, 32);
        fSoftc.dev->setProperty("mw8897.restart.stage.name",
                                mwRstStageName(fSoftc.restartStage));
        fSoftc.dev->setProperty("mw8897.restart.stage.rc",
                                (unsigned long long)fSoftc.restartRc, 32);
        fSoftc.dev->setProperty("mw8897.restart.stage.ms",
                                (unsigned long long)fSoftc.restartStageMs, 32);
        fSoftc.dev->setProperty("mw8897.restart.trigger",
                                mwRstTrigName(fSoftc.restartTrig));
    }
    fSoftc.dev->setProperty("mw8897.wake.fails",
                            (unsigned long long)fSoftc.wakeFails, 32);
    fSoftc.dev->setProperty("mw8897.cmd.mismatch",
                            (unsigned long long)fSoftc.cmdMismatch, 32);
    /* Joins that skipped their rescan because the boot scan already had the
     * target (fast join). */
    fSoftc.dev->setProperty("mw8897.join.reused",
                            (unsigned long long)fSoftc.joinsReused, 32);
    fSoftc.dev->setProperty("mw8897.trace", fSoftc.swTrace,
                            (int)fSoftc.swTraceLen);
    mwWpaPublishStatus();
}

void
ItlMw8897::mwTrace(const char *what)
{
    if (what == NULL)
        return;
    UInt32 n = fSoftc.swTraceLen;
    UInt32 len = 0;
    while (what[len] != '\0')
        len++;

    if (n + len + 4 > sizeof(fSoftc.swTrace)) {
        fSoftc.swTrace[0] = '\0';
        n = 0;
    }
    if (n != 0 && n + 2 < sizeof(fSoftc.swTrace)) {
        fSoftc.swTrace[n++] = ';';
        fSoftc.swTrace[n++] = ' ';
    }
    for (UInt32 i = 0; i < len && n + 1 < sizeof(fSoftc.swTrace); i++)
        fSoftc.swTrace[n++] = what[i];
    fSoftc.swTrace[n] = '\0';
    fSoftc.swTraceLen = n;
    mwPublishStatus();
}

/*
 * Runtime experiment knobs: one bounded read of a root-only file.
 *
 * Same vnode path the PSK file already uses (WpaNative.cpp:215-247). The
 * buffer is the whole budget: a larger file is truncated, never looped over,
 * and a missing file just means "use the compiled defaults" (AGENTS.md rule 11:
 * bounded work on the service path, no allocation).
 */
static bool
mwTuneRead(char *buf, UInt32 cap)
{
    if (buf == NULL || cap < 2)
        return false;
    buf[0] = '\0';

    vfs_context_t ctx = vfs_context_current();
    vnode_t vp = NULL;
    if (vnode_open(MW8897_TUNE_FILE, FREAD, 0, 0, &vp, ctx) != 0 || vp == NULL)
        return false;

    int total = 0;
    for (int tries = 0; tries < 4 && total < (int)cap - 1; tries++) {
        int resid = 0;
        const int want = (int)cap - 1 - total;
        const int err = vn_rdwr(UIO_READ, vp, buf + total, want, total,
                                UIO_SYSSPACE, IO_NODELOCKED,
                                vfs_context_ucred(ctx), &resid,
                                vfs_context_proc(ctx));
        if (err != 0)
            break;
        const int got = want - resid;
        if (got <= 0)
            break;
        total += got;
    }
    vnode_close(vp, FREAD, ctx);
    buf[total] = '\0';
    return total > 0;
}

/*
 * key=<decimal> lookup in the tune buffer. '#' starts a comment, a line without
 * the key's '=' is skipped, and a missing key returns dflt so a partial file
 * only changes what it actually names.
 */
static UInt32
mwTuneValue(const char *buf, const char *key, UInt32 dflt)
{
    if (buf == NULL || key == NULL)
        return dflt;
    const UInt32 keyLen = (UInt32)strlen(key);
    const char *p = buf;
    for (UInt32 lines = 0; lines < 64 && *p != '\0'; lines++) {
        while (*p == ' ' || *p == '\t' || *p == '\r')
            p++;
        if (*p == '\0')
            break;
        const char *eol = p;
        while (*eol != '\0' && *eol != '\n')
            eol++;
        if (*p != '#' && (UInt32)(eol - p) > keyLen + 1 &&
            strncmp(p, key, keyLen) == 0 && p[keyLen] == '=') {
            const char *q = p + keyLen + 1;
            /*
             * Decimal, or 0x-prefixed hex (2026-11-21, for address-shaped
             * keys such as memscan_base). Existing keys are unaffected: a
             * value that does not start with 0x is parsed exactly as before.
             */
            bool hex = false;
            if (q + 1 < eol && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) {
                hex = true;
                q += 2;
            }
            UInt32 v = 0;
            bool any = false;
            for (; q < eol; q++) {
                UInt32 d;
                if (*q >= '0' && *q <= '9')
                    d = (UInt32)(*q - '0');
                else if (hex && *q >= 'a' && *q <= 'f')
                    d = (UInt32)(*q - 'a' + 10);
                else if (hex && *q >= 'A' && *q <= 'F')
                    d = (UInt32)(*q - 'A' + 10);
                else
                    break;
                v = hex ? (v << 4) | d : v * 10u + d;
                any = true;
            }
            return any ? v : dflt;
        }
        p = (*eol == '\n') ? eol + 1 : eol;
    }
    return dflt;
}

void
ItlMw8897::mwReReadBootArgs()
{
    UInt32 batch = 1, ps = 1, chan = 1, evtbd = MW8897_MAX_EVT_BD_HW, d36 = 0, probe = 1;
    /*
     * Radio restart: OFF by default.
     *
     * It was on ("mw8897.restart=0 disables it") even though the RX watchdog's
     * own note calls the recovery opt-in - and the recovery is the CPU_INTR_RESET
     * pulse plus a secondary bus reset, which is not a no-op on this firmware.
     * Measured 2026-11-01 02:36: a link that had just associated was judged
     * "rx wedged", the restart ran twice, both resets reported failure, and
     * afterwards TX and RX were both dead (tx.stalled=1, no frames for minutes)
     * while the HostCmd channel and RSSI polling kept working. The detection
     * (log line + mw8897.rx/* counters) stays on; only the reset needs the
     * owner's opt-in boot-arg, per the standing "no more self-heal reset"
     * instruction.
     */
    UInt32 restart = 0;   /* mw8897.restart=1 opts in */
    /*
     * Which reset the recovery path performs when it does run (2026-11-11).
     * 1 = the historical CPU_INTR_RESET + SBR ladder, i.e. unchanged
     *     behaviour and the default;
     * 2 = bridge PMCSR D3 -> D0 only (the probe: does the bridge transition
     *     alone move the card?);
     * 3 = device and bridge PMCSR D3 -> D0, then firmware re-download.
     * Upstream mwifiex power-cycles both on this exact machine (DMI quirk
     * "Surface Pro 4" -> QUIRK_FW_RST_D3COLD, pcie_quirks.c:16), so 2 and 3
     * exist to answer whether D3hot is enough or the rail must really be cut,
     * one tune file at a time instead of one rebuild at a time.
     */
    UInt32 resetMode = 1;
    /*
     * Orderly firmware stop before that reset (2026-11-11, tune `fwshutdown`).
     * 0 = never, 1 = always, anything else (the default) = follow resetMode:
     * on for 3, off for 1 and 2. The asymmetry is deliberate - only the
     * device+bridge PMCSR cycle re-downloads firmware, and a firmware that was
     * told to stop stays stopped when the reset that follows cannot bring the
     * chip back. See mwFwShutdown().
     */
    UInt32 fwShutdown = 2;
    /*
     * pmcsrforce: allow a raw PMCSR D3 write on a PCIe ROOT PORT. Off by
     * default because that is a platform-level change (see mwPmCycle) and the
     * 2026-11-11 freeze happened in exactly the window where such a write could
     * first have run. Only the deliberately risky experiment should set it.
     */
    UInt32 pmcsrForce = 0;
    /*
     * 11n association shape, ON by default. `mw8897.ht_self=0` restores the
     * exact pre-2026-11-01 request (the AP's HT Capabilities echoed verbatim,
     * no secondary-channel hint), so the rate change can be A/B'd on one
     * binary instead of needing a rebuild.
     */
    UInt32 htSelf = 1;
    /*
     * 11n enablement. `mw8897.ht_cfg=0` skips HostCmd 0x00CD and
     * `mw8897.wmm=0` drops the WMM IE from the association request, so one
     * binary can A/B the pair by boot-arg alone.
     */
    UInt32 htCfg = 1, wmm = 1;
    /*
     * VHT: OFF by default again (2026-11-08 20:22), with the negotiation now
     * working and measured.
     *
     * Turning the channel flags on proved the whole chain: the first 80 MHz
     * boot negotiated mode=5 (IEEE80211_MODE_11AC), chw=3 (80 MHz),
     * maxRate=867 and node vhtcaps=0x33807030 (the intersection with the AP),
     * i.e. the part that had been broken since day one is fixed. What it also
     * showed is that this firmware cannot move data at 80 MHz: the very first
     * download delivered 52 KB in 20 s and then nothing, rx.frames froze at
     * 1165 with rx.wr pinned, and it stayed that way for 90 s. Same failure at
     * 40 MHz, but there it survives a transfer first.
     *
     * So the feature stays off until the data-path freeze itself is solved;
     * `mw8897.vht=1` reproduces the 80 MHz experiment in one boot.
     */
    UInt32 vht = 0;
    /*
     * Originating our own TX Block Ack, OFF again by default (2026-11-08 00:35).
     *
     * The four deviations from upstream that could explain the 2026-11-02
     * breakage are fixed (per-command add_rsp_result/status_code checked,
     * dialog token increments, a refusal is remembered, EVENT_DELBA/BA_TIMEOUT
     * clear the session), and the kill switch is in place. It still had to be
     * turned off again because of what the 00:31 boot measured: the AP REFUSED
     * the request (addba.tx_fail=1, tx_dead=1), the driver honoured that and
     * stopped asking - and roughly a minute later the RX ring froze exactly as
     * it does in the 2026-11-02 signature (link.datalost=1 at t=97 s, "bulk
     * transfer died"). The kill switch only watches sessions that CAME UP, so a
     * refused request that poisons the firmware anyway slips past it.
     *
     * Conclusion for the record: on this firmware, merely asking for uplink
     * A-MPDU is harmful, success or failure. Uplink aggregation needs a
     * different approach (or a firmware whose BA bookkeeping survives the
     * request); it stays behind `mw8897.tx_ba=1` for a controlled experiment
     * where a reboot is acceptable.
     */
    UInt32 txBa = 0;
    /*
     * Downlink BA gate (2026-11-09). mw8897.rxba=2 accepts an AP's ADDBA on
     * TID 0 only and declines every other TID with status 37; 1 accepts every
     * TID; 0 declines all BA sessions (default since A2).
     *
     * A1 (rxba=2) was deployed and measured against the freeze-1 load: the
     * single-session link ran about 16x faster (195,029 frames before the death
     * vs 18,199) and then froze with the identical register signature -
     * firmware READY, interrupts quiet, ring empty, RX write pointer parked
     * (artifacts/freeze/freeze-1-A1-20261109-131734.txt). So two concurrent
     * sessions were not the sufficient cause; aggregation, or the throughput it
     * unlocks, is still in the picture. A2 removes aggregation entirely and is
     * the pre-2026-11-02 shape, whose stalls the nudge/resync ladder could
     * still recover.
     */
    UInt32 rxba = 0;
    /*
     * Recovery-ladder switch (2026-11-10). 1 = the nudge/resync/escalate ladder
     * behaves as before. 0 exists for one purpose: every freeze snapshot so far
     * was taken after that ladder had already rewritten the RX ring, so nobody
     * has ever seen the register face of a stall the host has not touched. With
     * rxauto=0 the ring is left exactly as the firmware left it and the capture
     * is pristine.
     */
    /*
     * rxauto: OFF by default since 2026-11-11.
     *
     * It used to default to 1, i.e. the stall ladder was allowed to republish
     * the RX read pointer (nudge), rewrite all 32 descriptors (resync) and
     * re-send MAC_CONTROL when RX stopped moving. Measured that evening, twice
     * in a row: two boots with rxauto=1 froze the whole machine ~3-4 minutes
     * after start (no panic, no spindump, that boot's kernel log never reached
     * the disk), and the boot before them logged
     * `rx: ring re-armed after a stall (#1, wr=0x15 rd=0x15 tx=154)` two
     * minutes in - the only host-side write into the RX ring in flight.
     * The next boot with rxauto=0 wedged at ~15 min (datalost=3, rx.wr frozen,
     * `rx: wedged for 30 s`) and the machine stayed up.
     *
     * So the ladder does not recover this firmware and appears to be what turns
     * "RX is dead" into "the platform is dead": it does a read-modify-write of
     * a ring the firmware may still own. Recovery now goes through
     * mwRadioRestart() instead (see the data-loss escalation above), and the
     * knob stays for experiments that need the old behaviour.
     */
    UInt32 rxauto = 0;
    /*
     * One-shot healthy-state probe (2026-11-10): capture the same register set
     * as a freeze, N ms after the service thread starts, on a link that is
     * still moving data. This is the healthy half of the comparison the freeze
     * snapshots never had.
     */
    UInt32 frzprobe = 0;
    /*
     * Firmware memory dump (2026-11-10): fwdump=<bytes> pulls that many bytes of
     * firmware memory at the first declared data-path loss; fwdumptest=<ms> runs
     * the same path once on a healthy chip to prove it works. Both off by
     * default - the capture writes 0xCF4, and it should only ever run because
     * someone asked for it.
     */
    UInt32 fwdump = 0, fwdumptest = 0;
    /*
     * memprobe=1 enables the HostCmd 0x0086 read at a declared data-path loss;
     * memprobetest=<ms> runs the same probe once on a healthy chip so the
     * plumbing (and the address table's expected values) is proven before it is
     * needed on a wedged one. Both off by default: the probe sends commands,
     * and it only makes sense because someone wants to look.
     */
    UInt32 memProbe = 0, memProbeTest = 0;
    /*
     * Chunked ITCM scan (2026-11-20): memscan=1 turns the 16-word probe into a
     * pass over the whole 64 KB ITCM the healthy dump covers. memscan_period
     * is the gap between passes, memscan_capture the wall budget of the pass a
     * declared loss triggers, memscan_dump how many changed chunks get printed,
     * memscan_stable how many quiet passes make a chunk a candidate. All off by
     * default: it issues commands, and should only run because someone asked.
     */
    UInt32 memScan = 0, memScanPeriod = 300000, memScanCapture = 15000;
    UInt32 memScanDump = 4, memScanStable = 2;
    /*
     * memscan_base selects the 64 KB window the scan walks. 0 = ITCM (the
     * vector table up), any other value = that byte address, e.g. 0x04000000
     * for the DRAM area the firmware's pointers keep naming (2026-11-21).
     */
    UInt32 memScanBase = MW_MEMSCAN_BASE;
    /*
     * memscan_window / memscan_gap: read this many words, then pause this many
     * milliseconds. Defaults reproduce the continuous full-window scan; for a
     * suspicious region use 256 / 1000 (2026-11-21: 16k consecutive reads at
     * 0x04000000 killed the command CPU).
     */
    UInt32 memScanWindow = 0, memScanGap = 0;
    /* memscan_words: words per pass (default the whole 64 KB window). */
    UInt32 memScanWords = MW_MEMSCAN_CHUNKS * MW_MEMSCAN_CHUNK_WORDS;
    /*
     * ptrflush=0 restores the pre-2026-11-20 publish path (no read-back after
     * the pointer write); aspmsurvey=0 turns off the read-only link-survey
     * logging. Both default to 1: the read-back is upstream's own mitigation
     * and the survey only reads config space.
     */
    UInt32 ptrFlush = 1, aspmSurvey = 1, aspmFix = 0;   /* aspm_fix default OFF: see mwAspmQuiesce */
    /* aspm_parent=1: E4, clear L1.1|L1.2 only on the immediate parent. */
    UInt32 aspmParent = 0;
    /* Boot-only rail experiment; default off. See mwGpioRailTest(). */
    UInt32 railTest = 0;
    /* Test-only ACPI D3cold request (mwifiex quirk equivalent). */
    UInt32 d3cold = 0;
    /* PCIe FLR reset method / one-shot post-boot test. */
    UInt32 flr = 0, flrTest = 0;
    /*
     * frzstall=<s>: independent RX-freeze trigger for diagnostic captures. The
     * production watchdog needs submissions to notice a dead link, and a wedged
     * RX stops TX too, so the wedge that actually matters can go unnoticed for
     * minutes (2026-11-10 22:14: rx.frames and tx.sent both pinned, datalost 0).
     * This fires purely on "RX has not advanced for N seconds" and is off by
     * default.
     */
    UInt32 frzstall = 0;
    /*
     * Fast join and scan dwell, both about connection time (2026-11-02).
     * mw8897.fast_join=0 forces a fresh scan before every association;
     * mw8897.scan_dwell=<ms> raises the per-channel dwell if an AP that only
     * answers slowly stops showing up (default 60 ms active, 120 ms DFS).
     */
    UInt32 fastJoin = 1, dwellMs = 0;
    /*
     * RX-stall discriminator (2026-11-18, task 6-2).
     *
     * On an associated link the HAL already refuses to scan (see
     * hwStartRefreshThread), so the only periodic host->firmware traffic left
     * is the RSSI poll. `rssi_ms` moves or removes it without a rebuild:
     *   0      -> never poll (the strongest form of "does the command channel
     *             perturb RX submission?");
     *   30000  -> one poll every 30 s (keeps the signal readout alive);
     *   unset  -> 2000, the historical ~2 s cadence.
     * `scan_refresh=0` additionally turns the background-refresh thread off for
     * the same boot, so a single boot can be run with zero optional scans.
     *
     * Both are tune-first (file beats boot-arg), like every other experiment
     * knob: one binary, one file write, one reboot.
     */
    UInt32 rssiMs = 2000, scanRefresh = 1;
    /*
     * P7 power management (2026-11-24). All five keys default to 0, so the
     * binary behaves exactly like 830bb4f3 until an experiment asks for one
     * feature. hs_suspend is separate from hs on purpose: configuring Host
     * Sleep is harmless, but sending it from the suspend callback changes the
     * S4 path that was verified on 2026-11-23, so that step needs its own key.
     */
    UInt32 hs = 0, hsSuspend = 0, autoDs = 0, psMode = 0, uapsd = 0;
    PE_parse_boot_argn("mw8897.re_batch", &batch, sizeof(batch));
    PE_parse_boot_argn("mw8897.re_psmode", &ps, sizeof(ps));
    PE_parse_boot_argn("mw8897.re_chanregion", &chan, sizeof(chan));
    PE_parse_boot_argn("mw8897.re_evtbd", &evtbd, sizeof(evtbd));
    PE_parse_boot_argn("mw8897.re_desc36", &d36, sizeof(d36));
    PE_parse_boot_argn("mw8897.re_probe", &probe, sizeof(probe));
    PE_parse_boot_argn("mw8897.ht_self", &htSelf, sizeof(htSelf));
    PE_parse_boot_argn("mw8897.ht_cfg", &htCfg, sizeof(htCfg));
    PE_parse_boot_argn("mw8897.wmm", &wmm, sizeof(wmm));
    PE_parse_boot_argn("mw8897.vht", &vht, sizeof(vht));
    PE_parse_boot_argn("mw8897.tx_ba", &txBa, sizeof(txBa));
    PE_parse_boot_argn("mw8897.rxba", &rxba, sizeof(rxba));
    /* Parsed here, before the tune block, because the tune file wins. */
    PE_parse_boot_argn("mw8897.resetmode", &resetMode, sizeof(resetMode));
    PE_parse_boot_argn("mw8897.fwshutdown", &fwShutdown, sizeof(fwShutdown));
    /*
     * `restart` had the same bug `resetmode` was fixed for: only the boot-arg
     * was read, so `restart=1` in the tune file did nothing and the 30 s
     * watchdog kept logging "radio restart disabled (mw8897.restart=1 enables
     * it)" while that exact line sat in the file - measured 2026-11-11 13:52
     * (b905e5dd, tune restart=1, log "disabled", mw8897.restarts stuck at 0).
     * Every other knob is tune-first; this one now is too.
     */
    PE_parse_boot_argn("mw8897.restart", &restart, sizeof(restart));
    PE_parse_boot_argn("mw8897.pmcsrforce", &pmcsrForce, sizeof(pmcsrForce));
    /* Parsed before the tune block, so a tune-file key still wins. */
    PE_parse_boot_argn("mw8897.memscan", &memScan, sizeof(memScan));
    PE_parse_boot_argn("mw8897.memscan_period", &memScanPeriod,
                       sizeof(memScanPeriod));
    PE_parse_boot_argn("mw8897.memscan_capture", &memScanCapture,
                       sizeof(memScanCapture));
    PE_parse_boot_argn("mw8897.memscan_dump", &memScanDump, sizeof(memScanDump));
    PE_parse_boot_argn("mw8897.memscan_stable", &memScanStable,
                       sizeof(memScanStable));
    PE_parse_boot_argn("mw8897.memscan_base", &memScanBase, sizeof(memScanBase));
    PE_parse_boot_argn("mw8897.memscan_window", &memScanWindow,
                       sizeof(memScanWindow));
    PE_parse_boot_argn("mw8897.memscan_gap", &memScanGap, sizeof(memScanGap));
    PE_parse_boot_argn("mw8897.memscan_words", &memScanWords,
                       sizeof(memScanWords));
    PE_parse_boot_argn("mw8897.ptrflush", &ptrFlush, sizeof(ptrFlush));
    PE_parse_boot_argn("mw8897.aspm_fix", &aspmFix, sizeof(aspmFix));
    PE_parse_boot_argn("mw8897.aspm_parent", &aspmParent, sizeof(aspmParent));
    PE_parse_boot_argn("mw8897.rail_test", &railTest, sizeof(railTest));
    PE_parse_boot_argn("mw8897.d3cold", &d3cold, sizeof(d3cold));
    PE_parse_boot_argn("mw8897.flr", &flr, sizeof(flr));
    PE_parse_boot_argn("mw8897.flr_test", &flrTest, sizeof(flrTest));
    PE_parse_boot_argn("mw8897.hs", &hs, sizeof(hs));
    PE_parse_boot_argn("mw8897.hs_suspend", &hsSuspend, sizeof(hsSuspend));
    PE_parse_boot_argn("mw8897.auto_ds", &autoDs, sizeof(autoDs));
    PE_parse_boot_argn("mw8897.ps_mode", &psMode, sizeof(psMode));
    PE_parse_boot_argn("mw8897.uapsd", &uapsd, sizeof(uapsd));
    PE_parse_boot_argn("mw8897.aspmsurvey", &aspmSurvey, sizeof(aspmSurvey));
    /*
     * Runtime knobs, file first-class (2026-11-10). The tune file overrides the
     * boot-arg, not the other way round: an experiment then costs a file write
     * and a reboot, never an NVRAM edit, and one build serves the whole matrix.
     */
    /*
     * 1024 bytes of headroom. At 512 a tune file whose comments came first had
     * its keys truncated and the driver silently ran the defaults - measured
     * 2026-11-10 20:03 (rxba=2/rxauto=0 in the file, rxba=0/rxauto=1 in the log).
     */
    char tune[1024];
    fSoftc.tuneFileSeen = mwTuneRead(tune, sizeof(tune));
    if (fSoftc.tuneFileSeen) {
        rxba     = mwTuneValue(tune, "rxba", rxba);
        rxauto   = mwTuneValue(tune, "rxauto", rxauto);
        frzprobe = mwTuneValue(tune, "frzprobe", frzprobe);
        /*
         * The rest of the association/PHY matrix, same file so one binary can
         * run every experiment without a rebuild or an NVRAM edit. The freeze
         * survives BA being off (measured 2026-11-09 14:41, 45 min in) and even
         * survives the host never touching the ring (2026-11-10 20:07,
         * rxauto=0, nudges/resyncs 0), so the next question is what the
         * firmware's 11n/HT/WMM processing itself contributes: ht_cfg=0 stops
         * HostCmd 0x00CD, wmm=0 drops the WMM IE, ht_self=0 echoes the AP's HT
         * caps verbatim.
         */
        htCfg    = mwTuneValue(tune, "ht_cfg", htCfg);
        wmm      = mwTuneValue(tune, "wmm", wmm);
        htSelf   = mwTuneValue(tune, "ht_self", htSelf);
        vht      = mwTuneValue(tune, "vht", vht);
        txBa     = mwTuneValue(tune, "tx_ba", txBa);
        fastJoin = mwTuneValue(tune, "fast_join", fastJoin);
        /* Firmware dump: bytes to pull on a declared data-path loss, and an
         * optional one-shot run on a healthy chip to prove the plumbing. */
        fwdump    = mwTuneValue(tune, "fwdump", fwdump);
        fwdumptest = mwTuneValue(tune, "fwdumptest", fwdumptest);
        frzstall  = mwTuneValue(tune, "frzstall", frzstall);
        /* Recovery method for a wedged RX: see mwRadioRestart / mwPmCycle. */
        resetMode = mwTuneValue(tune, "resetmode", resetMode);
        /* Orderly firmware stop before that reset: see mwFwShutdown. */
        fwShutdown = mwTuneValue(tune, "fwshutdown", fwShutdown);
        /* Automatic recovery ladder: see mwRadioRestart. */
        restart = mwTuneValue(tune, "restart", restart);
        pmcsrForce = mwTuneValue(tune, "pmcsrforce", pmcsrForce);
        /* HostCmd 0x0086 firmware-memory probe: see mwMemProbe. */
        memProbe     = mwTuneValue(tune, "memprobe", memProbe);
        memProbeTest = mwTuneValue(tune, "memprobetest", memProbeTest);
        /* Chunked ITCM scan: see mwMemScanTick. */
        memScan        = mwTuneValue(tune, "memscan", memScan);
        memScanPeriod  = mwTuneValue(tune, "memscan_period", memScanPeriod);
        memScanCapture = mwTuneValue(tune, "memscan_capture", memScanCapture);
        memScanDump    = mwTuneValue(tune, "memscan_dump", memScanDump);
        memScanStable  = mwTuneValue(tune, "memscan_stable", memScanStable);
        memScanBase    = mwTuneValue(tune, "memscan_base", memScanBase);
        memScanWindow  = mwTuneValue(tune, "memscan_window", memScanWindow);
        memScanGap     = mwTuneValue(tune, "memscan_gap", memScanGap);
        memScanWords   = mwTuneValue(tune, "memscan_words", memScanWords);
        ptrFlush       = mwTuneValue(tune, "ptrflush", ptrFlush);
        aspmSurvey     = mwTuneValue(tune, "aspmsurvey", aspmSurvey);
        aspmFix        = mwTuneValue(tune, "aspm_fix", aspmFix);
        aspmParent     = mwTuneValue(tune, "aspm_parent", aspmParent);
        railTest       = mwTuneValue(tune, "rail_test", railTest);
        d3cold         = mwTuneValue(tune, "d3cold", d3cold);
        flr            = mwTuneValue(tune, "flr", flr);
        flrTest        = mwTuneValue(tune, "flr_test", flrTest);
        /* RX-stall discriminator: see the declarations above. */
        rssiMs      = mwTuneValue(tune, "rssi_ms", rssiMs);
        scanRefresh = mwTuneValue(tune, "scan_refresh", scanRefresh);
        /* P7: every feature has its own key and stays off unless asked for. */
        hs          = mwTuneValue(tune, "hs", hs);
        hsSuspend   = mwTuneValue(tune, "hs_suspend", hsSuspend);
        autoDs      = mwTuneValue(tune, "auto_ds", autoDs);
        psMode      = mwTuneValue(tune, "ps_mode", psMode);
        uapsd       = mwTuneValue(tune, "uapsd", uapsd);
    }
    PE_parse_boot_argn("mw8897.fast_join", &fastJoin, sizeof(fastJoin));
    PE_parse_boot_argn("mw8897.scan_dwell", &dwellMs, sizeof(dwellMs));
    /* Parsed before the tune block: the tune file wins, as everywhere else. */
    PE_parse_boot_argn("mw8897.rssi_ms", &rssiMs, sizeof(rssiMs));
    PE_parse_boot_argn("mw8897.scan_refresh", &scanRefresh, sizeof(scanRefresh));

    fSoftc.htSelfIe    = (htSelf != 0);
    fSoftc.htCfg       = (htCfg != 0);
    fSoftc.wmmIe       = (wmm != 0);
    fSoftc.vhtOn       = (vht != 0);
    fSoftc.txBaOn      = (txBa != 0);
    fSoftc.rxbaMode    = (UInt8)(rxba <= 2 ? rxba : 2);
    fSoftc.rxAuto      = (rxauto != 0);
    /* Probe window: 200 ms .. 30 min. Outside that range the value is a typo. */
    fSoftc.frzProbeMs  = (frzprobe >= 200u && frzprobe <= 1800000u) ? frzprobe : 0;
    /* Dump budget: 1 KB .. 64 KB (the static buffer's ceiling). */
    fSoftc.fwDumpBudget = (fwdump >= 1024u && fwdump <= MW8897_FW_DUMP_CAP)
                          ? fwdump : 0;
    fSoftc.fwDumpTestMs = (fwdumptest >= 1000u && fwdumptest <= 1800000u)
                          ? fwdumptest : 0;
    fSoftc.frzStallSec = (frzstall >= 10u && frzstall <= 1800u) ? frzstall : 0;
    fSoftc.memProbeOn = (memProbe != 0);
    fSoftc.memProbeTestMs = (memProbeTest >= 1000u && memProbeTest <= 1800000u)
                            ? memProbeTest : 0;
    /*
     * Chunked ITCM scan. 10 s .. 1 h between passes; a capture pass is capped
     * at 60 s because it runs before the link rebuild; memscan_dump is capped
     * at the 8 slots the log path uses; a chunk is a candidate once it has
     * been unchanged for memscan_stable passes (2 = unchanged in three).
     */
    fSoftc.memScanOn = (memScan != 0);
    fSoftc.memScanPeriodMs =
        (memScanPeriod >= 10000u && memScanPeriod <= 3600000u)
        ? memScanPeriod : 300000u;
    fSoftc.memScanCaptureMs =
        (memScanCapture >= 1000u && memScanCapture <= 60000u)
        ? memScanCapture : 15000u;
    fSoftc.memScanDump = (memScanDump >= 1u && memScanDump <= 8u)
                         ? memScanDump : 4u;
    fSoftc.memScanStableMin = (memScanStable >= 1u && memScanStable <= 16u)
                              ? memScanStable : 2u;
    /* 64 KB window: the base must be word aligned and leave room for it. */
    fSoftc.memScanBase = ((memScanBase & 3u) == 0 && memScanBase <= 0xFFFE0000u)
                         ? memScanBase : MW_MEMSCAN_BASE;
    fSoftc.memScanBaseBad = 0;
    /*
     * 0 = no windowing (one continuous pass). Otherwise a multiple of the
     * 64-word chunk, at most the whole 64 KB window.
     */
    fSoftc.memScanWindow = (memScanWindow >= MW_MEMSCAN_CHUNK_WORDS &&
                            memScanWindow <= MW_MEMSCAN_CHUNKS *
                                             MW_MEMSCAN_CHUNK_WORDS &&
                            (memScanWindow % MW_MEMSCAN_CHUNK_WORDS) == 0)
                           ? memScanWindow : 0;
    fSoftc.memScanGapMs = (memScanGap <= 10000u) ? memScanGap : 0;
    fSoftc.memScanPauseUntil = 0;
    fSoftc.memScanPassFails = 0;
    /*
     * Words per pass, as a chunk count. 2026-11-22: 0x04000000 answers reads
     * up to 0x04007fff and the firmware dies at the first read past it, so the
     * window needs to stop at 8192 words instead of walking the full 64 KB.
     */
    fSoftc.memScanChunks =
        (memScanWords >= MW_MEMSCAN_CHUNK_WORDS &&
         memScanWords <= MW_MEMSCAN_CHUNKS * MW_MEMSCAN_CHUNK_WORDS &&
         (memScanWords % MW_MEMSCAN_CHUNK_WORDS) == 0)
        ? (memScanWords / MW_MEMSCAN_CHUNK_WORDS)
        : MW_MEMSCAN_CHUNKS;
    fSoftc.memScanChunk = 0;
    fSoftc.memScanPass = 0;
    fSoftc.memScanLogged = 0;
    fSoftc.memScanStartMs = 0;
    fSoftc.memScanNextMs = 0;          /* first pass starts once the link is idle */
    fSoftc.memScanCandChunk = 0xFFFFFFFFu;
    fSoftc.memScanPubPass = 0;
    fSoftc.ptrFlush = (ptrFlush != 0);
    fSoftc.aspmSurveyOff = (aspmSurvey == 0) ? 1u : 0u;
    fSoftc.aspmFix = (aspmFix != 0);
    fSoftc.aspmParentOnly = (aspmParent != 0);
    fSoftc.aspmParentFixed = 0;
    fSoftc.railTest = (railTest != 0);
    fSoftc.d3coldTest = (d3cold != 0);
    fSoftc.flr = (flr != 0);
    fSoftc.flrTest = (flrTest != 0);
    fSoftc.aspmL1ssCap = 0xFFFFFFFFu;
    fSoftc.aspmL1ssCtl = 0xFFFFFFFFu;
    fSoftc.aspmParentL1ssCtl = 0xFFFFFFFFu;
    fSoftc.fastJoin    = (fastJoin != 0);
    fSoftc.scanDwellMs = (dwellMs >= 30 && dwellMs <= 500) ? dwellMs : 0;
    /*
     * rssi_ms: 0 is meaningful (off), so it is not clamped away; anything
     * above one hour is a typo and falls back to the 2 s default. The first
     * poll after association is due immediately (rssiLastMs == 0), which is
     * the pre-2026-11-18 behaviour.
     */
    fSoftc.rssiPeriodMs   = (rssiMs <= 3600000u) ? rssiMs : 2000u;
    fSoftc.rssiLastMs     = 0;
    fSoftc.scanRefreshOff = (scanRefresh == 0) ? 1u : 0u;
    /*
     * P7: these keys only arm the feature. Nothing is sent from here; the
     * association / service paths below act on the flags, so a boot with all
     * five zero never reaches the new command builders.
     */
    fSoftc.hsOn        = (hs != 0) ? 1u : 0u;
    fSoftc.hsSuspendOn = (hsSuspend != 0) ? 1u : 0u;
    fSoftc.autoDsOn    = (autoDs != 0) ? 1u : 0u;
    fSoftc.psModeOn    = (psMode != 0) ? 1u : 0u;
    fSoftc.uapsdOn     = (uapsd != 0) ? 1u : 0u;
    fSoftc.psState     = MW_PS_AWAKE;
    fSoftc.psModeApplied = 0;
    fSoftc.reBatch      = (batch != 0);
    fSoftc.rePsMode     = fSoftc.reBatch && (ps != 0);
    fSoftc.reChanRegion = fSoftc.reBatch && (chan != 0);
    fSoftc.reDesc36     = fSoftc.reBatch && (d36 != 0);
    fSoftc.reProbe      = fSoftc.reBatch && (probe != 0);
    fSoftc.restartEnabled = restart != 0;
    /* Anything outside 1..4 is a typo: keep the historical ladder. */
    fSoftc.resetMode = (UInt8)((resetMode >= 1 && resetMode <= 4) ? resetMode : 1);
    /*
     * fwshutdown: 0/1 are explicit; unset (2) follows the reset method. Judge
     * the validated mode, so `resetmode=99` silently falls back to the ladder
     * and takes the shutdown with it.
     */
    if (fwShutdown > 1)
        fwShutdown = (fSoftc.resetMode == 3 || fSoftc.resetMode == 4) ? 1 : 0;
    fSoftc.fwShutdownOn = (UInt8)((fwShutdown == 1) ? 1 : 0);
    fSoftc.pmcsrForce   = (UInt8)((pmcsrForce == 1) ? 1 : 0);
    fSoftc.resetFails = 0;

    UInt32 n = evtbd;
    if (!fSoftc.reBatch || n < MW8897_MAX_EVT_BD)
        n = MW8897_MAX_EVT_BD;
    if (n > MW8897_MAX_EVT_BD_HW)
        n = MW8897_MAX_EVT_BD_HW;
    fSoftc.evtBdCount = n;

    MWLOG("re: batch=%d ps=%d chanregion=%d evtbd=%u desc36=%d probe=%d ht_self=%d "
          "ht_cfg=%d wmm=%d fast_join=%d dwell=%u rxba=%u rxauto=%d frzprobe=%u "
          "tune=%d fwdump=%u fwdumptest=%u frzstall=%u resetmode=%u fwshutdown=%d "
          "memprobe=%d restart=%d pmcsrforce=%d rssi_ms=%u scan_refresh=%d "
          "memscan=%d memscan_period=%u memscan_capture=%u memscan_dump=%u "
          "memscan_stable=%u memscan_base=0x%08x memscan_window=%u "
          "memscan_gap=%u memscan_words=%u ptrflush=%d aspmsurvey=%d "
          "hs=%d hs_suspend=%d auto_ds=%d ps_mode=%d uapsd=%d aspm_parent=%d",
          /* The values below are AFTER the tune-file overrides, so this line is
           * the record of what the boot actually ran with. */
          (int)fSoftc.reBatch, (int)fSoftc.rePsMode, (int)fSoftc.reChanRegion,
          n, (int)fSoftc.reDesc36, (int)fSoftc.reProbe, (int)fSoftc.htSelfIe,
          (int)fSoftc.htCfg, (int)fSoftc.wmmIe, (int)fSoftc.fastJoin,
          (unsigned)(fSoftc.scanDwellMs ? fSoftc.scanDwellMs : 60),
          (unsigned)fSoftc.rxbaMode, (int)fSoftc.rxAuto,
          (unsigned)fSoftc.frzProbeMs, (int)fSoftc.tuneFileSeen,
          (unsigned)fSoftc.fwDumpBudget, (unsigned)fSoftc.fwDumpTestMs,
          (unsigned)fSoftc.frzStallSec, (unsigned)fSoftc.resetMode,
          (int)fSoftc.fwShutdownOn, (int)fSoftc.memProbeOn,
          (int)fSoftc.restartEnabled, (int)fSoftc.pmcsrForce,
          (unsigned)fSoftc.rssiPeriodMs, (int)(fSoftc.scanRefreshOff == 0),
          (int)fSoftc.memScanOn, (unsigned)fSoftc.memScanPeriodMs,
          (unsigned)fSoftc.memScanCaptureMs, (unsigned)fSoftc.memScanDump,
          (unsigned)fSoftc.memScanStableMin, fSoftc.memScanBase,
          (unsigned)fSoftc.memScanWindow, (unsigned)fSoftc.memScanGapMs,
          (unsigned)(fSoftc.memScanChunks * MW_MEMSCAN_CHUNK_WORDS),
          (int)fSoftc.ptrFlush,
          (int)(fSoftc.aspmSurveyOff == 0),
          (int)fSoftc.hsOn, (int)fSoftc.hsSuspendOn,
          (int)fSoftc.autoDsOn, (int)fSoftc.psModeOn, (int)fSoftc.uapsdOn,
          (int)fSoftc.aspmParentOnly);
}

/*
 * Sleep-cookie probe and wake, ported from mwifiex pcie.c:
 *   - pcie.c:268-292  mwifiex_pcie_ok_to_access_hw(): chip usable only when the
 *     cookie still reads FW_AWAKE_COOKIE;
 *   - pcie.c:650-692  mwifiex_pm_wakeup_card(): write FIRMWARE_READY_PCIE to
 *     fw_status (SCRATCH_3) and poll the host interrupt, 15 tries at 500 us and
 *     then 35 tries at 10 ms. That second, slower phase is the 88W8897 fix
 *     (upstream commit series "Work around firmware bugs on 88W8897 chip"):
 *     this firmware sometimes ignores a wakeup entirely, and the short loop
 *     alone gives up while the card is still waking.
 *
 * Called only when the cookie says the card is asleep. The earlier PROBE C
 * wrote fw_status unconditionally after a timeout and made things worse; the
 * missing precondition was exactly this check.
 */
/*
 * Windows PSM, sleep confirmation.
 *
 * Evidence (docs/WINDOWS-DRIVER-RE.md, fn-psm 0x1400079d0): Windows keeps a PSM
 * state machine AWAKE -> PRE_SLEEP -> SLEEP_CFM -> SLEEP -> WAIT_AWAKE and, on
 * entering SLEEP_CFM, writes 0xC18 = 4 (CPU_INTR_SLEEP_CFM_DONE). Linux agrees:
 * mwifiex_pcie_process_cmd_complete() writes the same value when
 * ps_state == PS_STATE_SLEEP_CFM and only then waits for the sleep cookie.
 *
 * The firmware sends this confirmation as an ordinary command response with
 * command id 0x80E4 and no host command in flight. This HAL used to treat that
 * completion as noise: the service thread acknowledged the interrupt and the
 * confirmation was dropped, so the firmware's power-state machine never
 * completed. The observable shape matches - the doorbell is consumed but no
 * command is ever executed, at t=0.45 s and again at t=20 s.
 */
bool
ItlMw8897::mwHandleSleepConfirm()
{
    if (fSoftc.rspDma == NULL)
        return false;
    UInt8 *rsp = (UInt8 *)fSoftc.rspDma->getBytesNoCopy();
    if (rsp == NULL)
        return false;
    __sync_synchronize();

    /*
     * mwifiex treats a command response with NO command outstanding as the
     * sleep confirmation (pcie.c:1828-1847) and does not require a particular
     * command id: the firmware reuses the cmdrsp buffer and writes the sleep
     * cookie into its first four bytes. Requiring 0x80E4 here (the old code)
     * silently dropped every confirmation that did not carry that id, so the
     * firmware's power-state machine never completed and RX stopped for the
     * rest of the boot - which is exactly the "runs for a few minutes, then
     * data dies while TX keeps working" symptom.
     */
    const UInt16 len = *(UInt16 *)rsp;
    if (len < MW8897_INTF_HDR || len > MW8897_UPLD_SIZE) {
        /*
         * Nothing usable in the buffer: already consumed, or a stale line.
         * Clear the interrupt once so the service loop stops re-entering on
         * the same bit, and touch nothing else (2026-11-12). The old code fell
         * through to a HOST_INT_MASK rewrite plus a full ioreg republish on
         * every call, which turned one stale line into a measured ~10/s write
         * storm: `unsolicited completion #100/#200/#300` in 19 s, every one of
         * them cmd=0x80a4 - our own RSSI response, seen a second time.
         */
        hwAckHostInt();
        return false;
    }

    /*
     * Which completion is this?
     *
     * The dead-link capture of 2026-10-31 23:40 answered that: with the link
     * frozen end to end (rx.wr pinned at 29, tx.sent pinned too) and zero VT-d
     * faults, the firmware was still raising one completion about twice a
     * second, and its first word was 0x0001002A - length 0x2A = 42, type CMD.
     * 42 bytes is exactly what a PS_MODE_ENH response occupies, and the command
     * id at offset 4 says so (0x80E4).
     *
     * So: confirm ONLY that id (CPU_INT_EVENT = SLEEP_CFM_DONE plus the mask
     * re-arm, the mwifiex sequence), and keep treating everything else as
     * noise. The previous two extremes both failed - confirming everything
     * (16:20) and confirming nothing (23:40 froze the link outright).
     */
    const UInt16 cmdId = (len >= MW8897_INTF_HDR + 4)
        ? *(UInt16 *)(rsp + MW8897_INTF_HDR) : 0;
    fSoftc.psLastCmd = cmdId;

    if (cmdId == (UInt16)(HOSTCMD_PS_MODE_ENH | 0x8000)) {
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_SLEEP_CFM_DONE);
        /*
         * mwifiex's cookie wait: the firmware writes 0xBEEFBEEF into the
         * response buffer once it has stopped touching the chip. Bounded, and a
         * missing cookie is not fatal.
         */
        volatile UInt32 *cookie = (volatile UInt32 *)rsp;
        UInt32 seen = 0;
        for (int i = 0; i < 100; i++) {
            seen = *cookie;
            if (seen == MW8897_SLEEP_COOKIE)
                break;
            IODelay(20);
        }
        fSoftc.psSleepCfm++;
        if (fSoftc.hsOn || fSoftc.autoDsOn || fSoftc.psModeOn)
            mwPsSetState(MW_PS_SLEEP, "0x80e4 confirm");
        if (fSoftc.psSleepCfm <= 5 || (fSoftc.psSleepCfm % 100) == 0)
            MWLOG("psm: sleep confirm #%u (cookie=0x%08x), host int re-armed",
                  (unsigned)fSoftc.psSleepCfm, seen);
    } else {
        fSoftc.psSpurious++;
        if (fSoftc.psSpurious <= 5 || (fSoftc.psSpurious % 100) == 0)
            MWLOG("psm: unsolicited completion #%u cmd=0x%04x, ignored",
                  (unsigned)fSoftc.psSpurious, cmdId);
        /*
         * Stale completion, not a sleep request: clear the line and stop.
         * Re-arming HOST_INT_MASK and republishing the whole ioreg set here
         * was pointless work at the command rate (see the len check above);
         * the service loop publishes every ~2 s anyway, and the mask only has
         * to be restored when the firmware actually asked for a sleep.
         */
        memset(rsp, 0, MW8897_UPLD_SIZE);
        hwAckHostInt();
        return true;
    }

    hwWrite(MW8897_HOST_INT_MASK, MW8897_HOST_INTR_MASK);
    memset(rsp, 0, MW8897_UPLD_SIZE);
    hwAckHostInt();
    mwPublishStatus();
    return true;
}

bool
ItlMw8897::mwFwAsleep()
{
    if (fSoftc.sleepCookie == NULL)
        return false;
    const UInt32 cookie =
        *(volatile UInt32 *)fSoftc.sleepCookie->getBytesNoCopy();
    return cookie != MW8897_FW_AWAKE_COOKIE;
}

bool
ItlMw8897::mwWakeCard()
{
    if (!fSoftc.hwEnabled || fSoftc.radioDegraded)
        return false;

    for (int i = 0; i < 15; i++) {
        hwWrite(MW8897_SCRATCH_3, MW8897_FW_READY);
        if (hwRead(MW8897_HOST_INT_STATUS) != 0)
            return true;
        IODelay(500);
    }
    for (int i = 0; i < 35; i++) {
        hwWrite(MW8897_SCRATCH_3, MW8897_FW_READY);
        if (hwRead(MW8897_HOST_INT_STATUS) != 0)
            return true;
        IOSleep(10);
    }
    return false;
}

/*
 * DIS_AUTO_PS, twice: BITMAP_STA_PS (0x10) then BITMAP_AUTO_DS (0x01).
 * mwifiex sends them as two commands (sta_ioctl.c:824-828) and the firmware
 * expects one bitmap per request, so this mirrors that instead of OR-ing them.
 * A failure stops the second command and is not fatal: the radio must still
 * come up when only the power hint is unsupported.
 */
bool
ItlMw8897::mwReDisablePs()
{    static const UInt16 bitmaps[2] = { 0x0010, 0x0001 };

    for (UInt32 i = 0; i < 2; i++) {
        MwPsModeCmd ps;
        ps.action    = 0x00FE;          /* DIS_AUTO_PS (fw.h:436) */
        ps.ps_bitmap = bitmaps[i];
        UInt8 *resp = NULL;
        UInt16 size = 0, result = 0;
        if (!hwSendCommand(HOSTCMD_PS_MODE_ENH, 1, sizeof(ps), &ps, 300,
                           &resp, &size, &result)) {
            MWLOG("ps: DIS_AUTO_PS bitmap=0x%04x got no response", bitmaps[i]);
            return false;
        }
        MWLOG("ps: DIS_AUTO_PS bitmap=0x%04x result=0x%04x",
              bitmaps[i], result);
        if (result != 0)
            return false;
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* P7 power management (2026-11-24)                                   */
/*                                                                    */
/* A deliberately small port of mwifiex's firmware power state: the    */
/* host-side cookie/wake primitives already exist (mwWakeCard,         */
/* mwFwAsleep, mwHandleSleepConfirm); this layer adds the state, the   */
/* Host Sleep commands, Auto Deep Sleep and 802.11 PS, all behind tune */
/* keys that default to 0. With every key at 0 mwPsTick/mwPsEvent are  */
/* no-ops and the only PS traffic remains mwReDisablePs().             */
/* ------------------------------------------------------------------ */

static const char *
mwPsName(UInt32 state)
{
    switch (state) {
    case MW_PS_AWAKE:             return "awake";
    case MW_PS_SLEEP_PENDING:     return "sleep-pending";
    case MW_PS_SLEEP_CONFIRM:     return "sleep-confirm";
    case MW_PS_SLEEP:             return "sleep";
    case MW_PS_WAKE_PENDING:      return "wake-pending";
    case MW_PS_RECOVERY_REQUIRED: return "recovery";
    default:                      return "?";
    }
}

void
ItlMw8897::mwPsSetState(UInt32 state, const char *why)
{
    bool changed = false;
    if (fSoftc.psLock != NULL)
        IOLockLock(fSoftc.psLock);
    if (fSoftc.psState != state) {
        fSoftc.psState = state;
        fSoftc.psStateMs = mwAbsMs();
        fSoftc.psTransitions++;
        changed = true;
    }
    if (fSoftc.psLock != NULL)
        IOLockUnlock(fSoftc.psLock);
    if (changed && (fSoftc.psTransitions <= 8 ||
                    (fSoftc.psTransitions & 0x3f) == 0))
        MWLOG("psm: state=%s (%s)", mwPsName(state), why ? why : "?");
}

void
ItlMw8897::mwPsReset(const char *why)
{
    if (fSoftc.psLock != NULL)
        IOLockLock(fSoftc.psLock);
    fSoftc.psState = MW_PS_AWAKE;
    fSoftc.psStateMs = mwAbsMs();
    fSoftc.hsConfigured = 0;
    fSoftc.hsActivated = 0;
    fSoftc.hsActPending = 0;
    fSoftc.psModeApplied = 0;
    fSoftc.autoDsEnables = 0;
    fSoftc.autoDsFails = 0;
    if (fSoftc.psLock != NULL)
        IOLockUnlock(fSoftc.psLock);
    if (fSoftc.hsOn || fSoftc.autoDsOn || fSoftc.psModeOn)
        MWLOG("psm: reset to awake (%s) hs=%u auto_ds=%u ps_mode=%u",
              why ? why : "?", (unsigned)fSoftc.hsOn,
              (unsigned)fSoftc.autoDsOn, (unsigned)fSoftc.psModeOn);
}

/*
 * Event bookkeeping. Called from hwPollEvents() with no command in flight;
 * the actual command work (HS activate) is queued for mwPsTick() because the
 * event drain also runs inside hwSendCommand()'s wait loop.
 */
void
ItlMw8897::mwPsEvent(UInt32 eid)
{
    switch (eid) {
    case 0x00a:                     /* EVENT_PS_AWAKE */
        fSoftc.psAwakeEvents++;
        if (!fSoftc.psModeOn && !fSoftc.autoDsOn)
            break;
        mwPsSetState(MW_PS_AWAKE, "PS_AWAKE");
        break;
    case 0x00b:                     /* EVENT_PS_SLEEP */
        fSoftc.psSleepEvents++;
        if (!fSoftc.psModeOn && !fSoftc.autoDsOn)
            break;
        if (fSoftc.psState == MW_PS_AWAKE)
            mwPsSetState(MW_PS_SLEEP_PENDING, "PS_SLEEP");
        break;
    case 0x010:                     /* EVENT_DEEP_SLEEP_AWAKE */
        fSoftc.psDeepAwake++;
        fSoftc.autoDsAwakes++;
        if (fSoftc.autoDsOn)
            mwPsSetState(MW_PS_AWAKE, "DEEP_SLEEP_AWAKE");
        break;
    case 0x047:                     /* EVENT_HS_ACT_REQ */
        fSoftc.hsActReqs++;
        if (fSoftc.hsOn && !fSoftc.hsActivated)
            fSoftc.hsActPending = 1;
        break;
    default:
        break;
    }
}

/*
 * Service-thread work. Runs with no HostCmd in flight (the caller checks),
 * so it is the only place that may turn a queued event into a command.
 */
void
ItlMw8897::mwPsTick()
{
    if (!fSoftc.hsOn && !fSoftc.autoDsOn && !fSoftc.psModeOn)
        return;
    if (fSoftc.resumeReinit || fSoftc.cmdInFlight || fSoftc.radioDegraded)
        return;

    if (fSoftc.hsActPending) {
        fSoftc.hsActPending = 0;
        (void)mwHsActivate();
    }

    /*
     * Auto Deep Sleep is enabled once per association, after the firmware link
     * exists. A failure is not retried every tick: one attempt, then the flag
     * stays cold until the next association resets it.
     */
    if (fSoftc.autoDsOn && fSoftc.assocAid != 0 &&
        fSoftc.autoDsEnables == 0 && fSoftc.autoDsFails == 0)
        (void)mwAutoDsSet(true);

    /*
     * 802.11 PS follows net80211's F_PMGTON. The HAL only translates the flag;
     * it never decides on its own when to sleep (design §5.2).
     */
    if (fSoftc.psModeOn && fSoftc.assocAid != 0) {
        const UInt32 want =
            (fSoftc.ic.ic_flags & IEEE80211_F_PMGTON) ? 1u : 0u;
        if (want != fSoftc.psModeApplied)
            (void)mwPsModeSet(want != 0);
    }

    /*
     * Sleep confirmation: firmware announced PS_SLEEP and no command owns the
     * chip. Write CPU_INTR_SLEEP_CFM_DONE once, then wait for the cookie in
     * the tick below. This is mwifiex_check_ps_cond()'s sequence.
     */
    if (fSoftc.psState == MW_PS_SLEEP_PENDING && fSoftc.cmdInFlight == 0) {
        hwWrite(MW8897_CPU_INT_EVENT, MW8897_CPU_INTR_SLEEP_CFM_DONE);
        mwPsSetState(MW_PS_SLEEP_CONFIRM, "sleep confirm written");
    }

    if (fSoftc.psState == MW_PS_SLEEP_CONFIRM) {
        const UInt64 age = mwAbsMs() - fSoftc.psStateMs;
        if (age >= 2000u) {
            MWLOG("psm: sleep confirm timed out after %u ms, waking",
                  (unsigned)age);
            if (mwWakeCard()) {
                mwPsSetState(MW_PS_AWAKE, "confirm timeout, wake ok");
            } else {
                fSoftc.psRecoveries++;
                mwPsSetState(MW_PS_RECOVERY_REQUIRED,
                             "confirm timeout, wake failed");
                MWLOG("psm: firmware did not wake; PS stays off for this boot");
                fSoftc.psModeOn = 0;
                fSoftc.autoDsOn = 0;
            }
        }
    }
}

/*
 * Host Sleep, mwifiex sta_cmd.c:333-395 / fw.h:1339-1360.
 * Configure sends conditions 0 (HS_CFG_COND_DEF) and the PS-in-HS TLV; the
 * firmware answers with EVENT_HS_ACT_REQ, and mwHsActivate() completes it.
 */
bool
ItlMw8897::mwHsEnable()
{
    if (!fSoftc.hsOn)
        return false;
    MwHsCfgFull hs;
    memset(&hs, 0, sizeof(hs));
    hs.cfg.action     = 0x0001;             /* HS_CONFIGURE                  */
    hs.cfg.conditions = 0;                  /* HS_CFG_COND_DEF               */
    hs.cfg.gpio       = 0xFF;               /* HS_CFG_GPIO_DEF               */
    hs.cfg.gap        = 0xFF;               /* HS_CFG_GAP_DEF                */
    hs.tlv.type       = 0x01B5;             /* TLV_TYPE_PS_PARAMS_IN_HS      */
    hs.tlv.len        = 8;
    hs.tlv.hsWakeInterval = 100;            /* HS_DEF_WAKE_INTERVAL          */
    hs.tlv.hsInactTimeout = 50;             /* HS_DEF_INACTIVITY_TIMEOUT     */

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_HS_CFG_ENH, 1, sizeof(hs), &hs, 1000,
                       &resp, &size, &result)) {
        MWLOG("hs: configure got no response");
        return false;
    }
    fSoftc.hsConfigured = 1;
    MWLOG("hs: configured result=0x%04x", result);
    return result == 0;
}

bool
ItlMw8897::mwHsActivate()
{
    if (!fSoftc.hsOn)
        return false;
    MwHsActCmd act;
    act.action   = 0x0002;                  /* HS_ACTIVATE                   */
    act.respCtrl = 0x0001;                  /* RESP_NEEDED                   */
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_HS_CFG_ENH, 1, sizeof(act), &act, 1000,
                       &resp, &size, &result)) {
        MWLOG("hs: activate got no response");
        return false;
    }
    if (result == 0) {
        fSoftc.hsActivated = 1;
        MWLOG("hs: activated");
    } else {
        MWLOG("hs: activate result=0x%04x", result);
    }
    return result == 0;
}

bool
ItlMw8897::mwHsCancel()
{
    if (!fSoftc.hsOn)
        return false;
    MwHsCfgCmd hs;
    memset(&hs, 0, sizeof(hs));
    hs.action     = 0x0001;                 /* HS_CONFIGURE                  */
    hs.conditions = 0xFFFFFFFFu;            /* HS_CFG_CANCEL                 */
    hs.gpio       = 0xFF;
    hs.gap        = 0xFF;
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_HS_CFG_ENH, 1, sizeof(hs), &hs, 1000,
                       &resp, &size, &result)) {
        MWLOG("hs: cancel got no response");
        return false;
    }
    fSoftc.hsConfigured = 0;
    fSoftc.hsActivated = 0;
    fSoftc.hsCancelled++;
    MWLOG("hs: cancelled result=0x%04x", result);
    return result == 0;
}

/*
 * Auto Deep Sleep (PS_MODE_ENH EN/DIS_AUTO_PS, BITMAP_AUTO_DS) with the
 * deep_sleep_timeout TLV; mwifiex sta_cmd.c:2497-2504, cmdevt.c:1353-1378.
 */
bool
ItlMw8897::mwAutoDsSet(bool on)
{
    if (!fSoftc.autoDsOn)
        return false;
    MwPsEnhCmd ps;
    memset(&ps, 0, sizeof(ps));
    ps.action   = on ? 0x00FF : 0x00FE;     /* EN_AUTO_PS / DIS_AUTO_PS      */
    ps.psBitmap = 0x0001;                   /* BITMAP_AUTO_DS                */
    UInt16 len = 4;
    if (on) {
        ps.tlv.ds.type = 0x0173;             /* TLV_TYPE_AUTO_DS_PARAM        */
        ps.tlv.ds.len = 2;
        ps.tlv.ds.deepSleepTimeout = 100;    /* DEEP_SLEEP_IDLE_TIME          */
        len = (UInt16)(4 + sizeof(ps.tlv.ds));
    }
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_PS_MODE_ENH, 1, len, &ps, 1000,
                       &resp, &size, &result) || result != 0) {
        fSoftc.autoDsFails++;
        MWLOG("autods: %s failed (result=0x%04x)", on ? "enable" : "disable",
              result);
        return false;
    }
    if (on) {
        fSoftc.autoDsEnables++;
        MWLOG("autods: enabled (idle_timeout=100)");
    } else {
        MWLOG("autods: disabled");
    }
    return true;
}

/*
 * 802.11 Power Save (PS_MODE_ENH EN/DIS_AUTO_PS, BITMAP_STA_PS) plus the
 * mwifiex PS parameter TLV. UAPSD is not enabled: the capability of this
 * firmware/AP pair is still unverified (design §5.2).
 */
bool
ItlMw8897::mwPsModeSet(bool on)
{
    if (!fSoftc.psModeOn)
        return false;
    MwPsEnhCmd ps;
    memset(&ps, 0, sizeof(ps));
    ps.action   = on ? 0x00FF : 0x00FE;
    ps.psBitmap = 0x0010;                   /* BITMAP_STA_PS                 */
    UInt16 len = 4;
    if (on) {
        ps.tlv.ps.type = 0x0172;             /* TLV_TYPE_PS_PARAM             */
        ps.tlv.ps.len = sizeof(MwPsParam);
        /*
         * The seven parameters are the adapter defaults mwifiex starts with
         * (main.c:318-442): no null-packet interval, one DTIM, three missed
         * beacons, listen interval 1, ad-hoc wake 0, mode 0, delay 0.
         */
        ps.tlv.ps.param.nullPktInterval = 0;
        ps.tlv.ps.param.multipleDtims = 1;
        ps.tlv.ps.param.bcnMissTimeout = 3;
        ps.tlv.ps.param.localListenInterval = 1;
        ps.tlv.ps.param.adhocWakePeriod = 0;
        ps.tlv.ps.param.mode = 0;
        ps.tlv.ps.param.delayToPs = 0;
        len = (UInt16)(4 + sizeof(ps.tlv.ps));
    }
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_PS_MODE_ENH, 1, len, &ps, 1000,
                       &resp, &size, &result) || result != 0) {
        MWLOG("psmode: %s failed (result=0x%04x)", on ? "enable" : "disable",
              result);
        return false;
    }
    fSoftc.psModeApplied = on ? 1u : 0u;
    if (on) {
        fSoftc.psModeEnables++;
        MWLOG("psmode: enabled (STA_PS)");
    } else {
        fSoftc.psModeDisables++;
        MWLOG("psmode: disabled");
    }
    return true;
}

/*
 * CHAN_REGION_CFG get (Windows fn-chanregion; fw.h:2329 + sta_cmdresp.c:1126).
 *
 * Request body is the 2-byte action only. The reply is {u16 action} followed by
 * TLVs; the one that matters is 0x1ed (PROPRIETARY_TLV_BASE_ID + 237, channel
 * attribute config). This iteration only records and logs the list: rebuilding
 * ic_channels from the regdomain TLV is a separate change (mwifiex needs
 * mwifiex_create_custom_regdomain for that), and guessing at the payload would
 * be worse than the static table we already have.
 */
void
ItlMw8897::mwReQueryChanRegion()
{
    MwChanRegionCmd cmd;
    cmd.action = 0x0000;                /* HostCmd_ACT_GEN_GET */

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_CHAN_REGION_CFG, 1, sizeof(cmd), &cmd, 500,
                       &resp, &size, &result)) {
        MWLOG("chanregion: get got no response");
        return;
    }
    if (resp == NULL || size < 2) {
        MWLOG("chanregion: reply too short (%u)", size);
        return;
    }

    const UInt16 action = *(const UInt16 *)resp;
    UInt32 off = 2, n = 0, first = 0;
    while (off + 4 <= size && n < 16) {
        const UInt16 type = *(const UInt16 *)(resp + off);
        const UInt16 len  = *(const UInt16 *)(resp + off + 2);
        if ((UInt32)off + 4 + len > size)
            break;
        if (n == 0)
            first = type;
        MWLOG("chanregion: tlv=0x%04x len=%u", type, len);
        off += 4 + len;
        n++;
    }
    fSoftc.chanRegionTlvs = n;
    fSoftc.chanRegionFirstTlv = first;
    MWLOG("chanregion: action=0x%04x result=0x%04x tlvs=%u first=0x%04x",
          action, result, n, first);
}

/*
 *   DMA -> firmware -> ready -> rings/desc_details -> GET_HW_SPEC.
 * Skipping rings is not an option: P3 and Linux both send DESC_DETAILS first.
 */
bool
ItlMw8897::hwRadioBringUp()
{
    mwReReadBootArgs();
    mwPsReset("radio bring-up");
    /*
     * IEEE80211_C_PMGT is advertised only when ps_mode=1. The default stays
     * exactly 830bb4f3's caps (no PMGT), so net80211 cannot turn PS on by
     * itself.
     */
    if (fSoftc.psModeOn)
        fSoftc.ic.ic_caps |= IEEE80211_C_PMGT;
    else
        fSoftc.ic.ic_caps &= ~IEEE80211_C_PMGT;
    /* Cleared until the *whole* sequence (including FUNC_INIT/MAC/RECONF)
     * succeeds; the service loop treats radioUp as "the chip is usable". */
    fSoftc.radioUp = false;

    if (!fSoftc.hwEnabled) {
        /* First device I/O of the whole driver: BAR2 map + enables, done here so
         * attach() stays I/O-free (see the comment there). */
        if (!fSoftc.dev || !hwBringUp(fSoftc.dev)) {
            MWLOG("radio: BAR2 not available, cannot start firmware");
            return false;
        }
    }

    /* Boot-only rail experiment: runs on the boot ROM, before any firmware
     * download, and only when the tune file says rail_test=1. */
    if (fSoftc.railTest && !fSoftc.railTestDone) {
        fSoftc.railTestDone = 1;
        MWLOG("rail: boot test armed (rail_test=1)");
        (void)mwGpioRailTest();
    }
    if (fSoftc.d3coldTest && !fSoftc.d3coldDone) {
        fSoftc.d3coldDone = 1;
        MWLOG("d3cold: boot test armed (d3cold=1)");
        (void)mwAcpiD3coldTest();
    }

    if (fSoftc.fwDma == NULL)
        fSoftc.fwDma  = hwAllocDma(MW8897_DMA_BUF);
    if (fSoftc.cmdDma == NULL)
        fSoftc.cmdDma = hwAllocDma(MW8897_DMA_BUF);
    if (fSoftc.rspDma == NULL)
        fSoftc.rspDma = hwAllocDma(MW8897_UPLD_SIZE);
    if (!fSoftc.fwDma || !fSoftc.cmdDma || !fSoftc.rspDma) {
        MWLOG("radio: DMA allocation failed");
        return false;
    }
    /*
     * Map the command/response/firmware buffers before anything uses them: the
     * firmware download itself is a DMA (SCRATCH_0 + the block address), so a
     * physical address there is exactly what produced the VT-d faults.
     */
    /* Stage 1: fw/cmd/rsp stay physical (see hwSetupRings). */

    if (!hwDownloadFirmware())  return false;
    if (!hwWaitFirmwareReady()) return false;
    if (!hwSetupRings())        return false;

    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_GET_HW_SPEC, 0, sizeof(MwHwSpec), NULL, 500,
                       &resp, &size, &result)) {
        MWLOG("radio: GET_HW_SPEC got no response");
        return false;
    }
    if (resp == NULL || size < 6) {
        MWLOG("radio: GET_HW_SPEC response too short (%u)", size);
        return false;
    }
    const MwHwSpec *s = (const MwHwSpec *)resp;
    memcpy(fSoftc.mac, s->permanent_addr, 6);
    fSoftc.macValid = true;
    MWLOG("radio: hw_spec if_ver=0x%04x ver=0x%04x fw=0x%08x ant=%u cap=0x%08x",
          s->hw_if_version, s->version, s->fw_release_number,
          s->number_of_antenna, s->fw_cap_info);
    /*
     * What the firmware says it can do. `fw_cap_info` alone cannot answer "is
     * this a 2x2 40 MHz part, or did it come up 1SS/20 MHz", and that decides
     * the ceiling regardless of what the host asks for.
     */
    MWLOG("radio: hw_spec 11n_dev_cap=0x%08x mcs_support=0x%02x "
          "11ac_dev_cap=0x%08x 11ac_mcs=0x%08x mp_end_port=%u mgmt_bufs=%u",
          s->dot_11n_dev_cap, s->dev_mcs_support,
          s->dot_11ac_dev_cap, s->dot_11ac_mcs_support,
          s->mp_end_port, s->mgmt_buf_count);
    MWLOG("radio: MAC %02x:%02x:%02x:%02x:%02x:%02x",
          fSoftc.mac[0], fSoftc.mac[1], fSoftc.mac[2],
          fSoftc.mac[3], fSoftc.mac[4], fSoftc.mac[5]);

    /*
     * 802.11ac (VHT) capability.
     *
     * The HAL never told net80211 that this chip does VHT, so the interface was
     * reported as Wi-Fi 4 and the association request carried the AP's own VHT
     * Capabilities IE (echoed from the scan descriptor) instead of ours. iwm
     * does the opposite - it sets IEEE80211_F_VHTON plus its own caps - and that
     * is what makes the UI say "Wi-Fi 5" and the rate menu offer 80 MHz.
     *
     * Conservative on purpose: 80 MHz, 2 spatial streams, short GI at 80 MHz,
     * RX LDPC, TX STBC, 11454-byte MPDU. Anything the AP does not support is
     * negotiated down by it.
     */
    {
        struct ieee80211com *ic = &fSoftc.ic;
        /*
         * OFF by default since 2026-11-02 (owner: target 802.11n, the AC half
         * is not implemented). Advertising VHT here only produced an 80 MHz
         * association the firmware never reached, while the plain 11n 40 MHz
         * path is what is being tuned. mw8897.vht=1 restores the block below.
         */
        if (!fSoftc.vhtOn) {
            MWLOG("radio: VHT advertising off (mw8897.vht=1 enables it); "
                  "association stays 802.11n");
        } else {
            ic->ic_flags |= IEEE80211_F_VHTON;
            /*
             * The capability word comes from the firmware, not from a constant.
             *
             * mwifiex copies GET_HW_SPEC's dot_11ac_dev_cap into
             * usr_dot_11ac_dev_cap_a, clearing only the SU/MU beamformer, MU
             * beamformee and sounding-dimension bits
             * (cmdevt.c:1540-1558, fw.h:326-330). Same here: it is the chip
             * that knows which MCS/width/LDPC combinations it can do, and the
             * hand-written constant this block used before (11454|RXLDPC|SGI80|
             * TXSTBC) is a subset of it - measured 0x33c179b0, which also
             * carries the 80 MHz and 256-QAM related bits the constant lacked.
             *
             * MCS map: low 16 bits are RX, high 16 bits are TX
             * (GET_DEVRXMCSMAP / GET_DEVTXMCSMAP, fw.h:320-321). Measured
             * 0xfffafffa = MCS 0-9 on 2 streams, everything above 2SS unused.
             */
            const UInt32 bfReset =
                (UInt32)(IEEE80211_VHTCAP_SU_BEAMFORMER_CAPABLE |
                         IEEE80211_VHTCAP_MU_BEAMFORMER_CAPABLE |
                         IEEE80211_VHTCAP_MU_BEAMFORMEE_CAPABLE |
                         IEEE80211_VHTCAP_SOUNDING_DIMENSIONS_MASK);
            UInt32 caps = s->dot_11ac_dev_cap & ~bfReset;
            if (caps == 0) {
                /* Firmware did not report 11ac: keep the conservative set so a
                 * missing GET_HW_SPEC field cannot disable VHT silently. */
                caps = (UInt32)(IEEE80211_VHTCAP_MAX_MPDU_LENGTH_11454 |
                                IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_NONE |
                                IEEE80211_VHTCAP_RXLDPC |
                                IEEE80211_VHTCAP_SHORT_GI_80 |
                                IEEE80211_VHTCAP_TXSTBC);
                MWLOG("radio: firmware reported no 11ac capability, using the "
                      "built-in conservative set (0x%08x)", caps);
            }
            /* 80 MHz is the widest this chip and this driver support. */
            caps &= ~(UInt32)(IEEE80211_VHTCAP_SUPP_CHAN_WIDTH_MASK);
            ic->ic_vhtcaps = caps;
            if (s->dot_11ac_mcs_support != 0) {
                ic->ic_vht_rx_mcs_map = (UInt16)(s->dot_11ac_mcs_support & 0xFFFF);
                ic->ic_vht_tx_mcs_map = (UInt16)(s->dot_11ac_mcs_support >> 16);
            } else {
                ic->ic_vht_rx_mcs_map = 0xfffa;   /* MCS 0-9 on 2 streams */
                ic->ic_vht_tx_mcs_map = 0xfffa;
            }
            ic->ic_vht_rx_highest = 0;
            ic->ic_vht_tx_highest = 0;
            fSoftc.vhtCapsEffective = ic->ic_vhtcaps;
            MWLOG("radio: VHT enabled (caps=0x%08x from fw 0x%08x, rx_mcs=0x%04x, "
                  "tx_mcs=0x%04x)", ic->ic_vhtcaps, s->dot_11ac_dev_cap,
                  ic->ic_vht_rx_mcs_map, ic->ic_vht_tx_mcs_map);
        }
    }

    /*
     * The firmware's own KEY API version.
     *
     * mwifiex picks the v1 or v2 layout for HostCmd 0x005E purely from this:
     * the GET_HW_SPEC reply carries TLV_TYPE_API_REV (0x01c7) entries, and the
     * one with api_id == KEY_API_VER_ID (1) supplies major/minor
     * (cmdevt.c:1545-1600, sta_cmd.c:975-990). Blindly sending v2 on
     * 2026-10-30 killed the data path, so read the answer instead of guessing.
     * Published as mw8897.keyApi for ioreg, because unified log loses boots.
     */
    {
        const UInt32 fixed = sizeof(MwHwSpec);
        UInt32 off = fixed;
        UInt32 guard = 0;
        while (off + 4 <= size && guard++ < 16) {
            const UInt16 t = *(const UInt16 *)(resp + off);
            const UInt16 l = *(const UInt16 *)(resp + off + 2);
            if ((UInt32)off + 4 + l > size)
                break;
            if (t == 0x01C7 && l >= 4) {
                const UInt16 api = *(const UInt16 *)(resp + off + 4);
                const UInt8 maj = resp[off + 6];
                const UInt8 min = resp[off + 7];
                MWLOG("radio: api_rev api_id=%u ver=%u.%u", api, maj, min);
                /*
                 * GET_HW_SPEC carries several api_rev entries; the first one on
                 * this firmware is api_id 4 (channel report, measured 21:43).
                 * Only api_id 1 (KEY_API_VER_ID) governs the key layout.
                 */
                if (api == 1) {
                    char val[32];
                    UInt32 n = 0;
                    val[n++] = (char)('0' + (maj / 10));
                    val[n++] = (char)('0' + (maj % 10));
                    val[n++] = '.';
                    val[n++] = (char)('0' + (min % 10));
                    val[n] = '\0';
                    if (fSoftc.dev != NULL)
                        fSoftc.dev->setProperty("mw8897.keyApi", val, (int)n);
                }
            } else {
                MWLOG("radio: hw_spec tlv type=0x%04x len=%u", t, l);
            }
            off += 4 + l;
        }
    }

    /*
     * The three commands P3 sends before any scan (Marvell8897.cpp:1718-1743).
     * Without them the firmware is still in its post-boot state and a scan is
     * not a legal request - which is what produced the boot hang on 2026-10-28
     * 23:57 (the "Profile[0]: mode:7 ..." lines are firmware-side output, absent
     * from both mwifiex and the firmware's plain strings, i.e. an abnormal path).
     */
    if (!hwSendCommand(HOSTCMD_FUNC_INIT, 1, 0, NULL, 500, &resp, &size, &result)) {
        MWLOG("radio: FUNC_INIT got no response");
        return false;
    }
    MWLOG("radio: func_init result=0x%04x", result);

    /*
     * Make one address out of three: ic_myaddr, the ifnet and the firmware.
     *
     * attach() publishes a provisional MAC before the radio runs (it must, so a
     * wedged firmware cannot block boot) and until this point nothing had
     * updated the address ieee80211_ifattach() copied into the ifnet. Two
     * different addresses were therefore in play: the firmware transceived as
     * bc:83:85:11:11:f6 while the ifnet claimed 02:88:97:de:ad:01.
     *
     * The firmware converts 802.11 -> Ethernet, so everything it delivers is
     * addressed to whatever the AP had on air. Measured 2026-10-29 22:24
     * (build b56e961d, associated to iQOO Neo10 Pro, an OPEN network confirmed
     * by the owner and by `scan: AP0 ... rsn=0`): the assoc was accepted
     * (aid=0xc008), four frames were transmitted, and then NOT ONE unicast
     * frame was ever delivered - all eight received frames were
     * `dst=ff:ff:ff:ff:ff:ff`, no DHCP server answered the broadcast DISCOVER,
     * and en4 fell back to 169.254.144.212.
     *
     * This driver logs every frame the firmware hands over BEFORE the stack
     * sees it, so that log rules out "the stack dropped the unicast frame":
     * the unicast never left the chip at all, which means the AP never sent
     * one. The AP answers a DISCOVER it accepts within milliseconds, so the
     * DISCOVER is what gets dropped - it carries addr2 = ic_myaddr, while the
     * association was built by the firmware with the chip's own permanent
     * address. When those disagree the AP sees data frames from a station that
     * never associated and discards them.
     *
     * So the fix runs in this direction: adopt the hardware address. The
     * earlier attempt pushed the provisional address INTO the firmware through
     * MAC_ADDRESS and changed nothing, which is consistent with this firmware
     * ignoring that command (it answers result=0x0000 regardless).
     *
     * The firmware builds the association request itself, using the station
     * address it was born with (permanent_addr, read above). Every DATA frame
     * is built by ieee80211_encap() from ic->ic_myaddr instead. Those two must
     * be the same address or the AP discards our uplink, which is exactly the
     * 22:24 signature documented above.
     *
     * attach() has to publish *something* before the radio runs, because a
     * wedged firmware must never block boot, so it publishes a placeholder.
     * This is where that placeholder is replaced with the real address, before
     * the first scan and while ic_state is still S_INIT, so nothing is yet
     * running on the interface.
     *
     * if_setlladdr() is the same call itlwm's own
     * AirportItlwm::setHardwareAddress uses (AirportItlwm.cpp:695); it updates
     * the ifnet's link-level address so the stack accepts frames the chip
     * delivers to the hardware address.
     */
    {
        struct ieee80211com *ic = &fSoftc.ic;

        if (IEEE80211_ADDR_EQ(etheranyaddr, fSoftc.mac)) {
            MWLOG("radio: hw_spec returned an all-zero address; keeping the "
                  "provisional ifnet MAC (uplink will mismatch the assoc)");
        } else {
            IEEE80211_ADDR_COPY(ic->ic_myaddr, fSoftc.mac);
            /*
             * Update net80211's ac_enaddr (the shim) AND the real macOS
             * ifnet.  if_setlladdr() is only the itl80211 shim
             * (_if_ether.h:267-271): it writes ac_enaddr, but the BSD
             * ifnet keeps the placeholder, so both `ifconfig en4 ether`
             * and the DHCP client's chaddr stay at 02:88:97:de:ad:01.
             *
             * ifnet_set_lladdr() is a public KPI
             * (Kernel.framework/Headers/net/kpi_interface.h:1591, symbol
             * _ifnet_set_lladdr in the kernel).  Calling it here, ~20 s
             * before the first DHCP DISCOVER, makes the service see the
             * hardware address from the start; changing it later (as a
             * runtime `ifconfig en4 ether` does) is too late because the
             * DHCP client has already cached chaddr.
             */
            if_setlladdr(&ic->ic_ac.ac_if, fSoftc.mac);
            IOEthernetInterface *iface = ic->ic_ac.ac_if.iface;
            ifnet_t ifn = (iface != NULL) ? iface->getIfnet() : NULL;
            if (ifn != NULL) {
                errno_t e = ifnet_set_lladdr(ifn, fSoftc.mac, ETHER_ADDR_LEN);
                MWLOG("radio: ifnet_set_lladdr %02x:%02x:%02x:%02x:%02x:%02x "
                      "result=%d",
                      fSoftc.mac[0], fSoftc.mac[1], fSoftc.mac[2],
                      fSoftc.mac[3], fSoftc.mac[4], fSoftc.mac[5], (int)e);
            } else {
                MWLOG("radio: no macOS ifnet yet; ifnet_set_lladdr skipped");
            }
            MWLOG("radio: adopted hardware MAC %02x:%02x:%02x:%02x:%02x:%02x "
                  "into ic_myaddr and the ifnet",
                  fSoftc.mac[0], fSoftc.mac[1], fSoftc.mac[2],
                  fSoftc.mac[3], fSoftc.mac[4], fSoftc.mac[5]);
        }
    }

    MwMacAddrCmd macCmd;
    macCmd.action = 1;
    memcpy(macCmd.mac, fSoftc.mac, 6);
    if (!hwSendCommand(HOSTCMD_MAC_ADDRESS, 1, sizeof(macCmd), &macCmd, 500,
                       &resp, &size, &result)) {
        MWLOG("radio: MAC_ADDRESS got no response");
        return false;
    }
    MWLOG("radio: mac_set result=0x%04x address=%02x:%02x:%02x:%02x:%02x:%02x "
          "(ic_myaddr, ifnet and the firmware were all set to the hw_spec value)",
          result,
          fSoftc.mac[0], fSoftc.mac[1], fSoftc.mac[2],
          fSoftc.mac[3], fSoftc.mac[4], fSoftc.mac[5]);

    MwTxBufCfg txb;
    txb.action    = 1;
    txb.buff_size = 4096;
    if (!hwSendCommand(HOSTCMD_RECONF_TX_BUFF, 1, sizeof(txb), &txb, 500,
                       &resp, &size, &result)) {
        MWLOG("radio: RECONF_TX_BUFF got no response");
        return false;
    }
    MWLOG("radio: reconf_tx result=0x%04x", result);

    /*
     * 11n transmit configuration, HostCmd 0x00CD.
     *
     * This HAL has never sent it - the whole 11n story was carried by the HT
     * information elements in the association request - and mwifiex sends it as
     * the last step of station init, before any association (sta_cmd.c:2522-2527
     * -> mwifiex_cmd_11n_cfg, 11n.c:268-284). Body is
     * {action, ht_tx_cap, ht_tx_info, misc_config} as three/four LE u16
     * (fw.h:1732-1737); MWIFIEX_FW_DEF_HTTXCFG = BIT(1)|BIT(4)|BIT(5)|BIT(6)
     * (fw.h:280-289) = 20/40 MHz + greenfield + short GI at 20 and 40 MHz.
     *
     * Without it the firmware's own HT transmit configuration stays at whatever
     * its default is, which is the prime suspect for a link that carries
     * traffic at 25 Mbit/s on a 2x2 11ac radio while the USB adapter on the same
     * AP does 168 Mbit/s (measured 2026-11-02).
     *
     * Advisory: a refusal must not abort the bring-up. mw8897.ht_cfg=0 skips it.
     */
    if (fSoftc.htCfg) {
        Mw11nCfg ht;
        ht.action      = 1;          /* HostCmd_ACT_GEN_SET (fw.h:456) */
        ht.ht_tx_cap   = 0x0072;     /* MWIFIEX_FW_DEF_HTTXCFG */
        ht.ht_tx_info  = 0;
        ht.misc_config = 0;          /* 11ac only; 0 = no VHT misc config */
        if (!hwSendCommand(HOSTCMD_11N_CFG, 1, sizeof(ht), &ht, 500,
                           &resp, &size, &result)) {
            MWLOG("radio: 11N_CFG got no response (HT TX stays at fw default)");
        } else {
            MWLOG("radio: 11n_cfg cap=0x%04x info=0x%04x result=0x%04x",
                  ht.ht_tx_cap, ht.ht_tx_info, result);
        }
    } else {
        MWLOG("radio: 11N_CFG skipped (mw8897.ht_cfg=0)");
    }

    /*
     * Windows-RE batch. Both are advisory: a chip that refuses the power hint
     * or the region query must still reach the scan, so neither aborts here.
     */
    if (fSoftc.rePsMode && !mwReDisablePs())
        MWLOG("radio: PS_MODE_ENH not accepted; continuing with firmware default");
    if (fSoftc.reChanRegion)
        mwReQueryChanRegion();

    /* Only now is the chip fully initialised (fw + rings + HW spec + init
     * commands). Setting this earlier left radioUp=1 when FUNC_INIT or
     * MAC_ADDRESS failed, which let the service loop touch a half-dead chip. */
    fSoftc.radioUp = true;
    return true;
}

/*
 * MAC_CONTROL. Port of P3 enableDataPath (Marvell8897.cpp:2094-2113): publish
 * the RX read pointer together with the TX write pointer, then tell the
 * firmware to enable RX+TX with Ethernet II framing.
 */
/*
 * MAC_CONTROL. Port of P3 enableDataPath (Marvell8897.cpp:2094-2113): publish
 * the RX read pointer together with the TX write pointer, then tell the
 * firmware to enable RX+TX with Ethernet II framing.
 */
bool
ItlMw8897::hwEnableDataPath()
{
    /* Same shadow form as hwPublishPtrs(): never take the TX half from the
     * register (see the note there). */
    hwWrite(MW8897_TX_RX_PTR, fSoftc.txWr | (fSoftc.rxRd & 0x7FF));
    IOSleep(2);

    UInt32 action = 0x1 | 0x2 | 0x10 | 0x80;   /* RX|TX|ETHERII|PROMISCUOUS */
    UInt8 *resp = NULL;
    UInt16 size = 0, result = 0;
    if (!hwSendCommand(HOSTCMD_MAC_CONTROL, 1, sizeof(action), &action, 1000,
                       &resp, &size, &result)) {
        MWLOG("radio: MAC_CONTROL got no response");
        return false;
    }
    MWLOG("radio: mac_ctrl action=0x%x result=0x%04x", action, result);
    return result == 0;
}

/* ------------------------------------------------------------------ */
/* ItlHalService                                                     */
/* ------------------------------------------------------------------ */

bool
ItlMw8897::attach(IOPCIDevice *device)
{
    struct ieee80211com *ic;
    struct _ifnet *ifp;

    if (!device || !mw8897_match(device)) {
        MWLOG("attach: not an 88W8897 (vendor 0x%04x device 0x%04x)",
              device ? device->configRead16(kIOPCIConfigVendorID) : 0,
              device ? device->configRead16(kIOPCIConfigDeviceID) : 0);
        return false;
    }

    /*
     * Idempotence guard. bzero() below would wipe a live ieee80211com and the
     * second if_attach()/ieee80211_ifattach() would re-register nodes on top of
     * the existing ones - a use-after-free/panic, not a clean failure. A second
     * attach() therefore returns the previous result.
     */
    if (fSoftc.attached) {
        MWLOG("attach: already attached, ignoring duplicate call");
        return true;
    }

    bzero(&fSoftc, sizeof(fSoftc));
    fSoftc.dev = device;

    /*
     * NO hardware access happens in attach() any more.
     *
     * BAR2 mapping, memory/bus-master enable and even the four scratch-register
     * reads are all done by the radio thread (hwRadioBringUp -> hwBringUp).
     * Rationale, measured twice: both boot hangs (23:43 and 23:57) were a
     * synchronous register access on the kext-loading thread against a chip that
     * had stopped answering. Keeping the boot path free of device I/O means the
     * worst case is a stuck thread and an interface without a radio - never a
     * machine that will not start.
     */
    ic  = &fSoftc.ic;
    ifp = &ic->ic_ac.ac_if;

    /*
     * P4-C0b: start the radio before net80211 is attached, because the real MAC
     * comes from the firmware (GET_HW_SPEC) and ieee80211_ifattach() copies
     * ic_myaddr into ac_enaddr and the ifnet's sockaddr_dl. A failure here is
     * logged but does not abort attach(): the interface should still appear so
     * the failure stays observable instead of turning into "no enX, no clue".
     */
    /*
     * Publish the interface FIRST with a provisional MAC and let the radio come
     * up asynchronously (hwStartScanThread at the end of attach).
     *
     * This is a deliberate reversal of the earlier order. Firmware bring-up used
     * to run inline here so net80211 could copy the hardware MAC, and that is
     * exactly what hung the boot twice: once when a scan command went
     * unanswered and once when the firmware took an abnormal path. A machine
     * that will not boot is worse than one with a wrong address.
     *
     * The address published here is therefore a PLACEHOLDER, not a policy: it
     * exists only so the interface can appear before the firmware answers. An
     * earlier version of this comment called the MAC "cosmetic", and that was
     * wrong - on 2026-10-29 it cost a whole debugging round, because a
     * placeholder that survives into net80211 makes every data frame go out
     * with an addr2 the AP never associated. hwRadioBringUp() replaces it with
     * the real address from GET_HW_SPEC within a few hundred ms, before the
     * first scan (see "adopt the chip's permanent address" there).
     */
    {
        static const UInt8 prov[ETHER_ADDR_LEN] =
            { 0x02, 0x88, 0x97, 0xde, 0xad, 0x01 };
        IEEE80211_ADDR_COPY(ic->ic_myaddr, prov);
        MWLOG("attach: publishing provisional MAC (hardware MAC arrives on the radio thread)");
    }

    /* Chip-independent 802.11 parameters, mirroring iwn (ItlIwn.cpp:500-560). */
    ic->ic_phytype  = IEEE80211_T_OFDM;
    ic->ic_opmode   = IEEE80211_M_STA;
    ic->ic_state    = IEEE80211_S_INIT;
    ic->ic_caps     = IEEE80211_C_WEP |
                      IEEE80211_C_RSN |
                      IEEE80211_C_SCANALL |
                      IEEE80211_C_SCANALLBAND |
                      IEEE80211_C_SHSLOT |
                      IEEE80211_C_SHPREAMBLE;

    ic->ic_sup_rates[IEEE80211_MODE_11B] = ieee80211_std_rateset_11b;
    ic->ic_sup_rates[IEEE80211_MODE_11G] = ieee80211_std_rateset_11g;
    ic->ic_sup_rates[IEEE80211_MODE_11A] = ieee80211_std_rateset_11a;

    /*
     * Channels must exist before ieee80211_ifattach()/media_init(): see the
     * note on mwChanInit() in the header. Without this the driver still works
     * as an interface but throws away every beacon it receives.
     */
    mwChanInit();

    /*
     * 11n capabilities, and this is the piece that was missing from day one.
     *
     * The driver never filled ic_htcaps, so ieee80211_node.c:2386
     *     ni->ni_htcaps &= le16toh(ni->ni_ic->ic_htcaps | ...)
     * masked every node's HT capability to zero: no HT rates in ni_htrates,
     * no 40 MHz in the node's channel width (ieee80211_proto.c:585-588), no
     * QoS data frames from ieee80211_encap(), and the link reported itself as
     * 802.11a. The values match the HT Capabilities element mwAssociate()
     * builds (2x2, 20/40, SM power save disabled, short GI both widths, LDPC,
     * TX STBC, 7935-byte A-MSDU).
     */
    ic->ic_htcaps = (u_int16_t)(IEEE80211_HTCAP_LDPC |
                                IEEE80211_HTCAP_CBW20_40 |
                                (IEEE80211_HTCAP_SMPS_DIS <<
                                 IEEE80211_HTCAP_SMPS_SHIFT) |
                                IEEE80211_HTCAP_SGI20 |
                                IEEE80211_HTCAP_SGI40 |
                                IEEE80211_HTCAP_TXSTBC |
                                IEEE80211_HTCAP_AMSDU7935);
    ic->ic_flags |= IEEE80211_F_HTON;
    MWLOG("attach: HT enabled (htcaps=0x%04x, 20/40 + SGI20/40 + 2SS)",
          (unsigned)ic->ic_htcaps);

    ic->ic_ibss_chan = &ic->ic_channels[0];
    ic->ic_max_rssi  = 100;      /* dBm scale is fixed up once RSSI exists */

    snprintf(ifp->if_xname, IFNAMSIZ, "%s", MW8897_NAME);
    ifp->if_softc   = &fSoftc;
    ifp->if_flags   = IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST;
    ifp->if_ioctl   = mw8897_ioctl;
    ifp->if_start   = mw8897_start;
    ifp->if_watchdog = mw8897_watchdog;

    /*
     * Order matters and is the same as iwn: if_attach() first, then
     * ieee80211_ifattach(ifp, controller) which stores the controller in
     * ifp->controller and initialises crypto/nodes/proto, then
     * ieee80211_media_init().
     */
    if_attach(ifp);
    ieee80211_ifattach(ifp, getController());
    ieee80211_media_init(ifp);

    /*
     * Readiness gate is set only now, and only after all three calls returned.
     *
     * The ifm_cur check is a diagnostic, not a fix: ieee80211_begin_scan()
     * dereferences ic->ic_media.ifm_cur->ifm_media unconditionally
     * (ieee80211_node.c:884), and ieee80211_media_init() is what installs it.
     * iwn calls exactly the same pair, so a NULL here would mean the media
     * setup itself failed and the interface must not be brought up.
     */
    fSoftc.attached = true;
    if (ic->ic_media.ifm_cur == NULL) {
        MWLOG("attach: WARNING ic_media.ifm_cur is NULL -> scans would fault");
    }

    /*
     * Direct check that the channel table produced a usable active set: this is
     * the exact bitmap ieee80211_recv_probe_resp() tests every beacon against.
     */
    {
        UInt32 avail = 0, active = 0;
        for (int i = 1; i <= IEEE80211_CHAN_MAX; i++) {
            if (ic->ic_channels[i].ic_flags)
                avail++;
            if (isset(ic->ic_chan_active, i))
                active++;
        }
        MWLOG("attach: channels avail=%u active=%u curmode=%d (ch1 active=%d ch44=%d)",
              avail, active, (int)ic->ic_curmode,
              isset(ic->ic_chan_active, 1) ? 1 : 0,
              isset(ic->ic_chan_active, 44) ? 1 : 0);
    }

    MWLOG("attach: net80211 attached (ic=%p ifp=%p mac=%02x:%02x:%02x:%02x:%02x:%02x ifm_cur=%p)",
          ic, ifp, ic->ic_myaddr[0], ic->ic_myaddr[1], ic->ic_myaddr[2],
          ic->ic_myaddr[3], ic->ic_myaddr[4], ic->ic_myaddr[5],
          (void *)ic->ic_media.ifm_cur);

    /*
     * Last statement of attach(): hand the radio to its own thread. attach()
     * therefore returns within milliseconds no matter what the chip does next,
     * which is the property both boot hangs were missing.
     */
    sMwInstance = this;
    fSoftc.savedNewState = ic->ic_newstate;
    ic->ic_newstate = &ItlMw8897::mwNewState;
    MWLOG("attach: ic_newstate hooked (scan is answered by the firmware now)");
    hwStartScanThread();
    return true;
}

void
ItlMw8897::detach(IOPCIDevice *device)
{
    (void)device;

    /*
     * Guard first: ieee80211_ifdetach() tears down nodes/crypto/proto and must
     * never run on a struct that was never attached (it would free zeroed or
     * stale pointers). It also must not run twice.
     */
    if (!fSoftc.attached && fSoftc.bar2Map == NULL) {
        MWLOG("detach: nothing to do (never attached)");
        return;
    }
    /*
     * C3b: stop delivering frames BEFORE net80211 goes away. The service thread
     * calls ieee80211_input()/if_input(), which dereference the com and the
     * ifnet that ieee80211_ifdetach() is about to tear down.
     */
    const bool svcExited = hwStopServiceThread();
    /*
     * Tell the AP we are leaving before the chip goes quiet.
     *
     * Measured 2026-10-30: reboots left the phone's SoftAP holding the previous
     * association for our MAC because nothing ever sent a deauth, and the next
     * boot then associated (status 0) while the AP answered nothing - no DHCP
     * OFFER, no ARP reply for its own gateway - which is what a stale STA entry
     * with old keys looks like from our side. The service thread has stopped,
     * so this owns the chip; one bounded command on the way down costs ~1 s and
     * is skipped when the firmware never reported an association.
     */
    if (svcExited && fSoftc.radioUp && fSoftc.assocAid != 0) {
        MwDeauthCmd da;
        memset(&da, 0, sizeof(da));
        struct ieee80211com *dic = &fSoftc.ic;
        if (dic->ic_bss != NULL)
            memcpy(da.mac_addr, dic->ic_bss->ni_bssid, 6);
        da.reason_code = 3;         /* IEEE80211_REASON_AUTH_LEAVE */
        UInt8 *dresp = NULL;
        UInt16 dsize = 0, dres = 0;
        const bool dok = hwSendCommand(HOSTCMD_802_11_DEAUTHENTICATE, 1,
                                       (UInt16)sizeof(da), &da, 1000,
                                       &dresp, &dsize, &dres);
        MWLOG("detach: deauth -> %s (result=0x%04x aid=0x%04x)",
              dok ? "ok" : "timeout", dres, fSoftc.assocAid);
    }
    if (fSoftc.attached) {
        ieee80211_ifdetach(&fSoftc.ic.ic_ac.ac_if);
        fSoftc.attached = false;
        fSoftc.enabled = false;
    }
    /*
     * Reverse order of hwBringUp(): drop bus mastering and memory decoding
     * before unmapping, so no descriptor can be fetched from an address space
     * we are about to release (P3 does the same at Marvell8897.cpp:4004-4017).
     */
    if (fSoftc.hwEnabled && fSoftc.dev != NULL) {
        fSoftc.dev->setBusMasterEnable(false);
        fSoftc.dev->setMemoryEnable(false);
        fSoftc.hwEnabled = false;
    }
    /*
     * Stop the scan thread before any resource it may be using goes away. If it
     * does not confirm exit in 2 s, the DMA buffers and the BAR2 mapping are
     * deliberately leaked: freeing them under a thread that may be inside a
     * register or descriptor access is a panic, and a leak only costs memory
     * until reboot (same tradeoff P3 documents in stopTxThread()).
     */
    bool threadExited = true;
    if (fSoftc.scanThread != NULL) {
        fSoftc.scanStop = true;
        threadExited = false;
        for (UInt32 waited = 0; waited < 2000; waited += 10) {
            if (fSoftc.scanDone) { threadExited = true; break; }
            IOSleep(10);
        }
        thread_deallocate(fSoftc.scanThread);
        fSoftc.scanThread = NULL;
        if (!threadExited) {
            MWLOG("detach: scan thread did not exit in 2s -> leaking DMA and BAR2");
        }
    }
    if (!threadExited || !svcExited) {
        fSoftc.radioUp = false;
        MWLOG("detach: leaving resources allocated on purpose "
              "(scan_exited=%d service_exited=%d)",
              threadExited ? 1 : 0, svcExited ? 1 : 0);
        return;
    }

    hwUnmapAllDma();
    if (fSoftc.bar2Map) {
        fSoftc.bar2Map->release();
        fSoftc.bar2Map = NULL;
        fSoftc.regs = NULL;
        fSoftc.regLen = 0;
    }
    /*
     * DMA buffers are released last: the firmware has already been quiesced by
     * dropping bus mastering above, so no descriptor can be fetched while these
     * pages go away. Every pointer is NULLed so a second detach() cannot
     * double-release.
     */
    {
        IOBufferMemoryDescriptor **slots[] = {
            &fSoftc.fwDma, &fSoftc.cmdDma, &fSoftc.rspDma,
            &fSoftc.txRing, &fSoftc.rxRing, &fSoftc.evtRing,
            &fSoftc.evtBufs, &fSoftc.rxBufs, &fSoftc.txBufs,
            &fSoftc.sleepCookie
        };
        for (unsigned i = 0; i < sizeof(slots) / sizeof(slots[0]); i++) {
            if (*slots[i]) {
                (*slots[i])->release();
                *slots[i] = NULL;
            }
        }
    }
    fSoftc.radioUp = false;
    fSoftc.macValid = false;
    fSoftc.savedNewState = NULL;
    if (sMwInstance == this)
        sMwInstance = NULL;
    fSoftc.dev = NULL;
    /* C3b: the service thread is gone by now, so nobody can take this lock. */
    if (fSoftc.chPtrLock) {
        IOLockFree(fSoftc.chPtrLock);
        fSoftc.chPtrLock = NULL;
    }
    MWLOG("detach: done");
}

IOReturn
ItlMw8897::enable(IONetworkInterface *netif)
{
    struct _ifnet *ifp = &fSoftc.ic.ic_ac.ac_if;

    /* An enable() before attach() would put IFF_UP on an unbuilt ifnet. */
    if (!fSoftc.attached) {
        MWLOG("enable: refused, net80211 not attached yet");
        return kIOReturnNotReady;
    }
    if (ifp->if_flags & IFF_UP) {
        MWLOG("enable: already up");
        return kIOReturnSuccess;
    }
    ifp->if_flags |= IFF_UP;
    fSoftc.enabled = true;
    fSoftc.ifEnables++;
    mwPublishStatus();
    /*
     * If the radio never came up (or a restart left it down), start it now.
     *
     * enable() is what macOS calls when the interface is brought back - after a
     * power-state transition, and this machine also runs this driver on battery
     * where the PCIe function can lose its firmware state. Until now enable()
     * only set IFF_UP and trusted the boot-time radio thread, so an interface
     * whose radio had died stayed "up" but could not scan or associate, which
     * looks exactly like "on battery it cannot connect to any AP".
     *
     * scanThread != NULL means the boot bring-up is still running (radioUp only
     * becomes true when it finishes), so that case must not start a second one.
     */
    if (!fSoftc.radioUp && !fSoftc.radioDegraded && fSoftc.scanThread == NULL) {
        if (hwStartScanThread()) {
            fSoftc.ifRadioRestarts++;
            MWLOG("enable: radio was not up and no thread was running, "
                  "radio thread started again");
        } else {
            MWLOG("enable: radio was not up and the radio thread would not start");
        }
    } else if (fSoftc.radioUp && fSoftc.rePsMode) {
        /* The firmware re-arms its own power save across a power transition;
         * re-assert DIS_AUTO_PS so the link does not come back dozing. */
        if (mwReDisablePs())
            mwTrace("ps-off on enable");
    }
    MWLOG("enable: IFF_UP set (netif=%p), radioUp=%d", netif,
          fSoftc.radioUp ? 1 : 0);
    return kIOReturnSuccess;
}

IOReturn
ItlMw8897::disable(IONetworkInterface *netif)
{
    struct _ifnet *ifp = &fSoftc.ic.ic_ac.ac_if;

    if (!fSoftc.attached) {
        MWLOG("disable: refused, net80211 not attached yet");
        return kIOReturnNotReady;
    }
    ifp->if_flags &= ~IFF_UP;
    fSoftc.enabled = false;
    fSoftc.ifDisables++;
    mwPublishStatus();
    MWLOG("disable: IFF_UP cleared (netif=%p)", netif);
    return kIOReturnSuccess;
}

void
ItlMw8897::free()
{
    MWLOG("free");
    ItlHalService::free();
}

/* ------------------------------------------------------------------ */
/* ItlDriverController                                               */
/* ------------------------------------------------------------------ */

void
ItlMw8897::clearScanningFlags()
{
    /* No scan state yet; net80211 owns ic_scan_* in stage B. */
}

IOReturn
ItlMw8897::setMulticastList(IOEthernetAddress *addr, int count)
{
    (void)addr;
    (void)count;
    return kIOReturnSuccess;
}

/*
 * WPA2-PSK supplicant.
 *
 * Kept in the same translation unit on purpose: the Xcode target only lists
 * ItlMw8897.cpp/FwImage.cpp, and these are the same crypto/handshake sources
 * P3 already proved on this hardware (kext/Marvell8897/Wpa*.cpp). Including
 * them here keeps the build file unchanged; they define only free functions
 * with C linkage.
 *
 * Enabled only when the boot-arg `mw8897.wpa_psk` is present (8..63 chars).
 * Without it the driver behaves exactly as before (open networks, Apple path
 * disabled by the overlay's useAppleRSNSupplicant()).
 */
#include "wpa/WpaCrypto.cpp"
#include "wpa/WpaHandshake.cpp"
#include "wpa/WpaSupp.cpp"
#include "wpa/WpaNative.cpp"
