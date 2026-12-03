/*
 * ItlMw8897.hpp - P4 (community-route) backend skeleton for the Marvell
 * AVASTAR 88W8897 (PCI 11ab:2b38) on macOS 12.7.6.
 *
 * WHAT THIS IS
 *   The third and last piece of itlwm's structure, the only one that is
 *   chip-specific:
 *
 *       AirportItlwm (IO80211Controller glue)  <- reused unmodified
 *       itl80211     (OpenBSD net80211)        <- reused unmodified
 *       hal_mw8897   (this file)               <- the 88W8897 backend
 *
 *   The contract was read from the real sources on the build machine, not
 *   inferred:
 *     ~/p4-itlwm/include/HAL/ItlHalService.hpp      7 pure virtuals
 *     ~/p4-itlwm/include/HAL/ItlDriverInfo.hpp      8 pure virtuals
 *     ~/p4-itlwm/include/HAL/ItlDriverController.hpp 2 pure virtuals
 *   and the bring-up sequence is copied from hal_iwn/ItlIwn.cpp:455-600
 *   (if_attach -> ieee80211_ifattach(ifp, controller) -> fill ic ->
 *   ieee80211_media_init), which is why every call below has an iwn
 *   counterpart that is known to work in this exact tree.
 *
 * WHAT THIS IS NOT (yet)
 *   No firmware download, no HostCmd ring, no TX/RX, no scan results.
 *   attach() only maps BAR2 and reads it; enable()/disable() only move
 *   IFF_UP. The purpose of this stage is the one question P4-D1..D8 could
 *   never answer: does airportd enumerate a net80211-backed interface at
 *   all? See HANDOFF.md 2026-10-28 22:50 for why that question is the
 *   gate, and docs/IO80211-VTABLE.md for the previous (abandoned) attempt.
 *
 * HARDWARE CLAIM
 *   The 88W8897 is currently owned by the working P3 kext
 *   (com.dsh.Marvell8897). Two kexts cannot own one PCI device, so P3 must
 *   be removed from /Library/Extensions before this can match. SSH runs on
 *   en1 (USB), so removing P3 does not cut the remote session.
 */

#ifndef ItlMw8897_hpp
#define ItlMw8897_hpp

#include <sys/param.h>
#include <sys/conf.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/systm.h>
#include <sys/endian.h>
#include <sys/kpi_mbuf.h>

#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOGatedOutputQueue.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>   /* P3 include list :38 */
#include <IOKit/IOMemoryDescriptor.h>          /* P3 include list :39 */
#include <kern/thread.h>                       /* P3 include list :28 */
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>

#include <HAL/ItlHalService.hpp>
#include <HAL/ItlDriverInfo.hpp>
#include <HAL/ItlDriverController.hpp>

/* The 88W8897 is a 2x2 802.11ac part. Kept as macros so the numbers used in
 * the log and in ic_caps cannot drift apart. */
#define MW8897_TX_NSS        2
#define MW8897_TX_QUEUE_SIZE 256
#define MW8897_VENDOR_ID     0x11ab
#define MW8897_DEVICE_ID     0x2b38
#define MW8897_NAME          "mw8897"

/*
 * C3a TX. The shape is mwifiex's PCIe data path (pcie.c:1409-1509), not P3's
 * send-and-wait:
 *
 *   - ONE 2 KiB buffer per ring slot, allocated and zeroed once at ring setup
 *     and reused forever (mwifiex tx_buf_list[], pcie.h:200). The old code
 *     allocated an IOBufferMemoryDescriptor *and* ran a whole DMA mapping per
 *     frame, which alone costs more than the frame takes to transmit.
 *   - Flow control is ring space: a slot may only be reused after the
 *     firmware's read pointer has passed it (mwifiex_pcie_txbd_not_full,
 *     pcie.h:264-288). 32 descriptors in flight is a hard, physical bound, so
 *     AGENTS.md rule 11 is satisfied by construction - the driver cannot
 *     outrun the chip. The old 256-per-second credit that capped TX at
 *     ~1 kframes/s irrespective of the radio is reduced to a much looser
 *     safety ceiling, see MW8897_TX_BUDGET below.
 *   - The DNLD_RDY doorbell is rung once per burst, not once per frame
 *     (pcie.c:1494-1504 defers it while the ring can still take more). This is
 *     also what lets the firmware see several frames at once and build
 *     A-MPDUs; with a per-frame doorbell the ring never held more than one
 *     frame, so the firmware could not aggregate.
 *   - Nothing waits for the read pointer on the send path. Completion is
 *     reclaimed asynchronously (mwifiex_pcie_send_data_complete, pcie.c:1312),
 *     here from the service loop.
 *
 * Measured cost of the old per-frame wait: one 2 ms IOSleep at best per frame,
 * ~430-500 frames/s, which is the 482 KB/s ceiling seen on 2026-10-31.
 */
#define MW8897_TX_DMA        2048u
#define MW8897_TX_BD_FLAGS   0x3u   /* FIRST|LAST: one frame per descriptor */
/* Frames per if_start call. Must stay <= the descriptor count (32, the 8897
 * ring is 5-bit indexed); kept as a plain int so loop comparisons stay signed. */
#define MW8897_TX_BURST      32
/*
 * Safety ceiling on submissions per second, refilled by the service loop. The
 * ring bound above is what actually limits the data path (32 slots, each reused
 * only after the firmware consumed it); this only bounds a pathological caller
 * that keeps ifq fed faster than the ring can drain, and is set far above what
 * this host can push so it never shapes normal traffic.
 */
#define MW8897_TX_BUDGET     65536u
/*
 * How long the TX ring may sit un-kicked before the next batch re-sends the
 * P3 wake (DOOR_BELL + settle) instead of going straight to DNLD_RDY.
 * 10 ms is longer than any inter-frame gap of a bulk transfer (2552 frames/s
 * measures 392 us) and shorter than an AP's EAPOL timeout, so a handshake
 * frame after an idle period gets the wake that has always worked on this
 * firmware while a saturated link pays nothing.
 */
#define MW8897_TX_IDLE_WAKE_MS 10u
#define MW8897_EAPOL_BUDGET  64u    /* separate allowance, link-critical frames */
/* Radio restarts per boot: bounded so a wedged chip cannot loop forever. */
#define MW8897_MAX_RESTARTS  3
/* Stop trying after this many consecutive power-reset failures. */
#define MW8897_RESET_MAX_FAILS 3
/* After this many CPU_INTR_RESET failures, try the SBR path. */
#define MW8897_CPU_RESET_MAX_FAILS 2
/* Value written to CPU_INT_EVENT for the hard reset (owner spec). */
#define MW8897_CPU_INTR_RESET_PULSE 0x1u
/*
 * mwifiex requires the data payload that follows TxPD to start on a 64-byte
 * DMA boundary (decl.h: MWIFIEX_DMA_ALIGN_SZ 64; sta_tx.c:45-96 computes
 * `pad` and sets tx_pkt_offset = sizeof(txpd) + pad). Our old layout put the
 * payload at +24, which broadcast/DHCP tolerated but unicast data frames did
 * not: the phone's AP/NAT never answered them.
 */
#define MW8897_DMA_ALIGN     64u

/*
 * C3b RX service loop.
 *
 * The tick is P3's poll interval (Marvell8897.cpp:1262-1266 drains rx, events
 * and tx every tick of a sleeping poll thread). 4 ms keeps a 1500-byte stream
 * from backing up while satisfying AGENTS.md rule 11: every iteration is
 * bounded (hwPollRx/hwPollEvents each stop at 8 descriptors/events) and always
 * ends in IOSleep(). Nothing here loops on a hardware condition.
 */
#define MW8897_RX_TICK_MS    4
/*
 * Idle poll interval (2026-11-12). When more than ~100 ms have passed without a
 * frame, the service loop used to keep polling the chip every 4 ms - 250 MMIO
 * reads a second, ~900k an hour, on a link with nothing to deliver. Each of
 * those reads is a non-posted PCIe transaction, and the machine-wide freezes
 * seen on 2026-11-11/12 (no panic, no spindump, that boot's log never reached
 * the disk) are what a CPU stuck in such a read looks like when the card's
 * function stops answering. 20 ms cuts the exposure 5x and costs nothing the
 * user can feel: the first frame after an idle period moves rxIdleTicks back
 * under the threshold and the loop returns to the 1 ms tick immediately.
 */
#define MW8897_RX_IDLE_TICK_MS  20
/*
 * Drain rounds per service tick. One hwPollRx() pass stops after 32 descriptors
 * (the whole ring), which is exactly what a fast AP can deliver inside one
 * 1 ms tick - so a single pass left half of every ring waiting for the next
 * tick. Four rounds (128 frames/tick) are the fixed bound; the loop exits as
 * soon as a round comes back short.
 */
#define MW8897_RX_ROUNDS     4
/*
 * Minimum gap between two user-triggered scan refreshes, counted in service
 * ticks (750 x 4 ms = 3 s). airportd polls for scans about every 10 s, so this
 * only exists to stop a burst of requests from turning into a scan storm; the
 * service thread decrements it, so no time API is needed.
 */
#define MW8897_REFRESH_COOLDOWN_TICKS 750
/*
 * C1c refresh switch - ON as of 2026-10-30 19:25, now that N4 is fixed.
 *
 * It was off because a firmware scan issued after association always timed out
 * (`cmd 0x0006: timeout after 15000 ms`), and airportd asks for a plain scan
 * every ~10 s, so the radio degraded about a minute after every boot.
 *
 * N4's root cause turned out to be this HAL's own writes inside the HostCmd
 * wait loop; with the loop restored to P3's read-only form, post-association
 * commands answer again (`probe: post-assoc GET_HW_SPEC ok`). A target-less
 * scan while associated therefore completes, which is what makes switching
 * networks work without a reboot.
 *
 * The arbitration in hwStartRefreshThread() stays: a join or an association
 * outranks a refresh, because a refresh holds the chip gate for the seconds a
 * firmware scan takes.
 */
#define MW8897_SCAN_REFRESH 1

/*
 * Chip-gate scheduling (2026-11-01).
 *
 * The gate used to be a plain CAS flag held for as long as the holder took, and
 * every waiter gave up after 6 s. Two consequences were measured on the target:
 *   - the first join of a boot landed while the radio thread was still doing
 *     bring-up + the first scan, so it was dropped outright
 *     (`join-thread: chip busy for 6 s, request dropped`, 02:17:19 boot log);
 *   - nothing could free the gate if a holder ever died inside it.
 *
 * Now: a join/association waits this long for the gate (blocking, the whole
 * point is that the request must not be discarded), and any holder older than
 * MW8897_GATE_TIMEOUT_MS is assumed dead and evicted, with the scan state
 * machine reset so the next request can start a fresh scan.
 */
#define MW8897_JOIN_GATE_WAIT_MS 15000
/*
 * An association waits longer than a join: it can sit behind a refresh whose
 * firmware scan is bounded only by the command's own 15 s timeout, and
 * 2026-11-05 18:01 showed `assoc gave up after 15000 ms (held by refresh)`
 * followed by `request dropped` - i.e. every association could be starved by a
 * scan that started a moment earlier.
 */
#define MW8897_ASSOC_GATE_WAIT_MS 25000
/* How long a closed port may stay closed after a successful association before
 * the handshake is declared stuck and the association is dropped. */
#define MW8897_WPA_STALL_MS 6000
#define MW8897_GATE_TIMEOUT_MS   30000
/*
 * Don't rescan immediately after end_scan declined to pick a BSS: net80211
 * calls back into S_SCAN from inside end_scan, and without this the join
 * thread spins through full firmware scans back to back while it keeps
 * declining. airportd re-issues the join on its own ~10 s timer anyway.
 */
#define MW8897_DECLINE_BACKOFF_MS 3000

/*
 * Chunked ITCM scan (2026-11-20) - the 0x0086 probe grown from 16 fixed words
 * into one pass over the whole 64 KB the healthy firmware dump covers.
 *
 * A raw "healthy dump vs wedged dump" word diff cannot work: two healthy dumps
 * 21 minutes apart already differ in 0/256 words on the code pages but
 * 163-227/256 on the stack pages (artifacts/fwdump/fwdump-1-222204.bin vs
 * fwdump-1-224314.bin). So the instrument keeps ONE reference pass in RAM and
 * one stability counter per chunk: at a declared loss only the chunks that had
 * been unchanged for several passes are re-read, and the ones that changed
 * exactly then are reported word by word. Those are the state words (queue
 * head/tail, semaphore, counter) that moved when RX stopped.
 *
 * Read-only, inside the range the firmware dump already read in full, one
 * 64-word chunk per service tick, one pass per memscan_period.
 */
#define MW_MEMSCAN_BASE        0x00000u  /* ITCM word 0: the vector table     */
#define MW_MEMSCAN_CHUNK_WORDS 64u       /* words per CRC chunk (256 B)       */
#define MW_MEMSCAN_CHUNKS      256u      /* 64 KB / 256 B                     */
/*
 * A 0x0086 read measured ~3 ms on this chip (2026-11-21: with a 120 ms slice
 * every 64-word chunk was truncated at ~40 words and re-read from word 0, so a
 * full pass could never complete - words grew, pass stayed 0). 400 ms covers
 * 64 reads at that rate with margin; the slice is only ever spent while the
 * link has been idle for half a second.
 */
#define MW_MEMSCAN_SLICE_MS    400u      /* wall budget per service tick      */
#define MW_MEMSCAN_CMD_MS      150u      /* one MEM_ACCESS command            */
#define MW_MEMSCAN_MAX_FAIL    4u        /* consecutive failures = stop       */
#define MW_MEMSCAN_LOG_WORDS   8u        /* changed words printed per chunk   */
#define MW_MEMSCAN_PASS_FAIL_MAX 64u     /* abandon a pass past this many     */

/*
 * Per-device state. `ic` is first and is the only member with an ABI
 * requirement: itl80211 does `struct ieee80211com *ic = (struct
 * ieee80211com *)ifp;` (ieee80211.c:222), i.e. &ic->ic_ac.ac_if must be the
 * same address as ic. Keeping ic first and never adding a virtual base in
 * front of it preserves that.
 */
struct mw8897_softc {
    struct ieee80211com ic;
    IOPCIDevice        *dev;
    IOMemoryMap        *bar2Map;
    volatile UInt32    *regs;      /* BAR2 as dwords (P3-compatible view) */
    IOByteCount         regLen;
    bool                hwEnabled; /* memory decode + bus master asserted */
    /* DMA: the same three command-path buffers and the three rings P3 allocates
     * (Marvell8897.cpp:1647-1653, 1809-1814). */
    /*
     * DMA addresses handed to the firmware.
     *
     * The buffers themselves are physically contiguous below 4 GiB, but with
     * AppleVTD active the device's DMA goes through an IOMMU, so it needs the
     * address the mapper produced, not the physical one. Measured 2026-10-31:
     * programming physical addresses left "vtd[0] fault: device 2:0:0" firing
     * about twice a second even when the link was idle. hwMapDma() below turns
     * each buffer into a 32-bit IOVA; the physical address stays as a fallback
     * and every use site asks for the mapped one first.
     */
    IODMACommand *fwMap;
    IODMACommand *cmdMap;
    IODMACommand *rspMap;
    IODMACommand *txRingMap;
    IODMACommand *rxRingMap;
    IODMACommand *evtRingMap;
    IODMACommand *evtBufsMap;
    IODMACommand *rxBufsMap;
    IODMACommand *sleepCookieMap;
    UInt32        fwAddr;
    UInt32        cmdAddr;
    UInt32        rspAddr;
    UInt32        txRingAddr;
    UInt32        rxRingAddr;
    UInt32        evtRingAddr;
    UInt32        evtBufsAddr;
    UInt32        rxBufsAddr;
    UInt32        sleepCookieAddr;
    UInt32        dmaMapped;
    UInt32        dmaFallback;
    IOBufferMemoryDescriptor *fwDma;
    IOBufferMemoryDescriptor *cmdDma;
    IOBufferMemoryDescriptor *rspDma;
    IOBufferMemoryDescriptor *txRing;
    IOBufferMemoryDescriptor *rxRing;
    IOBufferMemoryDescriptor *evtRing;
    IOBufferMemoryDescriptor *evtBufs;
    IOBufferMemoryDescriptor *rxBufs;
    IOBufferMemoryDescriptor *sleepCookie;
    UInt8               mac[6];    /* real MAC from GET_HW_SPEC */
    bool                macValid;
    bool                radioUp;   /* firmware ready + rings + hw_spec done */
    UInt32              evtRd;     /* event ring read pointer (P3 fEvtRd) */
    UInt32              rxRd;      /* RX ring read pointer (P3 fRxRd) */
    UInt32              evtCount;
    /*
     * Windows-RE batch (docs/WINDOWS-DRIVER-RE.md §3). All of it is boot-arg
     * driven so each item can be A/B'd on the same binary:
     *   mw8897.re_batch=0       disable the whole batch (default 1)
     *   mw8897.re_psmode=0      skip PS_MODE_ENH
     *   mw8897.re_chanregion=0  skip CHAN_REGION_CFG
     *   mw8897.re_evtbd=8|15    event ring depth (default 15)
     *   mw8897.re_desc36=1      DESC_DETAILS body 36 B, no sleep cookie
     */
    UInt32              evtBdCount;   /* descriptors actually told to firmware */
    bool                reBatch;
    bool                rePsMode;
    bool                reChanRegion;
    bool                reDesc36;
    bool                reProbe;      /* post-assoc GET_HW_SPEC liveness probe */
    /*
     * 11n enablement, both ON by default, each with its own boot-arg so a
     * single binary can A/B them:
     *   mw8897.ht_cfg=0  skip HostCmd 0x00CD (11N_CFG) at bring-up
     *   mw8897.wmm=0     do not append the WMM Information IE to the assoc
     * See hwRadioBringUp() and mwAssociate(); reference is mwifiex
     * sta_cmd.c:2522-2527 + wmm.c:47-50/1004-1048.
     */
    bool                htCfg;
    bool                wmmIe;
    /*
     * VHT advertising. OFF by default as of 2026-11-02: the rate work targets
     * 802.11n (owner's instruction - the AC half is not implemented), and a
     * VHT association whose 80 MHz the firmware never reaches only keeps the
     * link away from the plain 11n 40 MHz path that is being tuned.
     * `mw8897.vht=1` puts the old behaviour back.
     */
    bool                vhtOn;
    /*
     * Association request shape for 11n. ON by default, `mw8897.ht_self=0`
     * restores the pre-2026-11-01 behaviour (the AP's HT Capabilities echoed
     * verbatim, no HT40 hint in the channel TLV). See mwAssociate().
     */
    bool                htSelfIe;
    UInt32              chanRegionTlvs;
    UInt32              chanRegionFirstTlv;
    UInt32              rxFrames;
    UInt32              scanAps;   /* BSS descriptors the last scan returned */
    /*
     * Boot-safety state, added after the 2026-10-28 23:43 boot hang:
     *  - radioDegraded: a command timed out, so the chip may be wedged. Once set,
     *    NO further register access is performed (a wedged device can make a
     *    PCIe read block forever, which is what hung the boot).
     *  - scanThread/scanStop/scanDone: the scan runs off the kext-loading thread
     *    so that even a hard wedge cannot block boot.
     */
    volatile bool       radioDegraded;
    volatile bool       scanStop;
    volatile bool       scanDone;
    thread_t            scanThread;
    /*
     * C2a association. Runs on its own one-shot kernel thread for the same
     * reason the scan does: the 802_11_ASSOCIATE command has a 10 s timeout
     * (P3 Marvell8897.cpp:3785) and must never run on airportd's ioctl thread.
     */
    volatile UInt32     assocPending;
    volatile SInt32     assocResult;    /* 0 = ok, else firmware status */
    UInt8               assocStatus;    /* user-visible 802.11 status code */
    UInt16              assocAid;
    UInt32              assocMode;      /* ic_curmode after the promotion */
    UInt32              assocChw;       /* ni_chw of the associated node      */
    UInt32              vhtCapsEffective; /* ic_vhtcaps actually advertised */
    /*
     * Stalled 4-way handshake (2026-11-05).
     *
     * When the AP never sends msg3 the port stays closed, and this driver used
     * to keep that association forever: the UI showed "connected to <AP>", the
     * interface had no address and airportd had no reason to try anything else -
     * which is what "now no AP connects at all" looked like. The service-loop
     * watchdog deauthenticates once a handshake has been stuck for
     * MW8897_WPA_STALL_MS, handing the choice back to airportd.
     */
    UInt64              assocDoneMs;    /* mwAbsMs() when the assoc succeeded */
    UInt32              wpaStall;       /* stalled handshakes acted on */
    UInt32              wpaStallLogs;
    /*
     * Consecutive HostCmd timeouts. radioDegraded used to latch on the first
     * one, which turned a single failed scan into "no further register access"
     * for the rest of the boot (15 refused joins on 2026-10-29 18:39). Three in
     * a row is still bounded, but leaves room for one transient miss.
     */
    UInt32              cmdTimeouts;
    /*
     * C2a join: set when net80211 entered S_SCAN because a network was chosen
     * (ic_des_esslen > 0). The one-shot thread then runs a firmware scan and
     * calls ieee80211_end_scan(), which is the stock path that makes net80211
     * pick a BSS and drive S_AUTH.
     */
    volatile UInt32     joinPending;
    volatile UInt32     joinGen;       /* bumped by every join request */
    UInt32              assocFailCount;/* consecutive failures for the target */
    /*
     * Single-flight gate for ALL chip access.
     *
     * Added after the 2026-10-29 09:59 boot panic: the first C2a build let a
     * join thread call hwScan() while the boot radio thread was still downloading
     * firmware and programming the rings, which is concurrent access to the same
     * HostCmd/event/TX/RX rings. The gates below are cumulative:
     *   - join/assoc refuse to start until scanDone && radioUp;
     *   - only one of {radio thread, join thread, assoc thread, refresh thread}
     *     is inside the chip at a time.
     *
     * chipGate holds a token, not a flag: the 30 s watchdog may free the gate
     * under a holder that is gone, and the evicted holder must not then release
     * a token that belongs to somebody else. chipBusy mirrors "gate is held"
     * for the ioreg counters only. gateSinceAbs is an absolute clock, so the
     * watchdog keeps working when the service thread (which owns msNow) is the
     * thing that stopped.
     */
    volatile UInt32     chipBusy;       /* reporting copy of "gate is held" */
    volatile UInt32     chipGate;       /* 0 = free, else the holder's token */
    UInt32              gateSeq;        /* token generator, never yields 0 */
    UInt64              gateSinceAbs;   /* mwAbsMs() when the holder took it */
    UInt32              gateOwner;      /* debug: who holds it (MW_GATE_*) */
    UInt32              gateForceReleases;
    UInt32              gateWaits;      /* join/assoc had to wait for the gate */
    UInt32              gateTimeouts;   /* join/assoc gave up after 15 s */
    UInt64              joinDeclinedAt; /* mwAbsMs() of the last declined end_scan */
    /*
     * C3a TX. `txWr` is the packed write pointer mwifiex keeps, not a slot
     * number: index in bits 16..25, rollover in BIT(26) (P3 TxRingArith.h). Both
     * the ring index and the register value are derived from it. `txRd` is the
     * firmware's read pointer read back from the same 0xC08C register in the
     * same encoding (mwifiex reg->tx_rdptr); the pair decides slot ownership -
     * a slot may be rewritten only once txRd has passed it.
     */
    UInt32              txWr;
    UInt32              txRd;         /* firmware TX read pointer, packed */
    UInt32              txSent;
    UInt32              txFail;
    UInt32              txDropped;    /* 802.11 -> 802.3 not representable */
    UInt32              txEncapFail;  /* ieee80211_encap() returned NULL */
    UInt32              txBudget;     /* submissions left in this second */
    UInt32              eapolBudget;  /* separate EAPOL allowance, see MW8897_EAPOL_BUDGET */
    UInt32              txConsecFail;
    UInt32              txOutCalls;   /* every entry into mwStartTask */
    UInt32              statusTicks;  /* service-loop ticks between ioreg refreshes */
    UInt32              txCreditTicks;/* service-loop ticks between TX credit refills */
    volatile bool       txStalled;    /* ring full and the read pointer frozen */
    /*
     * The frame buffers the firmware reads are one DMA allocation, one 2 KiB
     * slot per descriptor (mwifiex tx_buf_list[]). Slot i lives at
     * txBufs + i * MW8897_TX_DMA / txBufsAddr + i * MW8897_TX_DMA; the address
     * is fixed for the life of the ring, so a submission is a memcpy plus one
     * descriptor write and nothing else.
     */
    IOBufferMemoryDescriptor *txBufs;
    UInt32              txBufsAddr;
    bool                txBatchOpen;  /* DOOR_BELL written for this burst */
    bool                txBatchWoke;  /* ... and this batch woke the chip */
    UInt64              txLastMs;     /* mwAbsMs() of the last DNLD_RDY */
    UInt32              txWakes;      /* DOOR_BELL wakes (idle or dozing) */
    UInt32              txStallKicks; /* recovery DNLD_RDY after a frozen ring */
    UInt32              txKicks;      /* DNLD_RDY doorbells written */
    UInt32              txRingFull;   /* submissions refused: no free slot */
    UInt32              txReclaims;   /* read-pointer advances consumed */
    UInt32              txBatches;    /* bursts that carried >= 1 frame */
    UInt32              txPending;    /* a burst stopped on a full ring */
    UInt32              txStallTicks; /* service ticks with the ring full and rd frozen */
    UInt32              txStallLogs;  /* stall episodes logged (bounded) */
    /*
     * 2026-11-12: if_start no longer runs the output task on the caller's
     * thread when the chip gate is busy (that thread is airportd's while the
     * menu shows "connecting"). It raises txPending instead, which the service
     * loop already retries through the gate, and this counter says how often
     * that deferral happened.
     */
    UInt32              txDeferLogs;
    /*
     * Submission cadence (2026-11-02, diagnostic only).
     *
     * tx.sent/kicks measured 1.00 exactly, so if_start appears to hand over one
     * frame per call and the firmware never sees enough frames to aggregate.
     * These measure that directly: the interval between mwStartTask entries and
     * how many frames each entry actually found in the ifq.
     */
    UInt64              txLastCallMs;
    UInt64              txGapMaxMs;
    UInt64              txGapSumMs;
    UInt32              txGapCount;
    UInt32              txFound0;     /* entries that dequeued nothing */
    UInt32              txFound1;     /* entries that found exactly one frame */
    UInt32              txFoundN;     /* entries that found two or more */
    /*
     * C3b runtime RX.
     *
     * Until now hwPollRx() had exactly one caller: the 1 s drain loop at the
     * end of the boot bring-up thread. Once that thread exits, nothing drained
     * the RX ring, so rxFrames could only ever be 0 - measured 2026-10-29
     * 17:01: `ipconfig set en4 DHCP` left en4 on its 169.254 self-assigned
     * address with Ipkts=0 and zero `rx:` log lines, while the same boot had
     * already proved TX works (sent=4, firmware read pointer advanced).
     *
     * serviceThread runs the drain in a kernel thread, not on the workloop,
     * because ieee80211_input() ends in if_input() -> DLIL, which may sleep.
     * iwn does the same (ItlIwn.cpp rx_done runs in the RX thread context).
     */
    volatile bool       serviceStop;
    /*
     * Set by the thread itself as its very last action. detach() must not free
     * the DMA rings until this is true: the loop can be parked inside
     * if_input()/DLIL for longer than any fixed sleep, and freeing under it was
     * the 2026-10-30 20:00 panic (hwTxSend called on a released txRing).
     */
    volatile bool       serviceExited;
    thread_t            serviceThread;
    UInt32              rxFed;        /* frames handed to the network stack */
    UInt32              rxDrop;       /* too short / not up / no mbuf */
    UInt32              rxNoBuf;      /* frames dropped for want of an mbuf */
    UInt32              rxGroup;      /* broadcast+multicast, P3's fRxBcast/fRxMcast */
    UInt32              rxUcast;      /* unicast */
    UInt32              rxOther;      /* unicast to someone else */
    /*
     * 0xC05C holds "host TX write pointer | host RX read pointer" (P3's split
     * of PCIE_WR_DATA_PTR_Q0_Q1). TX publishes it from the command gate and the
     * service thread publishes it from its own thread, so the
     * read-modify-write has to be atomic or one side silently erases the other.
     */
    IOLock             *chPtrLock;
    IOLock             *cmdLock;        /* one command at a time, all threads */
    /*
     * Set while a HostCmd is waiting for HOST_INTR_CMD_DONE.
     *
     * The service thread must not acknowledge HOST_INT_STATUS during that
     * window: the register carries the command-completion bit, and clearing it
     * is what produced `cmd 0x0006: timeout ... status 0x00000000` in the past.
     * Outside that window the ack is not only safe but required - measured
     * 2026-10-29 19:38, the failing scan left
     *     host_int=0x00000002   (= HOST_INTR_UPLD_RDY, upload data pending)
     *     cpu_int=0x00000000    scratch12=0xfedcba00 (firmware alive)
     * i.e. the firmware was waiting to be told the upload was seen while we
     * waited for CMD_DONE, and neither side moved for 15 s.
     */
    volatile UInt32     cmdInFlight;
    UInt32              cmdStuckTicks; /* service ticks cmdInFlight stayed set */
    /*
     * Plain (target-less) scan refresh.
     *
     * ic_tree used to be refreshed only when a *join* triggered a firmware scan,
     * so a normal scan request reused a stale list. Measured 2026-10-29 19:06:
     * `networksetup -setairportnetwork en4 "iQOO Neo10 Pro"` answered
     * "Could not find network" because airportd's cache is fed by that same
     * stale list, and there was no way to switch APs without a reboot.
     */
    volatile UInt32     refreshPending;   /* a refresh thread is in flight */
    volatile UInt32     refreshCooldown;  /* service ticks until the next allowed */
    /*
     * C2a: raw information elements of the APs seen in the last scan, kept per
     * BSSID. P3 kept exactly one captured blob (fTargetIes) and appended the
     * AP's HT/VHT/extended-rates elements to the association request "so 5 GHz
     * APs accept the request" (Marvell8897.cpp:3751-3763). net80211 parses
     * those IEs into the node but does not keep the raw bytes, so the driver
     * has to retain them; that is data plumbing, not new protocol work.
     */
#define MW8897_IE_CACHE_SLOTS 8
#define MW8897_IE_CACHE_LEN   320
    UInt8               ieBssid[MW8897_IE_CACHE_SLOTS][6];
    /*
     * RSN flag as parsed from the firmware's scan descriptor (IE id 48).
     * net80211's ni_rsnie_tlv cannot be trusted for this: on 2026-10-30 the
     * open iQOO hotspot had ni_rsnie_tlv set even though its descriptor
     * carried no RSN element, which made the HAL append an RSN IE and the AP
     * reject the association with status 46.
     */
    UInt8               ieRsn[MW8897_IE_CACHE_SLOTS];
    /*
     * Switch observability. unified logging loses whole boots on this machine
     * (same log show returns 0 or hundreds of lines), so the switch path also
     * publishes counters and a short trace as IORegistry properties, readable
     * with `ioreg -l | grep mw8897` even when the log store has nothing.
     */
    UInt32              swRequests;
    UInt32              swDeauthOk;
    UInt32              swDeauthFail;
    UInt32              swKeyRemove;
    UInt32              swEndDeclined;
    UInt32              swEndSelected;
    UInt32              psSleepCfm;   /* sleep confirmations handled */
    volatile UInt32     linkLostPending; /* a firmware link-loss event is queued */
    UInt32              linkLostEid;     /* which event asked for it */
    UInt32              swLinkLost;      /* link-loss events handled */
    UInt32              ifEnables;       /* enable() calls (power-on path) */
    UInt32              ifDisables;      /* disable() calls (power-off path) */
    UInt32              ifRadioRestarts; /* enable() had to start the radio */
    /*
     * Firmware liveness sampled from SCRATCH_3 (which the firmware sets to
     * FIRMWARE_READY_PCIE). A PCIe power transition - what happens on battery
     * when the machine idles - can leave the function without its firmware; the
     * driver kept believing the radio was up and could neither scan nor
     * associate. fwDeadCount is the number of samples that did not read READY,
     * fwDeadLogs bounds the logging.
     */
    UInt32              fwDeadCount;
    UInt32              fwDeadLogs;
    UInt32              fwCheckTicks;   /* ticks between SCRATCH_3 samples */
    UInt32              degradedTicks;  /* ticks between recovery attempts */
    UInt32              degradedRecoveries; /* latches cleared without a reboot */
    UInt32              rxTicks;         /* hwPollRx() invocations */
    UInt32              rxStallTicks;     /* service ticks without RX progress */
    UInt32              rxResyncs;        /* RX ring recoveries */
    UInt32              rxWrLast;         /* previous write pointer, watchdog */
    UInt32              rxTxAtStall;      /* tx.sent when the stall window opened */
    UInt32              rxStallStreak;    /* consecutive stalls without progress */
    UInt32              rxEscalations;    /* MAC_CONTROL re-sends from the watchdog */
    UInt32              rxNudges;         /* pointer-only recoveries */
    UInt32              escThisAssoc;    /* escalations spent on this association */
    /*
     * Runtime experiment knobs (2026-11-10). Boot-args of the same name work,
     * but a boot-arg costs an NVRAM edit plus a reboot per experiment, so the
     * authoritative source is the root-only tune file
     * /Library/Preferences/com.dsh.mw8897.tune (the PSK file's pattern). Keys:
     *   rxba=<0|1|2>     downlink BA policy (0 declines every ADDBA, default)
     *   rxauto=<0|1>     allow mwRxNudge/mwRxResync to touch the RX ring;
     *                    0 leaves a stalled ring exactly as the firmware left
     *                    it, which is what a pristine stall capture needs
     *   frzprobe=<ms>    one-shot register capture that many ms after the
     *                    service thread starts, on a still-healthy link
     * Why: every freeze snapshot so far was taken after the recovery ladder had
     * already rewritten the ring, so the healthy encoding of 0xC05C/0xC08C was
     * never sampled. See docs/DATAPATH-BA-EXPERIMENTS.md §6.
     */
    UInt32              rxAuto;          /* 1 = recovery ladder allowed */
    UInt32              rxHeld;          /* stalls left untouched because rxauto=0 */
    /*
     * Firmware memory dump (2026-11-10). fwDumpBudget is the byte budget from
     * the tune file (0 = off). The capture writes 0xEE to 0xCF4, so it is the
     * only thing in this driver that talks to the firmware after a wedge - it
     * runs once, before any rebuild, and only when asked for.
     */
    UInt32              fwDumpBudget;    /* fwdump=<bytes>, 0 = disabled */
    UInt32              fwDumpBytes;     /* bytes captured by the last dump */
    UInt32              fwDumpRegions;   /* regions the firmware announced */
    UInt32              fwDumpStatus;    /* 0 none, 1 ok, 2 failed/stopped */
    UInt32              fwDumpSeq;       /* increments per capture */
    UInt32              fwDumpTestMs;    /* fwdumptest=<ms>, 0 = off */
    /*
     * HostCmd 0x0086 MEM_ACCESS probe (2026-11-11).
     *
     * The PCIe dump protocol (0xCF4) dies WITH the firmware at the wedge, so it
     * cannot show the state that killed the RX engine. The command CPU keeps
     * answering after a wedge (RSSI, scan and HostCmd all work), and 0x0086
     * reads an arbitrary firmware word THROUGH that CPU - so it is the only
     * remaining observation channel. Fixed 16-address table inside the 64 KB
     * ITCM we already have a healthy snapshot of, so "same addresses before and
     * after" is a real comparison. memprobe=<0|1> enables the capture on a
     * declared data-path loss, memprobetest=<ms> runs it once on a healthy chip.
     */
    UInt32              memProbeOn;      /* memprobe=1 enables the capture */
    UInt32              memProbeTestMs;  /* memprobetest=<ms>, 0 = off */
    UInt32              memProbeTestDone;
    UInt32              memProbeSeq;     /* increments per probe */
    UInt32              memProbeOk;
    UInt32              memProbeFail;
    UInt32              memProbeN;       /* addresses actually read */
    UInt32              memAddr[16];     /* the fixed table, for the reader */
    UInt32              memVal[16];      /* 0xFFFFFFFF = that read failed */
    const char         *memProbeWhy;     /* static literal from the caller */
    UInt32              memProbePubSeq;  /* last published probe */
    /*
     * Chunked ITCM scan (2026-11-20): see MW_MEMSCAN_* above. memScanRef holds
     * the words of the last completed pass, which is what makes the wedge
     * report word-exact instead of chunk-granular. 64 KB of it is the price of
     * that, and it is the only way to name the state words at the wedge.
     */
    UInt32              memScanOn;          /* memscan=1 enables the scan   */
    UInt32              memScanPeriodMs;    /* memscan_period=<ms>         */
    UInt32              memScanCaptureMs;   /* memscan_capture=<ms>        */
    UInt32              memScanDump;        /* memscan_dump=<chunks> 1..8  */
    UInt32              memScanStableMin;   /* memscan_stable=<passes>     */
    UInt32              memScanChunk;       /* chunk the next tick reads   */
    UInt32              memScanPass;        /* passes completed            */
    UInt32              memScanLogged;      /* chunks logged in this pass  */
    UInt64              memScanNextMs;      /* earliest start, next pass   */
    UInt64              memScanStartMs;     /* start of the pass in flight */
    UInt64              memScanPassMs;      /* duration of the last pass   */
    UInt32              memScanWords;       /* words read this boot        */
    UInt32              memScanStalls;      /* chunks truncated by the slice */
    UInt32              memScanBase;        /* window base (ITCM or DRAM)     */
    UInt32              memScanBaseBad;     /* base unreadable, scan disabled */
    UInt32              memScanWindow;      /* words read before the gap      */
    UInt32              memScanGapMs;       /* pause after each window        */
    UInt64              memScanPauseUntil;  /* mid-pass pause deadline        */
    UInt32              memScanPassFails;   /* memScanFail at pass start      */
    UInt32              memScanChunks;      /* chunks per pass (<= CHUNKS)    */    UInt32              memScanOk;
    UInt32              memScanFail;
    UInt32              memScanChanged;     /* chunks changed, last pass   */
    UInt32              memScanStableN;     /* chunks >= memScanStableMin  */
    UInt32              memScanCaptureN;    /* capture passes run          */
    UInt32              memScanCand;        /* chunks that differed, last  */
    UInt32              memScanCandChunk;   /* published chunk, 0xFFFFFFFF */
    UInt32              memScanCandStable;  /* its stable count when captured */
    UInt32              memScanPubPass;     /* last published pass         */
    UInt32              memScanCrc[MW_MEMSCAN_CHUNKS];
    UInt32              memScanStable[MW_MEMSCAN_CHUNKS];
    UInt32              memScanRef[MW_MEMSCAN_CHUNKS * MW_MEMSCAN_CHUNK_WORDS];
    UInt32              memScanCandVal[MW_MEMSCAN_CHUNK_WORDS];
    UInt32              memScanCandBase[MW_MEMSCAN_CHUNK_WORDS];
    /*
     * ptrflush=1 (default): read one register after publishing the pointer
     * register. mwifiex reads rx_wrptr immediately after writing rx_rdptr
     * (pcie.c:1639-1643) and the TX fix e5f4eb8 reads PCI_VENDOR_ID right after
     * the TX write pointer; both keep a posted write from being the last thing
     * on the bus when ASPM can gate the link. Our TX path already does it
     * (mwTxKick); this covers hwPublishPtrs(). 0 restores the old behaviour
     * byte for byte, for a single-variable test.
     */
    UInt32              ptrFlush;
    /*
     * ASPM survey (2026-11-20): read-only, logged at bring-up and at every
     * capture. The 88W8897's known failure class is an ASPM L1.x interaction
     * (kernel bug 109681; linux-surface disables L1.1/L1.2 per Surface model).
     * The 2026-10-30 attempt only cleared the classic ASPM bits in Link
     * Control; L1 substates live in a separate extended capability (ID 0x001E)
     * that IOPCIDevice reaches through the IOByteCount configRead32() overload.
     * Nothing here writes: the point is to know the state at the wedge.
     */
    UInt32              aspmSurveyOff;   /* aspmsurvey=0 disables the survey  */
    UInt32              aspmSurveyN;     /* surveys taken this boot            */
    UInt32              aspmDevLnkCap;
    UInt32              aspmDevLnkCtl;
    UInt32              aspmDevLnkSta;
    UInt32              aspmDevLnkCtl2;
    UInt32              aspmDevCap2;
    UInt32              aspmL1ssCap;     /* 0xFFFFFFFF = capability absent     */
    UInt32              aspmL1ssCtl;
    UInt32              aspmParentLnkCtl;
    UInt32              aspmParentL1ssCtl;
    UInt32              aspmLastHash;   /* last logged state, see mwAspmSurvey */
    UInt32              aspmFix;        /* aspm_fix=0 keeps L1SS enabled     */
    UInt32              aspmFixed;      /* quiesce applications this boot    */
    /* aspm_parent=1 (2026-11-24 E4): clear ASPM L1.1|L1.2 only on the
     * immediate upstream root port, leave the card and the other parent
     * untouched. Independent of aspm_fix; default 0. */
    UInt32              aspmParentOnly;
    UInt32              aspmParentFixed;
    /* Boot-only D3cold rail experiment (tune rail_test=1 / mw8897.rail_test).
     * One shot per boot, before the firmware download; default off. */
    UInt32              railTest;
    UInt32              railTestDone;
    /* Test-only ACPI D3cold request (tune d3cold=1): evaluate PXP/PRWF
     * _OFF/_ON through ACPICA, the macOS equivalent of mwifiex's
     * pci_set_power_state(PCI_D3cold). Default off. */
    UInt32              d3coldTest;
    UInt32              d3coldDone;
    /* PCIe FLR as the restart reset method (tune flr=1) and a one-shot
     * after-boot test (tune flr_test=1, requires restart=1). */
    UInt32              flr;
    UInt32              flrTest;
    UInt32              flrTestDone;
    /*
     * GPIO rail access for the D3cold-equivalent power cycle (resetmode=5).
     * The DSDT's Scope (_SB.PCI0.RP09.PXSX) declares PowerResource PRWF with
     * _PR0 = _PR3 = _PRR = {PRWF}; its _ON/_OFF drive pins 0x02000012 and
     * 0x02000015 through SGOV(), and _RST pulses 0x02000012 alone. The SGOV
     * address is SBRG + GPCL[group][0] + GPCL[group][2] + pin * 8, and SBRG
     * itself is a 32-bit field at PNVA + 0x74 (PNVA = SystemMemory at
     * 0x8BEC4018). mwGpioProbe() reads it once; nothing is written until the
     * value passes the guard.
     */
    UInt32              gpioSbrg;       /* SBREG base read from PNVA+0x74    */
    UInt32              gpioP12;        /* pin 0x02000012 word (reset line)  */
    UInt32              gpioP15;        /* pin 0x02000015 word (power enable)*/
    UInt32              gpioOk;         /* 1 = SBRG validated, writes armed  */
    UInt32              gpioCycles;     /* rail cycles performed this boot   */
    /*
     * System sleep hooks (mwifiex pcie.c suspend/resume). Upstream masks the
     * host interrupt in _suspend and re-enables it in _resume; on this platform
     * the rail is cut while asleep, so resume also has to re-download the
     * firmware and re-issue MAC_CONTROL before the interface can carry data
     * again. bar2Base is the BAR value enumeration assigned, saved at bring-up
     * because a power cut clears it.
     */
    UInt32              bar2Base;
    /* 1 = the firmware did not survive the sleep and must be re-downloaded
     * from the service thread; set by hwResumeInit(), cleared by the tick. */
    UInt32              resumeReinit;
    /* 1 only while the service thread runs the resume re-init: the command
     * guard lets the init's own HostCmds (DESC_DETAILS, GET_HW_SPEC,
     * MAC_CONTROL) through while resumeReinit keeps every other path out. */
    UInt32              resumeInitActive;
    /* Timestamp of the wake callback. The service thread must not touch the
     * chip until the power-management acknowledge has been delivered (the
     * system allows 5 s), otherwise boot waits on us - see the tick. */
    UInt32              resumeAtMs;
    UInt32              resumeTries;    /* bounded re-init attempts after wake */
    /* Recovery state machine (2026-11-23): the single explicit state shared by
     * restart and resume. Values: ABSENT/TRANSPORT/BOOTROM/FW_ALIVE/RINGS/
     * DATA_PATH/MLME/DEGRADED; published as mw8897.recovery. */
    UInt32              recoveryState;
    /*
     * Recovery pipeline (2026-11-20), rewritten to the upstream template rather
     * than the historical rungs:
     *
     *   mwifiex_pcie_card_reset_work()   -> mwStartRestart() + mwRadioRestart()
     *   mwifiex_shutdown_sw()            -> deauth + HostCmd 0x00AA (STOP_FW)
     *   pci_try_reset_function()         -> resetmode 1/2/3 (RESET)
     *   mwifiex_reinit_sw()              -> hwRadioBringUp() (DOWNLOAD)
     *   init_fw_port()                   -> hwEnableDataPath() (DATA_PATH)
     *   ieee80211_restart_hw()           -> scan + join (MLME)
     *
     * The stage record exists because a restart that fails has to say where it
     * failed: "reset worked but the firmware never came back" and "the reset
     * itself did nothing" need different follow-ups, and the log of a wedged
     * boot is the only evidence that survives.
     */
    UInt32              restartStage;    /* MW_RST_STAGE_*                     */
    UInt32              restartRc;       /* result of the last stage           */
    UInt32              restartTrig;     /* MW_RST_TRIG_*                      */
    UInt32              restartStageMs;  /* ms since the pipeline started      */
    UInt64              restartStartMs;
    UInt32              wakeFails;       /* consecutive mwWakeCard() failures  */
    /*
     * P7 power management (2026-11-24). Every feature below is off by default;
     * with hs=auto_ds=ps_mode=0 the firmware stays in CAM and the only writes
     * remain the historical DIS_AUTO_PS calls. See
     * docs/P7-POWER-MANAGEMENT-DESIGN.md.
     */
    UInt32              psState;         /* MW_PS_*                            */
    UInt64              psStateMs;       /* mwAbsMs() of the last transition   */
    UInt32              psTransitions;   /* state changes, for the log         */
    UInt32              psSleepEvents;   /* EVENT_PS_SLEEP seen                */
    UInt32              psAwakeEvents;   /* EVENT_PS_AWAKE seen                */
    UInt32              psDeepAwake;     /* EVENT_DEEP_SLEEP_AWAKE seen        */
    UInt32              psRecoveries;    /* PS failures handed to mwRecover    */
    UInt32              hsOn;            /* tune hs=1: configure/activate HS   */
    UInt32              hsSuspendOn;     /* tune hs_suspend=1: also use it in suspend */
    UInt32              autoDsOn;        /* tune auto_ds=1                     */
    UInt32              psModeOn;        /* tune ps_mode=1                     */
    UInt32              uapsdOn;         /* tune uapsd=1 (unverified)          */
    UInt32              hsConfigured;
    UInt32              hsActivated;
    UInt32              hsCancelled;
    UInt32              hsActReqs;       /* EVENT_HS_ACT_REQ seen              */
    UInt32              hsActPending;
    UInt32              autoDsEnables;
    UInt32              autoDsAwakes;
    UInt32              autoDsFails;
    UInt32              psModeEnables;
    UInt32              psModeDisables;
    UInt32              psModeApplied;   /* last F_PMGTON value sent to firmware */
    IOLock             *psLock;          /* protects the fields above          */
    UInt32              cmdMismatch;     /* responses echoing the wrong command */
    UInt32              cmdTimeoutLogs;  /* timeouts seen, for log rate limiting */
    /*
     * frzstall=<seconds>: capture (freeze + fwdump) when RX has not advanced for
     * this long, with no other condition. Opt-in because it bypasses the
     * production watchdog: that ladder needs traffic to notice a dead link, and
     * a wedged RX makes TX stop too (measured 2026-11-10 22:14: rx.frames and
     * tx.sent both pinned at 119659/122981, link.datalost stayed 0, so the
     * "bulk transfer died" rung could never fire and the wedge went
     * uncaptured). Max 2 captures per boot.
     */
    UInt32              frzStallSec;
    UInt32              frzStallN;
    UInt64              frzStallNextMs;  /* frzstall spacing: N s, then 2N s */
    /*
     * What the firmware says its dump is made of. Published because the wedged
     * chip reported 60 regions where the healthy one reported 9 (2026-11-10
     * 22:22), and the byte image alone cannot explain that: the count and the
     * per-region sizes are the only way to tell "the firmware's descriptor block
     * is itself corrupted" from "the dump started at a different region".
     * fwdDumpCount is the byte the firmware returned; fwdDumpSize[] holds the
     * first region lengths (0 when not read).
     */
    UInt32              fwdDumpCount;
    UInt32              fwdDumpSize[16];
    bool                fwDumpTestDone;
    UInt32              frzProbeMs;      /* 0 = no probe; interval otherwise */
    UInt32              frzProbeN;       /* probes taken this boot, max 8 */
    UInt64              frzProbeNextMs;  /* absolute ms of the next probe */
    bool                tuneFileSeen;
    UInt64              serviceStartMs;  /* mwAbsMs() when the service loop began */
    /*
     * Data-path loss watchdog (2026-11-07). rxProgressAbsMs is an absolute
     * millisecond timestamp, not the loop's msNow: msNow stops advancing if the
     * problem being watched for also stops the loop.
     */
    UInt64              rxProgressAbsMs; /* mwAbsMs() when RX last made progress */
    UInt32              txAtRxProgress;  /* tx.sent at that same moment */
    UInt64              dataLostAtMs;    /* mwAbsMs() of the last rebuild, 0=never */
    UInt64              dataLostProbeMs; /* start of the TX-rate probe window, 0=closed */
    UInt32              dataLostProbeTx; /* tx.sent when that window opened */
    UInt32              dataLostCount;   /* link rebuilds triggered by this watchdog */
    /*
     * Slow traffic samplers (2026-11-08).
     *
     * 60 s snapshots of the RX frame and TX submission counters. The fast rate
     * test (32 frames in 5 s) only catches a freeze that happens during a bulk
     * transfer; measured 2026-11-08 the link could sit dead with TX at one frame
     * every 15 s, which never satisfies it. These snapshots answer the weaker
     * but decisive question "was this link carrying traffic a minute ago, and is
     * the host still trying to send now?".
     */
    UInt64              slowSampleMs;   /* when the snapshot below was taken */
    UInt32              slowRxFrames;   /* rx.frames at that moment */
    UInt32              slowTxSent;     /* tx.sent at that moment */
    UInt32              rxFramesAtProgress; /* rx.frames when RX last moved */
    UInt32              rxFramesAtAssoc;    /* rx.frames when this association began */
    UInt32              dataLostSlowDone;   /* the patient trigger already fired */
    UInt32              dataLostIdleDone;   /* the six-minute trigger already fired */
    /*
     * Escalation (2026-11-11): the rxWr seen at the previous declared data-path
     * loss. A second declaration with the *same* pointer means the link rebuild
     * did nothing, so the service loop escalates to mwRadioRestart() (bounded by
     * MW8897_MAX_RESTARTS) instead of only rebuilding again. The 30 s TX latch
     * cannot fire for this wedge: mwHandleLinkLost() lowers the link and TX
     * submissions stop.
     */
    UInt32              dataLostRxWr;
    UInt32              dataLostRxWrValid;
    UInt32              dataLostEscalations; /* firmware restarts started here */
    /*
     * "S_RUN but not associated" recovery (2026-11-08 00:35).
     *
     * Measured on the first boot with the data-path watchdog: the watchdog
     * rebuilt the link, the association came back, the AP sent no msg1, and the
     * stalled-handshake handler deauthenticated us as designed - after which
     * nothing re-entered S_SCAN. ic_state stayed S_RUN, assocAid stayed 0,
     * port.open stayed 0, and the machine sat there with no network and no
     * retry until a reboot. Every self-initiated deauth can land in this state
     * (the join path is only entered from S_SCAN), so the service loop now
     * notices the combination and restarts the join itself.
     */
    UInt64              noAssocSinceMs;  /* S_RUN without an association since */
    UInt32              noAssocRetries;  /* join restarts from that state */
    /*
     * Re-association loop breaker (2026-11-08 00:5x).
     *
     * After a data-path freeze this AP stops completing 4-way handshakes with
     * us: the association succeeds, the AP's msg1 never arrives because RX is
     * dead, the stalled-handshake handler deauthenticates, the firmware reports
     * 0x008, the join runs again - every 4 s, indefinitely. Nothing countable as
     * "the user is trying" moves: association/EAPOL traffic goes through
     * HostCmd, and tx.sent (data frames only) stays frozen, so the rate tests
     * cannot see the loop. rxDeadAssocs counts consecutive associations that
     * received no frame at all; past the limit the driver stops re-joining for a
     * while, which is what lets the AP age out the stale station entry.
     */
    UInt32              rxDeadAssocs;   /* consecutive associations with zero RX */
    UInt64              joinHoldUntil;  /* no join before this (loop breaker) */
    UInt32              rxWrLast2;       /* write pointer seen by the restart watchdog */
    UInt32              rxProgressMs;    /* msNow when RX last made progress */
    UInt32              txAtStallStart;  /* tx.sent when that progress stopped */
    UInt32              msNow;           /* service-loop clock, milliseconds */
    UInt32              restarts;        /* radio restarts performed */
    volatile UInt32     restartPending;  /* a restart thread is running */
    UInt32              rxDeadS;         /* 30 s wedge log latch */
    bool                restartEnabled;  /* mw8897.restart=0 disables */
    UInt32              resetFails;      /* consecutive failed recoveries */
    UInt32              cpuResetFails;   /* consecutive CPU-reset failures */
    /*
     * Which reset the recovery path performs (tune `resetmode`, 2026-11-11).
     * 1 = the historical ladder (CPU_INTR_RESET pulse, then secondary bus
     * reset); 2 = upstream's Surface ladder, bridge PMCSR D3 -> D0 only, so
     * the probe answers whether the bridge transition alone moves the card;
     * 3 = device and bridge both PMCSR D3 -> D0, then firmware re-download;
     * 4 = no hardware reset at all: deauth -> 0x00AA halt -> firmware
     * re-download over the live link. Modes 2/3 write PMCSR on the upstream
     * port; when that port is a ROOT PORT the write is refused unless
     * `pmcsrforce=1` (see mwPmCycle). Mode 4 is the safe rung and the one that
     * answers whether the reset is needed at all.
     */
    UInt8               resetMode;
    UInt32              pmCycles;        /* PMCSR power cycles attempted */
    /*
     * Allow a raw PMCSR D3 write on a PCIe root port (tune `pmcsrforce`).
     * Off by default: on this machine that is a platform-level change, and the
     * 2026-11-11 hard freeze happened in the window where such a write could
     * first have run. See mwPmCycle and resetmode=4, the rung that needs no
     * PMCSR at all.
     */
    UInt8               pmcsrForce;
    /*
     * Orderly firmware shutdown before a recovery reset (tune `fwshutdown`,
     * 2026-11-11). Every upstream implementation asks the firmware to stop
     * (HostCmd 0x00AA) before pulling power; we reset it while it is still
     * running. Off unless asked, and only meaningful with a reset that can
     * re-download firmware (resetMode 3): with the historical ladder the chip
     * does not come back, so a shutdown there would only make the halt
     * permanent. See mwFwShutdown().
     */
    UInt8               fwShutdownOn;
    UInt32              fwShutdowns;     /* 0x00AA acknowledged (result 0) */
    UInt32              fwShutdownFails; /* 0x00AA timed out or failed */
    UInt32              rxIdleTicks;      /* consecutive empty service ticks */
    volatile UInt32     pendingMacCtrl;   /* re-arm the data path after a link loss */
    UInt32              statusSeq;    /* bumped on every ioreg publish (heartbeat) */
    UInt32              frzSampleTicks; /* ticks between freeze pointer samples */
    UInt32              rxWr;         /* RX write pointer sampled by hwPollRx */
    UInt32              scanCount;    /* firmware scans issued */
    UInt32              psLastCookie; /* first word of the last completion */
    UInt32              psSpurious;   /* completions with no command outstanding */
    UInt32              psLastCmd;    /* command id of the last such completion */
    /*
     * PSM probe (2026-11-02, diagnostic only).
     *
     * The firmware writes MW8897_SLEEP_COOKIE into the sleep-cookie buffer when
     * it dozes, and mwifiex refuses to touch the chip while it reads anything
     * but FW_AWAKE_COOKIE (pcie.c:268-292). Sampling that word once per service
     * tick answers "is the chip asleep between frames", which would explain both
     * the ~25 Mbit/s plateau and the 8.8 ms idle / 111 ms loaded RTT.
     */
    UInt32              psAsleepTicks;/* ticks that read the sleep cookie */
    UInt32              psAwakeTicks; /* ticks that read FW_AWAKE_COOKIE */
    UInt32              psAsleepLogs; /* transitions logged (bounded) */
    /*
     * ADDBA (2026-11-02). The AP asks for a Block-Ack session through
     * EVENT_ADDBA 0x33, and mwifiex answers it with HostCmd 0x00CF built from
     * the event body (sta_event.c:969-974). This HAL never answered, so the
     * downlink never had an A-MPDU and every frame went out as a single MPDU
     * with its own ACK - which is exactly the ~7% airtime efficiency measured
     * at both 2.4 and 5 GHz. hwPollEvents only queues the request; the reply is
     * sent from the service loop, where no command is in flight.
     */
    volatile UInt32     addbaPending;
    UInt8               addbaReq[14];  /* host_cmd_ds_11n_addba_req, verbatim */
    UInt32              addbaReqs;     /* requests seen */
    UInt32              addbaRspOk;    /* responses the firmware took */
    UInt32              addbaRspFail;  /* responses it refused or timed out on */
    /*
     * Downlink BA gate (A1/A2, 2026-11-09). The freeze-1 snapshot (artifacts/
     * freeze/freeze-1-212622.txt) pinned the first data-engine death to a link
     * with TWO concurrent RX BA sessions (TID 0 + TID 4, both accepted).
     * mw8897.rxba selects the answer policy: 2 = accept TID 0 only; 1 = accept
     * every TID (pre-2026-11-09 behavior); 0 = decline all BA (default).
     * Measured: rxba=2 still froze (faster, 195k frames), so the default moved
     * to 0 - no aggregation, the shape whose stalls stay recoverable.
     */
    UInt32              addbaRefused;  /* sessions declined by policy (TID gate) */
    UInt8               rxbaMode;      /* mw8897.rxba as above, clamped 0..2 */
    /*
     * TX-side Block Ack (2026-11-02). The AP only asks for BA on ITS downlink;
     * for our uplink the host has to originate the session, which mwifiex does
     * with HostCmd 0x00CE once a TID has queued a few packets
     * (mwifiex_send_addba, 11n.c:576-632; triggered from wmm.c:1447-1457).
     * Without it the firmware cannot aggregate our frames either, which is why
     * the uplink stayed at about 1 frame per ACK.
     */
    UInt32              txTidSeen;     /* TIDs that have gone out */
    UInt32              txBaDone;      /* TIDs with an ADDBA request sent */
    UInt32              txBaOk;        /* requests the firmware accepted */
    UInt32              txBaFail;
    UInt32              txBaTids;      /* TIDs with a live TX BA session */
    UInt32              txBaKills;     /* kill-switch firings */
    UInt32              txBaDialog;    /* dialog token, increments per request */
    UInt64              txBaEstMs;     /* mwAbsMs() when a session came up */
    bool                txBaDead;      /* the AP refused; do not ask again */
    /*
     * mw8897.tx_ba gates originating our own TX Block Ack, DEFAULT OFF.
     *
     * Turned on 2026-11-02 12:42 and immediately broke the link: en4 associated
     * and then sat on a 169.254 self-assigned address with no DHCP, i.e. the
     * data path stopped while the association stayed up - the signature this
     * project has seen before when the firmware's BA state goes wrong. The
     * AP-initiated direction (mwHandleAddba, the downlink) is unaffected and
     * stays on: it is what produced the measured 2.2x download gain.
     * `mw8897.tx_ba=1` re-enables this path for a controlled experiment.
     */
    bool                txBaOn;
    char                swTrace[512];
    UInt32              swTraceLen;
    UInt16              ieLen[MW8897_IE_CACHE_SLOTS];
    UInt8               ieBuf[MW8897_IE_CACHE_SLOTS][MW8897_IE_CACHE_LEN];
    UInt32              ieCount;
    UInt32              ieNext;      /* round-robin eviction index */
    /* BSSIDs returned by the most recent scan: nodes missing from it are pruned. */
    UInt8               scanSeen[16][6];
    UInt32              scanSeenCount;
    /*
     * Fast join (2026-11-02). A boot measured 7.7 s per full scan, and
     * connecting performed two of them: the boot scan, then another inside
     * hwJoinTask for a network the first one had already found 3 s earlier.
     * These keep the last scan's SSIDs and its timestamp so the join can go
     * straight to end_scan when the answer is still fresh.
     * `mw8897.fast_join=0` restores the always-rescan behaviour.
     */
#define MW8897_SCAN_SSID_SLOTS 16
/*
 * How old a scan may be and still answer a join. airportd takes longer than
 * 8 s between the boot scan and the join on this machine (measured 11.2 s:
 * "join fast=1 age=11204 ssids=6 hit=0"), so 8 s never matched. 30 s is still
 * far fresher than what the UI shows, and end_scan declines harmlessly if the
 * target really left the air.
 */
#define MW8897_JOIN_SCAN_MAX_AGE_MS 30000
    UInt8               scanSsid[MW8897_SCAN_SSID_SLOTS][IEEE80211_NWID_LEN];
    UInt8               scanSsidLen[MW8897_SCAN_SSID_SLOTS];
    UInt32              scanSsidCount;
    /*
     * The list above is only replaced once a scan has finished - the parse
     * builds these, then hwScan publishes them together with lastScanMs.
     * Filling the published copy directly raced with the join: hwScan zeroed it
     * at the start of the sweep and only refilled it seconds later, and a join
     * landing 24 ms after a refresh started (measured 2026-11-02 21:18:45) saw
     * an empty list and rescanned.
     */
    UInt8               scanSsidPend[MW8897_SCAN_SSID_SLOTS][IEEE80211_NWID_LEN];
    UInt8               scanSsidPendLen[MW8897_SCAN_SSID_SLOTS];
    UInt32              scanSsidPendCount;
    UInt64              lastScanMs;
    bool                fastJoin;
    /*
     * Set by hwRefreshTask() for the duration of a refresh scan: keep the
     * association up and let the firmware sweep around it, the way mwifiex and
     * iwx do. hwScan() still falls back to a deauthenticate + retry if the
     * firmware refuses the command, so "scan drops the Wi-Fi" cannot come back
     * as a regression.
     */
    bool                scanKeepLink;
    /*
     * A net80211 background scan is in progress: IEEE80211_F_BGSCAN was set by
     * ieee80211_begin_cache_bgscan() (airportd's scan request) and the driver
     * owes it an ieee80211_end_scan() once the sweep is done.
     */
    bool                bgScanPending;
    UInt32              bgScans;      /* background scans served */
    UInt32              bgReqs;       /* BACKGROUND-SCAN requests observed */
    UInt32              autoScans;    /* periodic keep-link sweeps */
    /*
     * Set while a background sweep owns the chip: a timeout of that command must
     * not count towards radioDegraded (see hwSendCommand). autoScanHoldUntil is
     * the backoff after such a timeout.
     */
    bool                cmdNoLatch;
    UInt64              autoScanHoldUntil;
    UInt32              scanLastMs;   /* duration of the last sweep, ms */
    UInt32              scanNodes;    /* ic_tree size right after that sweep */
    UInt32              scanDwellMs;  /* 0 = the upstream 40/110 ms defaults */
    UInt32              joinsReused;  /* joins that skipped their rescan */
    /*
     * A scan request that arrived during the 1 s rate limit is remembered here
     * and served by the service loop, instead of being dropped - a dropped
     * request used to wait for airportd's next ~10 s poll, which is what made
     * "search for networks" feel slow.
     */
    volatile UInt32     refreshWanted;
    UInt32              rssiTicks;    /* service ticks between RSSI refreshes */
    UInt32              rssiRaw;      /* last raw value from HostCmd 0x00a4 */
    UInt32              rssiDbm;      /* value written to ni_rssi */
    UInt32              rssiUpdates;  /* successful refreshes */
    UInt32              rssiFails;    /* consecutive 0x00a4 failures */
    UInt16              rssiField[4]; /* data/bcn last+avg as returned */
    /*
     * 45-minute RX stall discriminator (2026-11-18, tune `rssi_ms`).
     *
     * The remaining host->firmware traffic on an associated, idle link is the
     * RSSI poll (HostCmd 0x00a4, one per ~2 s). It shares the command channel
     * with RX submission, so it is the cheapest single variable for "does a
     * periodic HostCmd move the first-stall time?". rssiPeriodMs is expressed
     * in absolute milliseconds: 0 disables the poll entirely, any other value
     * is the interval. rssiLastMs is the absolute clock of the last poll.
     */
    UInt32              rssiPeriodMs; /* 0 = RSSI polling disabled */
    UInt64              rssiLastMs;   /* absolute ms of the last 0x00a4 */
    /*
     * Runtime switch for the background-refresh thread (tune `scan_refresh`).
     * It already stands down while associated; this makes "no scan at all"
     * reachable for an experiment without a rebuild.
     */
    UInt32              scanRefreshOff;
    /*
     * Events the firmware sends that this HAL does not act on (2026-11-18).
     * Counted only, never handled: the question they answer is whether the
     * firmware reports a power-state or TX-pause transition at the moment RX
     * stops (docs/RX-STALL-SOLUTIONS.md hypothesis C). IDs from the Windows
     * driver's event table (artifacts/windows-driver, 0x80000000 | id) and
     * reference/mwifiex/src/fw.h:533-591.
     */
    UInt32              evtPsAwake;      /* 0x00a EVENT_PS_AWAKE        */
    UInt32              evtPsSleep;      /* 0x00b EVENT_PS_SLEEP        */
    UInt32              evtTxPause;      /* 0x055 EVENT_TX_DATA_PAUSE   */
    UInt32              evtHsAct;        /* 0x047 EVENT_HS_ACT_REQ      */
    UInt32              evtRxbaSync;     /* 0x059 EVENT_RXBA_SYNC       */
    UInt32              evtPortRelease;  /* 0x02b EVENT_PORT_RELEASE    */
    UInt32              evtWmm;          /* 0x017 EVENT_WMM_STATUS_CHANGE */
    /*
     * net80211 state-machine hook. Airportd drives scans through net80211, and
     * net80211 resets its cache when a scan begins; feeding beacons only once at
     * boot is therefore invisible to the UI. The driver has to answer the scan
     * itself, which is what iwn does by overriding ic_newstate and calling
     * ieee80211_end_scan() when its own scan finishes.
     */
    int               (*savedNewState)(struct ieee80211com *,
                                       enum ieee80211_state, int);
    /*
     * Set only after if_attach() + ieee80211_ifattach() + ieee80211_media_init()
     * have all returned. Every entry point below checks it: net80211's node,
     * crypto and media structures are created inside ieee80211_ifattach, so a
     * call that arrives before it would dereference zeroed memory (panic, not
     * a clean error).
     */
    bool                attached;
    bool                enabled;
};

/*
 * PCIe register offsets, copied verbatim from the verified P3 kext
 * (kext/Marvell8897/Marvell8897.cpp:81-117). They are the only offsets that
 * have been exercised on this hardware, so they are reused rather than
 * re-derived from mwifiex.
 */
#define MW8897_SCRATCH_0      0xC10
#define MW8897_SCRATCH_1      0xC14
#define MW8897_CPU_INT_EVENT  0xC18
#define MW8897_CPU_INT_STATUS 0xC1C
#define MW8897_HOST_INT_STATUS 0xC30
#define MW8897_HOST_INT_MASK  0xC34
#define MW8897_HOST_INT_STATUS_MASK 0xC3C
#define MW8897_SCRATCH_2      0xC40
#define MW8897_SCRATCH_3      0xC44   /* reg->fw_status: fw writes FIRMWARE_READY */
/*
 * Value the firmware reports in SCRATCH_3 once it has initialised
 * (mwifiex fw.h:118 FIRMWARE_READY_PCIE).
 *
 * Read it as an INITIALISATION marker only. It is NOT proof that the firmware
 * is awake: measured 2026-10-29, SCRATCH_3 read back 0xfedcba00 during every
 * post-association command timeout, at the same moment the firmware ignored the
 * doorbell. Do not confuse it with SCRATCH_12 (reg->drv_rdy), which the HOST
 * writes itself at init (pcie.c:2342) and therefore proves nothing at all.
 */
#define MW8897_FIRMWARE_READY 0xfedcba00u
/*
 * Runtime experiment knobs (2026-11-10). Root-only, same pattern as the PSK
 * file: an NVRAM boot-arg edit needs the EFI-safety procedure and the owner's
 * hand for every experiment; this file needs only a reboot, and the same binary
 * can be re-aimed by rewriting it. Absent file = compiled defaults.
 */
#define MW8897_TUNE_FILE      "/Library/Preferences/com.dsh.mw8897.tune"

/*
 * Firmware memory dump (2026-11-10). Port of mwifiex's dump protocol
 * (pcie.c:2650-2790, the 8897 row of mwifiex_reg_8897 and
 * mem_type_mapping_tbl_w8897):
 *   - write 0xEE (host ready) to fw_dump_ctrl (SCRATCH_13, 0xCF4);
 *   - poll a byte there: 0xFF = "tell me the regions", 0xF0+idx = "this region
 *     is done", anything else = rewrite 0xEE and retry;
 *   - the firmware then maps its memory into the byte window 0xCF8..0xCFF,
 *     eight bytes per handshake;
 *   - region count comes from a byte at 0xCF8 (0 = one W8997-style region),
 *     each region's length is a LE32 at 0xCF8..0xCFB.
 * Off unless the tune file asks for it. The whole capture is bounded (bytes,
 * rounds and wall clock) because AGENTS.md rule 11 forbids long loops on the
 * service path, and a wedged firmware can make every handshake cost its full
 * poll timeout.
 */
#define MW8897_FW_DUMP_CTRL          0xCF4u   /* SCRATCH_13 */
#define MW8897_FW_DUMP_START         0xCF8u   /* SCRATCH_14 */
#define MW8897_FW_DUMP_END           0xCFFu
#define MW8897_FW_DUMP_HOST_READY    0xEEu
#define MW8897_FW_DUMP_READ_DONE     0xFEu
#define MW8897_FW_DUMP_DONE          0xFFu
#define MW8897_FW_DUMP_DONE_BASE     0xF0u    /* done flag of region 0 (ITCM)  */
#define MW8897_FW_DUMP_POLL          100u     /* mwifiex MAX_POLL_TRIES        */
#define MW8897_FW_DUMP_MAX_MEMSIZE   0x160000u /* MWIFIEX_FW_DUMP_MAX_MEMSIZE  */
#define MW8897_FW_DUMP_ROUNDS        16384u   /* hard round cap (x8 bytes)     */
#define MW8897_FW_DUMP_MS            3000u    /* wall-clock budget             */
#define MW8897_FW_DUMP_CAP           (64u * 1024u)

#define MW8897_SCRATCH_4      0xCD0
#define MW8897_SCRATCH_5      0xCD4
#define MW8897_SCRATCH_12     0xCF0
#define MW8897_SCRATCH_15     0xCFC
#define MW8897_SCRATCH_10     0xCE8   /* host event read pointer */
#define MW8897_SCRATCH_11     0xCEC   /* firmware event write pointer */
#define MW8897_RX_WR_PTR      0xC08C  /* firmware RX write pointer (11 bits) */
#define MW8897_TX_RX_PTR      0xC05C  /* host: TX write ptr | RX read ptr */
#define MW8897_CPU_INT_EVENT_DONE 0x20u
#define MW8897_EVENT_ID_MASK  0xFFFFu

/*
 * Protocol constants and wire structures, copied verbatim from P3
 * (kext/Marvell8897/Marvell8897.cpp:100-192). P3 is the only implementation of
 * this command channel that has talked to the real 88W8897 on this machine, so
 * the block layout is reused rather than re-derived from mwifiex. Everything
 * here is byte-packed exactly like P3's `#pragma pack(push,1)` region.
 */
#define MW8897_CPU_INTR_DOOR_BELL   0x2
/* pcie.h CPU_INTR_SLEEP_CFM_DONE BIT(2); Windows fn-psm writes 0xC18=4 when its
 * PSM enters SLEEP_CFM, i.e. when the firmware asks the host to confirm sleep. */
#define MW8897_CPU_INTR_SLEEP_CFM_DONE 0x4
#define MW8897_HOST_INTR_DNLD_DONE  0x1
#define MW8897_HOST_INTR_UPLD_RDY   0x2
#define MW8897_HOST_INTR_CMD_DONE   0x4
#define MW8897_HOST_INTR_EVENT_RDY  0x8
#define MW8897_HOST_INTR_MASK       0xF
#define MW8897_FW_READY             0xFEDCBA00u
/*
 * Sleep cookie (mwifiex pcie.h:105, pcie.c:1246-1265). The host writes the
 * "awake" value once, the firmware overwrites it when it sleeps, and the host
 * may only touch the chip while it reads back as awake. Without this the
 * driver cannot tell "firmware asleep" from "firmware wedged".
 */
#define MW8897_FW_AWAKE_COOKIE      0xAA55AA55u
#define MW8897_SLEEP_COOKIE         0xBEEFBEEFu  /* mwifiex MWIFIEX_DEF_SLEEP_COOKIE */
#define MW8897_UPLD_SIZE            2312u
#define MW8897_FW_BLOCK             256u
#define MW8897_DMA_BUF              4096u
#define MW8897_INTF_HDR             4u
#define MW8897_TYPE_CMD             1u
#define MW8897_TYPE_DATA            0u   /* MWIFIEX_TYPE_DATA: TX ring, see hwTxSend */
#define MW8897_MAX_TXRX_BD          32u
#define MW8897_TXRX_BD_SIZE         20u
#define MW8897_MAX_EVT_BD           8u      /* mainline mwifiex default */
#define MW8897_MAX_EVT_BD_HW        15u     /* Windows driver uses 15 (fn-pciecfg) */
#define MW8897_EVTBD_MASK           0x0fu   /* 4-bit index + 0x80 rollover (pcie.h) */
#define MW8897_EVT_BD_SIZE          12u
#define MW8897_EVT_BUF_SIZE         2048u
/* Bounded sizes for the freeze snapshot. Small on purpose: the data has to be
 * readable with `ioreg -l`, and capturing must not allocate on the watchdog. */
#define MW_FRZ_REGS                 24u     /* register/value pairs */
#define MW_FRZ_HIST                 64u     /* pointer samples, ~250 ms apart */
#define MW_FRZ_EVT                  8u      /* last decoded events */
#define MW8897_RX_BUF_SIZE          4096u
/*
 * RX ring pointer encoding for the 8897 (mwifiex pcie.c mwifiex_reg_8897):
 * index in bits 0..9, wrap marker in bit 10. The host starts with the marker
 * set while the firmware write pointer starts at zero, and empty is the
 * opposite-phase pair rd == (wr ^ 0x400) - not rd == wr. Toggling the marker
 * when the read index passes descriptor 31 keeps that relationship.
 */
#define MW8897_RX_IDX_MASK          0x3FFu
#define MW8897_RX_WRAP_BIT          0x400u
#define MW8897_RX_PTR_MASK          0x7FFu
#define MW8897_RX_BD_FLAGS          0x3u     /* SOP|EOP, re-armed after every frame */

#define HOSTCMD_GET_HW_SPEC          0x0003u
#define HOSTCMD_802_11_SCAN          0x0006u
#define HOSTCMD_KEY_MATERIAL         0x005Eu   /* PTK/GTK install, mwifiex fw.h */
/*
 * C2c: the firmware will not scan while it believes it is associated. Measured
 * 2026-10-29 three boots in a row: the boot scan (not associated) always
 * answers, and the first scan issued after S_RUN always ended in
 * `cmd 0x0006: timeout after 15000 ms (status 0x00000000)`. mwifiex tears the
 * association down first with this command (fw.h:353 HostCmd_CMD_802_11_
 * DEAUTHENTICATE, body struct at fw.h:1169), so do the same before a rescan.
 */
#define HOSTCMD_802_11_DEAUTHENTICATE 0x0024u
#define HOSTCMD_MAC_CONTROL          0x0028u
#define HOSTCMD_11N_CFG              0x00CDu   /* fw.h:380; sender: sta_cmd.c:2526 */
#define HOSTCMD_11N_ADDBA_REQ        0x00CEu   /* fw.h:381 */
#define HOSTCMD_11N_ADDBA_RSP        0x00CFu   /* fw.h:382 */
#define HOSTCMD_11N_DELBA            0x00D0u   /* fw.h:383; 11n.c:640-660 */
#define MW8897_EVENT_ADDBA           0x033u    /* fw.h:567 */
#define HOSTCMD_MAC_ADDRESS          0x004Du
#define HOSTCMD_FUNC_INIT            0x00A9u
#define HOSTCMD_RECONF_TX_BUFF       0x00D9u
#define HOSTCMD_PS_MODE_ENH          0x00E4u   /* fw.h:390, actions 0xff/0xfe */
#define HOSTCMD_HS_CFG_ENH           0x00E5u   /* fw.h:391, HS_CONFIGURE/ACTIVATE */

/* P7 firmware power states (docs/P7-POWER-MANAGEMENT-DESIGN.md §2.1). */
#define MW_PS_AWAKE              0u
#define MW_PS_SLEEP_PENDING      1u
#define MW_PS_SLEEP_CONFIRM      2u
#define MW_PS_SLEEP              3u
#define MW_PS_WAKE_PENDING       4u
#define MW_PS_RECOVERY_REQUIRED  5u
#define HOSTCMD_PCIE_DESC_DETAILS    0x00FAu
#define HOSTCMD_CHAN_REGION_CFG      0x0242u   /* fw.h:409, get + TLV 0x1ed */
/*
 * 0x0086: read/write one firmware word through the command CPU (mwifiex
 * sta_cmd.c:1085-1115). Payload is {u16 action, u16 reserved, u32 addr,
 * u32 value}; action 0 = GET and the firmware echoes {addr, value} back in the
 * response (sta_cmdresp.c:767-776). The HAL never sent this before.
 */
#define HOSTCMD_MEM_ACCESS           0x0086u
/*
 * 0x00AA: the firmware's own shutdown (mwifiex fw.h:373). Empty body, only the
 * 8-byte command header (sta_cmd.c:2194-2198 sets command and S_DS_GEN; the
 * response handler at sta_cmdresp.c:1315 does nothing with it). Upstream sends
 * it as the last thing before powering the card down:
 * mwifiex_shutdown_sw() -> deauth -> init_shutdown_fw(MWIFIEX_FUNC_SHUTDOWN)
 * -> down_dev (main.c:1500-1524), and pcie.c:446-460 does the same in
 * reset_prepare() before the reset. Our recovery path skipped it.
 */
#define HOSTCMD_FUNC_SHUTDOWN        0x00AAu

#pragma pack(push, 1)
struct MwHostCmdHdr {
    UInt16 command;
    UInt16 size;
    UInt16 seq;
    UInt16 result;
};

struct MwHwSpec {
    UInt16 hw_if_version;
    UInt16 version;
    UInt16 reserved;
    UInt16 num_of_mcast_adr;
    UInt8  permanent_addr[6];
    UInt16 region_code;
    UInt16 number_of_antenna;
    UInt32 fw_release_number;
    UInt32 reserved_1;
    UInt32 reserved_2;
    UInt32 reserved_3;
    UInt32 fw_cap_info;
    UInt32 dot_11n_dev_cap;
    UInt8  dev_mcs_support;
    UInt16 mp_end_port;
    UInt16 mgmt_buf_count;
    UInt32 reserved_5;
    UInt32 reserved_6;
    UInt32 dot_11ac_dev_cap;
    UInt32 dot_11ac_mcs_support;
};

struct MwPcieDetails {
    UInt32 txbd_addr_lo;
    UInt32 txbd_addr_hi;
    UInt32 txbd_count;
    UInt32 rxbd_addr_lo;
    UInt32 rxbd_addr_hi;
    UInt32 rxbd_count;
    UInt32 evtbd_addr_lo;
    UInt32 evtbd_addr_hi;
    UInt32 evtbd_count;
    UInt32 sleep_cookie_addr_lo;
    UInt32 sleep_cookie_addr_hi;
};

struct MwPfuDesc {
    UInt16 flags;
    UInt16 offset;
    UInt16 frag_len;
    UInt16 len;
    UInt64 paddr;
    UInt32 reserved;
} __attribute__((packed));

struct MwEvtDesc {
    UInt64 paddr;
    UInt16 len;
    UInt16 flags;
};

/* Scan command body and its TLVs (P3 Marvell8897.cpp:120-126, 1890-1930). */
#define MW8897_TLV_TYPE_CHANLIST          0x0101u
/*
 * How many probe requests the firmware sends per channel, mwifiex's
 * TLV_TYPE_NUMPROBES (fw.h:156, PROPRIETARY_TLV_BASE_ID + 2).
 * Upstream's driver-side default is 1 (init.c:245), but that is the value that
 * misses a phone hotspot at the edge of its cell in a 40 ms dwell - the case
 * that sent this HAL looking at scan coverage on 2026-11-06. Two probes fit in
 * the same dwell and cost nothing else.
 */
#define MW8897_TLV_TYPE_NUMPROBES         0x0102u
#define MW8897_SCAN_PROBES                2u
/*
 * Age at which the driver refreshes net80211's AP cache on its own while
 * associated. airportd's scan requests arrive as APPLE80211_SCAN_TYPE_FAST (or
 * are refused while it is still consuming the previous result), and upstream's
 * setSCAN_REQ() answers both from the cache without touching the radio - so
 * without a periodic sweep of our own the Wi-Fi menu can only ever show what the
 * boot scan saw. One 2.9 s sweep a minute, and only on an idle link.
 */
#define MW8897_AUTO_SCAN_MS               60000u
/*
 * After a sweep goes unanswered, pause the periodic ones for this long. The
 * firmware drops an occasional 0x0006 (15 s in the command wait loop); retrying
 * a minute later turns that into a repeating 15 s hole in the link, and three in
 * a row used to latch radioDegraded for the rest of the boot.
 */
#define MW8897_AUTO_SCAN_BACKOFF_MS       300000u
/*
 * Re-sending MAC_CONTROL from the RX watchdog, per association.
 *
 * Upstream sends MAC_CONTROL once, during bring-up; it never re-issues it to a
 * running station (mwifiex_cmd_mac_control is prepared from the init path
 * only). This HAL started re-sending it to recover a stalled RX ring, and the
 * measurement of 2026-11-07 12:10 shows the shape of the problem: 12 minutes
 * into a boot the ring was dead for good, rxEscalations had reached 20, and
 * every one of those went into a firmware whose command CPU still answered but
 * whose data engine had stopped. Two attempts cover the transient stalls the
 * watchdog was written for (they recovered on the first or second try in every
 * 2026-10-31/11-01 capture); after that the ring is not "stalled", it is gone,
 * and poking a dying firmware with a MAC_CONTROL each time cannot help. Past
 * the cap the watchdog falls back to mwRxNudge(), which only republishes the
 * read pointer and has no device-side effect.
 */
#define MW8897_ESC_PER_ASSOC              2u
/*
 * Data-path loss watchdog (2026-11-07).
 *
 * The RX ring freezing while the command channel keeps answering is the failure
 * this driver has hit most often (2026-10-31 21:40 and 23:47, 2026-11-06 16:50,
 * 2026-11-07 12:10). Nothing in the link notices it: the firmware sends no
 * link-loss event (mw8897.link.lost stayed 0 in the 12:10 capture), and because
 * MAC_CONTROL puts the chip in Ethernet-II mode net80211 never sees a beacon, so
 * its own inactivity handling cannot fire either. mac80211 covers this hole with
 * beacon loss; the equivalent here is to watch the firmware's RX write pointer
 * and rebuild the link when it has not moved for long enough that no transfer
 * could still be in progress.
 *
 * 20 s, then 60 s of quiet after a rebuild, at most 3 rebuilds per boot: the
 * join path is known to restore the data path on this firmware (every switch
 * measured since 2026-11-06 ends in a working association, because a join
 * deauthenticates first and the firmware scans and associates from an
 * unassociated state). The cap keeps a firmware that is degraded past recovery
 * - the resp=7/number_of_sets=251 case of 2026-11-06 - from turning into an
 * endless deauth/join loop on a link the owner may be using for SSH.
 */
#define MW8897_DATA_LOST_MS               20000u
#define MW8897_DATA_LOST_QUIET_MS         60000u
#define MW8897_DATA_LOST_MAX              3u
/*
 * Second, rate-based half of the same test.
 *
 * "8 frames since RX last moved" is not a usable discriminator on its own: that
 * counter never resets while the link is idle, so an idle-but-healthy link
 * accumulates mDNS/ARP over a few minutes and would be rebuilt for nothing. The
 * freeze only means something when it happens *during traffic*, so once the
 * ring has looked frozen for MW8897_DATA_LOST_MS the watchdog opens a short
 * probe window and asks a different question: did at least
 * MW8897_DATA_LOST_PROBE_TX frames leave in the last MW8897_DATA_LOST_PROBE_MS?
 *
 * 32 frames in 5 s is 6.4 frames/s sustained - an idle station (mDNS
 * announcements every few seconds, the occasional ARP) never reaches it, while
 * anything the user would call "using the network" exceeds it by two orders of
 * magnitude. A link that is uploading is also receiving TCP ACKs, so a frozen
 * RX counter during such a burst cannot be a healthy idle link.
 */
#define MW8897_DATA_LOST_PROBE_MS         5000u
#define MW8897_DATA_LOST_PROBE_TX         32u
/*
 * Kill switch for uplink A-MPDU (2026-11-08).
 *
 * Enabling a TX BA session for the first time in this code base is the change
 * that broke the data path on 2026-11-02 (associated, no DHCP). The guards in
 * mwSendTxAddba() remove the four deviations found against upstream, but the
 * failure mode is bad enough that it must not be able to persist: if RX has not
 * moved for this long after a session came up, the session is torn down with
 * DELBA, TX BA is disabled for the rest of the boot, and the data-path watchdog
 * is allowed to rebuild the link. Losing the feature costs throughput; losing
 * the link costs the machine.
 */
#define MW8897_TXBA_KILL_MS               10000u
/*
 * The slower halves of the data-path loss test (2026-11-08).
 *
 * Measured 2026-11-08 13:0x: the link was dead in the only sense that matters -
 * `arp` could not resolve the gateway on en4 ("(incomplete) on en4") while en1
 * resolved it, `rx.frames` had not moved for a minute - and the fast test never
 * fired, because the host was only submitting about one frame every 15 s (a
 * failing curl retrying SYN). Waiting for 32 frames in 5 s assumes a bulk
 * transfer; a user whose browser is failing produces far less than that.
 *
 * So two more conditions, both still requiring evidence of use:
 *  - DIED MID-TRAFFIC: frozen >= 60 s, at least 40 frames were delivered before
 *    the freeze, and >= 8 frames went out in the last minute. This is the
 *    reported failure exactly ("was working, then data stopped").
 *  - LONG DEAD: frozen >= 180 s with >= 16 frames out in the last minute. Once
 *    per boot. Covers a link that died while idle and is only now being used;
 *    an idle-but-healthy station does not submit 16 frames a minute (mDNS and
 *    ARP are a few per minute at most), which is why the bar is where it is.
 */
#define MW8897_DATA_LOST_MID_MS           60000u
#define MW8897_DATA_LOST_MID_RX           40u
#define MW8897_DATA_LOST_MID_TX           8u
#define MW8897_DATA_LOST_SLOW_MS          180000u
#define MW8897_DATA_LOST_SLOW_TX          16u
/*
 * Last-resort trigger (2026-11-08 20:22): RX silent for six minutes with at
 * least one frame submitted, once per boot.
 *
 * Measured on the 80 MHz boot: after the freeze the host only managed about
 * five submissions a minute (a failing download retrying), so every rate test
 * above - 32/5 s, 8/min, 16/min - stayed quiet while the link was demonstrably
 * dead for minutes. A counter-based test cannot distinguish "dead" from "idle"
 * without traffic; this one accepts a single reconnect per boot as the price of
 * never leaving the machine silently offline, and the cap keeps an idle link
 * from being rebuilt more than once.
 */
#define MW8897_DATA_LOST_IDLE_MS          360000u
/* How long S_RUN-without-an-association may last before the join is restarted,
 * and how many such restarts a boot allows (each is a full scan + assoc). */
#define MW8897_NOASSOC_MS                 8000u
#define MW8897_NOASSOC_MAX                6u
/*
 * Re-association loop breaker: after this many consecutive associations that
 * received no frame at all, stop re-joining for MW8897_JOIN_HOLD_MS. Measured
 * 2026-11-08: the loop ran every 4 s and could never recover on its own; a
 * pause lets the AP forget the station it still believes is authenticated.
 */
#define MW8897_RXDEAD_ASSOC_MAX           3u
#define MW8897_JOIN_HOLD_MS               120000u
#define MW8897_TLV_TYPE_CHANNELBANDLIST   0x012Au
#define MW8897_PASSIVE_SCAN               (1u << 0)   /* mwifiex MWIFIEX_PASSIVE_SCAN */
#define MW8897_DISABLE_CHAN_FILT          (1u << 1)
#define MW8897_HIDDEN_SSID_REPORT         (1u << 4)

struct MwScanCmd {
    UInt8 bss_mode;
    UInt8 bssid[6];
};

struct MwChanParam {
    UInt8  radio_type;
    UInt8  chan_number;
    UInt8  scan_mode;
    UInt16 min_time;
    UInt16 max_time;
} __attribute__((packed));

struct MwTlvHdr {
    UInt16 type;
    UInt16 len;
};

/*
 * HostCmd_CMD_802_11_DEAUTHENTICATE body, byte-for-byte mwifiex's
 * `struct host_cmd_ds_802_11_deauthenticate` (reference/mwifiex/src/fw.h:1169):
 *     u8 mac_addr[ETH_ALEN]; __le16 reason_code;
 */
struct MwDeauthCmd {
    UInt8  mac_addr[6];
    UInt16 reason_code;
} __attribute__((packed));

struct MwScanRspHdr {
    UInt16 bss_descript_size;
    UInt8  number_of_sets;
};

/* Bodies of the three commands P3 sends between GET_HW_SPEC and the scan
 * (Marvell8897.cpp:1718-1743, 2094-2113). Skipping them was the C1a/C1b defect:
 * the firmware was asked to scan before FUNC_INIT/MAC_ADDRESS/MAC_CONTROL. */
struct MwMacAddrCmd {
    UInt16 action;
    UInt8  mac[6];
};

struct MwTxBufCfg {
    UInt16 action;
    UInt16 buff_size;
};

/*
 * HostCmd 0x00CD body (fw.h:1732-1737). Four LE u16 always: mwifiex sends
 * sizeof(host_cmd_ds_11n_cfg) regardless of whether the card is 11ac capable
 * (11n.c:275), and misc_config is only filled in on an 11ac card (11n.c:280).
 */
struct Mw11nCfg {
    UInt16 action;
    UInt16 ht_tx_cap;
    UInt16 ht_tx_info;
    UInt16 misc_config;
};

/*
 * HostCmd 0x00CF body, byte for byte mwifiex's struct
 * host_cmd_ds_11n_addba_rsp (fw.h): the 802.11 ADDBA Response plus the
 * Marvell-leading result byte. The matching request (what EVENT_ADDBA carries)
 * is the same shape without status_code: result, peer[6], dialog, param_set,
 * timeout, ssn.
 */
/* 802.11 status code 37 = REQUEST_DECLINED (Table 8-37), the standard
 * "no BA session" answer hostapd sends when declining an ADDBA request.
 * mwifiex itself only ever answers ACCEPT (11n_rxreorder.h:28), so there is
 * no upstream refusal constant to copy; the firmware passes this field
 * through into the ADDBA Response frame. */
#define MW8897_ADDBA_RSP_DECLINED 37u

struct MwAddbaRsp {
    UInt8  add_rsp_result;
    UInt8  peer_mac[6];
    UInt8  dialog_token;
    UInt16 status_code;
    UInt16 block_ack_param_set;
    UInt16 block_ack_tmo;
    UInt16 ssn;
} __attribute__((packed));

/* Same shape without status_code: what the host sends as 0x00CE (mwifiex
 * mwifiex_send_addba, 11n.c:576-632) and what EVENT_ADDBA carries back. */
struct MwAddbaReq {
    UInt8  add_req_result;
    UInt8  peer_mac[6];
    UInt8  dialog_token;
    UInt16 block_ack_param_set;
    UInt16 block_ack_tmo;
    UInt16 ssn;
} __attribute__((packed));

/* HostCmd 0x00D0 body (mwifiex fw.h:1724-1730 host_cmd_ds_11n_delba). */
struct MwDelbaReq {
    UInt8  del_result;
    UInt8  peer_mac[6];
    UInt16 del_ba_param_set;
    UInt16 reason_code;
    UInt8  reserved;
} __attribute__((packed));

/*
 * Windows-RE batch (docs/WINDOWS-DRIVER-RE.md):
 *  - PS_MODE_ENH body is {action, ps_bitmap}; DIS_AUTO_PS = 0x00fe,
 *    BITMAP_STA_PS = 0x10, BITMAP_AUTO_DS = 0x01 (fw.h:435,1071,1077).
 *  - CHAN_REGION_CFG is {u16 action} with no body following (fw.h:2329);
 *    the response is {u16 action} then TLVs (type u16, len u16).
 */
struct MwPsModeCmd {
    UInt16 action;
    UInt16 ps_bitmap;
};

/*
 * P7 command bodies, copied from the mwifiex layouts (fw.h:1051-1090,
 * cmdevt.c:1300-1378, sta_cmd.c:333-395). All fields are little-endian on this
 * platform, so the packed structures can be handed to hwSendCommand() as-is.
 */
struct MwPsParam {
    UInt16 nullPktInterval;
    UInt16 multipleDtims;
    UInt16 bcnMissTimeout;
    UInt16 localListenInterval;
    UInt16 adhocWakePeriod;
    UInt16 mode;
    UInt16 delayToPs;
} __attribute__((packed));

struct MwPsParamTlv {
    UInt16     type;                    /* 0x0172 TLV_TYPE_PS_PARAM          */
    UInt16     len;                     /* sizeof(MwPsParam)                 */
    MwPsParam  param;
} __attribute__((packed));

struct MwAutoDsParamTlv {
    UInt16 type;                        /* 0x0173 TLV_TYPE_AUTO_DS_PARAM     */
    UInt16 len;                         /* 2                                 */
    UInt16 deepSleepTimeout;
} __attribute__((packed));

struct MwHsCfgCmd {
    UInt16 action;                      /* HS_CONFIGURE = 1                  */
    UInt32 conditions;                  /* HS_CFG_COND_DEF = 0               */
    UInt8  gpio;
    UInt8  gap;
} __attribute__((packed));

struct MwHsActCmd {
    UInt16 action;                      /* HS_ACTIVATE = 2                   */
    UInt16 respCtrl;                    /* RESP_NEEDED = 1                   */
} __attribute__((packed));

struct MwHsPsParamTlv {
    UInt16 type;                        /* 0x01b5 TLV_TYPE_PS_PARAMS_IN_HS   */
    UInt16 len;                         /* 8                                 */
    UInt32 hsWakeInterval;              /* HS_DEF_WAKE_INTERVAL = 100        */
    UInt32 hsInactTimeout;              /* HS_DEF_INACTIVITY_TIMEOUT = 50    */
} __attribute__((packed));

struct MwHsCfgFull {
    MwHsCfgCmd    cfg;
    MwHsPsParamTlv tlv;
} __attribute__((packed));

struct MwPsEnhCmd {
    UInt16 action;                      /* EN_AUTO_PS = 0xff, DIS = 0xfe     */
    UInt16 psBitmap;
    union {
        MwPsParamTlv     ps;            /* BITMAP_STA_PS                     */
        MwAutoDsParamTlv ds;            /* BITMAP_AUTO_DS                    */
    } tlv;
} __attribute__((packed));

struct MwChanRegionCmd {
    UInt16 action;
};

/*
 * C3a: one TX packet descriptor, the 20 bytes P3 sends ahead of every frame
 * (Marvell8897.cpp:2375-2384, "struct txpd (mwifiex fw.h:683) is exactly these
 * 20 bytes"). Bytes 14..19 are deliberately unused: P3 zero-fills them and the
 * firmware accepted that on this machine (it reached WPA2 msg4), so the layout
 * is copied rather than re-derived from the Linux header.
 *
 *   pd[0]  bss_type     0 = STA
 *   pd[1]  bss_num      0
 *   pd+2   tx_pkt_length
 *   pd+4   tx_pkt_offset 20 (payload follows this header)
 *   pd+6   tx_pkt_type   0 = data
 *   pd+8   tx_control
 *   pd[12] priority      WMM user priority
 *   pd[13] flags
 */
struct MwTxPd {
    UInt8  bss_type;
    UInt8  bss_num;
    UInt16 tx_pkt_length;
    UInt16 tx_pkt_offset;
    UInt16 tx_pkt_type;
    UInt32 tx_control;
    UInt8  priority;
    UInt8  flags;
    UInt8  reserved[6];
};

/* C3a bounds are declared at the top of this header (the softc sizes the frame
 * pool and the burst by them). */
#pragma pack(pop)

/* Generated array from pcie8897_uapsta.bin; FwImage.cpp is reused as-is. */
extern const unsigned char kMw8897Fw[];
extern const unsigned long  kMw8897FwLen;

class ItlMw8897 : public ItlHalService, public ItlDriverInfo, public ItlDriverController {
    OSDeclareDefaultStructors(ItlMw8897)

public:
    /*
     * System sleep hooks, called from the overlay's setPowerStateOff/On. Not
     * part of ItlHalService on purpose: upstream's interface is generic and
     * this platform needs a firmware re-init that only this HAL can do.
     */
    void   hwSuspendPrep();
    bool   hwResumeInit();
    /* Chip is (re-)initialised: put every ring and link state back to its
     * power-on value and let net80211 rescan. Shared by the restart
     * pipeline and the hibernation wake path. */
    bool   mwChipBackOnline();
    /* Recovery state machine: transport check -> firmware state -> full init
     * or alive path. No chip access before mwTransportUp(). */
    bool   mwTransportUp();
    UInt32 mwFwState();
    bool   mwRecover(UInt32 trigger);
    bool   mwRecoverFail(const char *why);
    void   mwSetRecoveryState(UInt32 state);

    /* ---- ItlHalService -------------------------------------------------- */
    bool  attach(IOPCIDevice *device) override;
    void  detach(IOPCIDevice *device) override;
    IOReturn enable(IONetworkInterface *netif) override;
    IOReturn disable(IONetworkInterface *netif) override;
    struct ieee80211com *get80211Controller() override { return &fSoftc.ic; }
    ItlDriverInfo       *getDriverInfo() override { return this; }
    ItlDriverController *getDriverController() override { return this; }
    void  free() override;

    /* ---- ItlDriverInfo -------------------------------------------------- */
    const char *getFirmwareVersion() override { return "mw8897-fw-not-loaded"; }
    int16_t     getBSSNoise() override { return -95; }
    bool        is5GBandSupport() override { return true; }
    int         getTxNSS() override { return MW8897_TX_NSS; }
    const char *getFirmwareName() override { return "pcie8897_uapsta.bin"; }
    UInt32      supportedFeatures() override { return 0; }
    const char *getFirmwareCountryCode() override { return "US"; }
    uint32_t    getTxQueueSize() override { return MW8897_TX_QUEUE_SIZE; }

    /* ---- ItlDriverController -------------------------------------------- */
    void     clearScanningFlags() override;
    IOReturn setMulticastList(IOEthernetAddress *addr, int count) override;

    /* ---- C3a: TX -------------------------------------------------------- */
    /*
     * Entry point for if_start. Called from mw8897_start() (a C function, so it
     * cannot touch the protected gate accessors) and forwards to the command
     * gate exactly like ItlIwn::iwn_start does (ItlIwn.cpp:3757-3762), because
     * the TX doorbell waits for the firmware read pointer and therefore sleeps.
     */
    void     mwStart(struct _ifnet *ifp);

    /* ---- chip identity -------------------------------------------------- */
    /* Called from AirportItlwm::probe(); same shape as ItlIwn::iwn_match. */
    static bool mw8897_match(IOPCIDevice *device);
    /*
     * Factory. AirportItlwm::probe() MUST call this instead of `new ItlMw8897`.
     *
     * 2026-10-29 10:15 boot panic, mechanised end to end:
     *   asm at 0x376d (ItlMw8897::attach, ItlMw8897.cpp:1669) was
     *       cmpb $0, 9760(%r15)          <- fSoftc.attached, sizeof = 9768
     *   but the object had been allocated by AirportItlwm.o with
     *       movl $6984, %edi ; call operator new
     *   because that .o was built at 10-28 23:03 and never recompiled after
     *   this header grew by 2784 B (IE cache + assoc/join + chipBusy). 6984 B
     *   lands in kalloc.8192, so the read at +9760 hit an unmapped third page:
     *   page fault, CR2 = heap_base + 0x2620.
     *
     * Doing the `new` here makes the allocation size come from the same
     * translation unit that owns every fSoftc access, so a stale build can no
     * longer create an object smaller than the code that uses it. Callers only
     * ever hold a pointer, and sizeof is not needed to do that.
     */
    static ItlHalService *create();

private:
    /*
     * BAR2 dword accessors. Bounds-checked and otherwise identical to P3
     * (Marvell8897.cpp:3964-3980), including the non-posted read-back that P3
     * needs because the 88W8897 firmware crashes if a ring write pointer is
     * still in flight when the doorbell arrives.
     */
    UInt32 hwRead(UInt32 offset);
    /*
     * Byte view of the BAR. The firmware dump window (0xCF8..0xCFF) is read one
     * byte at a time exactly like mwifiex's readb(); hwRead() is a 32-bit
     * array access and cannot address those lanes. Returns false instead of
     * inventing a value when the radio is degraded or the offset is outside the
     * mapping, so a failed dump cannot look like a finished one.
     */
    bool hwReadByte(UInt32 offset, UInt8 *out);
    /* Firmware memory dump: 0 = failed, 1 = ready, 2 = this region is done. */
    UInt32 mwFwDumpRdwr(UInt8 doneFlag);
    void mwFwDumpCapture(const char *why);
    /* HostCmd 0x0086: one firmware word through the command CPU (bounded). */
    bool   mwMemReadEx(UInt32 addr, UInt32 *val);
    bool   mwMemRead(UInt32 addr, UInt32 *val);
    void   mwMemProbe(const char *why, bool force = false);
    /* Chunked ITCM scan: one chunk per call, paced, opt-in (memscan=1). */
    int    mwMemScanChunk(UInt32 chunk, UInt64 t0, UInt64 budgetMs,
                          UInt32 flags, UInt32 *diffWords);
    void   mwMemScanTick();
    void   mwMemScanPassDone();
    void   mwMemScanCapture(const char *why);
    /* PCIe link power state of the card and its upstream bridges: the survey
     * only reads, mwAspmQuiesce() clears ASPM L1 and the L1 substates. */
    void   mwAspmSurvey(const char *why);
    void   mwAspmQuiesce(const char *why);
    /* D3cold-equivalent recovery: cut and restore the module's rail. */
    bool   mwGpioProbe();
    bool   mwGpioRailCycle();
    bool   mwGpioRailTest();
    bool   mwGpioBitRaw(UInt32 pin, UInt32 v);
    bool   mwAcpiD3coldTest();
    bool   mwFlrReset();
    bool   mwGpioSet(UInt32 pin, UInt32 v);
    void   hwWrite(UInt32 offset, UInt32 value);
    bool   hwBringUp(IOPCIDevice *device);

    /* ---- P4 stage C0b: radio bring-up, ported from P3 -------------------- */
    static IOBufferMemoryDescriptor *hwAllocDma(UInt32 size);
    bool   hwMapDma(IOBufferMemoryDescriptor *md, IODMACommand **cmd,
                    UInt32 *addr);
    void   hwUnmapAllDma();
    void   hwAckHostInt();
    bool   hwSendCommandLocked(UInt16 cmd, UInt16 action, UInt16 bodyLen,
                               const void *body, UInt32 timeoutMs,
                               UInt8 **resp, UInt16 *respSize, UInt16 *result);
    bool   hwSendCommand(UInt16 cmd, UInt16 action, UInt16 bodyLen,
                         const void *body, UInt32 timeoutMs,
                         UInt8 **resp, UInt16 *respSize, UInt16 *result);
    bool   hwDownloadFirmware();
    bool   hwWaitFirmwareReady();
    bool   hwSetupRings();
    bool   hwRadioBringUp();     /* DMA + firmware + rings + GET_HW_SPEC + FUNC_INIT/MAC */
    bool   hwEnableDataPath();   /* MAC_CONTROL: RX|TX|ETHERII|PROMISCUOUS */
    /* ---- Windows-RE batch: PSM / event depth / channel region ------------ */
    void   mwReReadBootArgs();
    bool   mwReDisablePs();      /* PS_MODE_ENH DIS_AUTO_PS, non-fatal */
    void   mwReQueryChanRegion();/* CHAN_REGION_CFG get, logs the TLV list */
    /* ---- sleep cookie / wake: port of mwifiex pcie.c:268-292, 650-692 ----- */
    bool   mwFwAsleep();         /* cookie != FW_AWAKE_COOKIE */
    bool   mwWakeCard();         /* two-phase fw_status write, 15x500us + 35x10ms */
    /* Windows PSM: acknowledge a firmware sleep request (0xC18=4 + cookie). */
    bool   mwHandleSleepConfirm();
    /* ---- P7 power management (2026-11-24, default off) ------------------- */
    void   mwPsReset(const char *why);
    void   mwPsSetState(UInt32 state, const char *why);
    void   mwPsEvent(UInt32 eid);
    void   mwPsTick();
    bool   mwHsEnable();
    bool   mwHsCancel();
    bool   mwHsActivate();
    bool   mwAutoDsSet(bool on);
    bool   mwPsModeSet(bool on);
    /* ---- P4 stage C1: channel table, event ring, RX ring, scan ----------- */
    /*
     * Must run before ieee80211_ifattach(): ieee80211_channel_init() only
     * collects channels whose ic_flags is set, and ieee80211_setmode() derives
     * ic_chan_active from that table. Empty table => setmode() returns EINVAL,
     * ic_chan_active stays all-zero, and every received beacon is dropped as
     * is_rx_badchan in ieee80211_recv_probe_resp() (ieee80211_input.c:1830).
     */
    void   mwChanInit();
    UInt32 hwPollEvents(bool ackInt);
    UInt32 hwPollRx();
    bool   hwScan(bool full = true);   /* full = include the passive DFS channels */
    bool   mwDeauthCurrent();          /* HostCmd 0x0024 for the AP we are on */
    /* C1b: hand one BSS descriptor to net80211 as a synthetic beacon. */
    void   mwFeedBeacon(const UInt8 *bss, UInt32 len, UInt8 rssi, UInt8 chan,
                        bool hasRsn);
    /*
     * C2a: 802_11_ASSOCIATE, ported from the hardware-verified P3 kext
     * (kext/Marvell8897/Marvell8897.cpp:3667-3804). Nothing here is new
     * protocol work: the TLV ids, capability mask and body order are P3's.
     */
    bool   mwAssociate();
    /* ---- WPA2-PSK supplicant (own RSN path, off unless mw8897.wpa_psk set) -- */
    bool   mwWpaPrepare();                       /* parse PSK, derive PMK, build RSN IE */
    bool   mwWpaActive();                        /* true when a PSK is configured */
    UInt32 mwWpaRsnIe(UInt8 *out, UInt32 cap);   /* RSN IE *body* length, 0 if off */
    bool   mwWpaHandleEapol(const UInt8 *eth, UInt32 len);
    bool   hwInstallKey(UInt16 keyInfo, UInt16 keyLen, const UInt8 *key,
                        UInt8 keyIdx);
    bool   hwRemoveKey(bool group, UInt8 keyIdx);
    void   mwWpaClearKeys();                     /* remove PTK+GTK before a switch */
    void   mwWpaForget();                        /* drop local key state, no HostCmd */
 /*
  * The system PMK produced a handshake that never reached msg3: remember to try
  * the PSK-file key on the next association for this SSID (bounded to one try).
  */
 void   mwWpaRetryWithFileKey();
    void   mwTrace(const char *what);            /* append + publish for ioreg */
    void   mwPublishStatus();
    void   mwWpaSetPort(bool up);
    void   mwWpaPublishStatus();                 /* WPA phase counters for ioreg */
    void   mwHandleLinkLost();                   /* firmware said the link died */
    bool   mwHandleAddba();                      /* answer EVENT_ADDBA with 0x00CF */
    bool   mwSendTxAddba(UInt8 tid);             /* originate a TX BA (0x00CE) */
    bool   mwSendDelba(UInt8 tid, UInt8 initiator);  /* tear it down (0x00D0) */
    /*
     * Freeze snapshot (2026-11-08). The kext cannot write files, so the moment a
     * data-path loss is declared it copies the chip's registers, the last
     * pointer samples and the last decoded events into static buffers and
     * publishes them as IORegistry OSData. A userland watcher
     * (~/mw8897/freeze-watch.sh, launchd) turns them into a file for whoever
     * looks at the firmware next.
     */
    void   mwFreezeCapture(const char *reason);
    void   mwFreezeSample();
    void   mwPruneScanNodes();                   /* drop APs the last scan did not see */
    void   mwRxResync();                         /* re-arm the RX ring after a stall */
    IOReturn mwPcieHardReset();                  /* CPU_INTR_RESET hard reset */
    IOReturn mwSbrReset();                       /* secondary bus reset fallback */
    IOReturn mwPmCycle(bool includeDevice);      /* PMCSR D3 -> D0 (Surface ladder) */
    UInt8    mwPciPmCap(IOPCIDevice *dev);       /* PM capability offset, 0 = none */
    bool     mwSetPmState(IOPCIDevice *dev, UInt16 state, const char *who);
    void   mwRadioRestart();                     /* full re-init after a wedged RX */
    void   mwStartRestart(UInt32 trig, const char *why);
    void   mwRestartStage(UInt32 stage, IOReturn rc);
    void   mwFwShutdown(const char *why);        /* deauth + HostCmd 0x00AA */
    static void hwRestartThreadEntry(void *param, wait_result_t code);
    void   mwRxEscalate();                       /* last resort: re-arm data path */
    void   mwRxNudge();                          /* cheap recovery: pointer only */
    void   mwRefreshRssi();                      /* HostCmd RSSI_INFO -> ni_rssi */
    static void hwAssocThreadEntry(void *param, wait_result_t code);
    void   hwAssocTask();
    /* C2a join: firmware scan for a chosen SSID, then stock ieee80211_end_scan(). */
    static void hwJoinThreadEntry(void *param, wait_result_t code);
    void   hwJoinTask();
    void   mwLogJoinCandidates(const UInt8 *wantSsid, UInt32 wantLen);
    bool   hwStartJoinThread();
    /* ic_newstate override: answer net80211 scans with a firmware scan. */
    static int mwNewState(struct ieee80211com *ic,
                          enum ieee80211_state nstate, int arg);
    /* The scan must never run on the kext-loading thread (see radioDegraded). */
    static void hwScanThreadEntry(void *param, wait_result_t code);
    void   hwScanTask();
    bool   hwStartScanThread();
    /* C3a: runs on the command gate (may sleep in the TX doorbell). */
    IOReturn mwStartTask();
    static IOReturn mwStartThunk(OSObject *owner, void *arg0, void *arg1,
                                 void *arg2, void *arg3);
    bool   mwTxDataFrame(mbuf_t m);          /* 802.11 -> 802.3, then hwTxSend */
    bool   hwTxSend(const UInt8 *eth, UInt32 len, UInt8 priority);
    /* mwifiex PCIe ring bookkeeping (pcie.c / pcie.h). */
    void   mwTxReclaim();            /* consume the firmware read pointer */
    bool   mwTxBdNotFull();          /* is there a free slot? */
    bool   mwTxBdEmpty(UInt32 rd);   /* nothing outstanding? */
    void   mwTxBeginBatch();         /* DOOR_BELL once per submission burst */
    bool   mwTxKick();               /* DNLD_RDY once per submission burst */
    /* C3b: runtime RX - drain the ring, hand frames to the network stack */
    bool   hwRxDeliver(const UInt8 *frame, UInt32 len);
    UInt32 hwPublishPtrs();                  /* 0xC05C write + 0xC08C read-back */
    bool   hwStartServiceThread();
    bool   hwStopServiceThread();   /* true only when the thread really exited */
    static void hwServiceThreadEntry(void *param, wait_result_t code);
    void   hwServiceLoop();
    /* C1c: refresh ic_tree when airportd asks for a plain scan */
    bool   hwStartRefreshThread();
    static void hwRefreshThreadEntry(void *param, wait_result_t code);
    void   hwRefreshTask();

    mw8897_softc fSoftc;      /* fSoftc.attached is the single readiness gate */
};

#endif /* ItlMw8897_hpp */
