// Package workstation supplies shared Unix mechanics for the four native
// workstation personalities. Release evidence and implementation scope:
//
// macOS Monterey 12.7.6 / 21H1320 and the matching Darwin 21.6.0 kernel:
// https://github.com/kovidgoyal/kitty/issues/7846
//
// Rhapsody DR2 5.1 Intel kernel banner, contemporary printed transcript:
// https://fsck.technology/software/NeXT/next.68k.org%20Archive/next/otto/html/nextezine.z80.org/issue01-2003.pdf
// PPC comparison, deliberately not used for this Intel installation:
// https://mail-index.netbsd.org/port-ofppc/1998/06/17/msg000075.html
//
// NEXTSTEP 3.3 administration, filesystem, NetInfo, and hostinfo conventions:
// https://www.nextop.de/NeXTstep_3.3_administration/
// https://www.nextop.de/NeXTAnswers/1281.html (native IPv4 ifconfig format)
// https://www.typewritten.org/Manual/NeXT/NEXTSTEP/3.3/
// https://jrra.zone/next/ (33 MHz MC68040 hostinfo transcript)
// uname is an explicitly installed compatibility tool on this NeXT machine:
// https://github.com/rjbrown99/next/wiki/NeXTStep-Software-Ports
//
// SGI O2 IP32 hardware and actual 6.5.30f uname -a/-aR output:
// https://archive.irixnet.org/sgistuff/hardware/systems/o2.html
// https://bytecellar.com/2016/11/28/my-sgi-o2-down-off-the-shelf-and-back-on-the-desk/
//
// The profile models one coherent installation of each release. Operational
// identities, inventory serials, user documents, and history are fictional.
// Native inspection commands and documented mutation paths are deterministic;
// GUI applications, complete NetInfo/Directory Services, launchd scheduling,
// PROM writes, kernel enforcement of SIP/APFS sealing, and full csh/zsh parsing
// are outside the simulation. Unsupported administrative writes fail rather
// than reporting success. Binary payloads are never executed on the host.
package workstation
