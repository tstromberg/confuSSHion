#!/usr/bin/env python3
"""Make confuSSHion base images from a Solaris 11.2 SPARC installer ISO.

    import-solaris11.py sol-11_2-ai-sparc.iso OUTPUT_DIR

OUTPUT_DIR, which must not exist, receives root.ufs, usr.iso, misc.iso, and
base.mounts, the mount table to give confuSSHion. Needs bsdtar (libarchive).

The images hold Oracle software: keep them out of version control.
"""

import lzma
import os
import struct
import subprocess
import sys

# The installer keeps the root filesystem as UFS and the rest as compressed
# ISO 9660. The "hide" lines remove what an installed system would not have.
TABLE = """\
# image    directory  mount point
root.ufs   /          /
usr.iso    /          /usr
misc.iso   /var       /var
misc.iso   /opt       /opt
hide       /.autoinstall
hide       /.cdrom
hide       /.install_env
hide       /.volsetid
hide       /jack
hide       /mnt/misc
"""


def extract(iso, member, dest):
    with open(dest, "xb") as f:
        subprocess.run(["bsdtar", "-xOf", iso, member], stdout=f, check=True)


def decompress(src, dest):
    """Decompress a lofi "lzma" image: a header, an index of segment offsets,
    and segments that are each a flag byte and then an LZMA stream."""
    with open(src, "rb") as f, open(dest, "xb") as out:
        head = f.read(48)
        if head[:36].rstrip(b"\0") != b"lzma":
            raise SystemExit(f"{src}: not a lofi lzma image")
        size, entries, last = struct.unpack(">III", head[36:])
        index = struct.unpack(f">{entries}Q", f.read(8 * entries))
        start = f.tell()
        for i in range(entries - 1):
            f.seek(start + index[i])
            data = f.read(index[i + 1] - index[i])
            block = data[1:]
            if data[0]:
                block = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE).decompress(block)
            if len(block) != (last if i == entries - 2 else size):
                raise SystemExit(f"{src}: segment {i} has the wrong size")
            out.write(block)


def main(iso, out):
    os.mkdir(out)
    print("extracting root.ufs")
    extract(iso, "platform/sun4u/boot_archive", os.path.join(out, "root.ufs"))
    for member, image in (("solaris.zlib", "usr.iso"), ("solarismisc.zlib", "misc.iso")):
        print(f"decompressing {image}")
        compressed = os.path.join(out, member)
        extract(iso, member, compressed)
        decompress(compressed, os.path.join(out, image))
        os.remove(compressed)
    with open(os.path.join(out, "base.mounts"), "x") as f:
        f.write(TABLE)
    print(f"wrote {os.path.join(out, 'base.mounts')}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2])
