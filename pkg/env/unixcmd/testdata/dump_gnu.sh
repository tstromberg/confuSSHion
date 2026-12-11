#!/bin/bash
# Run on nazgul (GNU od 9.12, util-linux 2.42.4) to make dump_gnu.txt.
# shellcheck disable=SC2086 # each $a holds several options
f=/tmp/dump.bin
printf 'PK\003\004\024\000\010\000hello world, this is a test\n\377\001' > $f
for a in "" "-c" "-An -tx1" "-An -c" "-tx1z" "-A x -t x1z" "-x" "-d" "-b" "-s" "-i" "-l" "-o" "-a" "-t x2" "-t x4" "-t x8" "-t d1" "-t u1" "-t o1" "-t d2" "-t u4" "-t x1 -t c" "-c -t x1" "-tx2 -tc" "-N 5 -c" "-j 3 -N 6 -tx1" "-w8 -tx1" "-v -tx1" "-tx1 -Ad"; do echo "== od $a"; od $a $f; done
echo "== dup"; printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab' | od -c
echo "== odd"; printf abc | od -tx2
echo "== empty"; printf '' | od -c
echo "== stdin -An -tx1"; printf 'PK' | od -An -tx1
echo "== missing"; od /nonexistent; echo "rc=$?"
echo "== badopt"; od -q 2>&1; echo "rc=$?"
echo "== badtype"; od -t q 2>&1; echo "rc=$?"
for a in "" "-C" "-x" "-c" "-b" "-d" "-o" "-n 5 -C" "-s 4 -n 8 -C" "-v -C"; do echo "== hexdump $a"; hexdump $a $f; done
echo "== hexdump dup"; printf 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab' | hexdump
echo "== hexdump odd"; printf abc | hexdump
echo "== hexdump empty"; printf '' | hexdump -C; echo "rc=$?"
echo "== hexdump missing"; hexdump /nonexistent; echo "rc=$?"
echo "== badargs"; for a in "--skip-bytes=zz" "-j zz" "--width=zz" "-wzz" "-N 1x" "--read-bytes=4k5" "-A q" "--address-radix=q" "--format" "-t"; do od $a $f 2>&1; echo "rc=$?"; done
