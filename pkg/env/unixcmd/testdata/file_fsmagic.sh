#!/bin/bash
# Run on nazgul (file-5.48) to make file_fsmagic.txt.
d=$(mktemp -d /tmp/fm.XXXXXX); cd "$d" || exit 1
mkdir dir; mkdir -m 1777 sticky; printf 'hello\n' > a.txt; : > empty
ln -s a.txt link; ln -s missing broken; ln -s ../nowhere/x up
printf '#!/bin/sh\necho\n' > suid.sh; chmod 4755 suid.sh; chmod 2755 dir
mkfifo fifo
echo "== plain"; file a.txt dir sticky link broken up empty suid.sh fifo /dev/null nonexistent
echo "== -b"; file -b a.txt dir
echo "== -L"; file -L link broken
echo "== -N"; file -N a.txt dir
echo "== -F"; file -F ' =>' a.txt
echo "== stdin"; printf 'hi there\n' | file -
echo "== noarg"; file 2>&1; echo "rc=$?"
echo "== rc missing"; file nonexistent >/dev/null; echo "rc=$?"
echo "== version"; file -v 2>&1 | { read -r l; echo "$l"; }
echo "== badopt"; file -Q 2>&1; echo "rc=$?"
cd /; rm -rf "$d"
