#!/bin/sh
# lic.sh - Apply ISC license header to source files
# Copyright (c) 2025 Todd T. Fries <todd@fries.net>

set -e

LIC_C="/home/todd/git/sw/lic.c"
LIC_SH="/home/todd/git/sw/lic.sh"

usage() {
    echo "usage: lic.sh [-c|-h|-p|-s] file..."
    echo "  -c  Apply C-style license header (for .c, .h files)"
    echo "  -h  Apply shell-style license header (for .sh files)"
    echo "  -p  Apply Perl-style license header (for .pl files)"
    echo "  -s  Apply mandoc-style license header (for .1, .5, .8 man pages)"
    exit 1
}

apply_c_header() {
    local file="$1"
    local tmp="${file}.tmp"
    
    # Check if already has license
    if head -3 "$file" 2>/dev/null | grep -q "Copyright.*Todd T. Fries"; then
        echo "$file: already has license"
        return 0
    fi
    
    cat "$LIC_C" > "$tmp"
    echo "" >> "$tmp"
    cat "$file" >> "$tmp"
    mv "$tmp" "$file"
    echo "$file: added C-style license"
}

apply_sh_header() {
    local file="$1"
    local tmp="${file}.tmp"
    
    if head -3 "$file" 2>/dev/null | grep -q "Copyright.*Todd T. Fries"; then
        echo "$file: already has license"
        return 0
    fi
    
    # For shell scripts, preserve shebang
    if head -1 "$file" | grep -q '^#!'; then
        head -1 "$file" > "$tmp"
        cat "$LIC_SH" >> "$tmp"
        echo "" >> "$tmp"
        tail -n +2 "$file" >> "$tmp"
    else
        cat "$LIC_SH" > "$tmp"
        echo "" >> "$tmp"
        cat "$file" >> "$tmp"
    fi
    mv "$tmp" "$file"
    echo "$file: added shell-style license"
}

apply_pl_header() {
    local file="$1"
    local tmp="${file}.tmp"
    
    if head -3 "$file" 2>/dev/null | grep -q "Copyright.*Todd T. Fries"; then
        echo "$file: already has license"
        return 0
    fi
    
    if head -1 "$file" | grep -q '^#!'; then
        head -1 "$file" > "$tmp"
        cat "$LIC_SH" >> "$tmp"
        echo "" >> "$tmp"
        tail -n +2 "$file" >> "$tmp"
    else
        cat "$LIC_SH" > "$tmp"
        echo "" >> "$tmp"
        cat "$file" >> "$tmp"
    fi
    mv "$tmp" "$file"
    echo "$file: added Perl-style license"
}

apply_mandoc_header() {
    local file="$1"
    local tmp="${file}.tmp"
    
    if head -5 "$file" 2>/dev/null | grep -q "Copyright.*Todd T. Fries"; then
        echo "$file: already has license"
        return 0
    fi
    
    cat "$LIC_C" > "$tmp"
    echo "" >> "$tmp"
    cat "$file" >> "$tmp"
    mv "$tmp" "$file"
    echo "$file: added mandoc-style license"
}

if [ $# -lt 2 ]; then
    usage
fi

case "$1" in
    -c) shift; for f in "$@"; do apply_c_header "$f"; done ;;
    -h) shift; for f in "$@"; do apply_sh_header "$f"; done ;;
    -p) shift; for f in "$@"; do apply_pl_header "$f"; done ;;
    -s) shift; for f in "$@"; do apply_mandoc_header "$f"; done ;;
    *) usage ;;
esac